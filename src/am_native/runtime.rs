//! Concrete runtime wiring for native Apple Store authentication.
//!
//! This is the adapter layer that connects the pure wire/crypto slices to a
//! persisted account store and the UI-facing [`NativeAuthBackend`] trait:
//!
//! * [`DynamicSapSigner`] holds the per-process FairPlay SAP session opened
//!   from the URL bag's `sign-sap-setup-cert` / `sign-sap-setup` endpoints.
//! * [`StoreAdiCrypto`] derives `X-Apple-AMD-M` and the time-based
//!   `X-Apple-AMD` OTP from a persisted Store ADI profile.
//! * [`StoreProvisionerAdapter`] runs the first-boot `AMD-Action::SP`
//!   provisioning exchange and maps the resulting 272-byte Store state into
//!   the Hiro-compatible `device.json` schema.
//! * [`RuntimeStoreAuth`] implements [`NativeAuthBackend`], keeps pending
//!   passwords/2FA state in memory only, persists only session/device/identity
//!   files, and owns Media-User-Token acquisition/caching.
//!
//! Passwords and verification codes never cross the persistence boundary.

use super::auth::NativeAuthBackend;
use super::identity::{self, DeviceIdentity};
use super::plist::{self, decode_json_or_plist, PlistValue};
use super::provisioning::{
    self, BodyEntropy, StateBody as ProvisioningState, StoreProvisioningSession as ProvisioningSession,
};
use super::sap::SapSession;
use super::session_store::{
    self, account_id_for, DeviceProfile, DeviceState, IdentityRecord, SessionRecord,
};
use super::store_auth::{
    evaluate_subscription_status, is_media_token_fresh, OsStoreEntropy, ReqwestStoreHttp,
    StoreAuthClient, StoreDeviceCrypto, StoreEntropy, StoreExplicitProvisionRequest, StoreHeaders,
    StoreHttp, StoreHttpRequest, StoreHttpResponse, StoreLoginOutcome, StoreLoginRequest, StoreLoginResult,
    StorePendingLogin, StoreProvisionChallenge, StoreProvisionFinish, StoreProvisionFinishRequest,
    StoreProvisioner, StoreProvisioningSession, StoreRequestOptions, StoreRequestSigner,
    StoreSessionState, DEFAULT_AGENT,
};
use super::storefront;
use super::types::{BoxFuture, LoginResult, MediaToken, NativeAccount, NativeError};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

const SAP_DEVICE_TYPE_ANDROID: u32 = 66;
const STORE_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const PENDING_LOGIN_TTL_SECS: f64 = 15.0 * 60.0;

fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn unix_now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.len() % 2 != 0 {
        return None;
    }
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        out.push((nibble(bytes[index])? << 4) | nibble(bytes[index + 1])?);
        index += 2;
    }
    Some(out)
}

fn map_identity_error(error: identity::IdentityError) -> NativeError {
    NativeError::AuthenticationFailed(format!("设备标识无效：{error}"))
}

fn map_provision_error(error: provisioning::ProvError) -> NativeError {
    NativeError::Protocol(format!("设备配机失败：{error}"))
}

fn map_transport(error: NativeError, context: &str) -> NativeError {
    match error {
        NativeError::Network(message) => NativeError::Network(format!("{context}: {message}")),
        NativeError::Protocol(message) => NativeError::Protocol(format!("{context}: {message}")),
        other => other,
    }
}

fn is_allowed_apple_service_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    host == "apple.com" || host.ends_with(".apple.com")
}

fn is_test_host(host: &str) -> bool {
    #[cfg(test)]
    {
        let lowered = host.trim().trim_end_matches('.').to_ascii_lowercase();
        lowered.ends_with(".test") || lowered.ends_with(".example") || lowered == "localhost"
    }
    #[cfg(not(test))]
    {
        let _ = host;
        false
    }
}

fn validate_https_url_with_hosts(
    raw: &str,
    label: &str,
    allow_mzstatic: bool,
) -> Result<(), NativeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(NativeError::Protocol(format!("invalid {label} URL")));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| NativeError::Protocol(format!("invalid {label} URL")))?;
    if !parsed.scheme().eq_ignore_ascii_case("https") {
        return Err(NativeError::Protocol(format!("unexpected {label} scheme")));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(NativeError::Protocol(format!("unexpected {label} credentials")));
    }
    let host = parsed.host_str().unwrap_or("").trim();
    if host.is_empty() {
        return Err(NativeError::Protocol(format!("invalid {label} host")));
    }
    let host_ok = is_allowed_apple_service_host(host)
        || (allow_mzstatic
            && (host.eq_ignore_ascii_case("mzstatic.com")
                || host.to_ascii_lowercase().ends_with(".mzstatic.com")))
        || is_test_host(host);
    if !host_ok {
        return Err(NativeError::Protocol(format!("unexpected {label} host")));
    }
    Ok(())
}

fn validate_https_url(raw: &str, label: &str) -> Result<(), NativeError> {
    validate_https_url_with_hosts(raw, label, true)
}

fn decode_plist_body(body: &[u8], label: &str) -> Result<PlistValue, NativeError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| NativeError::Protocol(format!("{label} reply is not UTF-8")))?;
    decode_json_or_plist(text)
        .map_err(|error| NativeError::Protocol(format!("{label} reply decode failed: {error}")))
}

fn decode_base64_relaxed(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    let mut padded = trimmed.to_owned();
    let remainder = padded.len() % 4;
    if remainder != 0 {
        padded.extend(std::iter::repeat('=').take(4 - remainder));
    }
    STANDARD.decode(padded.as_bytes()).ok()
}

fn extract_plist_bytes(doc: &PlistValue, key: &str, label: &str) -> Result<Vec<u8>, NativeError> {
    let map = doc
        .as_dict()
        .ok_or_else(|| NativeError::Protocol(format!("{label} reply is not a dictionary")))?;
    match map.get(key) {
        Some(PlistValue::Data(bytes)) => Ok(bytes.clone()),
        Some(PlistValue::String(text)) => decode_base64_relaxed(text)
            .ok_or_else(|| NativeError::Protocol(format!("{label} reply field is not base64"))),
        _ => Err(NativeError::Protocol(format!(
            "{label} reply missing binary field {key}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Device profile state <-> provisioning StateBody
// ---------------------------------------------------------------------------

fn profile_state_body(profile: &DeviceProfile) -> Result<ProvisioningState, NativeError> {
    let state = &profile.state;
    if state.profile != provisioning::PROFILE_STORE {
        return Err(NativeError::Protocol(
            "only Store ADI device profiles are supported".to_owned(),
        ));
    }
    let profile_data = decode_hex(&state.profile_data)
        .filter(|bytes| bytes.len() == 60)
        .ok_or_else(|| NativeError::Protocol("device profile_data is invalid".to_owned()))?;
    let secondary = decode_hex(&state.secondary)
        .filter(|bytes| bytes.len() == 272)
        .ok_or_else(|| NativeError::Protocol("device secondary is invalid".to_owned()))?;
    let encrypted_seed = decode_hex(&state.encrypted_seed)
        .filter(|bytes| bytes.len() == 32)
        .ok_or_else(|| NativeError::Protocol("device encrypted_seed is invalid".to_owned()))?;
    let extra_data = decode_hex(&state.extra_data)
        .filter(|bytes| bytes.len() == 8)
        .ok_or_else(|| NativeError::Protocol("device extra_data is invalid".to_owned()))?;

    let mut profile_data_arr = [0u8; 60];
    profile_data_arr.copy_from_slice(&profile_data);
    let mut encrypted_seed_arr = [0u8; 32];
    encrypted_seed_arr.copy_from_slice(&encrypted_seed);
    let mut extra_data_arr = [0u8; 8];
    extra_data_arr.copy_from_slice(&extra_data);
    let option = match state.option {
        Some(value) => Some(i32::try_from(value).map_err(|_| {
            NativeError::Protocol("device state option is out of range".to_owned())
        })?),
        None => None,
    };

    let body = ProvisioningState {
        profile: state.profile,
        profile_data: profile_data_arr,
        secondary,
        encrypted_seed: encrypted_seed_arr,
        extra_data: extra_data_arr,
        option,
    };
    body.validate().map_err(map_provision_error)?;
    Ok(body)
}

fn device_state_from_body(body: &ProvisioningState) -> DeviceState {
    DeviceState {
        profile: body.profile,
        profile_data: hex_lower(&body.profile_data),
        secondary: hex_lower(&body.secondary),
        encrypted_seed: hex_lower(&body.encrypted_seed),
        extra_data: hex_lower(&body.extra_data),
        option: body.option.map(|value| value as i64),
    }
}

fn resolve_store_provision_identity(
    identity: &DeviceIdentity,
) -> Result<(Vec<u8>, String, String), NativeError> {
    if !identity.android_id.is_empty() {
        let hardware = identity
            .hardware_hash()
            .map_err(map_identity_error)?
            .to_vec();
        let store_guid = identity::store_guid_from_android_id(&identity.android_id);
        let device_id = if !identity.device_id.is_empty() {
            identity.device_id.clone()
        } else {
            identity::device_id_from_android_id(&identity.android_id)
        };
        return Ok((hardware, store_guid, device_id));
    }
    let seed = if !identity.device_id.is_empty() {
        identity.device_id.as_str()
    } else {
        identity.guid.as_str()
    };
    if seed.is_empty() {
        return Err(NativeError::Protocol(
            "store provisioning needs a device id or android id".to_owned(),
        ));
    }
    let hardware = <sha1::Sha1 as sha1::Digest>::digest(format!("hiro:hardware:v1:{seed}").as_bytes())
        .to_vec();
    let store_guid = if identity.guid.len() == 12 {
        identity.guid.to_ascii_uppercase()
    } else {
        let digest = <sha1::Sha1 as sha1::Digest>::digest(
            format!("hiro:store-guid:v1:{seed}").as_bytes(),
        );
        hex_lower(digest.as_slice())[..12].to_ascii_uppercase()
    };
    if identity.device_id.is_empty() {
        return Err(NativeError::Protocol(
            "store provisioning needs a device id or android id".to_owned(),
        ));
    }
    Ok((hardware, store_guid, identity.device_id.clone()))
}

// ---------------------------------------------------------------------------
// SAP signer
// ---------------------------------------------------------------------------

/// Shared mutable holder for the process-wide SAP session. Requests read the
/// current session snapshot and produce a fresh signature per wire attempt.
/// Sessions are keyed by storefront + user-agent so concurrent account/region
/// requests never sign with the wrong SAP session.
#[derive(Default)]
struct DynamicSapSigner {
    sessions: RwLock<HashMap<String, Arc<SapSession>>>,
}

fn sap_base_storefront(storefront_name: &str) -> &str {
    storefront_name
        .trim()
        .split('-')
        .next()
        .unwrap_or("")
        .trim()
}

fn sap_context_key(storefront_name: &str, user_agent: &str) -> String {
    format!(
        "{}
{}",
        sap_base_storefront(storefront_name),
        user_agent.trim()
    )
}

impl DynamicSapSigner {
    fn new() -> Self {
        Self::default()
    }

    fn is_ready_for(&self, context: &str) -> bool {
        self.sessions
            .read()
            .ok()
            .and_then(|guard| guard.get(context).cloned())
            .is_some_and(|session| session.ready())
    }

    fn current_for(&self, context: &str) -> Option<Arc<SapSession>> {
        self.sessions
            .read()
            .ok()
            .and_then(|guard| guard.get(context).cloned())
            .filter(|session| session.ready())
    }

    fn set(&self, context: String, session: SapSession) {
        if let Ok(mut guard) = self.sessions.write() {
            guard.insert(context, Arc::new(session));
        }
    }

    #[allow(dead_code)]
    fn remove(&self, context: &str) {
        if let Ok(mut guard) = self.sessions.write() {
            guard.remove(context);
        }
    }
}

impl StoreRequestSigner for DynamicSapSigner {
    fn sign(&self, _body: &[u8]) -> Result<Vec<u8>, String> {
        Err("SAP signing requires a storefront/user-agent context".to_string())
    }

    fn is_ready(&self) -> bool {
        self.sessions
            .read()
            .ok()
            .is_some_and(|guard| guard.values().any(|session| session.ready()))
    }

    fn base64_sign_for(
        &self,
        storefront_name: &str,
        user_agent: &str,
        body: &[u8],
    ) -> Result<String, String> {
        let context = sap_context_key(storefront_name, user_agent);
        let session = self
            .current_for(&context)
            .ok_or_else(|| "SAP session is not ready for this context".to_string())?;
        session
            .sign(body)
            .map(|signature| STANDARD.encode(signature))
            .map_err(|error| error.to_string())
    }
}

// ---------------------------------------------------------------------------
// ADI crypto
// ---------------------------------------------------------------------------

/// Store ADI proof provider backed by the persisted profile state. The
/// machine-id default implementation already base64-encodes the 60-byte
/// `profile_data`; the OTP requires decrypting the ADI seed and device key.
#[derive(Clone, Copy, Debug, Default)]
struct StoreAdiCrypto;

impl StoreDeviceCrypto for StoreAdiCrypto {
    fn otp_header(
        &self,
        profile: &DeviceProfile,
        unix_seconds: i64,
    ) -> Result<Option<String>, NativeError> {
        let state = profile_state_body(profile)?;
        let header = state.otp_header(unix_seconds).map_err(map_provision_error)?;
        let trimmed = header.trim();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(trimmed.to_owned()))
        }
    }
}

// ---------------------------------------------------------------------------
// First-boot SP provisioning
// ---------------------------------------------------------------------------

struct ActiveStoreProvisioning {
    session: ProvisioningSession,
    identity: DeviceIdentity,
    storefront: String,
    user_agent: String,
    store_guid: String,
    device_id: String,
    local_user_hash: String,
}

impl StoreProvisioningSession for ActiveStoreProvisioning {
    fn finish_request(&self) -> StoreProvisionFinishRequest {
        StoreProvisionFinishRequest {
            client_data: self.session.request(),
            guid: self.store_guid.clone(),
        }
    }

    fn finish(
        self: Box<Self>,
        finish: StoreProvisionFinish,
    ) -> Result<DeviceProfile, NativeError> {
        let state = self
            .session
            .finish(&finish.setting_info, &finish.transport_key)
            .map_err(map_provision_error)?;
        if state.profile != provisioning::PROFILE_STORE {
            return Err(NativeError::NotSupported(
                "only Store ADI provisioning profiles are supported".to_owned(),
            ));
        }
        state.validate().map_err(map_provision_error)?;

        let storefront_raw = if finish.storefront.trim().is_empty() {
            self.storefront.as_str()
        } else {
            finish.storefront.as_str()
        };
        let storefront = storefront::normalize_storefront(storefront_raw);
        let raw_agent = if finish.user_agent.trim().is_empty() {
            self.user_agent.as_str()
        } else {
            finish.user_agent.as_str()
        };
        let user_agent = if raw_agent.trim().is_empty() {
            identity::android_user_agent(&self.identity.android_id)
        } else {
            identity::normalize_android_user_agent(raw_agent)
        };
        let local_user_hash = if self.local_user_hash.trim().is_empty() {
            hex_lower(
                <sha2::Sha256 as sha2::Digest>::digest(self.device_id.as_bytes()).as_slice(),
            )
        } else {
            self.local_user_hash.clone()
        };

        let profile = DeviceProfile {
            android_id: self.identity.android_id.clone(),
            device_id: self.device_id,
            store_guid: self.store_guid,
            guid: self.identity.guid.clone(),
            storefront: Some(storefront),
            local_user_hash,
            routing_info: String::new(),
            platform_name: "store".to_owned(),
            user_agent,
            state: device_state_from_body(&state),
        }
        .normalized();
        profile.validate()?;
        Ok(profile)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct StoreProvisionerAdapter;

impl StoreProvisioner for StoreProvisionerAdapter {
    fn begin<'a>(
        &'a self,
        challenge: StoreProvisionChallenge,
    ) -> BoxFuture<'a, Result<Box<dyn StoreProvisioningSession>, NativeError>> {
        Box::pin(async move {
            let identity = challenge.identity.clone().ok_or_else(|| {
                NativeError::Protocol(
                    "store provisioning challenge requires a device identity".to_owned(),
                )
            })?;
            let (hardware_hash, store_guid, device_id) =
                resolve_store_provision_identity(&identity)?;
            let unix_seconds = u32::try_from(challenge.now_unix.max(0)).map_err(|_| {
                NativeError::Protocol("provisioning timestamp is out of range".to_owned())
            })?;

            let mut selector = [0u8; 64];
            let mut body = BodyEntropy {
                session_random: [0u8; 32],
                first_nonce: [0u8; 20],
                second_nonce: [0u8; 20],
                padding: [0u8; 12],
            };
            let mut nonce = [0u8; 16];
            let fill_result = challenge
                .entropy
                .fill_bytes(&mut selector)
                .and_then(|_| challenge.entropy.fill_bytes(&mut body.session_random))
                .and_then(|_| challenge.entropy.fill_bytes(&mut body.first_nonce))
                .and_then(|_| challenge.entropy.fill_bytes(&mut body.second_nonce))
                .and_then(|_| challenge.entropy.fill_bytes(&mut body.padding))
                .and_then(|_| challenge.entropy.fill_bytes(&mut nonce));
            if let Err(error) = fill_result {
                selector.zeroize();
                nonce.zeroize();
                return Err(error);
            }

            let session_result = ProvisioningSession::new(
                &challenge.spim,
                &selector,
                &hardware_hash,
                body,
                &nonce,
                unix_seconds,
            );
            selector.zeroize();
            nonce.zeroize();
            let session = session_result.map_err(map_provision_error)?;

            let local_user_hash = if challenge.local_user_hash.trim().is_empty() {
                hex_lower(
                    <sha2::Sha256 as sha2::Digest>::digest(device_id.as_bytes()).as_slice(),
                )
            } else {
                challenge.local_user_hash.clone()
            };
            let storefront_value = if challenge.storefront.trim().is_empty() {
                session_store::DEFAULT_STOREFRONT.to_owned()
            } else {
                challenge.storefront.clone()
            };
            let active = ActiveStoreProvisioning {
                session,
                identity,
                storefront: storefront_value,
                user_agent: challenge.user_agent.clone(),
                store_guid,
                device_id,
                local_user_hash,
            };
            Ok(Box::new(active) as Box<dyn StoreProvisioningSession>)
        })
    }

    fn provision<'a>(
        &'a self,
        request: StoreExplicitProvisionRequest,
    ) -> BoxFuture<'a, Result<DeviceProfile, NativeError>> {
        let _ = request;
        Box::pin(async {
            Err(NativeError::NotSupported(
                "首次登录未收到 AMD-Action::SP 配机挑战；暂不支持 GSA/GSD 显式设备配机回退"
                    .to_owned(),
            ))
        })
    }
}

// ---------------------------------------------------------------------------
// Runtime backend
// ---------------------------------------------------------------------------

struct RuntimeSapProvider {
    inner: std::sync::Weak<RuntimeInner>,
}

impl super::store_auth::StoreSapContextProvider for RuntimeSapProvider {
    fn ensure_context<'a>(
        &'a self,
        storefront_name: &'a str,
        user_agent: &'a str,
    ) -> BoxFuture<'a, Result<(), NativeError>> {
        Box::pin(async move {
            let inner = self
                .inner
                .upgrade()
                .ok_or(NativeError::Closed)?;
            let runtime = RuntimeStoreAuth { inner };
            runtime.ensure_sap(storefront_name, user_agent).await
        })
    }
}

struct RuntimeInner {
    state_dir: PathBuf,
    http: Arc<dyn StoreHttp>,
    client: Arc<StoreAuthClient>,
    signer: Arc<DynamicSapSigner>,
    sessions: Mutex<HashMap<String, StoreSessionState>>,
    pending: Mutex<HashMap<String, StorePendingLogin>>,
    sap_flight: tokio::sync::Mutex<()>,
    token_flight: tokio::sync::Mutex<()>,
    /// Serializes authenticated Store requests and session persistence so
    /// concurrent dispatch/key refresh cannot overwrite each other's cookies.
    store_request_flight: tokio::sync::Mutex<()>,
    /// Incremented whenever the persisted login session changes so stale
    /// background token/request flows cannot overwrite a newer login.
    session_generation: std::sync::atomic::AtomicU64,
    /// Serializes login cancel with login persistence.
    login_state: Mutex<()>,
    login_attempt_seq: std::sync::atomic::AtomicU64,
    active_login_attempt: std::sync::atomic::AtomicU64,
    login_cancel_epoch: std::sync::atomic::AtomicU64,
    pending_attempts: Mutex<HashMap<String, (u64, u64)>>,
}

/// Stateful native Apple ID backend for one application data directory.
#[derive(Clone)]
pub struct RuntimeStoreAuth {
    inner: Arc<RuntimeInner>,
}

impl RuntimeStoreAuth {
    /// Creates a runtime backed by the default HTTPS transport.
    pub fn new(state_dir: impl Into<PathBuf>) -> Result<Self, NativeError> {
        let http: Arc<dyn StoreHttp> = Arc::new(ReqwestStoreHttp::new(STORE_REQUEST_TIMEOUT)?);
        Self::with_http(state_dir, http)
    }

    /// Creates a runtime with an injected transport (used by offline tests and
    /// future custom transports).
    pub fn with_http(
        state_dir: impl Into<PathBuf>,
        http: Arc<dyn StoreHttp>,
    ) -> Result<Self, NativeError> {
        let state_dir = state_dir.into();
        if state_dir.as_os_str().is_empty() {
            return Err(NativeError::Storage(
                "state directory path is empty".to_owned(),
            ));
        }
        let signer = Arc::new(DynamicSapSigner::new());
        let signer_trait: Arc<dyn StoreRequestSigner> = signer.clone();
        let device_crypto: Arc<dyn StoreDeviceCrypto> = Arc::new(StoreAdiCrypto);
        let provisioner: Arc<dyn StoreProvisioner> = Arc::new(StoreProvisionerAdapter);
        let entropy: Arc<dyn StoreEntropy> = Arc::new(OsStoreEntropy);
        let inner = Arc::new_cyclic(|weak| {
            let sap_provider: Arc<dyn super::store_auth::StoreSapContextProvider> =
                Arc::new(RuntimeSapProvider {
                    inner: weak.clone(),
                });
            let client = StoreAuthClient::new(Arc::clone(&http))
                .with_signer(signer_trait)
                .with_device_crypto(device_crypto)
                .with_provisioner(provisioner)
                .with_entropy(entropy)
                .with_sap_provider(sap_provider)
                .with_request_timeout(STORE_REQUEST_TIMEOUT);
            RuntimeInner {
                state_dir,
                http,
                client: Arc::new(client),
                signer,
                sessions: Mutex::new(HashMap::new()),
                pending: Mutex::new(HashMap::new()),
                sap_flight: tokio::sync::Mutex::new(()),
                token_flight: tokio::sync::Mutex::new(()),
                store_request_flight: tokio::sync::Mutex::new(()),
                session_generation: std::sync::atomic::AtomicU64::new(0),
                login_state: Mutex::new(()),
                login_attempt_seq: std::sync::atomic::AtomicU64::new(0),
                active_login_attempt: std::sync::atomic::AtomicU64::new(0),
                login_cancel_epoch: std::sync::atomic::AtomicU64::new(0),
                pending_attempts: Mutex::new(HashMap::new()),
            }
        });
        Ok(Self { inner })
    }

    pub fn state_dir(&self) -> &Path {
        &self.inner.state_dir
    }

    /// Reads persisted accounts without constructing an HTTP runtime. Used by
    /// the UI for startup summaries; corrupt entries are skipped.
    pub fn stored_accounts(state_dir: &Path) -> Vec<NativeAccount> {
        let Ok(account_ids) = session_store::list_accounts(state_dir) else {
            return Vec::new();
        };
        let mut accounts = Vec::new();
        for account_id in account_ids {
            let Ok(account_dir) = session_store::account_dir(state_dir, &account_id) else {
                continue;
            };
            if !Self::has_session(&account_dir) {
                continue;
            }
            let Ok(session) = session_store::load_session(&account_dir) else {
                continue;
            };
            let profile = if session_store::device_profile_path(&account_dir).is_file() {
                session_store::load_device_profile(&account_dir).ok()
            } else {
                None
            };
            let username = if session_store::identity_path(&account_dir).is_file() {
                session_store::load_identity(&account_dir)
                    .ok()
                    .map(|identity| identity.username.trim().to_owned())
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| account_id.clone())
            } else {
                account_id.clone()
            };
            let mut state = StoreSessionState::from_session(session, profile, &username);
            state.account_id = account_id;
            if let Some(value) = state.session.subscription_status.as_ref() {
                state.subscription = evaluate_subscription_status(value, unix_now_f64());
            }
            accounts.push(state.native_account());
        }
        accounts
    }

    /// Shared Store HTTP/token client. Callers must ensure a SAP session is
    /// ready before invoking signed endpoints.
    pub fn client(&self) -> Arc<StoreAuthClient> {
        Arc::clone(&self.inner.client)
    }

    fn account_dir(&self, account_id: &str) -> Result<PathBuf, NativeError> {
        session_store::account_dir(&self.inner.state_dir, account_id)
    }

    fn has_session(dir: &Path) -> bool {
        session_store::session_path(dir).is_file()
            || session_store::legacy_store_path(dir).is_file()
    }

    fn default_account_id(&self) -> Result<Option<String>, NativeError> {
        if let Some(selected) = session_store::load_default_account(&self.inner.state_dir)? {
            if session_store::is_safe_account_id(&selected) {
                let dir = self.account_dir(&selected)?;
                if Self::has_session(&dir) {
                    return Ok(Some(selected));
                }
            }
        }
        let accounts = session_store::list_accounts(&self.inner.state_dir)?;
        for account_id in accounts {
            let dir = self.account_dir(&account_id)?;
            if Self::has_session(&dir) {
                return Ok(Some(account_id));
            }
        }
        Ok(None)
    }

    fn resolve_account_selector(&self, selector: &str) -> Result<String, NativeError> {
        let trimmed = selector.trim();
        if trimmed.is_empty() {
            return Err(NativeError::AccountNotFound);
        }
        if session_store::is_safe_account_id(trimmed) {
            let dir = self.account_dir(trimmed)?;
            if Self::has_session(&dir) {
                return Ok(trimmed.to_owned());
            }
        }

        let by_username = account_id_for(trimmed);
        let dir = self.account_dir(&by_username)?;
        if Self::has_session(&dir) {
            return Ok(by_username);
        }

        let matching = trimmed.to_ascii_lowercase();
        for account_id in session_store::list_accounts(&self.inner.state_dir)? {
            let dir = self.account_dir(&account_id)?;
            if !Self::has_session(&dir) {
                continue;
            }
            if let Ok(identity) = session_store::load_identity(&dir) {
                if identity.username.trim().to_ascii_lowercase() == matching {
                    return Ok(account_id);
                }
            }
        }
        Err(NativeError::AccountNotFound)
    }

    fn account_location(
        &self,
        selector: Option<&str>,
    ) -> Result<(String, PathBuf), NativeError> {
        let account_id = match selector.map(str::trim).filter(|value| !value.is_empty()) {
            Some(selector) => self.resolve_account_selector(selector)?,
            None => self
                .default_account_id()?
                .ok_or(NativeError::AccountNotFound)?,
        };
        let dir = self.account_dir(&account_id)?;
        Ok((account_id, dir))
    }

    fn load_state(
        &self,
        account_id: &str,
        account_dir: &Path,
    ) -> Result<StoreSessionState, NativeError> {
        if let Some(cached) = lock_unpoison(&self.inner.sessions).get(account_id).cloned() {
            return Ok(cached);
        }
        let session = session_store::load_session(account_dir)?;
        let profile = if session_store::device_profile_path(account_dir).is_file() {
            Some(session_store::load_device_profile(account_dir)?)
        } else {
            None
        };
        let username = if session_store::identity_path(account_dir).is_file() {
            let identity = session_store::load_identity(account_dir)?;
            let trimmed = identity.username.trim();
            if trimmed.is_empty() {
                account_id.to_owned()
            } else {
                trimmed.to_owned()
            }
        } else {
            account_id.to_owned()
        };
        let mut state = StoreSessionState::from_session(session, profile, &username);
        state.account_id = account_id.to_owned();
        if let Some(value) = state.session.subscription_status.as_ref() {
            state.subscription = evaluate_subscription_status(value, unix_now_f64());
        }
        lock_unpoison(&self.inner.sessions).insert(account_id.to_owned(), state.clone());
        Ok(state)
    }

    /// Loads the persisted session state for an account selector. The returned
    /// state includes cookies, profile and cached token metadata; it must not
    /// be logged.
    pub async fn session_state_for(
        &self,
        selector: Option<&str>,
    ) -> Result<(String, PathBuf, StoreSessionState), NativeError> {
        let (account_id, account_dir) = self.account_location(selector)?;
        let state = self.load_state(&account_id, &account_dir)?;
        Ok((account_id, account_dir, state))
    }

    /// Authenticated Store request that reloads the cached session, ensures
    /// the SAP session, merges cookies, saves the updated session atomically
    /// and returns the refreshed session snapshot alongside the response.
    pub async fn authenticated_store_request(
        &self,
        selector: Option<&str>,
        method: &str,
        url: &str,
        headers: &StoreHeaders,
        body: &[u8],
        options: &StoreRequestOptions,
    ) -> Result<(String, PathBuf, StoreSessionState, StoreHttpResponse), NativeError> {
        let _store_guard = self.inner.store_request_flight.lock().await;
        let generation = self
            .inner
            .session_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let (account_id, account_dir) = self.account_location(selector)?;
        let mut state = self.load_state(&account_id, &account_dir)?;
        validate_https_url_with_hosts(url, "Store 请求", false)?;
        let (storefront_name, user_agent) =
            self.inner.client.request_context_for_state(&state);
        self.ensure_sap(&storefront_name, &user_agent).await?;
        let response = self
            .inner
            .client
            .request(&mut state, method, url, headers, body, options)
            .await?;
        if self
            .inner
            .session_generation
            .load(std::sync::atomic::Ordering::Acquire)
            != generation
        {
            return Err(NativeError::SessionExpired);
        }
        session_store::save_session(&account_dir, &state.session)?;
        let state_snapshot = state.clone();
        lock_unpoison(&self.inner.sessions).insert(account_id.clone(), state);
        Ok((account_id, account_dir, state_snapshot, response))
    }

    /// Plain HTTP fetch for public CDN resources (HLS playlists, media
    /// segments, FPS certificate bundle) using the Store transport settings.
    pub fn server_now_unix_secs(&self) -> i64 {
        self.inner.client.server_now_unix_secs()
    }

    pub async fn fetch_public_http(
        &self,
        method: &str,
        url: &str,
        headers: &StoreHeaders,
        body: Vec<u8>,
    ) -> Result<StoreHttpResponse, NativeError> {
        validate_https_url_with_hosts(url, "媒体请求", true)?;
        let request = StoreHttpRequest {
            method: method.to_owned(),
            url: url.to_owned(),
            headers: headers.clone(),
            body,
            follow_redirects: true,
            timeout: STORE_REQUEST_TIMEOUT,
        };
        self.inner
            .http
            .execute(request)
            .await
            .map_err(|error| map_transport(error, "media request"))
    }

    /// Opens the SAP session once for this runtime using the bag URLs.
    pub async fn ensure_sap(
        &self,
        storefront_name: &str,
        user_agent: &str,
    ) -> Result<(), NativeError> {
        let normalized_storefront = if storefront_name.trim().is_empty() {
            session_store::DEFAULT_STOREFRONT.to_owned()
        } else {
            storefront_name.trim().to_owned()
        };
        let normalized_user_agent = if user_agent.trim().is_empty() {
            DEFAULT_AGENT.to_owned()
        } else {
            user_agent.trim().to_owned()
        };
        let context = sap_context_key(&normalized_storefront, &normalized_user_agent);
        if self.inner.signer.is_ready_for(&context) {
            return Ok(());
        }
        let _guard = self.inner.sap_flight.lock().await;
        if self.inner.signer.is_ready_for(&context) {
            return Ok(());
        }
        let storefront_name = normalized_storefront;
        let user_agent = normalized_user_agent;
        let client = &self.inner.client;
        let bag = client
            .load_bag_for(&storefront_name, &user_agent)
            .await
            .map_err(|error| map_transport(error, "load SAP bag"))?;

        let cert_url = bag
            .sign_sap_setup_cert_url()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| {
                NativeError::Protocol("bag missing SAP setup endpoints".to_owned())
            })?;
        let setup_url = bag
            .sign_sap_setup_url()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| {
                NativeError::Protocol("bag missing SAP setup endpoints".to_owned())
            })?;
        validate_https_url(&cert_url, "sign-sap-setup-cert")?;
        validate_https_url(&setup_url, "sign-sap-setup")?;

        let mut headers = client.base_headers(
            None,
            &storefront_name,
            &user_agent,
            client.server_now_unix_secs(),
        )?;
        headers.remove("X-Apple-Store-Front");
        headers.remove("X-Apple-AMD");
        headers.remove("X-Apple-AMD-M");

        let cert_request = StoreHttpRequest {
            method: "GET".to_owned(),
            url: cert_url.clone(),
            headers: headers.clone(),
            body: Vec::new(),
            follow_redirects: true,
            timeout: STORE_REQUEST_TIMEOUT,
        };
        let cert_response = self
            .inner
            .http
            .execute(cert_request)
            .await
            .map_err(|error| map_transport(error, "SAP cert request"))?;
        if cert_response.status != 200 {
            return Err(NativeError::Protocol(format!(
                "SAP cert request failed (HTTP {})",
                cert_response.status
            )));
        }
        let cert_doc = decode_plist_body(&cert_response.body, "SAP cert")?;
        let cert_container =
            extract_plist_bytes(&cert_doc, "sign-sap-setup-cert", "SAP cert")?;

        let mut setup_headers = headers;
        setup_headers.set("Content-Type", "application/x-apple-plist");
        let mut session = SapSession::new(&cert_container, None, SAP_DEVICE_TYPE_ANDROID)
            .map_err(|error| NativeError::Protocol(format!("SAP init failed: {error}")))?;
        let setup_body = {
            let mut fields = std::collections::BTreeMap::new();
            fields.insert(
                "sign-sap-setup-buffer".to_owned(),
                PlistValue::Data(session.request().to_vec()),
            );
            plist::encode_xml(&PlistValue::Dict(fields)).into_bytes()
        };
        let setup_request = StoreHttpRequest {
            method: "POST".to_owned(),
            url: setup_url.clone(),
            headers: setup_headers,
            body: setup_body,
            follow_redirects: true,
            timeout: STORE_REQUEST_TIMEOUT,
        };
        let setup_response = self
            .inner
            .http
            .execute(setup_request)
            .await
            .map_err(|error| map_transport(error, "SAP setup request"))?;
        if setup_response.status != 200 {
            return Err(NativeError::Protocol(format!(
                "SAP setup request failed (HTTP {})",
                setup_response.status
            )));
        }
        let setup_doc = decode_plist_body(&setup_response.body, "SAP setup")?;
        let setup_reply =
            extract_plist_bytes(&setup_doc, "sign-sap-setup-buffer", "SAP setup")?;
        session
            .finish(&setup_reply)
            .map_err(|error| NativeError::Protocol(format!("SAP setup failed: {error}")))?;
        self.inner.signer.set(context, session);
        Ok(())
    }

    #[allow(dead_code)]
    fn begin_login_attempt(&self) -> (u64, u64) {
        let _gate = lock_unpoison(&self.inner.login_state);
        self.begin_login_attempt_locked()
    }

    fn begin_login_attempt_locked(&self) -> (u64, u64) {
        let attempt_id = self
            .inner
            .login_attempt_seq
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1;
        self.inner
            .active_login_attempt
            .store(attempt_id, std::sync::atomic::Ordering::Release);
        let cancel_epoch = self
            .inner
            .login_cancel_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        (attempt_id, cancel_epoch)
    }

    fn login_attempt_is_current(&self, attempt_id: u64, cancel_epoch: u64) -> bool {
        attempt_id != 0
            && self
                .inner
                .active_login_attempt
                .load(std::sync::atomic::Ordering::Acquire)
                == attempt_id
            && self
                .inner
                .login_cancel_epoch
                .load(std::sync::atomic::Ordering::Acquire)
                == cancel_epoch
    }

    fn finish_login_attempt(&self, attempt_id: u64) {
        let _ = self.inner.active_login_attempt.compare_exchange(
            attempt_id,
            0,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        );
    }

    fn resolve_login_identity(
        account_dir: &Path,
        username: &str,
        profile: Option<&DeviceProfile>,
    ) -> Result<DeviceIdentity, NativeError> {
        if let Some(profile) = profile {
            if !profile.android_id.trim().is_empty() {
                let f2 = identity::guid_f2(&profile.guid).unwrap_or("");
                return identity::build_identity(&profile.android_id, f2, "stored")
                    .map_err(map_identity_error);
            }
        }
        if session_store::identity_path(account_dir).is_file() {
            let stored = session_store::load_identity(account_dir)?;
            if !stored.android_id.trim().is_empty() {
                let f2 = identity::guid_f2(&stored.guid).unwrap_or("");
                return identity::build_identity(&stored.android_id, f2, "stored")
                    .map_err(map_identity_error);
            }
            if !stored.username.trim().is_empty()
                && !stored.username.trim().eq_ignore_ascii_case(username)
            {
                return Err(NativeError::AuthenticationFailed(
                    "conflicting stored username".to_owned(),
                ));
            }
        }
        identity::identity_from_username_with_f2(username, "").map_err(map_identity_error)
    }

    fn persist_logged_in_state(
        &self,
        state: &StoreSessionState,
        account_dir: &Path,
        apple_id: &str,
    ) -> Result<(), NativeError> {
        let profile = state.profile.as_ref().ok_or_else(|| {
            NativeError::Protocol("Apple 设备配机未完成，请重新登录".to_owned())
        })?;
        profile.validate()?;
        session_store::save_device_profile(account_dir, profile)?;
        let identity = IdentityRecord {
            username: apple_id.trim().to_owned(),
            android_id: profile.android_id.clone(),
            guid: profile.guid.clone(),
            device_id: profile.device_id.clone(),
        };
        session_store::save_identity(account_dir, &identity)?;
        state.save_session(account_dir)?;

        // An explicit login becomes the active account (multi-account switch).
        session_store::save_default_account(
            &self.inner.state_dir,
            Some(&state.account_id),
        )?;
        self.inner
            .session_generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        lock_unpoison(&self.inner.sessions).insert(state.account_id.clone(), state.clone());
        lock_unpoison(&self.inner.pending).remove(&state.account_id);
        Ok(())
    }

    async fn accept_login_result(
        &self,
        result: StoreLoginResult,
        account_dir: &Path,
        attempt_id: u64,
        cancel_epoch: u64,
    ) -> Result<LoginResult, NativeError> {
        match result.outcome {
            StoreLoginOutcome::NeedsTwoFactor(pending) => {
                let _gate = lock_unpoison(&self.inner.login_state);
                if !self.login_attempt_is_current(attempt_id, cancel_epoch) {
                    return Err(NativeError::Closed);
                }
                let login_id = pending.login_id.clone();
                lock_unpoison(&self.inner.pending).insert(login_id.clone(), pending);
                lock_unpoison(&self.inner.pending_attempts)
                    .insert(login_id.clone(), (attempt_id, cancel_epoch));
                Ok(LoginResult::needs_two_step(login_id))
            }
            StoreLoginOutcome::LoggedIn(state) => {
                let account = state.native_account();
                let _store_guard = self.inner.store_request_flight.lock().await;
                let _gate = lock_unpoison(&self.inner.login_state);
                if !self.login_attempt_is_current(attempt_id, cancel_epoch) {
                    return Err(NativeError::Closed);
                }
                self.persist_logged_in_state(&state, account_dir, &state.username)?;
                lock_unpoison(&self.inner.pending_attempts)
                    .retain(|_, &mut (id, _)| id != attempt_id);
                self.finish_login_attempt(attempt_id);
                Ok(LoginResult::logged_in(account))
            }
        }
    }

    /// Clears a rejected Media-User-Token after the player sees an
    /// unauthorized response, persisting the removal if it matches.
    pub async fn clear_rejected_media_token(
        &self,
        selector: Option<&str>,
        rejected: &str,
    ) -> Result<(), NativeError> {
        let (account_id, account_dir) = self.account_location(selector)?;
        let _guard = self.inner.token_flight.lock().await;
        let _store_guard = self.inner.store_request_flight.lock().await;
        let generation = self
            .inner
            .session_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let mut state = self.load_state(&account_id, &account_dir)?;
        let matches = state
            .session
            .media_user_token
            .as_deref()
            .is_some_and(|current| !rejected.is_empty() && current == rejected);
        if !matches {
            return Ok(());
        }
        self.inner
            .client
            .clear_rejected_media_token(&mut state, rejected, Some(&account_dir))?;
        if self
            .inner
            .session_generation
            .load(std::sync::atomic::Ordering::Acquire)
            == generation
        {
            session_store::save_session(&account_dir, &state.session)?;
            lock_unpoison(&self.inner.sessions).insert(account_id, state);
        }
        Ok(())
    }
    fn begin_login_attempt_checked(
        &self,
        cancelled: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Option<(u64, u64)> {
        let _gate = lock_unpoison(&self.inner.login_state);
        if cancelled.is_some_and(|check| check()) {
            return None;
        }
        Some(self.begin_login_attempt_locked())
    }

    fn start_login_internal<'a>(
        &'a self,
        apple_id: &'a str,
        password: &'a str,
        cancelled: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> BoxFuture<'a, Result<LoginResult, NativeError>> {
        Box::pin(async move {
            let username = apple_id.trim().to_owned();
            if username.is_empty()
                || password.is_empty()
                || username
                    .bytes()
                    .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0 || byte == b':')
                || password
                    .bytes()
                    .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
            {
                return Err(NativeError::CredentialsUnusable);
            }
            let Some((attempt_id, cancel_epoch)) =
                self.begin_login_attempt_checked(cancelled.as_deref())
            else {
                return Err(NativeError::Closed);
            };
            let attempt_result: Result<LoginResult, NativeError> = async {
            let password = Zeroizing::new(password.to_owned());
            let account_id = account_id_for(&username);
            let account_dir = self.account_dir(&account_id)?;

            let profile = if session_store::device_profile_path(&account_dir).is_file() {
                Some(session_store::load_device_profile(&account_dir)?)
            } else {
                None
            };
            let identity =
                Self::resolve_login_identity(&account_dir, &username, profile.as_ref())?;

            {
                let mut map = lock_unpoison(&self.inner.pending);
                let now = unix_now_f64();
                map.retain(|_, item| {
                    item.created_at_unix <= 0.0
                        || now - item.created_at_unix <= PENDING_LOGIN_TTL_SECS
                });
                map.remove(&account_id);
                lock_unpoison(&self.inner.pending_attempts).remove(&account_id);
            }

            let storefront_name = profile
                .as_ref()
                .map(|item| item.effective_storefront().trim().to_owned())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| session_store::DEFAULT_STOREFRONT.to_owned());
            let user_agent = profile
                .as_ref()
                .map(|item| item.user_agent.trim().to_owned())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| identity::android_user_agent(&identity.android_id));
            self.ensure_sap(&storefront_name, &user_agent).await?;
            if !self.login_attempt_is_current(attempt_id, cancel_epoch) {
                return Err(NativeError::Closed);
            }

            let mut request = StoreLoginRequest::new(username, password.as_str())
                .with_device_identity(identity)
                .with_account_dir(account_dir.clone())
                .with_storefront(storefront_name.clone())
                .with_user_agent(user_agent.clone());
            if let Some(profile) = profile {
                request = request.with_profile(profile);
            }
            let result = self
                .inner
                .client
                .start_login(request)
                .await
                .map_err(|error| map_transport(error, "start login"))?;
            self.accept_login_result(result, &account_dir, attempt_id, cancel_epoch).await
            }
            .await;
            if attempt_result.is_err() {
                self.finish_login_attempt(attempt_id);
            }
            attempt_result
        })
    }
}

fn token_needs_fetch(session: &SessionRecord, now_unix: f64) -> bool {
    let Some(token) = session
        .media_user_token
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return true;
    };
    let _ = token;
    match session.media_user_token_acquired_at {
        Some(acquired_at) if acquired_at.is_finite() && acquired_at > 0.0 && acquired_at <= now_unix => {
            !is_media_token_fresh(acquired_at, now_unix)
        }
        _ => true,
    }
}

impl NativeAuthBackend for RuntimeStoreAuth {
    fn accounts(&self) -> Vec<NativeAccount> {
        Self::stored_accounts(&self.inner.state_dir)
    }

    fn preferred_account(&self) -> Option<NativeAccount> {
        let accounts = self.accounts();
        let default_id = session_store::load_default_account(&self.inner.state_dir)
            .ok()
            .flatten();
        default_id
            .and_then(|id| accounts.iter().find(|account| account.id == id).cloned())
            .or_else(|| accounts.into_iter().find(|account| !account.id.is_empty()))
    }

    fn start_login<'a>(
        &'a self,
        apple_id: &'a str,
        password: &'a str,
    ) -> BoxFuture<'a, Result<LoginResult, NativeError>> {
        self.start_login_internal(apple_id, password, None)
    }

    fn start_login_cancellable<'a>(
        &'a self,
        apple_id: &'a str,
        password: &'a str,
        cancelled: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> BoxFuture<'a, Result<LoginResult, NativeError>> {
        self.start_login_internal(apple_id, password, Some(cancelled))
    }

    fn submit_two_factor<'a>(
        &'a self,
        login_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<LoginResult, NativeError>> {
        Box::pin(async move {
            let login_id = login_id.trim().to_owned();
            if login_id.is_empty() {
                return Err(NativeError::LoginSessionNotFound);
            }
            let (pending, attempt_id, cancel_epoch) = {
                let mut map = lock_unpoison(&self.inner.pending);
                let now = unix_now_f64();
                map.retain(|_, item| {
                    item.created_at_unix <= 0.0
                        || now - item.created_at_unix <= PENDING_LOGIN_TTL_SECS
                });
                let pending = map
                    .get(&login_id)
                    .cloned()
                    .ok_or(NativeError::LoginSessionNotFound)?;
                let attempt = lock_unpoison(&self.inner.pending_attempts)
                    .get(&login_id)
                    .copied();
                let Some((attempt_id, cancel_epoch)) = attempt else {
                    map.remove(&login_id);
                    return Err(NativeError::LoginSessionNotFound);
                };
                (pending, attempt_id, cancel_epoch)
            };
            if !self.login_attempt_is_current(attempt_id, cancel_epoch) {
                lock_unpoison(&self.inner.pending).remove(&login_id);
                return Err(NativeError::Closed);
            }

            let attempt_result: Result<LoginResult, NativeError> = async {
            let storefront_name = {
                let trimmed = pending.storefront.trim();
                if !trimmed.is_empty() {
                    trimmed.to_owned()
                } else {
                    pending
                        .profile
                        .as_ref()
                        .map(|item| item.effective_storefront().trim().to_owned())
                        .filter(|value| !value.is_empty())
                        .unwrap_or_else(|| {
                            session_store::DEFAULT_STOREFRONT.to_owned()
                        })
                }
            };
            let user_agent = if !pending.user_agent.trim().is_empty() {
                pending.user_agent.trim().to_owned()
            } else if let Some(identity) = pending.device_identity.as_ref() {
                identity::android_user_agent(&identity.android_id)
            } else {
                DEFAULT_AGENT.to_owned()
            };
            self.ensure_sap(&storefront_name, &user_agent).await?;
            if !self.login_attempt_is_current(attempt_id, cancel_epoch) {
                return Err(NativeError::Closed);
            }

            let result = match self.inner.client.submit_two_factor(&pending, code).await {
                Ok(result) => result,
                Err(error) => {
                    if matches!(
                        error,
                        NativeError::AuthenticationFailed(_)
                            | NativeError::Unauthorized
                            | NativeError::SessionExpired
                            | NativeError::LoginSessionNotFound
                            | NativeError::CredentialsUnusable
                    ) {
                        lock_unpoison(&self.inner.pending).remove(&login_id);
                    }
                    return Err(map_transport(error, "submit two-factor code"));
                }
            };
            let account_dir = pending
                .account_dir
                .clone()
                .or_else(|| self.account_dir(&pending.login_id).ok())
                .ok_or(NativeError::LoginSessionNotFound)?;
            self.accept_login_result(result, &account_dir, attempt_id, cancel_epoch).await
            }
            .await;
            if let Err(error) = &attempt_result {
                if matches!(
                    error,
                    NativeError::AuthenticationFailed(_)
                        | NativeError::Unauthorized
                        | NativeError::SessionExpired
                        | NativeError::LoginSessionNotFound
                        | NativeError::CredentialsUnusable
                ) {
                    self.finish_login_attempt(attempt_id);
                    lock_unpoison(&self.inner.pending_attempts).remove(&login_id);
                }
            }
            attempt_result
        })
    }

    fn cancel_login(&self, login_id: &str) -> bool {
        let trimmed = login_id.trim();
        let _gate = lock_unpoison(&self.inner.login_state);
        let active = self
            .inner
            .active_login_attempt
            .swap(0, std::sync::atomic::Ordering::AcqRel);
        self.inner
            .login_cancel_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let mut removed = false;
        {
            let mut pending = lock_unpoison(&self.inner.pending);
            let mut attempts = lock_unpoison(&self.inner.pending_attempts);
            if trimmed.is_empty() {
                if active != 0 {
                    let ids: Vec<String> = attempts
                        .iter()
                        .filter(|(_, &(id, _))| id == active)
                        .map(|(key, _)| key.clone())
                        .collect();
                    for id in ids {
                        attempts.remove(&id);
                        if pending.remove(&id).is_some() {
                            removed = true;
                        }
                    }
                }
            } else {
                removed |= pending.remove(trimmed).is_some();
                attempts.remove(trimmed);
                let by_user = account_id_for(trimmed);
                if by_user != trimmed {
                    removed |= pending.remove(&by_user).is_some();
                    attempts.remove(&by_user);
                }
            }
        }
        removed || active != 0
    }

    fn media_user_token<'a>(
        &'a self,
        selector: Option<&'a str>,
        force_refresh: bool,
    ) -> BoxFuture<'a, Result<MediaToken, NativeError>> {
        Box::pin(async move {
            let _guard = self.inner.token_flight.lock().await;
            let (account_id, account_dir, generation) = {
                let _store_guard = self.inner.store_request_flight.lock().await;
                let generation = self
                    .inner
                    .session_generation
                    .load(std::sync::atomic::Ordering::Acquire);
                let (account_id, account_dir) = self.account_location(selector)?;
                (account_id, account_dir, generation)
            };
            let mut state = self.load_state(&account_id, &account_dir)?;
            let now = unix_now_f64();
            if force_refresh || token_needs_fetch(&state.session, now) {
                if state.profile.is_none() {
                    return Err(NativeError::Protocol(
                        "账号缺少设备配置，请重新登录".to_owned(),
                    ));
                }
                let (storefront_name, user_agent) =
                    self.inner.client.request_context_for_state(&state);
                self.ensure_sap(&storefront_name, &user_agent).await?;
            }
            let cookies_before = state.session.cookies.clone();
            let token = self
                .inner
                .client
                .ensure_media_user_token(&mut state, Some(&account_dir), force_refresh)
                .await?;
            let _store_guard = self.inner.store_request_flight.lock().await;
            if self
                .inner
                .session_generation
                .load(std::sync::atomic::Ordering::Acquire)
                != generation
            {
                return Err(NativeError::Closed);
            }
            // Preserve cookies/session fields written by concurrent Store
            // requests while this token fetch was in flight.
            let mut latest = session_store::load_session(&account_dir)?;
            if latest.dsid != state.session.dsid
                || latest.password_token != state.session.password_token
            {
                return Err(NativeError::Closed);
            }
            latest.media_user_token = state.session.media_user_token.clone();
            latest.api_token = state.session.api_token.clone();
            latest.api_token_expires_at = state.session.api_token_expires_at;
            latest.media_user_token_acquired_at =
                state.session.media_user_token_acquired_at;
            // Start from the latest on-disk jar (which captures cookies saved by
            // concurrent Store requests), then overlay only cookies actually
            // changed/added by this token exchange so the token endpoint's fresh
            // cookies are not reverted by an older copy of the jar.
            let mut merged_cookies = latest.cookies.clone();
            let before = cookies_before.cookies();
            for cookie in state.session.cookies.cookies() {
                let unchanged = before.iter().any(|old| {
                    old.name == cookie.name
                        && old.domain == cookie.domain
                        && old.path == cookie.path
                        && old.value == cookie.value
                        && old.expires == cookie.expires
                });
                if !unchanged {
                    merged_cookies.merge(std::iter::once(cookie.clone()));
                }
            }
            latest.cookies = merged_cookies;
            state.session = latest;
            session_store::save_session(&account_dir, &state.session)?;
            let media_token = state.media_token(&token);
            lock_unpoison(&self.inner.sessions).insert(account_id, state);
            Ok(media_token)
        })
    }

    fn logout<'a>(&'a self, selector: &'a str) -> BoxFuture<'a, Result<(), NativeError>> {
        Box::pin(async move {
            {
                let _gate = lock_unpoison(&self.inner.login_state);
                self.inner
                    .active_login_attempt
                    .store(0, std::sync::atomic::Ordering::Release);
                self.inner
                    .login_cancel_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            }
            let _token_guard = self.inner.token_flight.lock().await;
            let _store_guard = self.inner.store_request_flight.lock().await;
            let (account_id, account_dir) = self.account_location(Some(selector))?;
            let was_default = session_store::load_default_account(&self.inner.state_dir)
                .ok()
                .flatten()
                .as_deref()
                == Some(account_id.as_str());
            lock_unpoison(&self.inner.pending).remove(&account_id);
            lock_unpoison(&self.inner.pending_attempts).remove(&account_id);
            lock_unpoison(&self.inner.sessions).remove(&account_id);
            let remove_result = session_store::remove_session_files(&account_dir);
            self.inner
                .session_generation
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if was_default {
                let next = self.default_account_id().unwrap_or_default();
                let _ = session_store::save_default_account(
                    &self.inner.state_dir,
                    next.as_deref(),
                );
            }
            remove_result
        })
    }
}

/// Type alias used where the concrete runtime is expected to implement the UI
/// backend trait.
pub type NativeStoreRuntime = RuntimeStoreAuth;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::am_native::store_auth::{StoreHttpRequest, StoreHttpResponse};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct NoNetworkHttp;

    impl StoreHttp for NoNetworkHttp {
        fn execute<'a>(
            &'a self,
            _request: StoreHttpRequest,
        ) -> BoxFuture<'a, Result<StoreHttpResponse, NativeError>> {
            Box::pin(async { Err(NativeError::Network("offline test transport".to_owned())) })
        }
    }

    fn temp_state_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "am_native_runtime_test_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_profile() -> DeviceProfile {
        DeviceProfile {
            android_id: "0123456789abcdef".to_owned(),
            device_id: "device-uuid".to_owned(),
            store_guid: "AABBCCDDEEFF".to_owned(),
            guid: "guid".to_owned(),
            storefront: Some("143441-1,29".to_owned()),
            local_user_hash: "localhash".to_owned(),
            routing_info: String::new(),
            platform_name: "store".to_owned(),
            user_agent: "Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)".to_owned(),
            state: DeviceState {
                profile: u64::MAX,
                profile_data: "00".repeat(60),
                secondary: "11".repeat(272),
                encrypted_seed: "22".repeat(32),
                extra_data: "33".repeat(8),
                option: None,
            },
        }
    }

    #[test]
    fn accounts_ignore_persisted_amp_token_and_logout_keeps_device() {
        let dir = temp_state_dir();
        let runtime = RuntimeStoreAuth::with_http(&dir, Arc::new(NoNetworkHttp)).unwrap();
        let username = "user@example.com";
        let account_id = account_id_for(username);
        let account_dir = session_store::account_dir(&dir, &account_id).unwrap();

        let profile = sample_profile();
        session_store::save_device_profile(&account_dir, &profile).unwrap();
        session_store::save_identity(
            &account_dir,
            &IdentityRecord {
                username: username.to_owned(),
                android_id: profile.android_id.clone(),
                guid: profile.guid.clone(),
                device_id: profile.device_id.clone(),
            },
        )
        .unwrap();
        let now = unix_now_f64();
        let mut session = SessionRecord::new("12345", "password-token");
        session.storefront = Some("143441-1,29".to_owned());
        session.user_agent = Some(profile.user_agent.clone());
        session.media_user_token = Some("cached-token".to_owned());
        session.media_user_token_acquired_at = Some(now);
        session_store::save_session(&account_dir, &session).unwrap();

        let accounts = runtime.accounts();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id, account_id);
        assert_eq!(accounts[0].apple_id, username);
        assert_eq!(accounts[0].dsid, "12345");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Persisted AMP tokens are never restored; with the offline test
            // transport the runtime must refresh instead of reusing disk data.
            let result = runtime.media_user_token(Some(&account_id), false).await;
            assert!(result.is_err(), "offline transport cannot refresh a token");

            runtime.logout(&account_id).await.unwrap();
            assert!(!session_store::session_path(&account_dir).exists());
            assert!(session_store::device_profile_path(&account_dir).exists());
            assert!(session_store::identity_path(&account_dir).exists());
            assert!(runtime.accounts().is_empty());
        });

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sap_setup_rejects_non_https_bag_endpoint() {
        struct BagHttp;
        impl StoreHttp for BagHttp {
            fn execute<'a>(
                &'a self,
                request: StoreHttpRequest,
            ) -> BoxFuture<'a, Result<StoreHttpResponse, NativeError>> {
                Box::pin(async move {
                    let body = r#"{"sign-sap-setup-cert":"http://example.com/cert","sign-sap-setup":"http://example.com/setup"}"#;
                    let mut headers = crate::am_native::store_auth::StoreHeaders::new();
                    headers.set("Content-Type", "application/json");
                    Ok(StoreHttpResponse {
                        status: 200,
                        headers,
                        body: body.as_bytes().to_vec(),
                        url: request.url,
                    })
                })
            }
        }

        let dir = temp_state_dir();
        let runtime = RuntimeStoreAuth::with_http(&dir, Arc::new(BagHttp)).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let error = runtime
                .ensure_sap("143441-1,29", DEFAULT_AGENT)
                .await
                .unwrap_err();
            assert!(matches!(error, NativeError::Protocol(_)));
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_factor_submit_for_unknown_login_returns_not_found() {
        let dir = temp_state_dir();
        let runtime = RuntimeStoreAuth::with_http(&dir, Arc::new(NoNetworkHttp)).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let error = runtime.submit_two_factor("missing", "123456").await.unwrap_err();
            assert_eq!(error, NativeError::LoginSessionNotFound);
            assert!(!runtime.cancel_login("missing"));
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn canceled_login_attempt_cannot_persist_session() {
        let dir = temp_state_dir();
        let runtime = RuntimeStoreAuth::with_http(&dir, Arc::new(NoNetworkHttp)).unwrap();
        let username = "cancel@example.com";
        let account_id = account_id_for(username);
        let account_dir = runtime.account_dir(&account_id).unwrap();
        let (attempt_id, cancel_epoch) = runtime.begin_login_attempt();
        assert!(runtime.cancel_login(""));
        let mut state = StoreSessionState::from_session(
            SessionRecord::new("12345", "password-token"),
            Some(sample_profile()),
            username,
        );
        state.session.storefront = Some("143441-1,29".to_string());
        let result = StoreLoginResult {
            account: Some(state.native_account()),
            outcome: StoreLoginOutcome::LoggedIn(Box::new(state)),
            message: String::new(),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let error = runtime
                .accept_login_result(result, &account_dir, attempt_id, cancel_epoch)
                .await
                .unwrap_err();
            assert_eq!(error, NativeError::Closed);
        });
        assert!(!session_store::session_path(&account_dir).exists());
        assert!(!session_store::legacy_store_path(&account_dir).exists());
        assert!(runtime.accounts().is_empty());
        assert_eq!(
            session_store::load_default_account(&dir).unwrap(),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
