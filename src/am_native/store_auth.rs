//! Apple Store native authentication and media-token wire protocol.
//!
//! This module ports the native Store login, token-exchange and helper logic
//! from the reference Go implementation (`account/store.go`,
//! `account/amp_token.go`, `account/profile.go` header rules,
//! `account/session_status.go`, `account/clock.go` and the
//! `StartLogin` / `SubmitTwoFactor` orchestration in `manager.go`) into pure
//! Rust. It never spawns helper binaries and depends only on the base
//! `am_native` modules plus the injectable traits defined here for the SAP
//! signer, ADI/OTP device proofs and store provisioning (provided by the
//! sibling `sap`, `adi` and `provisioning` slices once merged).
//!
//! # Security invariants
//!
//! * Passwords, verification codes, DSID/password tokens, cookies, API tokens
//!   and media-user tokens are never included in `Debug` output or error
//!   messages produced by this module. `Debug` implementations print lengths
//!   or `<redacted>` markers instead.
//! * All HTTP response bodies are untrusted: JSON and XML plist decoding
//!   returns errors rather than panicking, and HTTP header names/values are
//!   validated before being handed to the default transport.
//!
//! # Wiring the sibling slices
//!
//! * [`StoreRequestSigner`] is implemented by the SAP session adapter
//!   (`crate::am_native::sap::SapSession`): `sign` returns the raw signature
//!   bytes (`SapSession` computes over `body` with a fresh nonce); the trait's
//!   `base64_sign` default produces `X-Apple-ActionSignature`. The session is
//!   signed once per wire attempt by this module, so retried signed GETs use a
//!   fresh signature.
//! * [`StoreDeviceCrypto`] is implemented by the ADI adapter
//!   (`crate::am_native::adi`): `machine_id_header` returns base64 of the
//!   60-byte `state.profile_data` (the default implementation already does
//!   this), and `otp_header` returns the `X-Apple-AMD` value for the supplied
//!   Unix second. Profiles without an injected OTP provider omit the header
//!   (first-boot behavior).
//! * [`StoreProvisioner`] / [`StoreProvisioningSession`] are implemented by
//!   the provisioning adapter (`crate::am_native::provisioning::
//!   StoreProvisioningSession`). `begin` decodes the 347-byte SPIM challenge
//!   and starts the `amd-finish-provisioning` exchange; `finish_request`
//!   returns the 260-byte `clientData`; `finish` consumes `transportKey` and
//!   `settingInfo` and returns the provisioned [`DeviceProfile`]. `provision`
//!   is the explicit GSA/GSD fallback used when login succeeds without an SP
//!   challenge.

use super::identity::{self, DeviceIdentity};
use super::plist::{self, decode_json_or_plist, PlistValue};
use super::session_store::{
    self, account_id_for, AmpTokens, CookieJar, DeviceProfile, SessionRecord,
};
use super::storefront;
use super::types::{BoxFuture, LoginResult, MediaToken, NativeAccount, NativeError, SecretString};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Reference `account.StoreBagURL`. The bag GET appends `format=json` and the
/// storefront locale unless the URL already requests JSON or the protocol is
/// Windows.
pub const STORE_BAG_URL: &str = "https://init.itunes.apple.com/bag.xml?ix=6";

/// Reference `account.DefaultAgent`.
pub const DEFAULT_AGENT: &str = session_store::DEFAULT_AGENT;

/// Reference `account.DefaultStorefront` (numeric storefront plus suffix).
pub const DEFAULT_STOREFRONT: &str = session_store::DEFAULT_STOREFRONT;

/// Reference `account.DefaultClientID` for `/apiToken`.
pub const DEFAULT_CLIENT_ID: &str = "musicAndroid";

/// Reference `account.DefaultBundleID` for `createMusicToken`.
pub const DEFAULT_BUNDLE_ID: &str = "com.apple.android.music";

/// Reference `account.SFAPITokenBaseURL`.
pub const SF_API_TOKEN_BASE_URL: &str = "https://sf-api-token-service.itunes.apple.com/apiToken";

/// Reference `account.AMPTokenURL`.
pub const AMP_TOKEN_URL: &str =
    "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/createMusicToken";

/// Reference `account.DefaultTokenExpirySkew` (300 seconds).
pub const DEFAULT_TOKEN_EXPIRY_SKEW_SECS: f64 = 300.0;

/// Local Media-User-Token refresh hint (`client.go: mediaTokenTTL = 12h`).
pub const MEDIA_TOKEN_TTL_SECS: f64 = 12.0 * 3600.0;

/// Additional stale window during which an already-fetched Media-User-Token
/// remains usable while a refresh may run (`media_token.go`). Freshness ends
/// at `acquired + 12h`; usability ends at `acquired + 24h`.
pub const MEDIA_TOKEN_STALE_GRACE_SECS: f64 = 12.0 * 3600.0;

/// Total usability window for a fetched Media-User-Token (24 hours).
pub const MEDIA_TOKEN_USABLE_SECS: f64 = MEDIA_TOKEN_TTL_SECS + MEDIA_TOKEN_STALE_GRACE_SECS;

/// Response header carrying the base64-encoded SPIM blob on `AMD-Action::SP`.
pub const AMD_DATA_HEADER: &str = "X-Apple-AMD-Data";

/// Response header carrying the AMD action directive (for example `SP`).
pub const AMD_ACTION_HEADER: &str = "X-Apple-AMD-Action";

const DEFAULT_API_TOKEN_SIGNED_HEADERS: [&str; 5] = [
    "x-apple-store-front",
    "x-apple-client-application",
    "x-request-timestamp",
    "x-apple-amd-m",
    "x-dsid",
];

const DEFAULT_API_TOKEN_SIGNED_FIELDS: [&str; 1] = ["clientId"];

const CLOCK_AUTHORITATIVE_HOSTS: [&str; 9] = [
    "play.itunes.apple.com",
    "buy.itunes.apple.com",
    "init.itunes.apple.com",
    "auth.itunes.apple.com",
    "gsa.apple.com",
    "gsas.apple.com",
    "gsd.apple.com",
    "idmsa.apple.com",
    "setup.icloud.com",
];

const SESSION_EXPIRED_CODES: [&str; 11] = [
    "2002", "2019", "2034", "2042", "2059", "5000", "5002", "9006", "9610", "-5000", "401",
];

const NON_EXPIRED_SERVICE_CODES: [&str; 8] = [
    "3046", "3058", "3076", "3077", "5113", "-1002", "-29004", "-22947",
];

const PROTECTED_REQUEST_HEADERS: [&str; 6] = [
    "x-token",
    "x-dsid",
    "cookie",
    "x-apple-actionsignature",
    "x-apple-amd",
    "x-apple-amd-m",
];

fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

// ---------------------------------------------------------------------------
// Small pure helpers (time, hex, base64, plist/json conversion)
// ---------------------------------------------------------------------------

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.len() % 2 != 0 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_nibble(bytes[index])?;
        let low = hex_nibble(bytes[index + 1])?;
        out.push((high << 4) | low);
        index += 2;
    }
    Some(out)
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

fn sha256_hex_lower(data: &[u8]) -> String {
    let digest = <sha2::Sha256 as sha2::Digest>::digest(data);
    hex_lower(digest.as_slice())
}

fn system_time_to_unix_f64(time: SystemTime) -> f64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs_f64(),
        Err(error) => -error.duration().as_secs_f64(),
    }
}

fn system_now_unix_f64() -> f64 {
    system_time_to_unix_f64(SystemTime::now())
}

fn system_time_from_unix_f64(seconds: f64) -> SystemTime {
    if !seconds.is_finite() {
        return UNIX_EPOCH;
    }
    if seconds >= 0.0 {
        let whole = seconds.trunc() as u64;
        let nanos = ((seconds - seconds.trunc()) * 1_000_000_000.0) as u32;
        UNIX_EPOCH
            .checked_add(Duration::new(whole, nanos.min(999_999_999)))
            .unwrap_or(UNIX_EPOCH)
    } else {
        let absolute = -seconds;
        let whole = absolute.trunc() as u64;
        let nanos = ((absolute - absolute.trunc()) * 1_000_000_000.0) as u32;
        UNIX_EPOCH
            .checked_sub(Duration::new(whole, nanos.min(999_999_999)))
            .unwrap_or(UNIX_EPOCH)
    }
}

fn system_time_to_unix_millis(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => {
            let millis = duration.as_millis();
            if millis > i64::MAX as u128 {
                i64::MAX
            } else {
                millis as i64
            }
        }
        Err(error) => {
            let millis = error.duration().as_millis();
            if millis > i64::MAX as u128 {
                i64::MIN
            } else {
                -(millis as i64)
            }
        }
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::new();
    for (index, ch) in text.chars().enumerate() {
        if index >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
}

fn decode_base64_loose(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    let mut normalized = trimmed.to_owned();
    let remainder = normalized.len() % 4;
    if remainder != 0 {
        normalized.push_str(&"=".repeat(4 - remainder));
    }
    STANDARD.decode(normalized.as_bytes()).ok()
}

fn plist_string_value(value: &PlistValue) -> String {
    match value {
        PlistValue::String(text) => text.clone(),
        PlistValue::Integer(number) => number.to_string(),
        PlistValue::Unsigned(number) => number.to_string(),
        PlistValue::Real(number) => {
            if number.is_finite() {
                (*number as i64).to_string()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

fn plist_code_value(value: &PlistValue) -> String {
    match value {
        PlistValue::String(text) => text.trim().to_owned(),
        PlistValue::Integer(number) => number.to_string(),
        PlistValue::Unsigned(number) => number.to_string(),
        PlistValue::Real(number) => {
            if number.is_finite() && number.trunc() == *number {
                (*number as i64).to_string()
            } else if number.is_finite() {
                number.to_string()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

fn plist_string_field(doc: &PlistValue, key: &str) -> String {
    doc.get(key).map(plist_string_value).unwrap_or_default()
}

fn plist_code_field(doc: &PlistValue, key: &str) -> String {
    doc.get(key).map(plist_code_value).unwrap_or_default()
}

fn plist_map_string(map: &BTreeMap<String, PlistValue>, key: &str) -> String {
    map.get(key).map(plist_string_value).unwrap_or_default()
}

fn plist_to_json(value: &PlistValue) -> JsonValue {
    match value {
        PlistValue::Bool(flag) => JsonValue::Bool(*flag),
        PlistValue::Integer(number) => JsonValue::from(*number),
        PlistValue::Unsigned(number) => JsonValue::from(*number),
        PlistValue::Real(number) => serde_json::Number::from_f64(*number)
            .map(JsonValue::Number)
            .unwrap_or(JsonValue::Null),
        PlistValue::String(text) => JsonValue::String(text.clone()),
        PlistValue::Data(bytes) => JsonValue::String(STANDARD.encode(bytes)),
        PlistValue::Date(text) => JsonValue::String(text.clone()),
        PlistValue::Array(items) => JsonValue::Array(items.iter().map(plist_to_json).collect()),
        PlistValue::Dict(map) => JsonValue::Object(
            map.iter()
                .map(|(key, item)| (key.clone(), plist_to_json(item)))
                .collect(),
        ),
    }
}

fn plist_bytes_field(doc: &PlistValue, key: &str) -> Result<Vec<u8>, NativeError> {
    match doc.get(key) {
        Some(PlistValue::Data(bytes)) => Ok(bytes.clone()),
        Some(PlistValue::String(text)) => decode_base64_loose(text)
            .ok_or_else(|| NativeError::Protocol(format!("auth: invalid base64 field \"{key}\""))),
        Some(_) => Err(NativeError::Protocol(format!(
            "auth: field \"{key}\" has unexpected type"
        ))),
        None => Err(NativeError::Protocol(format!(
            "auth: missing binary field \"{key}\""
        ))),
    }
}

fn decode_plist_response(body: &[u8], label: &str) -> Result<PlistValue, NativeError> {
    let text = String::from_utf8_lossy(body);
    decode_json_or_plist(text.as_ref())
        .map_err(|_| NativeError::Protocol(format!("decode {label} failed")))
}

fn wrap_context(error: NativeError, context: &str) -> NativeError {
    match error {
        NativeError::Network(message) => NativeError::Network(format!("{context}: {message}")),
        NativeError::Protocol(message) => NativeError::Protocol(format!("{context}: {message}")),
        other => other,
    }
}

fn is_transient_transport_eof(error: &NativeError) -> bool {
    match error {
        NativeError::Network(message) => {
            let lower = message.to_ascii_lowercase();
            lower == "eof"
                || lower.contains("unexpected eof")
                || lower.contains("eof")
                || lower.contains("connection closed before message completed")
        }
        _ => false,
    }
}

fn debug_url(raw: &str) -> String {
    let without_fragment = raw.split('#').next().unwrap_or(raw);
    without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment)
        .to_owned()
}

fn url_host(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.contains('\\') || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    let host = parsed.host_str()?.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn is_apple_host(host: &str) -> bool {
    let lowered = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lowered == "apple.com" || lowered.ends_with(".apple.com")
}

/// Store/auth endpoints must be HTTPS Apple hosts. Test fixtures use reserved
/// `.test`/`.example` hosts; the allowance is compiled out of release builds.
fn is_trusted_store_host(host: &str) -> bool {
    if is_apple_host(host) {
        return true;
    }
    #[cfg(test)]
    {
        let lowered = host.trim().trim_end_matches('.').to_ascii_lowercase();
        lowered.ends_with(".test")
            || lowered.ends_with(".example")
            || lowered == "localhost"
    }
    #[cfg(not(test))]
    {
        false
    }
}

fn parse_https_url(raw_url: &str) -> Option<url::Url> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control())
    {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if !parsed.scheme().eq_ignore_ascii_case("https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.host_str()?.trim().is_empty()
    {
        return None;
    }
    Some(parsed)
}

fn trusted_https_url(raw_url: &str) -> Option<url::Url> {
    let parsed = parse_https_url(raw_url)?;
    let host = parsed.host_str()?.trim().trim_end_matches('.').to_ascii_lowercase();
    if is_trusted_store_host(&host) {
        Some(parsed)
    } else {
        None
    }
}

fn validate_apple_https_url(raw_url: &str, label: &str) -> Result<(), NativeError> {
    if trusted_https_url(raw_url).is_none() {
        return Err(NativeError::Protocol(format!(
            "auth: unexpected {label} URL"
        )));
    }
    Ok(())
}

fn validate_login_redirect(current_url: &str, location: &str) -> Result<String, NativeError> {
    let invalid = || {
        NativeError::Protocol("invalid store authentication redirect".to_string())
    };
    let location = location.trim();
    if location.is_empty()
        || location.starts_with("//")
        || location.contains('\\')
        || location.chars().any(|c| c.is_control())
    {
        return Err(invalid());
    }
    let current = trusted_https_url(current_url).ok_or_else(invalid)?;
    let next = current.join(location).map_err(|_| invalid())?;
    if !next.scheme().eq_ignore_ascii_case("https")
        || !next.username().is_empty()
        || next.password().is_some()
        || next.as_str().contains('\\')
    {
        return Err(invalid());
    }
    let next_host = next
        .host_str()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .ok_or_else(invalid)?;
    if !is_trusted_store_host(&next_host) {
        return Err(invalid());
    }
    let current_host = current
        .host_str()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default();
    let same_origin = current.scheme() == next.scheme()
        && current.host_str() == next.host_str()
        && current.port_or_known_default() == next.port_or_known_default();
    let apple_to_apple = is_apple_host(&current_host) && is_apple_host(&next_host);
    if !same_origin && !apple_to_apple {
        return Err(invalid());
    }
    Ok(next.to_string())
}

fn query_escape_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn percent_decode_query(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                match (hex_nibble(bytes[index + 1]), hex_nibble(bytes[index + 2])) {
                    (Some(high), Some(low)) => {
                        out.push((high << 4) | low);
                        index += 3;
                    }
                    _ => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_first_value(raw_url: &str, key: &str) -> Option<String> {
    let query_start = raw_url.find('?')?;
    let after = &raw_url[query_start + 1..];
    let query = after.split('#').next().unwrap_or(after);
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, value) = match pair.split_once('=') {
            Some((name, value)) => (name, value),
            None => (pair, ""),
        };
        if percent_decode_query(name) == key {
            return Some(percent_decode_query(value));
        }
    }
    None
}

fn url_last_path_component(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    let path = if let Some(index) = without_query.find("://") {
        let rest = &without_query[index + 3..];
        match rest.find('/') {
            Some(path_start) => &rest[path_start..],
            None => "",
        }
    } else {
        without_query
    };
    let trimmed_path = path.trim_end_matches('/');
    if trimmed_path.is_empty() {
        return None;
    }
    match trimmed_path.rfind('/') {
        Some(index) => Some(trimmed_path[index + 1..].to_owned()),
        None => Some(trimmed_path.to_owned()),
    }
}

// ---------------------------------------------------------------------------
// HTTP headers and transport abstraction
// ---------------------------------------------------------------------------

fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("cookie")
        || lower.contains("signature")
        || lower.contains("authorization")
        || lower.contains("secret")
        || lower.contains("password")
        || lower == "x-dsid"
        || lower.starts_with("x-apple-amd")
        || lower.starts_with("x-apple-i-md")
        || lower == "location"
}

/// Case-insensitive, multi-value HTTP header collection used for requests and
/// responses. Insertion order is preserved and duplicate response headers
/// (notably multiple `Set-Cookie` values) are kept.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct StoreHeaders {
    entries: Vec<(String, String)>,
}

impl StoreHeaders {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut headers = Self::new();
        for (name, value) in pairs {
            headers.append(name.into(), value.into());
        }
        headers
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn get_all(&self, name: &str) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    /// Replaces every existing value for `name` (case-insensitively).
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        self.entries
            .retain(|(key, _)| !key.eq_ignore_ascii_case(&name));
        self.entries.push((name, value.into()));
    }

    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.entries.push((name.into(), value.into()));
    }

    pub fn remove(&mut self, name: &str) {
        self.entries
            .retain(|(key, _)| !key.eq_ignore_ascii_case(name));
    }

    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.entries
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }
}

impl fmt::Debug for StoreHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted: Vec<(String, String)> = self
            .entries
            .iter()
            .map(|(name, value)| {
                if is_sensitive_header(name) {
                    let display = if value.is_empty() {
                        "<empty>"
                    } else {
                        "<redacted>"
                    };
                    (name.clone(), display.to_owned())
                } else {
                    (name.clone(), value.clone())
                }
            })
            .collect();
        f.debug_tuple("StoreHeaders").field(&redacted).finish()
    }
}

/// One HTTP request issued through [`StoreHttp`].
#[derive(Clone)]
pub struct StoreHttpRequest {
    pub method: String,
    pub url: String,
    pub headers: StoreHeaders,
    pub body: Vec<u8>,
    pub follow_redirects: bool,
    pub timeout: Duration,
}

impl fmt::Debug for StoreHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreHttpRequest")
            .field("method", &self.method)
            .field("url", &debug_url(&self.url))
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .field("follow_redirects", &self.follow_redirects)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// One HTTP response returned by [`StoreHttp`].
#[derive(Clone)]
pub struct StoreHttpResponse {
    pub status: u16,
    pub headers: StoreHeaders,
    pub body: Vec<u8>,
    pub url: String,
}

impl fmt::Debug for StoreHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreHttpResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .field("url", &debug_url(&self.url))
            .finish()
    }
}

/// Testable transport boundary. The default implementation is
/// [`ReqwestStoreHttp`]; unit tests provide a scripted fake.
pub trait StoreHttp: Send + Sync {
    fn execute<'a>(
        &'a self,
        request: StoreHttpRequest,
    ) -> BoxFuture<'a, Result<StoreHttpResponse, NativeError>>;
}

fn map_reqwest_send_error(error: reqwest::Error) -> NativeError {
    let reason = if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect failed"
    } else if error.is_body() {
        "body I/O failed"
    } else if error.is_decode() {
        "decode failed"
    } else if error.is_request() {
        "request failed"
    } else {
        "transport failed"
    };
    let mut details = Vec::new();
    let mut source: Option<&(dyn StdError + 'static)> = StdError::source(&error);
    while let Some(cause) = source {
        let text = cause.to_string();
        if !text.trim().is_empty() {
            details.push(text);
        }
        source = StdError::source(cause);
    }
    if details.is_empty() {
        NativeError::Network(format!("store transport: {reason}"))
    } else {
        NativeError::Network(format!("store transport: {reason}: {}", details.join(": ")))
    }
}

/// Default `reqwest`-backed transport. Requests that set `follow_redirects`
/// use a redirect-following client; login uses the no-redirect client so
/// 302/307 responses can be handled explicitly.
pub struct ReqwestStoreHttp {
    /// Authenticated Store requests: never cross-host because custom headers
    /// (X-Token / X-Dsid / Cookie) are not stripped by reqwest on redirects.
    follow_store: reqwest::Client,
    /// Public CDN/media requests (UA only): same-origin or Apple/mzstatic HTTPS hops.
    follow_public: reqwest::Client,
    no_redirect: reqwest::Client,
}

impl ReqwestStoreHttp {
    pub fn new(timeout: Duration) -> Result<Self, NativeError> {
        let follow_store = crate::http_client::store_http_client(
            timeout,
            crate::http_client::StoreHttpRedirect::StoreOnly,
        )
        .map_err(map_reqwest_send_error)?;
        let follow_public = crate::http_client::store_http_client(
            timeout,
            crate::http_client::StoreHttpRedirect::PublicCdn,
        )
        .map_err(map_reqwest_send_error)?;
        let no_redirect = crate::http_client::store_http_client(
            timeout,
            crate::http_client::StoreHttpRedirect::Never,
        )
        .map_err(map_reqwest_send_error)?;
        Ok(Self {
            follow_store,
            follow_public,
            no_redirect,
        })
    }

    pub fn with_default_timeout() -> Result<Self, NativeError> {
        Self::new(Duration::from_secs(30))
    }
}

impl StoreHttp for ReqwestStoreHttp {
    fn execute<'a>(
        &'a self,
        request: StoreHttpRequest,
    ) -> BoxFuture<'a, Result<StoreHttpResponse, NativeError>> {
        Box::pin(async move {
            let method = reqwest::Method::from_bytes(request.method.as_bytes())
                .map_err(|_| NativeError::Protocol("invalid store HTTP method".to_owned()))?;
            let has_sensitive_header = request.headers.iter().any(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                lower == "cookie"
                    || lower == "authorization"
                    || lower.starts_with("x-token")
                    || lower.starts_with("x-dsid")
                    || lower.starts_with("x-apple")
            });
            let client = if request.follow_redirects {
                if has_sensitive_header {
                    &self.follow_store
                } else {
                    &self.follow_public
                }
            } else {
                &self.no_redirect
            };
            let mut header_map = reqwest::header::HeaderMap::new();
            for (name, value) in request.headers.iter() {
                let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| {
                        NativeError::Protocol("invalid store request header name".to_owned())
                    })?;
                let header_value = reqwest::header::HeaderValue::from_str(value).map_err(|_| {
                    NativeError::Protocol("invalid store request header value".to_owned())
                })?;
                header_map.append(header_name, header_value);
            }
            let mut response = {
                let mut sent = None;
                let mut last_error = None;
                for attempt in 0..2 {
                    let mut builder = client
                        .request(method.clone(), request.url.as_str())
                        .timeout(request.timeout)
                        .headers(header_map.clone());
                    if !request.body.is_empty() {
                        builder = builder.body(request.body.clone());
                    }
                    match builder.send().await {
                        Ok(response) => {
                            sent = Some(response);
                            break;
                        }
                        Err(error) => {
                            // A connect/TLS handshake failure means the HTTP
                            // request was never sent, so one short retry is safe
                            // and avoids transient handshake EOF errors.
                            if attempt == 0 && error.is_connect() {
                                last_error = Some(error);
                                tokio::time::sleep(Duration::from_millis(250)).await;
                                continue;
                            }
                            return Err(map_reqwest_send_error(error));
                        }
                    }
                }
                match sent {
                    Some(response) => response,
                    None => {
                        return Err(map_reqwest_send_error(
                            last_error.expect("connect retry recorded an error"),
                        ))
                    }
                }
            };
            let status = response.status().as_u16();
            const MAX_STORE_HTTP_BODY_BYTES: usize = 256 * 1024 * 1024;
            if response
                .content_length()
                .is_some_and(|len| len > MAX_STORE_HTTP_BODY_BYTES as u64)
            {
                return Err(NativeError::Protocol("HTTP 响应超过大小上限".to_string()));
            }
            let mut headers = StoreHeaders::new();
            for (name, value) in response.headers().iter() {
                headers.append(
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                );
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(map_reqwest_send_error)? {
                if body.len().saturating_add(chunk.len()) > MAX_STORE_HTTP_BODY_BYTES {
                    return Err(NativeError::Protocol("HTTP 响应超过大小上限".to_string()));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(StoreHttpResponse {
                status,
                headers,
                body,
                url: request.url,
            })
        })
    }
}

// ---------------------------------------------------------------------------
// URL bag
// ---------------------------------------------------------------------------

/// Parsed Store URL bag. The bag response may wrap the entries in `urlBag`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StoreUrlBag {
    entries: BTreeMap<String, PlistValue>,
}

impl StoreUrlBag {
    pub fn parse(body: &[u8]) -> Result<Self, NativeError> {
        let text = String::from_utf8_lossy(body);
        let doc = decode_json_or_plist(text.as_ref())
            .map_err(|_| NativeError::Protocol("decode url bag failed".to_owned()))?;
        Self::from_document(&doc)
    }

    pub fn from_document(doc: &PlistValue) -> Result<Self, NativeError> {
        let root = match doc.get("urlBag") {
            Some(inner) if inner.as_dict().is_some() => inner,
            _ => doc,
        };
        let dict = root
            .as_dict()
            .ok_or_else(|| NativeError::Protocol("url bag is not a dictionary".to_owned()))?;
        Ok(Self {
            entries: dict.clone(),
        })
    }

    pub fn from_entries(entries: BTreeMap<String, PlistValue>) -> Self {
        Self { entries }
    }

    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut entries = BTreeMap::new();
        for (key, value) in pairs {
            entries.insert(key.into(), PlistValue::String(value.into()));
        }
        Self { entries }
    }

    pub fn get(&self, key: &str) -> Option<&PlistValue> {
        self.entries.get(key)
    }

    /// Returns a trimmed, non-empty string entry.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.entries
            .get(key)
            .and_then(PlistValue::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }

    pub fn entries(&self) -> &BTreeMap<String, PlistValue> {
        &self.entries
    }

    pub fn authenticate_account_url(&self) -> Option<&str> {
        self.get_str("authenticateAccount")
    }

    pub fn sign_sap_setup_cert_url(&self) -> Option<&str> {
        self.get_str("sign-sap-setup-cert")
    }

    pub fn sign_sap_setup_url(&self) -> Option<&str> {
        self.get_str("sign-sap-setup")
    }

    pub fn create_music_token_url(&self) -> Option<&str> {
        self.get_str("createMusicToken")
    }

    pub fn sf_api_token_service_url(&self) -> Option<&str> {
        self.get_str("sf-api-token-service-url")
    }

    pub fn amd_finish_provisioning_url(&self) -> Option<&str> {
        self.get_str("amd-finish-provisioning")
    }

    pub fn account_flags_url(&self) -> Option<&str> {
        self.get_str("account-flags")
    }

    /// Mirrors `storefrontFromBag`: `storeFrontId` plus the optional
    /// `storefront-header-suffix` (for example `143441` + `-1,29`).
    pub fn storefront_from_bag(&self) -> Option<String> {
        let id = self
            .entries
            .get("storeFrontId")
            .map(plist_string_value)
            .unwrap_or_default();
        if id.is_empty() {
            return None;
        }
        let suffix = self
            .entries
            .get("storefront-header-suffix")
            .map(plist_string_value)
            .unwrap_or_default();
        Some(format!("{id}{suffix}"))
    }
}

fn plist_go_sprint(value: &PlistValue) -> String {
    match value {
        PlistValue::Bool(flag) => flag.to_string(),
        PlistValue::Integer(number) => number.to_string(),
        PlistValue::Unsigned(number) => number.to_string(),
        PlistValue::Real(number) => number.to_string(),
        PlistValue::String(text) => text.clone(),
        PlistValue::Data(bytes) => STANDARD.encode(bytes),
        PlistValue::Date(text) => text.clone(),
        _ => String::new(),
    }
}

fn plist_string_list(value: Option<&PlistValue>) -> Option<Vec<String>> {
    let array = value?.as_array()?;
    Some(
        array
            .iter()
            .map(|item| match item {
                PlistValue::String(text) => text.clone(),
                other => plist_go_sprint(other),
            })
            .collect(),
    )
}

fn signed_actions_spec(
    bag: Option<&StoreUrlBag>,
    raw_url: &str,
    section: &str,
) -> (Vec<String>, Vec<String>) {
    let section = if section.is_empty() {
        "apiToken"
    } else {
        section
    };
    let last_component = url_last_path_component(raw_url).unwrap_or_else(|| section.to_owned());
    if let Some(bag) = bag {
        if let Some(section_map) = bag
            .get("signed-actions")
            .and_then(PlistValue::as_dict)
            .and_then(|signed| signed.get(section))
            .and_then(PlistValue::as_dict)
        {
            if let Some(entry) = section_map
                .get(&last_component)
                .and_then(PlistValue::as_dict)
            {
                let headers = plist_string_list(entry.get("headers")).unwrap_or_default();
                let fields = plist_string_list(entry.get("fields")).unwrap_or_default();
                return (headers, fields);
            }
        }
    }
    (
        DEFAULT_API_TOKEN_SIGNED_HEADERS
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        DEFAULT_API_TOKEN_SIGNED_FIELDS
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
    )
}

/// Builds the SAP/Mescal signed-actions payload for endpoints such as
/// `/apiToken` by concatenating trimmed header values and query field values
/// in bag order without separators (reference `BuildSignedActionsPayload`).
pub fn build_signed_actions_payload(
    bag: Option<&StoreUrlBag>,
    raw_url: &str,
    headers: &StoreHeaders,
    section: &str,
) -> Vec<u8> {
    let (spec_headers, spec_fields) = signed_actions_spec(bag, raw_url, section);
    let mut out = String::new();
    for name in spec_headers {
        if let Some(value) = headers.get(&name) {
            out.push_str(value.trim());
        }
    }
    for field in spec_fields {
        if let Some(value) = query_first_value(raw_url, &field) {
            out.push_str(&value);
        }
    }
    out.into_bytes()
}

// ---------------------------------------------------------------------------
// JWT parsing and Media-User-Token freshness helpers
// ---------------------------------------------------------------------------

/// Extracts the numeric JWT `exp` claim (Unix seconds) without emitting or
/// verifying token contents (reference `ParseJWTExp`).
pub fn parse_jwt_exp(token: &str) -> Option<f64> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    let _signature = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let trimmed = payload.trim_end_matches('=');
    let raw = URL_SAFE_NO_PAD.decode(trimmed.as_bytes()).ok()?;
    let claims: JsonValue = serde_json::from_slice(&raw).ok()?;
    claims.as_object()?.get("exp")?.as_f64()
}

/// Mirrors `IsAPITokenFresh`: non-empty token, and not expired at `now`
/// (Unix seconds), accounting for an earlier embedded JWT `exp`. A token with
/// no embedded `exp` and a positive `expires_at` is judged by `expires_at`;
/// with neither it is accepted.
pub fn is_api_token_fresh(token: &str, expires_at: f64, now_unix: f64, skew_secs: f64) -> bool {
    if token.trim().is_empty() {
        return false;
    }
    let mut exp = expires_at;
    if let Some(parsed) = parse_jwt_exp(token) {
        if exp <= 0.0 || parsed < exp {
            exp = parsed;
        }
    } else if exp <= 0.0 {
        return true;
    }
    let now = if now_unix == 0.0 {
        system_now_unix_f64()
    } else {
        now_unix
    };
    let skew = if skew_secs < 0.0 { 0.0 } else { skew_secs };
    exp > now + skew
}

/// Computes `(next_refresh_at, stale_after)` for a Media-User-Token acquired
/// at `acquired_at`. An acquisition time in the future is clamped to `now`, so
/// a future timestamp can never extend the lifetime beyond a full TTL
/// (`client.go: cacheMediaToken`).
pub fn media_token_deadlines(acquired_at: f64, now_unix: f64) -> (f64, f64) {
    let now = if now_unix == 0.0 {
        system_now_unix_f64()
    } else {
        now_unix
    };
    let base = if acquired_at.is_finite() && acquired_at > 0.0 && acquired_at < now {
        acquired_at
    } else {
        now
    };
    (base + MEDIA_TOKEN_TTL_SECS, base + MEDIA_TOKEN_USABLE_SECS)
}

/// True while the local refresh hint has not elapsed (first 12 hours).
pub fn is_media_token_fresh(acquired_at: f64, now_unix: f64) -> bool {
    let now = if now_unix == 0.0 {
        system_now_unix_f64()
    } else {
        now_unix
    };
    let (next_refresh_at, _) = media_token_deadlines(acquired_at, now);
    now < next_refresh_at
}

/// True while the token is still within the 24-hour usability window
/// (12h fresh window plus 12h stale grace).
pub fn is_media_token_usable(acquired_at: f64, now_unix: f64) -> bool {
    let now = if now_unix == 0.0 {
        system_now_unix_f64()
    } else {
        now_unix
    };
    let (_, stale_after) = media_token_deadlines(acquired_at, now);
    now < stale_after
}

// ---------------------------------------------------------------------------
// Clock authority and HTTP-date parsing
// ---------------------------------------------------------------------------

fn is_clock_authoritative_host(host: &str) -> bool {
    if CLOCK_AUTHORITATIVE_HOSTS.contains(&host) {
        return true;
    }
    let Some(rest) = host.strip_prefix('p') else {
        return false;
    };
    let Some((digits, tail)) = rest.split_once('-') else {
        return false;
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    matches!(
        tail,
        "buy.itunes.apple.com" | "play.itunes.apple.com" | "auth.itunes.apple.com"
    )
}

/// Mirrors `IsClockAuthoritativeResponse`: only non-cached responses from
/// Apple Store/auth hosts may update the OTP clock offset. Responses with
/// `Age > 0` or `X-Cache*` containing `hit` are rejected.
pub fn is_clock_authoritative_response(raw_url: &str, headers: &StoreHeaders) -> bool {
    let Some(host) = url_host(raw_url) else {
        return false;
    };
    if !is_clock_authoritative_host(&host) {
        return false;
    }
    for value in headers.get_all("Age") {
        if let Ok(age) = value.trim().parse::<f64>() {
            if age.is_finite() && age > 0.0 {
                return false;
            }
        }
    }
    for name in ["X-Cache", "X-Cache-Lookup"] {
        for value in headers.get_all(name) {
            if value.to_ascii_lowercase().contains("hit") {
                return false;
            }
        }
    }
    true
}

fn parse_month_name(token: &str) -> Option<u32> {
    let lowered = token.to_ascii_lowercase();
    let prefix = lowered.get(..3)?;
    match prefix {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (month as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let year_base = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { year_base + 1 } else { year_base };
    (year, month, day)
}

fn parse_hms(raw: &str) -> Option<i64> {
    let mut parts = raw.split(':');
    let hours: i64 = parts.next()?.parse().ok()?;
    let minutes: i64 = parts.next()?.parse().ok()?;
    let seconds_text = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let seconds: i64 = seconds_text.parse().ok()?;
    if !(0..=23).contains(&hours) || !(0..=59).contains(&minutes) || !(0..=60).contains(&seconds) {
        return None;
    }
    Some(hours * 3600 + minutes * 60 + seconds)
}

fn parse_zone_offset(raw: &str) -> Option<i64> {
    let text = raw.trim();
    let upper = text.to_ascii_uppercase();
    if upper == "GMT" || upper == "UTC" || upper == "Z" {
        return Some(0);
    }
    if text.starts_with('+') || text.starts_with('-') {
        let sign: i64 = if text.starts_with('-') { -1 } else { 1 };
        let digits: String = text[1..]
            .chars()
            .filter(|character| *character != ':')
            .collect();
        if digits.len() != 4 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let hours: i64 = digits.get(..2)?.parse().ok()?;
        let minutes: i64 = digits.get(2..4)?.parse().ok()?;
        if hours > 23 || minutes > 59 {
            return None;
        }
        return Some(sign * (hours * 3600 + minutes * 60));
    }
    if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        // Go's time.Parse treats unknown textual zones as offset zero.
        return Some(0);
    }
    None
}

/// Parses the three HTTP-date forms accepted by Go's `http.ParseTime`
/// (IMF-fixdate / RFC 1123, RFC 850 and ANSI C asctime) into Unix seconds.
pub fn parse_http_date_unix(raw: &str) -> Option<i64> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    if let Some((_, rest)) = text.split_once(',') {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() >= 4 {
            if let (Ok(day), Some(month), Ok(year)) = (
                tokens[0].parse::<u32>(),
                parse_month_name(tokens[1]),
                tokens[2].parse::<i64>(),
            ) {
                if let Some(clock) = parse_hms(tokens[3]) {
                    let offset = match tokens.get(4) {
                        Some(zone) => parse_zone_offset(zone)?,
                        None => 0,
                    };
                    if let Some(days) = days_from_civil(year, month, day) {
                        return days
                            .checked_mul(86400)?
                            .checked_add(clock)?
                            .checked_sub(offset);
                    }
                }
            }
        }
        if tokens.len() >= 2 {
            let date_parts: Vec<&str> = tokens[0].split('-').collect();
            if date_parts.len() == 3 {
                if let (Ok(day), Some(month), Ok(mut year)) = (
                    date_parts[0].parse::<u32>(),
                    parse_month_name(date_parts[1]),
                    date_parts[2].parse::<i64>(),
                ) {
                    if date_parts[2].len() == 2 {
                        year = if year >= 69 { 1900 + year } else { 2000 + year };
                    }
                    if let Some(clock) = parse_hms(tokens[1]) {
                        let offset = match tokens.get(2) {
                            Some(zone) => parse_zone_offset(zone)?,
                            None => 0,
                        };
                        if let Some(days) = days_from_civil(year, month, day) {
                            return days
                                .checked_mul(86400)?
                                .checked_add(clock)?
                                .checked_sub(offset);
                        }
                    }
                }
            }
        }
    }
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() == 5 {
        if let (Some(month), Ok(day), Some(clock), Ok(year)) = (
            parse_month_name(tokens[1]),
            tokens[2].parse::<u32>(),
            parse_hms(tokens[3]),
            tokens[4].parse::<i64>(),
        ) {
            if let Some(days) = days_from_civil(year, month, day) {
                return days.checked_mul(86400)?.checked_add(clock);
            }
        }
    }
    None
}

fn format_iso8601_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86400);
    let remainder = unix_secs.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    let hour = remainder / 3600;
    let minute = (remainder % 3600) / 60;
    let second = remainder % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// ---------------------------------------------------------------------------
// Service-failure classification and rejection formatting
// ---------------------------------------------------------------------------

/// Classified Store session failure (reference `SessionFailure`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreSessionFailure {
    pub expired: bool,
    pub reason: String,
    pub http_status: u16,
    pub failure_type: String,
    pub error_code: String,
}

fn code_in_session_expired(code: &str) -> bool {
    SESSION_EXPIRED_CODES.contains(&code)
}

fn code_in_non_expired(code: &str) -> bool {
    NON_EXPIRED_SERVICE_CODES.contains(&code)
}

/// Mirrors `ClassifySessionFailure`: 401/403 or an explicit session-expired
/// Store code marks the session expired. Non-expired service codes (3058,
/// 5113, 3076, ...) take precedence when several codes are present.
pub fn classify_session_failure(
    http_status: u16,
    doc: Option<&PlistValue>,
) -> Option<StoreSessionFailure> {
    if http_status == 401 || http_status == 403 {
        return Some(StoreSessionFailure {
            expired: true,
            reason: format!("HTTP {http_status}"),
            http_status,
            failure_type: String::new(),
            error_code: String::new(),
        });
    }
    let doc = doc?;
    let failure = plist_code_field(doc, "failureType");
    let error_code = plist_code_field(doc, "errorCode");
    let status_code = plist_code_field(doc, "status");
    let codes: Vec<&str> = [failure.as_str(), error_code.as_str(), status_code.as_str()]
        .into_iter()
        .filter(|code| !code.is_empty())
        .collect();
    for code in codes.iter() {
        if code_in_non_expired(code) {
            return None;
        }
    }
    for code in codes {
        if code_in_session_expired(code) {
            let failure_display = if failure.is_empty() {
                "-"
            } else {
                failure.as_str()
            };
            let error_display = if error_code.is_empty() {
                "-"
            } else {
                error_code.as_str()
            };
            return Some(StoreSessionFailure {
                expired: true,
                reason: format!(
                    "store rejected session (failure={failure_display}, errorCode={error_display})"
                ),
                http_status,
                failure_type: failure.clone(),
                error_code: error_code.clone(),
            });
        }
    }
    None
}

/// Mirrors `IsDeviceLimitDoc`: Apple's 10-device slot limit code 3058 in
/// `failureType`, `errorCode` or `status`.
pub fn is_device_limit_doc(doc: &PlistValue) -> bool {
    ["failureType", "errorCode", "status"]
        .iter()
        .any(|key| plist_code_field(doc, key) == "3058")
}

fn doc_has_code(doc: &PlistValue, code: &str) -> bool {
    ["failureType", "errorCode", "status"]
        .iter()
        .any(|key| plist_code_field(doc, key) == code)
}

/// Mirrors `ServiceErrorHint` for the Store error codes and AMD action
/// messages surfaced during authentication.
pub fn service_error_hint(codes: &[&str]) -> String {
    for raw in codes {
        let key = raw.trim();
        if key.is_empty() {
            continue;
        }
        let mapped: Option<(&str, &str)> = match key {
            "-22947" => Some((
                "Two-factor authentication (2FA) code required",
                "check your trusted device for the 6-digit code and submit it to complete sign-in",
            )),
            "-29004" => Some((
                "Invalid device state",
                "verify or reprovision the store device profile",
            )),
            "3058" => Some((
                "Authorized device slot limit reached",
                "remove an unused device slot to free capacity or reuse an already-enrolled device profile",
            )),
            "AMD-Action:subPlaybackDispatch:SM" => Some((
                "AMD device/OTP verification rejected on subPlaybackDispatch",
                "check system clock synchronization, verify the store device profile, or re-authenticate",
            )),
            "AMD-Action::SM" => Some((
                "AMD device/clock sync rejected during sign-in",
                "check system clock synchronization and retry provisioning",
            )),
            "AMD-Action::RP" => Some((
                "AMD device profile mismatch",
                "re-provision the device profile and sign in again",
            )),
            "5113" => Some((
                "FairPlay subscription keybag/sbsync refresh refused",
                "verify the store device profile User-Agent carries (dt:66) and the account has an active subscription, then re-authenticate",
            )),
            "3076" => Some((
                "Track is currently unavailable in this account's storefront or region",
                "verify storefront availability for this track",
            )),
            "3077" => Some((
                "Playback asset unavailable for this account or storefront",
                "verify storefront availability for this track",
            )),
            "3046" => Some((
                "Item playback not permitted in the current storefront or region",
                "verify that your account storefront matches the track region",
            )),
            "3006" => Some((
                "Account authorization refused for playback",
                "re-authenticate to refresh account credentials and verify subscription eligibility",
            )),
            _ if key.starts_with("AMD-Action:subPlaybackDispatch") => Some((
                "AMD device/OTP verification rejected on subPlaybackDispatch",
                "check system clock synchronization, verify the store device profile, or re-authenticate",
            )),
            _ if key.starts_with("AMD-Action::SM") => Some((
                "AMD device/clock sync rejected during sign-in",
                "check system clock synchronization and retry provisioning",
            )),
            _ if key.starts_with("AMD-Action::RP") => Some((
                "AMD device profile mismatch",
                "re-provision the device profile and sign in again",
            )),
            _ => None,
        };
        if let Some((title, next)) = mapped {
            return format!("[{key}] {title}. Next: {next}");
        }
    }
    String::new()
}

/// Mirrors `formatStoreRejection`: a sanitized diagnostic of a Store login
/// rejection, including dialog styles (terms, unlock, risk verification) and
/// optional service hints. It never includes request credentials.
pub fn format_store_rejection(doc: &PlistValue, prefix: &str) -> String {
    let prefix = if prefix.trim().is_empty() {
        "auth: store authentication rejected"
    } else {
        prefix
    };
    let action = doc.get("action").and_then(PlistValue::as_dict);
    let failure = plist_code_field(doc, "failureType");
    let error_code = plist_code_field(doc, "errorCode");
    let status_code = plist_code_field(doc, "status");
    let customer_message = plist_string_field(doc, "customerMessage");
    let customer_message = customer_message.trim();
    let action_kind_raw = action
        .map(|map| plist_map_string(map, "kind"))
        .unwrap_or_default();
    let action_kind = action_kind_raw.trim();

    let mut parts: Vec<String> = Vec::new();
    parts.push(format!(
        "failure {}",
        if failure.is_empty() {
            "unknown"
        } else {
            failure.as_str()
        }
    ));
    if !error_code.is_empty() {
        parts.push(format!("errorCode {error_code}"));
    }
    parts.push(format!(
        "customer {}",
        if customer_message.is_empty() {
            "-"
        } else {
            customer_message
        }
    ));
    parts.push(format!(
        "action {}",
        if action_kind.is_empty() {
            "-"
        } else {
            action_kind
        }
    ));
    if doc.get("m-allowed").and_then(PlistValue::as_bool) == Some(false) {
        parts.push("m-allowed false".to_owned());
    } else if action_kind == "SetUserAndReset" {
        let mut missing: Vec<&str> = Vec::new();
        if doc.get("m-allowed").and_then(PlistValue::as_bool) != Some(true) {
            missing.push("m-allowed");
        }
        if plist_string_field(doc, "dsPersonId").is_empty() {
            missing.push("dsPersonId");
        }
        if plist_string_field(doc, "passwordToken").is_empty() {
            missing.push("passwordToken");
        }
        if !missing.is_empty() {
            parts.push(format!("missing {}", missing.join("/")));
        }
    }
    if !status_code.is_empty() && status_code != "0" {
        parts.push(format!("status {status_code}"));
    }
    match doc.get("dialog") {
        Some(PlistValue::Dict(dialog)) => {
            let kind = {
                let kind = plist_map_string(dialog, "kind");
                if kind.trim().is_empty() {
                    plist_map_string(dialog, "type")
                } else {
                    kind
                }
            };
            if !kind.trim().is_empty() {
                parts.push(format!("dialog {}", kind.trim()));
            }
            for key in ["message", "explanation", "title"] {
                if let Some(text) = dialog.get(key).and_then(PlistValue::as_str) {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        parts.push(format!("{key} {:?}", truncate_chars(trimmed, 200)));
                        break;
                    }
                }
            }
        }
        Some(PlistValue::String(text)) => {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                parts.push(format!("dialog {:?}", truncate_chars(trimmed, 200)));
            }
        }
        _ => {}
    }

    let mut message = format!("{prefix} ({})", parts.join(", "));
    let hint = service_error_hint(&[
        error_code.as_str(),
        failure.as_str(),
        status_code.as_str(),
        customer_message,
    ]);
    if !hint.is_empty() {
        message.push_str(" — ");
        message.push_str(&hint);
    }
    message
}

fn account_flag_reason(doc: &PlistValue) -> Option<&'static str> {
    let flags = doc.get("accountFlags").and_then(PlistValue::as_dict)?;
    for (key, reason) in [
        ("isDisabledAccount", "account disabled"),
        ("isRestrictedAccount", "account restricted"),
        ("isInBadCredit", "account billing issue"),
        ("isInRestrictedRegion", "account in restricted region"),
    ] {
        if flags.get(key).and_then(PlistValue::as_bool) == Some(true) {
            return Some(reason);
        }
    }
    None
}

fn classify_login_rejection(doc: &PlistValue) -> NativeError {
    if is_device_limit_doc(doc) || doc_has_code(doc, "3058") {
        return NativeError::DeviceLimitReached;
    }
    if doc_has_code(doc, "5113") {
        return NativeError::SubscriptionInactive;
    }
    let detail = format_store_rejection(doc, "auth: store authentication rejected");
    if let Some(reason) = account_flag_reason(doc) {
        return NativeError::AuthenticationFailed(format!("{reason}: {detail}"));
    }
    NativeError::AuthenticationFailed(detail)
}

// ---------------------------------------------------------------------------
// Injectable traits for sibling slices and deterministic tests
// ---------------------------------------------------------------------------

/// SAP/Mescal request signer. Implemented by the SAP session adapter; each
/// call must produce a fresh signature (fresh nonce) over `body`.
pub trait StoreRequestSigner: Send + Sync {
    /// Returns the raw signature bytes (`SapSession.Sign`).
    fn sign(&self, body: &[u8]) -> Result<Vec<u8>, String>;

    /// Whether the SAP session is ready to sign (default `true`).
    fn is_ready(&self) -> bool {
        true
    }

    /// Returns base64 raw signature bytes for `X-Apple-ActionSignature`
    /// (reference `SAPSession.Base64Sign`).
    fn base64_sign(&self, body: &[u8]) -> Result<String, String> {
        self.sign(body).map(|signature| STANDARD.encode(signature))
    }

    /// Context-aware signing used when a signer keeps per-storefront SAP
    /// sessions; stateless signers fall back to `base64_sign`.
    fn base64_sign_for(
        &self,
        storefront: &str,
        user_agent: &str,
        body: &[u8],
    ) -> Result<String, String> {
        let _ = (storefront, user_agent);
        self.base64_sign(body)
    }
}

/// Async SAP context provisioner used by the login flow to rebuild SAP
/// sessions after storefront switches (SetUserAndReset).
pub trait StoreSapContextProvider: Send + Sync {
    fn ensure_context<'a>(
        &'a self,
        storefront: &'a str,
        user_agent: &'a str,
    ) -> BoxFuture<'a, Result<(), NativeError>>;
}

fn default_machine_id_header(profile: &DeviceProfile) -> Option<String> {
    let bytes = decode_hex(&profile.state.profile_data)?;
    if bytes.is_empty() {
        None
    } else {
        Some(STANDARD.encode(bytes))
    }
}

/// Store ADI device proofs (`X-Apple-AMD-M` and `X-Apple-AMD`). The default
/// implementation derives `X-Apple-AMD-M` from `state.profile_data` and
/// returns no OTP; the ADI adapter supplies the time-based OTP.
pub trait StoreDeviceCrypto: Send + Sync {
    /// Base64-encoded 60-byte `state.profile_data`.
    fn machine_id_header(&self, profile: &DeviceProfile) -> Option<String> {
        default_machine_id_header(profile)
    }

    /// `X-Apple-AMD` value for the supplied Unix second (reference
    /// `DeviceProfile.OTPHeader`).
    fn otp_header(
        &self,
        profile: &DeviceProfile,
        unix_seconds: i64,
    ) -> Result<Option<String>, NativeError> {
        let _ = (profile, unix_seconds);
        Ok(None)
    }
}

/// Default no-OTP device proof provider.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultStoreDeviceCrypto;

impl StoreDeviceCrypto for DefaultStoreDeviceCrypto {}

/// Injectable entropy source passed to the provisioning adapter for
/// deterministic tests (reference uses `crypto/rand`).
pub trait StoreEntropy: Send + Sync {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), NativeError>;
}

/// OS randomness backed by `getrandom`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsStoreEntropy;

impl StoreEntropy for OsStoreEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), NativeError> {
        getrandom::getrandom(dest)
            .map_err(|_| NativeError::Protocol("entropy source unavailable".to_owned()))
    }
}

/// Owned parameters passed to [`StoreProvisioner::begin`] when login receives
/// an `AMD-Action::SP` challenge.
#[derive(Clone)]
pub struct StoreProvisionChallenge {
    /// Decoded 347-byte SPIM material (`X-Apple-AMD-Data` base64 or plist
    /// `spim`).
    pub spim: Vec<u8>,
    /// Decoded login reply plist.
    pub reply: PlistValue,
    /// Login response headers.
    pub headers: StoreHeaders,
    /// Storefront selected for the challenge response.
    pub storefront: String,
    pub user_agent: String,
    /// Locale in `xx_YY` form (adapter converts to header form as needed).
    pub locale: String,
    pub now_unix: i64,
    pub identity: Option<DeviceIdentity>,
    pub store_guid: String,
    pub device_id: String,
    pub local_user_hash: String,
    pub entropy: Arc<dyn StoreEntropy>,
}

impl fmt::Debug for StoreProvisionChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reply_key_count = self.reply.as_dict().map(|map| map.len()).unwrap_or(0);
        f.debug_struct("StoreProvisionChallenge")
            .field("spim_len", &self.spim.len())
            .field("reply_key_count", &reply_key_count)
            .field("headers", &self.headers)
            .field("storefront", &self.storefront)
            .field("user_agent", &self.user_agent)
            .field("locale", &self.locale)
            .field("now_unix", &self.now_unix)
            .field("has_identity", &self.identity.is_some())
            .field("store_guid", &self.store_guid)
            .field("device_id", &self.device_id)
            .field("has_local_user_hash", &!self.local_user_hash.is_empty())
            .finish()
    }
}

/// Parameters passed to [`StoreProvisioningSession::finish`] after the
/// `amd-finish-provisioning` response is decoded.
#[derive(Clone)]
pub struct StoreProvisionFinish {
    pub transport_key: Vec<u8>,
    pub setting_info: Vec<u8>,
    pub storefront: String,
    pub user_agent: String,
    pub locale: String,
    pub now_unix: i64,
}

impl fmt::Debug for StoreProvisionFinish {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreProvisionFinish")
            .field("transport_key_len", &self.transport_key.len())
            .field("setting_info_len", &self.setting_info.len())
            .field("storefront", &self.storefront)
            .field("user_agent", &self.user_agent)
            .field("locale", &self.locale)
            .field("now_unix", &self.now_unix)
            .finish()
    }
}

/// `clientData` request returned by an active provisioning session.
#[derive(Clone)]
pub struct StoreProvisionFinishRequest {
    pub client_data: Vec<u8>,
    pub guid: String,
}

impl fmt::Debug for StoreProvisionFinishRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreProvisionFinishRequest")
            .field("client_data_len", &self.client_data.len())
            .field("guid", &self.guid)
            .finish()
    }
}

/// Active login-triggered provisioning crypto session. The sibling
/// provisioning session wraps the reference
/// `StoreProvisioningSession.Request()` / `Finish()` methods.
pub trait StoreProvisioningSession: Send {
    /// Returns the body material for the `amd-finish-provisioning` POST.
    fn finish_request(&self) -> StoreProvisionFinishRequest;

    /// Completes the exchange from the decoded finish reply and yields the
    /// provisioned Store [`DeviceProfile`].
    fn finish(self: Box<Self>, finish: StoreProvisionFinish) -> Result<DeviceProfile, NativeError>;
}

/// Explicit GSA/GSD provisioning fallback input used when login succeeds
/// without an AMD SP challenge and no provisioned profile exists.
#[derive(Clone, Debug)]
pub struct StoreExplicitProvisionRequest {
    pub identity: DeviceIdentity,
    pub storefront: String,
    pub user_agent: String,
    pub now_unix: i64,
}

/// Store provisioning adapter. `begin` handles the `AMD-Action::SP` challenge
/// during login; `provision` is the explicit GSA/GSD fallback. A thin adapter
/// over `crate::am_native::provisioning::StoreProvisioningSession` implements
/// this trait.
pub trait StoreProvisioner: Send + Sync {
    fn begin<'a>(
        &'a self,
        challenge: StoreProvisionChallenge,
    ) -> BoxFuture<'a, Result<Box<dyn StoreProvisioningSession>, NativeError>>;

    fn finish(
        &self,
        session: Box<dyn StoreProvisioningSession>,
        finish: StoreProvisionFinish,
    ) -> Result<DeviceProfile, NativeError> {
        session.finish(finish)
    }

    fn provision<'a>(
        &'a self,
        request: StoreExplicitProvisionRequest,
    ) -> BoxFuture<'a, Result<DeviceProfile, NativeError>> {
        let _ = request;
        Box::pin(async {
            Err::<DeviceProfile, NativeError>(NativeError::NotSupported(
                "explicit store provisioning is not wired".to_owned(),
            ))
        })
    }
}

/// Clock callback returning the local time; injectable for deterministic
/// tests.
pub type StoreClock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

// ---------------------------------------------------------------------------
// Session state, credentials, media-token result types
// ---------------------------------------------------------------------------

/// Snapshot of the wire credentials used for authenticated Store requests.
#[derive(Clone)]
pub struct StoreCredentials {
    pub guid: String,
    pub dsid: String,
    pub password_token: SecretString,
    pub storefront: String,
    pub user_agent: String,
    pub machine_id: String,
    pub cookies: CookieJar,
    pub profile: Option<DeviceProfile>,
}

impl StoreCredentials {
    pub fn from_session(session: &SessionRecord, profile: Option<&DeviceProfile>) -> Self {
        let storefront = session
            .storefront
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .unwrap_or_default();
        let user_agent = session
            .user_agent
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .unwrap_or_default();
        let guid = session
            .guid
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                profile
                    .map(|item| item.guid.trim())
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        let machine_id = session
            .machine_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .or_else(|| profile.and_then(default_machine_id_header))
            .unwrap_or_default();
        Self {
            guid,
            dsid: session.dsid.clone(),
            password_token: SecretString::new(session.password_token.clone()),
            storefront,
            user_agent,
            machine_id,
            cookies: session.cookies.clone(),
            profile: profile.cloned(),
        }
    }
}

impl fmt::Debug for StoreCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreCredentials")
            .field("guid", &self.guid)
            .field("dsid", &self.dsid)
            .field("password_token", &self.password_token)
            .field("storefront", &self.storefront)
            .field("user_agent", &self.user_agent)
            .field(
                "machine_id",
                &if self.machine_id.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("cookies", &self.cookies)
            .field("has_profile", &self.profile.is_some())
            .finish()
    }
}

/// Decoded subscription status used for account metadata and eligibility
/// checks (port of `EvaluateSubscriptionStatus` for the session/login subset).
#[derive(Clone, Debug, PartialEq)]
pub struct StoreSubscriptionStatus {
    pub active: Option<bool>,
    pub state: String,
    pub raw_status: String,
    pub reason: String,
    pub is_family: bool,
    pub expires_at_unix: Option<f64>,
}

impl Default for StoreSubscriptionStatus {
    fn default() -> Self {
        Self {
            active: None,
            state: "unknown".to_owned(),
            raw_status: String::new(),
            reason: String::new(),
            is_family: false,
            expires_at_unix: None,
        }
    }
}

fn json_bool_in(map: &serde_json::Map<String, JsonValue>, key: &str) -> Option<bool> {
    map.get(key).and_then(JsonValue::as_bool)
}

fn parse_epoch_time_json(value: &JsonValue) -> Option<f64> {
    let mut number = match value {
        JsonValue::Number(number) => number.as_f64()?,
        JsonValue::String(text) => text.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if !number.is_finite() || number <= 0.0 {
        return None;
    }
    if number > 1e11 {
        number /= 1000.0;
    }
    Some(number)
}

/// Evaluates a decoded login/account document's subscription state. Mirrors
/// the reference `EvaluateSubscriptionStatus` rules for status strings,
/// boolean flags, family sharing and account restrictions.
pub fn evaluate_subscription_status(doc: &JsonValue, now_unix: f64) -> StoreSubscriptionStatus {
    let mut result = StoreSubscriptionStatus {
        state: "unknown".to_owned(),
        ..StoreSubscriptionStatus::default()
    };
    let Some(doc_map) = doc.as_object() else {
        return result;
    };
    if let Some(flags) = doc_map.get("accountFlags").and_then(JsonValue::as_object) {
        for (key, label) in [
            ("isDisabledAccount", "account disabled"),
            ("isRestrictedAccount", "account restricted"),
            ("isInBadCredit", "account billing issue"),
            ("isInRestrictedRegion", "account in restricted region"),
        ] {
            if json_bool_in(flags, key) == Some(true) {
                result.active = Some(false);
                result.state = "restricted".to_owned();
                result.raw_status = "restricted".to_owned();
                result.reason = label.to_owned();
                return result;
            }
        }
    }
    let sub = doc_map
        .get("subscriptionStatus")
        .and_then(JsonValue::as_object)
        .unwrap_or(doc_map);
    let music = sub.get("music").and_then(JsonValue::as_object);

    let is_family = music
        .and_then(|map| json_bool_in(map, "isFamilySubscription"))
        .unwrap_or(false)
        || json_bool_in(sub, "isFamilySubscription").unwrap_or(false);
    let purchaser_value = music
        .and_then(|map| json_bool_in(map, "isPurchaser"))
        .map(|value| (true, value))
        .or_else(|| json_bool_in(sub, "isPurchaser").map(|value| (true, value)));
    if is_family {
        result.is_family = true;
    }
    let trust_active_over_past_expiry = is_family || matches!(purchaser_value, Some((true, false)));

    for map in [music, Some(sub)].into_iter().flatten() {
        if result.expires_at_unix.is_none() {
            if let Some(expiration) = map.get("expirationDate") {
                result.expires_at_unix = parse_epoch_time_json(expiration);
            }
        }
    }
    let now = if now_unix == 0.0 || !now_unix.is_finite() {
        system_now_unix_f64()
    } else {
        now_unix
    };

    const ACTIVE_STATES: [&str; 6] = [
        "enabled",
        "active",
        "subscribed",
        "trial",
        "in_trial",
        "grace_period",
    ];
    const EXPIRED_STATES: [&str; 3] = ["expired", "lapsed", "billing_retry_expired"];
    const INACTIVE_STATES: [&str; 10] = [
        "disabled",
        "inactive",
        "none",
        "not_subscribed",
        "notsubscribed",
        "unsubscribed",
        "canceled",
        "cancelled",
        "revoked",
        "suspended",
    ];

    for map in [music, Some(sub)].into_iter().flatten() {
        if let Some(raw) = map.get("status").and_then(JsonValue::as_str) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let normalized = trimmed.to_ascii_lowercase();
                result.raw_status = raw.to_owned();
                if ACTIVE_STATES.contains(&normalized.as_str()) {
                    if let Some(expires) = result.expires_at_unix {
                        if expires <= now {
                            if trust_active_over_past_expiry {
                                result.expires_at_unix = None;
                            } else {
                                result.active = Some(false);
                                result.state = "expired".to_owned();
                                result.reason = "subscription expired".to_owned();
                                return result;
                            }
                        }
                    }
                    result.active = Some(true);
                    result.state = "active".to_owned();
                    return result;
                }
                if EXPIRED_STATES.contains(&normalized.as_str()) {
                    result.active = Some(false);
                    result.state = "expired".to_owned();
                    result.reason = format!("subscription {normalized}");
                    return result;
                }
                if INACTIVE_STATES.contains(&normalized.as_str()) {
                    result.active = Some(false);
                    result.state = "inactive".to_owned();
                    result.reason = format!("subscription {normalized}");
                    return result;
                }
            }
        }
        for key in ["isActive", "isSubscribed", "active", "subscribed"] {
            if let Some(flag) = json_bool_in(map, key) {
                if flag {
                    if let Some(expires) = result.expires_at_unix {
                        if expires <= now {
                            if trust_active_over_past_expiry {
                                result.expires_at_unix = None;
                            } else {
                                result.active = Some(false);
                                result.state = "expired".to_owned();
                                result.reason = "subscription expired".to_owned();
                                return result;
                            }
                        }
                    }
                    result.active = Some(true);
                    result.state = "active".to_owned();
                    return result;
                }
                result.active = Some(false);
                result.state = "inactive".to_owned();
                result.reason = format!("{key}=false");
                return result;
            }
        }
    }
    result
}

/// Complete in-memory state for a signed-in Store account.
#[derive(Clone)]
pub struct StoreSessionState {
    pub session: SessionRecord,
    pub profile: Option<DeviceProfile>,
    pub username: String,
    pub account_id: String,
    pub account: JsonValue,
    pub subscription: StoreSubscriptionStatus,
    /// In-memory anchor for a restored Media-User-Token that has no persisted
    /// `mediaUserTokenAcquiredAt`. It fixes the 12h refresh hint and 24h stale
    /// deadline for the lifetime of this state without rewriting the session.
    pub media_token_anchor_unix: Option<f64>,
}

impl StoreSessionState {
    pub fn from_session(
        session: SessionRecord,
        profile: Option<DeviceProfile>,
        username: &str,
    ) -> Self {
        let username = username.trim().to_owned();
        let account_id = account_id_for(&username);
        Self {
            session,
            profile,
            username,
            account_id,
            account: JsonValue::Null,
            subscription: StoreSubscriptionStatus::default(),
            media_token_anchor_unix: None,
        }
    }

    pub fn credentials(&self) -> StoreCredentials {
        StoreCredentials::from_session(&self.session, self.profile.as_ref())
    }

    pub fn effective_storefront(&self) -> &str {
        self.session.effective_storefront()
    }

    pub fn region(&self) -> String {
        storefront::region_from_storefront(self.session.effective_storefront())
    }

    pub fn native_account(&self) -> NativeAccount {
        NativeAccount {
            id: self.account_id.clone(),
            apple_id: self.username.clone(),
            storefront: self.session.effective_storefront().to_owned(),
            account_name: self.username.clone(),
            dsid: self.session.dsid.clone(),
            subscription_active: self.subscription.active,
        }
    }

    pub fn save_session(&self, account_dir: &Path) -> Result<(), NativeError> {
        session_store::save_session(account_dir, &self.session)
    }

    /// Maps the wire media-token result into the UI-facing [`MediaToken`].
    pub fn media_token(&self, token: &StoreMediaToken) -> MediaToken {
        MediaToken {
            music_token: token.music_token.clone(),
            region: self.region(),
            account_id: self.account_id.clone(),
            account_name: self.username.clone(),
            refreshed_at: token.refreshed_at,
            next_refresh_at: token.next_refresh_at,
        }
    }

    /// Returns `SubscriptionInactive` when the login/account metadata says the
    /// subscription is explicitly inactive; unknown state is accepted.
    pub fn check_subscription_active(&self) -> Result<(), NativeError> {
        if self.subscription.active == Some(false) {
            Err(NativeError::SubscriptionInactive)
        } else {
            Ok(())
        }
    }
}

impl fmt::Debug for StoreSessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_media_token = self
            .session
            .media_user_token
            .as_deref()
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false);
        let has_api_token = self
            .session
            .api_token
            .as_deref()
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false);
        f.debug_struct("StoreSessionState")
            .field("dsid", &self.session.dsid)
            .field(
                "has_password_token",
                &!self.session.password_token.is_empty(),
            )
            .field("storefront", &self.session.effective_storefront())
            .field("cookie_count", &self.session.cookies.len())
            .field("has_media_token", &has_media_token)
            .field("has_api_token", &has_api_token)
            .field("has_profile", &self.profile.is_some())
            .field("username", &self.username)
            .field("account_id", &self.account_id)
            .field(
                "account_key_count",
                &self.account.as_object().map(|map| map.len()).unwrap_or(0),
            )
            .field("subscription", &self.subscription)
            .finish()
    }
}

/// Media-user-token result with the local 12h refresh hint and 24h stale
/// deadline.
#[derive(Clone, Debug)]
pub struct StoreMediaToken {
    pub music_token: SecretString,
    pub region: String,
    pub dsid: String,
    pub refreshed_at: SystemTime,
    pub next_refresh_at: SystemTime,
    pub stale_after: SystemTime,
}

impl StoreMediaToken {
    fn from_session_state(
        token: String,
        acquired_at: f64,
        anchor_unix: f64,
        now_unix: f64,
        state: &StoreSessionState,
    ) -> Self {
        let (next_refresh_at, stale_after) = media_token_deadlines(anchor_unix, now_unix);
        let refreshed_at = if acquired_at.is_finite() && acquired_at > 0.0 {
            system_time_from_unix_f64(acquired_at)
        } else {
            UNIX_EPOCH
        };
        Self {
            music_token: SecretString::new(token),
            region: state.region(),
            dsid: state.session.dsid.clone(),
            refreshed_at,
            next_refresh_at: system_time_from_unix_f64(next_refresh_at),
            stale_after: system_time_from_unix_f64(stale_after),
        }
    }

    pub fn is_fresh_at(&self, now: SystemTime) -> bool {
        now < self.next_refresh_at
    }

    pub fn is_usable_at(&self, now: SystemTime) -> bool {
        now < self.stale_after
    }

    pub fn into_media_token(
        self,
        account_id: impl Into<String>,
        account_name: impl Into<String>,
    ) -> MediaToken {
        MediaToken {
            music_token: self.music_token,
            region: self.region,
            account_id: account_id.into(),
            account_name: account_name.into(),
            refreshed_at: self.refreshed_at,
            next_refresh_at: self.next_refresh_at,
        }
    }
}

/// Optional overrides for [`StoreAuthClient::request`].
#[derive(Clone, Default)]
pub struct StoreRequestOptions {
    /// When set, SAP signs these bytes instead of the request body (used by
    /// signed-actions endpoints such as `/apiToken`).
    pub sign_data: Option<Vec<u8>>,
    /// Omit `X-Apple-ActionSignature` even when a signer is attached
    /// (`createMusicToken`).
    pub no_sign: bool,
}

impl StoreRequestOptions {
    pub fn signed() -> Self {
        Self::default()
    }

    pub fn sign_over(data: Vec<u8>) -> Self {
        Self {
            sign_data: Some(data),
            no_sign: false,
        }
    }

    pub fn no_sign() -> Self {
        Self {
            sign_data: None,
            no_sign: true,
        }
    }
}

impl fmt::Debug for StoreRequestOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreRequestOptions")
            .field("has_sign_data", &self.sign_data.is_some())
            .field(
                "sign_data_len",
                &self.sign_data.as_ref().map(Vec::len).unwrap_or(0),
            )
            .field("no_sign", &self.no_sign)
            .finish()
    }
}

/// Inputs for one Store login attempt. Costs no device profile on first boot:
/// supply `device_identity` and leave `profile` as `None` so an
/// `AMD-Action::SP` challenge can provision one.
#[derive(Clone, Default)]
pub struct StoreLoginRequest {
    pub username: String,
    pub password: SecretString,
    pub two_factor_code: SecretString,
    pub device_identity: Option<DeviceIdentity>,
    pub profile: Option<DeviceProfile>,
    pub storefront: Option<String>,
    pub user_agent: Option<String>,
    pub account_dir: Option<PathBuf>,
}

impl StoreLoginRequest {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: SecretString::new(password),
            ..Self::default()
        }
    }

    pub fn with_two_factor_code(mut self, code: impl Into<String>) -> Self {
        self.two_factor_code = SecretString::new(code);
        self
    }

    pub fn with_device_identity(mut self, identity: DeviceIdentity) -> Self {
        self.device_identity = Some(identity);
        self
    }

    pub fn with_profile(mut self, profile: DeviceProfile) -> Self {
        self.profile = Some(profile);
        self
    }

    pub fn with_storefront(mut self, storefront: impl Into<String>) -> Self {
        self.storefront = Some(storefront.into());
        self
    }

    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    pub fn with_account_dir(mut self, account_dir: impl Into<PathBuf>) -> Self {
        self.account_dir = Some(account_dir.into());
        self
    }
}

impl fmt::Debug for StoreLoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreLoginRequest")
            .field("username", &self.username)
            .field("password", &self.password)
            .field("two_factor_code", &self.two_factor_code)
            .field("has_identity", &self.device_identity.is_some())
            .field("has_profile", &self.profile.is_some())
            .field("storefront", &self.storefront)
            .field("user_agent", &self.user_agent)
            .field("has_account_dir", &self.account_dir.is_some())
            .finish()
    }
}

/// Pending two-factor login state returned by [`StoreAuthClient::start_login`].
/// Pass it back to [`StoreAuthClient::submit_two_factor`] together with the
/// 6-digit code.
#[derive(Clone)]
pub struct StorePendingLogin {
    pub login_id: String,
    pub username: String,
    password: SecretString,
    pub device_identity: Option<DeviceIdentity>,
    pub profile: Option<DeviceProfile>,
    pub storefront: String,
    pub user_agent: String,
    pub account_dir: Option<PathBuf>,
    pub created_at_unix: f64,
}

impl fmt::Debug for StorePendingLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorePendingLogin")
            .field("login_id", &self.login_id)
            .field("username", &self.username)
            .field("password", &self.password)
            .field("has_identity", &self.device_identity.is_some())
            .field("has_profile", &self.profile.is_some())
            .field("storefront", &self.storefront)
            .field("user_agent", &self.user_agent)
            .field("has_account_dir", &self.account_dir.is_some())
            .field("created_at_unix", &self.created_at_unix)
            .finish()
    }
}

/// Outcome of a Store login/wire attempt.
#[derive(Clone)]
pub enum StoreLoginOutcome {
    NeedsTwoFactor(StorePendingLogin),
    LoggedIn(Box<StoreSessionState>),
}

impl fmt::Debug for StoreLoginOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NeedsTwoFactor(pending) => {
                f.debug_tuple("NeedsTwoFactor").field(pending).finish()
            }
            Self::LoggedIn(state) => f.debug_tuple("LoggedIn").field(state).finish(),
        }
    }
}

/// Login result returned by [`StoreAuthClient::start_login`] and
/// [`StoreAuthClient::submit_two_factor`].
#[derive(Clone, Debug)]
pub struct StoreLoginResult {
    pub outcome: StoreLoginOutcome,
    pub account: Option<NativeAccount>,
    pub message: String,
}

impl StoreLoginResult {
    /// Maps to the UI-facing `types::LoginResult`.
    pub fn to_login_result(&self) -> LoginResult {
        match &self.outcome {
            StoreLoginOutcome::NeedsTwoFactor(pending) => {
                LoginResult::needs_two_step(pending.login_id.clone())
            }
            StoreLoginOutcome::LoggedIn(_) => match &self.account {
                Some(account) => LoginResult::logged_in(account.clone()),
                None => LoginResult::needs_two_step(String::new()),
            },
        }
    }
}

struct LoginFlowParams {
    username: String,
    password: SecretString,
    initial_code: String,
    identity: Option<DeviceIdentity>,
    profile: Option<DeviceProfile>,
    storefront: Option<String>,
    user_agent: Option<String>,
    account_dir: Option<PathBuf>,
}

enum LoginAttemptOutcome {
    NeedsTwoFactor(StorePendingLogin),
    LoggedIn(StoreSessionState),
}

// ---------------------------------------------------------------------------
// Store authentication client
// ---------------------------------------------------------------------------

/// Store login / token-exchange client. Construction is cheap; the optional
/// `reqwest` transport is behind [`StoreHttp`] so tests are deterministic.
pub struct StoreAuthClient {
    http: Arc<dyn StoreHttp>,
    bag_url: String,
    default_storefront: String,
    user_agent_override: Option<String>,
    protocol_windows: bool,
    clock: StoreClock,
    clock_offset_secs: Mutex<f64>,
    device_crypto: Arc<dyn StoreDeviceCrypto>,
    provisioner: Option<Arc<dyn StoreProvisioner>>,
    signer: Option<Arc<dyn StoreRequestSigner>>,
    sap_provider: Option<Arc<dyn StoreSapContextProvider>>,
    entropy: Arc<dyn StoreEntropy>,
    request_timeout: Duration,
    bag_cache: Mutex<Option<(String, StoreUrlBag)>>,
    bag_flight: tokio::sync::Mutex<()>,
}

impl StoreAuthClient {
    pub fn new(http: Arc<dyn StoreHttp>) -> Self {
        let clock: StoreClock = Arc::new(|| SystemTime::now());
        let device_crypto: Arc<dyn StoreDeviceCrypto> = Arc::new(DefaultStoreDeviceCrypto);
        let entropy: Arc<dyn StoreEntropy> = Arc::new(OsStoreEntropy);
        Self {
            http,
            bag_url: STORE_BAG_URL.to_owned(),
            default_storefront: session_store::DEFAULT_SESSION_STOREFRONT.to_owned(),
            user_agent_override: None,
            protocol_windows: false,
            clock,
            clock_offset_secs: Mutex::new(0.0),
            device_crypto,
            provisioner: None,
            signer: None,
            sap_provider: None,
            entropy,
            request_timeout: Duration::from_secs(30),
            bag_cache: Mutex::new(None),
            bag_flight: tokio::sync::Mutex::new(()),
        }
    }

    /// Creates a client backed by the default `reqwest` transport.
    pub fn new_default() -> Result<Self, NativeError> {
        let http = ReqwestStoreHttp::with_default_timeout()?;
        Ok(Self::new(Arc::new(http)))
    }

    pub fn with_clock(mut self, clock: StoreClock) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_signer(mut self, signer: Arc<dyn StoreRequestSigner>) -> Self {
        self.signer = Some(signer);
        self
    }

    pub fn with_device_crypto(mut self, crypto: Arc<dyn StoreDeviceCrypto>) -> Self {
        self.device_crypto = crypto;
        self
    }

    pub fn with_sap_provider(mut self, provider: Arc<dyn StoreSapContextProvider>) -> Self {
        self.sap_provider = Some(provider);
        self
    }

    async fn ensure_sap_context(
        &self,
        storefront_name: &str,
        user_agent: &str,
    ) -> Result<(), NativeError> {
        if let Some(provider) = self.sap_provider.as_ref() {
            provider.ensure_context(storefront_name, user_agent).await?;
        }
        Ok(())
    }

    pub fn with_provisioner(mut self, provisioner: Arc<dyn StoreProvisioner>) -> Self {
        self.provisioner = Some(provisioner);
        self
    }

    pub fn with_entropy(mut self, entropy: Arc<dyn StoreEntropy>) -> Self {
        self.entropy = entropy;
        self
    }

    pub fn with_bag_url(mut self, bag_url: impl Into<String>) -> Self {
        self.bag_url = bag_url.into();
        self
    }

    pub fn with_storefront(mut self, storefront: impl Into<String>) -> Self {
        self.default_storefront = storefront.into();
        self
    }

    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent_override = Some(user_agent.into());
        self
    }

    pub fn with_protocol_windows(mut self, windows: bool) -> Self {
        self.protocol_windows = windows;
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Seeds the bag cache regardless of storefront (useful when a wrapper
    /// already fetched the bag, and for tests).
    pub fn seed_bag(&self, bag: StoreUrlBag) {
        *lock_unpoison(&self.bag_cache) = Some(("*".to_owned(), bag));
    }

    /// Resolves the exact `(storefront, user-agent)` SAP signing context used
    /// for authenticated requests/state, so runtime provisioning matches the
    /// context used when signing.
    pub fn request_context_for_state(&self, state: &StoreSessionState) -> (String, String) {
        let credentials = state.credentials();
        let user_agent = if credentials.user_agent.trim().is_empty() {
            self.default_user_agent_for(credentials.profile.as_ref(), None)
        } else {
            credentials.user_agent.trim().to_string()
        };
        let storefront = self.active_storefront(&credentials);
        (storefront, user_agent)
    }

    pub fn clear_bag_cache(&self) {
        *lock_unpoison(&self.bag_cache) = None;
    }

    pub fn cached_bag(&self) -> Option<StoreUrlBag> {
        lock_unpoison(&self.bag_cache)
            .as_ref()
            .map(|(_, bag)| bag.clone())
    }

    fn local_now_system_time(&self) -> SystemTime {
        (self.clock)()
    }

    fn local_now_unix_f64(&self) -> f64 {
        system_time_to_unix_f64(self.local_now_system_time())
    }

    fn local_now_unix_secs(&self) -> i64 {
        self.local_now_unix_f64() as i64
    }

    pub fn clock_offset_secs(&self) -> f64 {
        *lock_unpoison(&self.clock_offset_secs)
    }

    /// Current time adjusted by the latest authoritative server `Date` offset.
    pub fn server_now_unix_f64(&self) -> f64 {
        self.local_now_unix_f64() + self.clock_offset_secs()
    }

    pub fn server_now_unix_secs(&self) -> i64 {
        self.server_now_unix_f64() as i64
    }

    pub fn server_now_system_time(&self) -> SystemTime {
        system_time_from_unix_f64(self.server_now_unix_f64())
    }

    /// Updates the tracked clock offset from an authoritative Apple response
    /// `Date` header. Returns true when the offset changed (reference
    /// `SyncClockFromResponse`).
    pub fn sync_clock_from_response(&self, raw_url: &str, headers: &StoreHeaders) -> bool {
        if !is_clock_authoritative_response(raw_url, headers) {
            return false;
        }
        let Some(date) = headers.get("Date") else {
            return false;
        };
        let Some(server_time) = parse_http_date_unix(date) else {
            return false;
        };
        let offset = server_time as f64 - self.local_now_unix_f64();
        *lock_unpoison(&self.clock_offset_secs) = offset;
        true
    }

    /// Builds the Store bag request URL with the native Android JSON/locale
    /// query parameters (`BagRequestURL`).
    pub fn bag_request_url(&self, storefront: &str) -> String {
        let base = {
            let trimmed = self.bag_url.trim();
            if trimmed.is_empty() {
                STORE_BAG_URL
            } else {
                trimmed
            }
        };
        if self.protocol_windows || base.contains("format=json") {
            return base.to_owned();
        }
        let locale = storefront::storefront_locale(storefront);
        let separator = if base.contains('?') { "&" } else { "?" };
        format!(
            "{base}{separator}format=json&locale={}",
            locale.replace('_', "-")
        )
    }

    fn default_user_agent_for(
        &self,
        profile: Option<&DeviceProfile>,
        identity: Option<&DeviceIdentity>,
    ) -> String {
        if let Some(ua) = self
            .user_agent_override
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            return ua.to_owned();
        }
        if let Some(profile) = profile {
            return profile_user_agent(profile);
        }
        if let Some(identity) = identity {
            let android_id = identity.android_id.trim();
            if !android_id.is_empty() {
                return identity::android_user_agent(android_id);
            }
        }
        DEFAULT_AGENT.to_owned()
    }

    async fn fetch_bag_url(&self, url: &str, user_agent: &str) -> Result<StoreUrlBag, NativeError> {
        let headers = StoreHeaders::from_pairs([("User-Agent", user_agent)]);
        let request = StoreHttpRequest {
            method: "GET".to_owned(),
            url: url.to_owned(),
            headers,
            body: Vec::new(),
            follow_redirects: true,
            timeout: self.request_timeout,
        };
        let response = self
            .execute_unsigned(request)
            .await
            .map_err(|error| wrap_context(error, "load bag"))?;
        self.sync_clock_from_response(url, &response.headers);
        if response.status != 200 {
            return Err(NativeError::Protocol(format!(
                "load bag HTTP {}",
                response.status
            )));
        }
        StoreUrlBag::parse(&response.body)
    }

    /// Fetches/caches the URL bag for an explicit storefront and User-Agent.
    /// Concurrent cold loads serialize on the bag flight lock; a cached entry
    /// for the exact computed bag URL (or a seeded bag) is reused.
    pub async fn load_bag_for(
        &self,
        storefront_name: &str,
        user_agent: &str,
    ) -> Result<StoreUrlBag, NativeError> {
        let url = self.bag_request_url(storefront_name);
        {
            let cache = lock_unpoison(&self.bag_cache);
            if let Some((key, bag)) = cache.as_ref() {
                if key == "*" || key.as_str() == url.as_str() {
                    return Ok(bag.clone());
                }
            }
        }
        let _flight = self.bag_flight.lock().await;
        {
            let cache = lock_unpoison(&self.bag_cache);
            if let Some((key, bag)) = cache.as_ref() {
                if key == "*" || key.as_str() == url.as_str() {
                    return Ok(bag.clone());
                }
            }
        }
        let bag = self.fetch_bag_url(&url, user_agent).await?;
        *lock_unpoison(&self.bag_cache) = Some((url, bag.clone()));
        Ok(bag)
    }

    /// Loads and caches the Store URL bag for the client's default
    /// storefront/User-Agent.
    pub async fn load_bag(&self) -> Result<StoreUrlBag, NativeError> {
        let storefront_name = self.default_storefront.trim().to_owned();
        let user_agent = self.default_user_agent_for(None, None);
        self.load_bag_for(&storefront_name, &user_agent).await
    }

    async fn execute_unsigned(
        &self,
        request: StoreHttpRequest,
    ) -> Result<StoreHttpResponse, NativeError> {
        let max_attempts = if request.method.eq_ignore_ascii_case("GET") && request.body.is_empty()
        {
            2
        } else {
            1
        };
        let mut attempt = 0usize;
        loop {
            match self.http.execute(request.clone()).await {
                Ok(response) => return Ok(response),
                Err(error) if attempt + 1 < max_attempts && is_transient_transport_eof(&error) => {
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Base Store headers (reference `StoreClient.BaseHeaders`):
    /// `User-Agent`, `Content-Type`, storefront-matched `Accept-Language`,
    /// `X-Apple-Store-Front`, and, when a provisioned profile is supplied,
    /// `X-Apple-AMD-M` and `X-Apple-AMD` (OTP). Unprovisioned first-boot
    /// profiles omit the AMD headers so Apple can issue an SP challenge.
    pub fn base_headers(
        &self,
        profile: Option<&DeviceProfile>,
        storefront_name: &str,
        user_agent: &str,
        now_unix_secs: i64,
    ) -> Result<StoreHeaders, NativeError> {
        let mut storefront_value = storefront_name.trim().to_owned();
        if storefront_value.is_empty() {
            if let Some(profile) = profile {
                storefront_value = profile.effective_storefront().trim().to_owned();
            }
        }
        if storefront_value.is_empty() {
            storefront_value = self.default_storefront.trim().to_owned();
        }
        if storefront_value.is_empty() {
            storefront_value = session_store::DEFAULT_SESSION_STOREFRONT.to_owned();
        }
        let locale = if self.protocol_windows {
            "en_US"
        } else {
            storefront::storefront_locale(&storefront_value)
        };
        let ua = if user_agent.trim().is_empty() {
            self.default_user_agent_for(profile, None)
        } else {
            user_agent.trim().to_owned()
        };
        let mut headers = StoreHeaders::new();
        headers.set("User-Agent", ua);
        headers.set("Content-Type", "application/x-apple-plist");
        headers.set("Accept-Language", locale.replace('_', "-"));
        headers.set("X-Apple-Store-Front", storefront_value);
        if let Some(profile) = profile {
            if let Some(mid) = self.device_crypto.machine_id_header(profile) {
                let trimmed = mid.trim();
                if !trimmed.is_empty() {
                    headers.set("X-Apple-AMD-M", trimmed.to_owned());
                }
            }
            if let Some(otp) = self.device_crypto.otp_header(profile, now_unix_secs)? {
                let trimmed = otp.trim();
                if !trimmed.is_empty() {
                    headers.set("X-Apple-AMD", trimmed.to_owned());
                }
            }
        }
        Ok(headers)
    }

    /// Native Android provisioning control headers from `profile.go`
    /// (`controlHeaders`): AuthKit client info, local user hash, device id,
    /// client time, time zone and locale.
    pub fn provisioning_headers(
        &self,
        identity: &DeviceIdentity,
        device_id: &str,
        local_user_hash: &str,
        storefront_name: &str,
        now_unix_secs: i64,
    ) -> StoreHeaders {
        let locale = storefront::storefront_locale(storefront_name);
        let time_zone = storefront::storefront_time_zone(storefront_name);
        let mut headers = StoreHeaders::new();
        headers.set("User-Agent", "AppleMusic/6.0");
        headers.set("Content-Type", "application/x-www-form-urlencoded");
        headers.set("X-Mme-Device-Id", device_id.to_owned());
        headers.set("X-Apple-I-MD-LU", local_user_hash.to_owned());
        headers.set("X-Apple-Client-App-Name", "Music");
        headers.set("X-Apple-I-Client-Time", format_iso8601_utc(now_unix_secs));
        headers.set("X-Apple-I-TimeZone", time_zone);
        headers.set("X-Apple-Locale", locale);
        headers.set(
            "X-MMe-Client-Info",
            identity::android_client_info(&identity.android_id),
        );
        headers
    }

    /// Alias matching the reference `controlHeaders` name.
    pub fn control_headers(
        &self,
        identity: &DeviceIdentity,
        device_id: &str,
        local_user_hash: &str,
        storefront_name: &str,
        now_unix_secs: i64,
    ) -> StoreHeaders {
        self.provisioning_headers(
            identity,
            device_id,
            local_user_hash,
            storefront_name,
            now_unix_secs,
        )
    }

    /// ADI headers used for bag / SAP / finish-provisioning requests.
    pub fn adi_headers(storefront_name: &str, user_agent: &str) -> StoreHeaders {
        let mut headers = StoreHeaders::new();
        headers.set("User-Agent", user_agent.to_owned());
        headers.set("Content-Type", "application/x-apple-plist");
        headers.set(
            "Accept-Language",
            storefront::storefront_locale_tag(storefront_name),
        );
        headers
    }

    fn active_storefront(&self, credentials: &StoreCredentials) -> String {
        if let Some(profile) = credentials.profile.as_ref() {
            if let Some(sf) = profile
                .storefront
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                return sf.to_owned();
            }
        }
        let raw = credentials.storefront.trim();
        if !raw.is_empty() {
            return raw.to_owned();
        }
        let fallback = self.default_storefront.trim();
        if fallback.is_empty() {
            session_store::DEFAULT_SESSION_STOREFRONT.to_owned()
        } else {
            fallback.to_owned()
        }
    }

    fn token_bag_context(&self, state: &StoreSessionState) -> (String, String, StoreCredentials) {
        let credentials = state.credentials();
        let user_agent = if credentials.user_agent.trim().is_empty() {
            self.default_user_agent_for(credentials.profile.as_ref(), None)
        } else {
            credentials.user_agent.trim().to_owned()
        };
        let bag_storefront = self.active_storefront(&credentials);
        (bag_storefront, user_agent, credentials)
    }

    async fn execute_authenticated(
        &self,
        credentials: &StoreCredentials,
        method: &str,
        url: &str,
        extra_headers: &StoreHeaders,
        body: &[u8],
        options: &StoreRequestOptions,
    ) -> Result<StoreHttpResponse, NativeError> {
        let now_unix = self.server_now_unix_secs();
        let user_agent = if credentials.user_agent.trim().is_empty() {
            self.default_user_agent_for(credentials.profile.as_ref(), None)
        } else {
            credentials.user_agent.trim().to_owned()
        };
        let base_storefront = self.active_storefront(credentials);
        let mut headers = self.base_headers(
            credentials.profile.as_ref(),
            &base_storefront,
            &user_agent,
            now_unix,
        )?;
        let has_explicit_content_type = extra_headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("Content-Type"));
        if method.eq_ignore_ascii_case("GET") && !has_explicit_content_type {
            headers.remove("Content-Type");
        }
        for (name, value) in extra_headers.iter() {
            let lower = name.to_ascii_lowercase();
            if PROTECTED_REQUEST_HEADERS.contains(&lower.as_str()) {
                continue;
            }
            headers.set(name.to_owned(), value.to_owned());
        }
        headers.set("X-Dsid", credentials.dsid.clone());
        headers.set("X-Token", credentials.password_token.expose().to_owned());
        if !base_storefront.trim().is_empty() {
            headers.set(
                "X-Apple-Store-Front",
                base_storefront.trim().to_owned(),
            );
        }
        let cookie_header = credentials
            .cookies
            .header_for_at(url, self.local_now_unix_f64());
        if !cookie_header.is_empty() {
            headers.set("Cookie", cookie_header);
        }
        self.ensure_sap_context(&base_storefront, &user_agent).await?;

        let max_attempts = if method.eq_ignore_ascii_case("GET") && body.is_empty() {
            2
        } else {
            1
        };
        let mut attempt = 0usize;
        loop {
            let mut request_headers = headers.clone();
            if !options.no_sign {
                if let Some(signer) = self.signer.as_ref() {
                    if signer.is_ready() {
                        let sign_input = options.sign_data.as_deref().unwrap_or(body);
                        let signature = signer
                            .base64_sign_for(&base_storefront, &user_agent, sign_input)
                            .map_err(|_| {
                            NativeError::Protocol("store request signing failed".to_owned())
                        })?;
                        request_headers.set("X-Apple-ActionSignature", signature.trim().to_owned());
                    }
                }
            }
            let request = StoreHttpRequest {
                method: method.to_owned(),
                url: url.to_owned(),
                headers: request_headers,
                body: body.to_vec(),
                follow_redirects: true,
                timeout: self.request_timeout,
            };
            match self.http.execute(request).await {
                Ok(response) => {
                    self.sync_clock_from_response(url, &response.headers);
                    return Ok(response);
                }
                Err(error) if attempt + 1 < max_attempts && is_transient_transport_eof(&error) => {
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Performs an authenticated Store request (reference
    /// `RequestWithOptions`): resolves bag endpoint names, attaches
    /// `X-Dsid`, `X-Token`, session storefront/cookies and per-attempt SAP
    /// `X-Apple-ActionSignature`, retries idempotent GETs once on transient
    /// transport EOF with a fresh signature, and merges response cookies.
    pub async fn request(
        &self,
        state: &mut StoreSessionState,
        method: &str,
        url_or_endpoint: &str,
        extra_headers: &StoreHeaders,
        body: &[u8],
        options: &StoreRequestOptions,
    ) -> Result<StoreHttpResponse, NativeError> {
        let credentials = state.credentials();
        let url = if url_or_endpoint.contains("://") {
            url_or_endpoint.to_owned()
        } else {
            let storefront_name = self.active_storefront(&credentials);
            let user_agent = if credentials.user_agent.trim().is_empty() {
                self.default_user_agent_for(credentials.profile.as_ref(), None)
            } else {
                credentials.user_agent.trim().to_owned()
            };
            let bag = self
                .load_bag_for(&storefront_name, &user_agent)
                .await
                .map_err(|error| wrap_context(error, "load bag"))?;
            let target = bag.get_str(url_or_endpoint).ok_or_else(|| {
                NativeError::Protocol(format!("unknown bag endpoint \"{url_or_endpoint}\""))
            })?;
            target.to_owned()
        };
        let response = self
            .execute_authenticated(&credentials, method, &url, extra_headers, body, options)
            .await
            .map_err(|error| wrap_context(error, "store request"))?;
        merge_set_cookies(&mut state.session.cookies, &url, &response.headers);
        Ok(response)
    }

    /// Alias matching the reference `RequestWithOptions` name.
    pub async fn request_with_options(
        &self,
        state: &mut StoreSessionState,
        method: &str,
        url_or_endpoint: &str,
        extra_headers: &StoreHeaders,
        body: &[u8],
        options: &StoreRequestOptions,
    ) -> Result<StoreHttpResponse, NativeError> {
        self.request(state, method, url_or_endpoint, extra_headers, body, options)
            .await
    }

    /// Exchanges an Android Apple Music API developer JWT via the signed
    /// `/apiToken` endpoint (reference `ExchangeAPIToken`).
    pub async fn exchange_api_token(
        &self,
        state: &mut StoreSessionState,
        client_id: Option<&str>,
        version: i32,
    ) -> Result<String, NativeError> {
        let (bag_storefront, user_agent, credentials) = self.token_bag_context(state);
        if credentials.dsid.trim().is_empty() || credentials.password_token.is_empty() {
            return Err(NativeError::Unauthorized);
        }
        if let Some(signer) = self.signer.as_ref() {
            if !signer.is_ready() {
                return Err(NativeError::Protocol(
                    "store request signer is not ready".to_owned(),
                ));
            }
        }
        let client_id = client_id
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(DEFAULT_CLIENT_ID);
        let version = if version <= 0 { 1 } else { version };
        let bag = self.load_bag_for(&bag_storefront, &user_agent).await.ok();
        let base_url = bag
            .as_ref()
            .and_then(StoreUrlBag::sf_api_token_service_url)
            .filter(|url| trusted_https_url(url).is_some())
            .unwrap_or(SF_API_TOKEN_BASE_URL);
        let target_url = format!(
            "{base_url}?clientId={}&version={version}",
            query_escape_component(client_id)
        );
        let mut sign_headers = StoreHeaders::new();
        let client_storefront = self.active_storefront(&credentials);
        let sign_storefront = client_storefront.trim();
        if !sign_storefront.is_empty() {
            sign_headers.set("X-Apple-Store-Front", sign_storefront.to_owned());
        }
        let machine_id = credentials
            .profile
            .as_ref()
            .and_then(|profile| self.device_crypto.machine_id_header(profile));
        if let Some(mid) = machine_id {
            let trimmed = mid.trim();
            if !trimmed.is_empty() {
                sign_headers.set("X-Apple-AMD-M", trimmed.to_owned());
            }
        }
        if !credentials.dsid.trim().is_empty() {
            sign_headers.set("X-Dsid", credentials.dsid.trim().to_owned());
        }
        let sign_data =
            build_signed_actions_payload(bag.as_ref(), &target_url, &sign_headers, "apiToken");
        let extra_headers = StoreHeaders::from_pairs([("Accept", "*/*")]);
        let options = StoreRequestOptions::sign_over(sign_data);
        let response = self
            .execute_authenticated(
                &credentials,
                "GET",
                &target_url,
                &extra_headers,
                &[],
                &options,
            )
            .await
            .map_err(|error| wrap_context(error, "apiToken request"))?;
        merge_set_cookies(&mut state.session.cookies, &target_url, &response.headers);
        if response.status != 200 {
            if classify_session_failure(response.status, None).is_some() {
                return Err(NativeError::SessionExpired);
            }
            return Err(NativeError::Protocol(format!(
                "apiToken HTTP {}",
                response.status
            )));
        }
        let doc: JsonValue = serde_json::from_slice(&response.body)
            .map_err(|_| NativeError::Protocol("decode apiToken reply failed".to_owned()))?;
        let token = doc
            .get("token")
            .and_then(JsonValue::as_str)
            .filter(|value| !value.is_empty())
            .ok_or(NativeError::Unauthorized)?;
        Ok(token.to_owned())
    }

    /// Exchanges an API token assertion for a Media-User-Token via the
    /// unsigned `createMusicToken` POST (reference `ExchangeMediaUserToken`).
    pub async fn exchange_media_user_token(
        &self,
        state: &mut StoreSessionState,
        assertion: &str,
        now: Option<SystemTime>,
        bundle_id: Option<&str>,
        bundle_version: Option<&str>,
    ) -> Result<String, NativeError> {
        if assertion.trim().is_empty() {
            return Err(NativeError::Unauthorized);
        }
        let (bag_storefront, user_agent, credentials) = self.token_bag_context(state);
        if credentials.dsid.trim().is_empty() || credentials.password_token.is_empty() {
            return Err(NativeError::Unauthorized);
        }
        let now_time = now.unwrap_or_else(|| self.local_now_system_time());
        let now_millis = system_time_to_unix_millis(now_time);
        let bundle_id = bundle_id
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(DEFAULT_BUNDLE_ID);
        let bundle_version = bundle_version
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(DEFAULT_AGENT);
        let bag = self.load_bag_for(&bag_storefront, &user_agent).await.ok();
        let target_url = bag
            .as_ref()
            .and_then(StoreUrlBag::create_music_token_url)
            .filter(|url| trusted_https_url(url).is_some())
            .unwrap_or(AMP_TOKEN_URL);
        let guid = if !credentials.guid.trim().is_empty() {
            credentials.guid.trim().to_owned()
        } else {
            credentials
                .profile
                .as_ref()
                .map(|profile| profile.guid.trim())
                .filter(|value| !value.is_empty())
                .unwrap_or("")
                .to_owned()
        };
        let mut body_map = serde_json::Map::new();
        body_map.insert("guid".to_owned(), JsonValue::String(guid));
        body_map.insert(
            "assertion".to_owned(),
            JsonValue::String(assertion.to_owned()),
        );
        body_map.insert(
            "tcc-acceptance-date".to_owned(),
            JsonValue::String(now_millis.to_string()),
        );
        let body = serde_json::to_vec(&JsonValue::Object(body_map))
            .map_err(|_| NativeError::Protocol("encode createMusicToken body failed".to_owned()))?;
        let mut extra_headers = StoreHeaders::new();
        extra_headers.set("Content-Type", "application/json; charset=UTF-8");
        extra_headers.set("X-Apple-Requesting-Bundle-Id", bundle_id.to_owned());
        extra_headers.set(
            "X-Apple-Requesting-Bundle-Version",
            bundle_version.to_owned(),
        );
        extra_headers.set("Accept", "application/json");
        let options = StoreRequestOptions::no_sign();
        let response = self
            .execute_authenticated(
                &credentials,
                "POST",
                target_url,
                &extra_headers,
                &body,
                &options,
            )
            .await
            .map_err(|error| wrap_context(error, "createMusicToken request"))?;
        merge_set_cookies(&mut state.session.cookies, target_url, &response.headers);
        if response.status != 200 {
            if classify_session_failure(response.status, None).is_some() {
                return Err(NativeError::SessionExpired);
            }
            return Err(NativeError::Protocol(format!(
                "createMusicToken HTTP {}",
                response.status
            )));
        }
        let text = String::from_utf8_lossy(&response.body);
        let doc = decode_json_or_plist(text.as_ref()).map_err(|_| {
            NativeError::Protocol("decode createMusicToken reply failed".to_owned())
        })?;
        extract_media_token(response.status, &doc)
    }

    /// Runs the complete Android AMP token chain: `/apiToken` signed GET then
    /// unsigned `createMusicToken` POST (reference `AcquireAMPTokens`). The
    /// result is not persisted; [`Self::ensure_media_user_token`] or the
    /// caller can persist it with `session_store`.
    pub async fn acquire_amp_tokens(
        &self,
        state: &mut StoreSessionState,
    ) -> Result<AmpTokens, NativeError> {
        let acquired_at = self.local_now_unix_f64();
        let api_token = self.exchange_api_token(state, None, 1).await?;
        let media_user_token = self
            .exchange_media_user_token(
                state,
                &api_token,
                Some(self.server_now_system_time()),
                None,
                None,
            )
            .await?;
        let api_token_expires_at = parse_jwt_exp(&api_token).unwrap_or(0.0);
        Ok(AmpTokens {
            media_user_token,
            api_token,
            api_token_expires_at,
            media_user_token_acquired_at: acquired_at,
        })
    }

    /// Returns a cached Media-User-Token when fresh/usable or exchanges a new
    /// one. Tokens are kept in memory only and are never written to disk;
    /// `account_dir` is accepted for API compatibility. Refuses tokens past
    /// the 24-hour usability window (and never reuses them once expired).
    /// `force_refresh` bypasses the cache.
    pub async fn ensure_media_user_token(
        &self,
        state: &mut StoreSessionState,
        account_dir: Option<&Path>,
        force_refresh: bool,
    ) -> Result<StoreMediaToken, NativeError> {
        let local_now = self.local_now_unix_f64();
        let existing = state
            .session
            .media_user_token
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let acquired_at = state.session.media_user_token_acquired_at.unwrap_or(0.0);
        let anchor_unix =
            if acquired_at.is_finite() && acquired_at > 0.0 && acquired_at <= local_now {
                acquired_at
            } else {
                match state.media_token_anchor_unix {
                    Some(value) if value.is_finite() && value > 0.0 => value,
                    _ => {
                        state.media_token_anchor_unix = Some(local_now);
                        local_now
                    }
                }
            };
        if !force_refresh {
            if let Some(token) = existing.as_ref() {
                if is_media_token_fresh(anchor_unix, local_now) {
                    return Ok(StoreMediaToken::from_session_state(
                        token.clone(),
                        acquired_at,
                        anchor_unix,
                        local_now,
                        state,
                    ));
                }
            }
        }
        let _ = account_dir;
        let tokens = match self.acquire_amp_tokens(state).await {
            Ok(tokens) => tokens,
            Err(error) => {
                if !force_refresh {
                    if let Some(token) = existing {
                        if is_media_token_usable(anchor_unix, local_now) {
                            return Ok(StoreMediaToken::from_session_state(
                                token,
                                acquired_at,
                                anchor_unix,
                                local_now,
                                state,
                            ));
                        }
                    }
                }
                return Err(error);
            }
        };
        state.session.media_user_token = Some(tokens.media_user_token.clone());
        state.session.api_token = Some(tokens.api_token.clone());
        state.session.api_token_expires_at =
            if tokens.api_token_expires_at.is_finite() && tokens.api_token_expires_at > 0.0 {
                Some(tokens.api_token_expires_at)
            } else {
                None
            };
        state.session.media_user_token_acquired_at =
            if tokens.media_user_token_acquired_at.is_finite()
                && tokens.media_user_token_acquired_at > 0.0
            {
                Some(tokens.media_user_token_acquired_at)
            } else {
                None
            };
        state.media_token_anchor_unix = None;
        Ok(StoreMediaToken::from_session_state(
            tokens.media_user_token,
            tokens.media_user_token_acquired_at,
            tokens.media_user_token_acquired_at,
            self.local_now_unix_f64(),
            state,
        ))
    }

    /// Clears a rejected Media-User-Token if it still matches the session.
    /// Tokens are memory-only so `account_dir` is accepted for compatibility
    /// and nothing is written to disk. API token fields are left intact.
    pub fn clear_rejected_media_token(
        &self,
        state: &mut StoreSessionState,
        token: &str,
        account_dir: Option<&Path>,
    ) -> Result<(), NativeError> {
        let _ = account_dir;
        let should_clear = match state.session.media_user_token.as_deref() {
            Some(value) => !token.is_empty() && value == token,
            None => false,
        };
        if !should_clear {
            return Ok(());
        }
        state.session.media_user_token = None;
        state.session.media_user_token_acquired_at = None;
        state.media_token_anchor_unix = None;
        Ok(())
    }

    /// Authenticates with a pre-supplied code (when present) and returns the
    /// signed-in state, or [`NativeError::TwoFactorRequired`] when no code was
    /// supplied and Apple requested verification. Use [`Self::start_login`]
    /// plus [`Self::submit_two_factor`] for the staged native flow.
    pub async fn login(
        &self,
        request: StoreLoginRequest,
    ) -> Result<StoreSessionState, NativeError> {
        match self.start_login(request).await? {
            StoreLoginResult {
                outcome: StoreLoginOutcome::LoggedIn(state),
                ..
            } => Ok(*state),
            StoreLoginResult {
                outcome: StoreLoginOutcome::NeedsTwoFactor(_),
                ..
            } => Err(NativeError::TwoFactorRequired),
        }
    }

    /// Starts a native Store login. On success returns `LoggedIn`; when Apple
    /// requires two-factor verification returns `NeedsTwoFactor` carrying the
    /// pending state for [`Self::submit_two_factor`]. A rejected supplied code
    /// returns [`NativeError::InvalidTwoStepCode`].
    pub async fn start_login(
        &self,
        request: StoreLoginRequest,
    ) -> Result<StoreLoginResult, NativeError> {
        let username = request.username.trim().to_owned();
        validate_login_inputs(&username, request.password.expose())?;
        let initial_code = if request.two_factor_code.expose().trim().is_empty() {
            String::new()
        } else {
            clean_two_factor_code(request.two_factor_code.expose())?
        };
        let params = LoginFlowParams {
            username,
            password: request.password.clone(),
            initial_code,
            identity: request.device_identity.clone(),
            profile: request.profile.clone(),
            storefront: request.storefront.clone(),
            user_agent: request.user_agent.clone(),
            account_dir: request.account_dir.clone(),
        };
        match self.login_attempt(params).await? {
            LoginAttemptOutcome::NeedsTwoFactor(pending) => Ok(StoreLoginResult {
                outcome: StoreLoginOutcome::NeedsTwoFactor(pending),
                account: None,
                message: String::new(),
            }),
            LoginAttemptOutcome::LoggedIn(state) => {
                let account = state.native_account();
                Ok(StoreLoginResult {
                    outcome: StoreLoginOutcome::LoggedIn(Box::new(state)),
                    account: Some(account),
                    message: String::new(),
                })
            }
        }
    }

    /// Submits a 6-digit verification code for a pending login. Invalid or
    /// rejected codes return [`NativeError::InvalidTwoStepCode`].
    pub async fn submit_two_factor(
        &self,
        pending: &StorePendingLogin,
        code: &str,
    ) -> Result<StoreLoginResult, NativeError> {
        let cleaned = clean_two_factor_code(code)?;
        let params = LoginFlowParams {
            username: pending.username.clone(),
            password: pending.password.clone(),
            initial_code: cleaned,
            identity: pending.device_identity.clone(),
            profile: pending.profile.clone(),
            storefront: Some(pending.storefront.clone()).filter(|value| !value.trim().is_empty()),
            user_agent: Some(pending.user_agent.clone()).filter(|value| !value.trim().is_empty()),
            account_dir: pending.account_dir.clone(),
        };
        let outcome = match self.login_attempt(params).await {
            Ok(outcome) => outcome,
            Err(NativeError::InvalidTwoStepCode) | Err(NativeError::TwoFactorRequired) => {
                return Err(NativeError::InvalidTwoStepCode)
            }
            Err(error) => return Err(error),
        };
        match outcome {
            LoginAttemptOutcome::LoggedIn(state) => {
                let account = state.native_account();
                Ok(StoreLoginResult {
                    outcome: StoreLoginOutcome::LoggedIn(Box::new(state)),
                    account: Some(account),
                    message: String::new(),
                })
            }
            LoginAttemptOutcome::NeedsTwoFactor(_) => Err(NativeError::InvalidTwoStepCode),
        }
    }

    async fn login_attempt(
        &self,
        params: LoginFlowParams,
    ) -> Result<LoginAttemptOutcome, NativeError> {
        let username = params.username.trim().to_owned();
        validate_login_inputs(&username, params.password.expose())?;

        let mut profile = params.profile.clone();
        let mut storefront_name = initial_storefront(
            params.storefront.as_deref(),
            profile.as_ref(),
            &self.default_storefront,
        );
        let mut user_agent = match params
            .user_agent
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(value) => value.to_owned(),
            None => self.default_user_agent_for(profile.as_ref(), params.identity.as_ref()),
        };
        let bag = self
            .load_bag_for(&storefront_name, &user_agent)
            .await
            .map_err(|error| wrap_context(error, "load bag"))?;
        if let Some(bag_storefront) = bag.storefront_from_bag() {
            if !bag_storefront.trim().is_empty() {
                storefront_name = bag_storefront;
            }
        }
        let auth_url_from_bag = bag
            .authenticate_account_url()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let Some(mut auth_url) = auth_url_from_bag else {
            return Err(NativeError::Protocol(
                "bag missing authenticateAccount URL".to_owned(),
            ));
        };
        if trusted_https_url(&auth_url).is_none() {
            return Err(NativeError::Protocol(
                "bag missing authenticateAccount URL".to_owned(),
            ));
        }
        if let Some(signer) = self.signer.as_ref() {
            if !signer.is_ready() {
                return Err(NativeError::Protocol(
                    "store request signer is not ready".to_owned(),
                ));
            }
        }
        let mut jar = CookieJar::new();
        let mut code = Zeroizing::new(params.initial_code.clone());
        let mut retried = false;
        let mut storefront_switched = false;
        let mut redirects = 0usize;
        let mut provisioned = profile
            .as_ref()
            .map(|item| !item.state.profile_data.trim().is_empty())
            .unwrap_or(false);

        loop {
            let guid = resolve_login_guid(profile.as_ref(), params.identity.as_ref())?;
            let attempt = if !code.is_empty() || retried {
                "2"
            } else {
                "1"
            };
            let combined = Zeroizing::new(format!("{}{}", params.password.expose(), code.as_str()));
            let mut fields = BTreeMap::new();
            fields.insert("attempt".to_owned(), PlistValue::String(attempt.to_owned()));
            fields.insert("appleId".to_owned(), PlistValue::String(username.clone()));
            fields.insert(
                "password".to_owned(),
                PlistValue::String(combined.as_str().to_owned()),
            );
            fields.insert("rmp".to_owned(), PlistValue::String("0".to_owned()));
            fields.insert(
                "createSession".to_owned(),
                PlistValue::String("true".to_owned()),
            );
            fields.insert("why".to_owned(), PlistValue::String("signIn".to_owned()));
            fields.insert("guid".to_owned(), PlistValue::String(guid.clone()));
            let body = plist::encode_xml(&PlistValue::Dict(fields)).into_bytes();
            let mut headers = self.base_headers(
                profile.as_ref(),
                &storefront_name,
                &user_agent,
                self.server_now_unix_secs(),
            )?;
            let cookie_header = jar.header_for_at(&auth_url, self.local_now_unix_f64());
            if !cookie_header.is_empty() {
                headers.set("Cookie", cookie_header);
            }
            self.ensure_sap_context(&storefront_name, &user_agent).await?;
            if let Some(signer) = self.signer.as_ref() {
                let signature = signer
                    .base64_sign_for(&storefront_name, &user_agent, &body)
                    .map_err(|_| NativeError::Protocol("store login signing failed".to_owned()))?;
                headers.set("X-Apple-ActionSignature", signature.trim().to_owned());
            }
            let request = StoreHttpRequest {
                method: "POST".to_owned(),
                url: auth_url.clone(),
                headers,
                body,
                follow_redirects: false,
                timeout: self.request_timeout,
            };
            let response = self
                .http
                .execute(request)
                .await
                .map_err(|error| wrap_context(error, "store login request"))?;
            self.sync_clock_from_response(&auth_url, &response.headers);
            merge_set_cookies(&mut jar, &auth_url, &response.headers);

            if response.status == 302 || response.status == 307 {
                redirects += 1;
                let location = response
                    .headers
                    .get("Location")
                    .map(str::trim)
                    .unwrap_or("");
                if location.is_empty() || redirects > 3 {
                    return Err(NativeError::Protocol(
                        "invalid store authentication redirect".to_owned(),
                    ));
                }
                auth_url = validate_login_redirect(&auth_url, location)?;
                continue;
            }
            if response.status != 200 {
                if response.status == 401 || response.status == 403 {
                    return Err(NativeError::AuthenticationFailed(format!(
                        "store authentication HTTP {}",
                        response.status
                    )));
                }
                return Err(NativeError::Protocol(format!(
                    "store authentication HTTP {}",
                    response.status
                )));
            }
            let doc = decode_plist_response(&response.body, "store login reply")?;

            if !provisioned
                && self.provisioner.is_some()
                && is_sp_challenge(&doc, &response.headers)
            {
                let spim = extract_spim(&doc, &response.headers)?;
                let sp_storefront = response
                    .headers
                    .get("X-Set-Apple-Store-Front")
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        response
                            .headers
                            .get("X-Apple-Store-Front")
                            .map(str::trim)
                            .filter(|value| !value.is_empty())
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| storefront_name.clone());
                let locale = storefront::storefront_locale(&sp_storefront).to_owned();
                let now_unix = self.server_now_unix_secs();
                let Some(identity) = params.identity.as_ref() else {
                    return Err(NativeError::Protocol(
                        "login SP challenge requires a device identity".to_owned(),
                    ));
                };
                let (_, store_guid, device_id) = resolve_store_provision_identity(identity)?;
                let local_user_hash = sha256_hex_lower(device_id.as_bytes());
                let challenge = StoreProvisionChallenge {
                    spim,
                    reply: doc.clone(),
                    headers: response.headers.clone(),
                    storefront: sp_storefront.clone(),
                    user_agent: user_agent.clone(),
                    locale: locale.clone(),
                    now_unix,
                    identity: Some(identity.clone()),
                    store_guid,
                    device_id,
                    local_user_hash,
                    entropy: Arc::clone(&self.entropy),
                };
                let provisioner = match self.provisioner.as_ref() {
                    Some(provisioner) => provisioner,
                    None => {
                        return Err(NativeError::Protocol(
                            "store provisioner is not configured".to_owned(),
                        ))
                    }
                };
                let session = provisioner.begin(challenge).await?;
                let finish_request = session.finish_request();
                let finish_url = bag
                    .amd_finish_provisioning_url()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        NativeError::Protocol("bag missing amd-finish-provisioning".to_owned())
                    })?;
                validate_apple_https_url(&finish_url, "amd-finish-provisioning")?;
                let mut finish_fields = BTreeMap::new();
                finish_fields.insert(
                    "clientData".to_owned(),
                    PlistValue::String(STANDARD.encode(finish_request.client_data.as_slice())),
                );
                finish_fields.insert(
                    "guid".to_owned(),
                    PlistValue::String(finish_request.guid.clone()),
                );
                let finish_body = plist::encode_xml(&PlistValue::Dict(finish_fields)).into_bytes();
                let mut finish_headers = StoreHeaders::new();
                finish_headers.set("User-Agent", user_agent.clone());
                finish_headers.set("Content-Type", "application/x-apple-plist");
                finish_headers.set("Accept-Language", locale.replace('_', "-"));
                let finish_http = StoreHttpRequest {
                    method: "POST".to_owned(),
                    url: finish_url.clone(),
                    headers: finish_headers,
                    body: finish_body,
                    follow_redirects: true,
                    timeout: self.request_timeout,
                };
                let finish_response = self
                    .execute_unsigned(finish_http)
                    .await
                    .map_err(|error| wrap_context(error, "finish provisioning"))?;
                self.sync_clock_from_response(&finish_url, &finish_response.headers);
                if finish_response.status != 200 {
                    return Err(NativeError::Protocol(format!(
                        "finish provisioning failed (HTTP {})",
                        finish_response.status
                    )));
                }
                let finish_doc =
                    decode_plist_response(&finish_response.body, "finish provisioning reply")?;
                let transport_key = plist_bytes_field(&finish_doc, "transportKey")?;
                let setting_info = plist_bytes_field(&finish_doc, "settingInfo")?;
                let finish_ctx = StoreProvisionFinish {
                    transport_key,
                    setting_info,
                    storefront: sp_storefront.clone(),
                    user_agent: user_agent.clone(),
                    locale: locale.clone(),
                    now_unix,
                };
                let mut new_profile = provisioner.finish(session, finish_ctx)?;
                new_profile.storefront = Some(storefront::normalize_storefront(&sp_storefront));
                new_profile = new_profile.normalized();
                if let Some(account_dir) = params.account_dir.as_deref() {
                    session_store::save_device_profile(account_dir, &new_profile)?;
                }
                user_agent = profile_user_agent(&new_profile);
                profile = Some(new_profile);
                provisioned = true;
                continue;
            }

            let action = doc.get("action").and_then(PlistValue::as_dict);
            let action_kind = action
                .map(|map| plist_map_string(map, "kind"))
                .unwrap_or_default();
            let action_empty = action.map(|map| map.is_empty()).unwrap_or(true);
            let m_allowed = doc.get_bool("m-allowed").unwrap_or(false);
            let dsid = plist_string_field(&doc, "dsPersonId");
            let password_token = plist_string_field(&doc, "passwordToken");
            let accepted = m_allowed && (action_kind == "SetUserAndReset" || action_empty);
            if accepted && !dsid.is_empty() && !password_token.is_empty() {
                if let Some(cookie_value) = doc.get("cookies") {
                    jar.merge_body_cookies(&auth_url, &plist_to_json(cookie_value));
                }
                let session_storefront = response
                    .headers
                    .get("X-Set-Apple-Store-Front")
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        response
                            .headers
                            .get("X-Apple-Store-Front")
                            .map(str::trim)
                            .filter(|value| !value.is_empty())
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| storefront_name.clone());
                let session_storefront = session_storefront.trim().to_owned();
                let machine_id = profile
                    .as_ref()
                    .and_then(|item| self.device_crypto.machine_id_header(item))
                    .unwrap_or_default();
                let account_json = plist_to_json(&doc);
                let subscription =
                    evaluate_subscription_status(&account_json, self.local_now_unix_f64());

                let mut session = SessionRecord::new(dsid.clone(), password_token.clone());
                session.storefront = if session_storefront.is_empty() {
                    None
                } else {
                    Some(session_storefront.clone())
                };
                session.cookies = jar.clone();
                session.user_agent = Some(user_agent.clone());
                session.guid = Some(guid.clone());
                session.machine_id = if machine_id.trim().is_empty() {
                    None
                } else {
                    Some(machine_id.trim().to_owned())
                };
                session.subscription_status = doc
                    .get("subscriptionStatus")
                    .filter(|value| value.as_dict().is_some())
                    .map(plist_to_json);
                session.account_flags = doc
                    .get("accountFlags")
                    .filter(|value| value.as_dict().is_some())
                    .map(plist_to_json);

                let mut accepted_profile = profile.clone();
                if let Some(item) = accepted_profile.as_mut() {
                    if !session_storefront.is_empty() {
                        item.storefront = Some(session_storefront.clone());
                    }
                    if !item.user_agent.trim().is_empty() {
                        let normalized = profile_user_agent(item);
                        item.user_agent = normalized;
                    }
                }
                let account_id = account_id_for(&username);
                let mut state = StoreSessionState {
                    session,
                    profile: accepted_profile,
                    username: username.clone(),
                    account_id,
                    account: account_json,
                    subscription,
                    media_token_anchor_unix: None,
                };

                if state.profile.is_none() {
                    if let Some(provisioner) = self.provisioner.as_ref() {
                        let identity = params.identity.clone().ok_or_else(|| {
                            NativeError::AuthenticationFailed(
                                "login requires a device identity for provisioning".to_owned(),
                            )
                        })?;
                        let provision_request = StoreExplicitProvisionRequest {
                            identity,
                            storefront: if session_storefront.is_empty() {
                                session_store::DEFAULT_STOREFRONT.to_owned()
                            } else {
                                session_storefront.clone()
                            },
                            user_agent: user_agent.clone(),
                            now_unix: self.server_now_unix_secs(),
                        };
                        let provisioned = provisioner.provision(provision_request).await;
                        match provisioned {
                            Ok(mut new_profile) => {
                                new_profile = new_profile.normalized();
                                if !session_storefront.is_empty() {
                                    new_profile.storefront = Some(session_storefront.clone());
                                }
                                if !new_profile.user_agent.trim().is_empty() {
                                    let normalized = profile_user_agent(&new_profile);
                                    new_profile.user_agent = normalized;
                                }
                                state.profile = Some(new_profile);
                            }
                            Err(NativeError::NotSupported(_)) => {}
                            Err(error) => return Err(error),
                        }
                    }
                    if state.profile.is_none() {
                        return Err(NativeError::NotSupported(
                            "首次登录未收到 AMD-Action::SP 设备配机挑战，当前版本暂不支持该账号登录"
                                .to_string(),
                        ));
                    }
                }
                return Ok(LoginAttemptOutcome::LoggedIn(state));
            }

            let error_code = plist_code_field(&doc, "errorCode");
            let failure = plist_code_field(&doc, "failureType");
            let customer_message = plist_string_field(&doc, "customerMessage");
            let next_storefront = response
                .headers
                .get("X-Set-Apple-Store-Front")
                .map(str::trim)
                .unwrap_or("");
            if !storefront_switched
                && action_kind == "SetUserAndReset"
                && failure.is_empty()
                && error_code.is_empty()
                && !next_storefront.is_empty()
            {
                if next_storefront != storefront_name.trim() {
                    storefront_name = next_storefront.to_owned();
                    if let Some(profile) = profile.as_mut() {
                        profile.storefront = Some(storefront::normalize_storefront(&storefront_name));
                    }
                    storefront_switched = true;
                    code = Zeroizing::new(String::new());
                    continue;
                }
            }
            if error_code == "-22947"
                || (failure.is_empty()
                    && customer_message == "MZFinance.BadLogin.Configurator_message")
            {
                if !code.is_empty() {
                    return Err(NativeError::InvalidTwoStepCode);
                }
                let pending = StorePendingLogin {
                    login_id: account_id_for(&username),
                    username: username.clone(),
                    password: params.password.clone(),
                    device_identity: params.identity.clone(),
                    profile: profile.clone(),
                    storefront: storefront_name.clone(),
                    user_agent: user_agent.clone(),
                    account_dir: params.account_dir.clone(),
                    created_at_unix: self.local_now_unix_f64(),
                };
                return Ok(LoginAttemptOutcome::NeedsTwoFactor(pending));
            }
            if failure == "-5000" && !retried && code.is_empty() {
                retried = true;
                continue;
            }
            return Err(classify_login_rejection(&doc));
        }
    }
}

fn merge_set_cookies(jar: &mut CookieJar, raw_url: &str, headers: &StoreHeaders) {
    let values = headers.get_all("Set-Cookie");
    if !values.is_empty() {
        jar.update_from_set_cookie_headers(raw_url, values);
    }
}

fn validate_login_inputs(username: &str, password: &str) -> Result<(), NativeError> {
    if username.is_empty() || password.is_empty() {
        return Err(NativeError::CredentialsUnusable);
    }
    if username
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
        || username.contains(':')
    {
        return Err(NativeError::CredentialsUnusable);
    }
    if password
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return Err(NativeError::CredentialsUnusable);
    }
    Ok(())
}

/// Collapses whitespace and validates a 6-digit two-step verification code
/// (reference `cleanTwoFactorCode`).
pub fn clean_two_factor_code(raw: &str) -> Result<String, NativeError> {
    let clean: String = raw
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    if clean.chars().count() != 6 || !clean.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(NativeError::InvalidTwoStepCode);
    }
    Ok(clean)
}

fn profile_user_agent(profile: &DeviceProfile) -> String {
    let platform = profile.platform_name.trim();
    let android = platform.is_empty()
        || platform.eq_ignore_ascii_case("store")
        || platform.eq_ignore_ascii_case("android");
    let agent = profile.user_agent.trim();
    if !agent.is_empty() {
        return if android {
            identity::normalize_android_user_agent(agent)
        } else {
            agent.to_owned()
        };
    }
    if android {
        return identity::android_user_agent(profile.android_id.trim());
    }
    DEFAULT_AGENT.to_owned()
}

fn initial_storefront(
    explicit: Option<&str>,
    profile: Option<&DeviceProfile>,
    default_storefront: &str,
) -> String {
    if let Some(value) = explicit.map(str::trim).filter(|value| !value.is_empty()) {
        return value.to_owned();
    }
    if let Some(profile) = profile {
        let value = profile.effective_storefront().trim();
        if !value.is_empty() {
            return value.to_owned();
        }
    }
    let fallback = default_storefront.trim();
    if fallback.is_empty() {
        session_store::DEFAULT_SESSION_STOREFRONT.to_owned()
    } else {
        fallback.to_owned()
    }
}

fn resolve_login_guid(
    profile: Option<&DeviceProfile>,
    identity: Option<&DeviceIdentity>,
) -> Result<String, NativeError> {
    if let Some(profile) = profile {
        if !profile.guid.trim().is_empty() {
            return Ok(profile.guid.trim().to_owned());
        }
        let store_guid = profile.store_guid.trim();
        if store_guid.len() == 12 {
            return Ok(store_guid.to_ascii_uppercase());
        }
        if profile.guid.len() == 12 {
            return Ok(profile.guid.to_ascii_uppercase());
        }
        let android_id = profile.android_id.trim();
        if !android_id.is_empty() {
            return Ok(identity::store_guid_from_android_id(android_id));
        }
        return Err(NativeError::AuthenticationFailed(
            "login requires a device GUID".to_owned(),
        ));
    }
    if let Some(identity) = identity {
        let guid = identity.guid.trim();
        if !guid.is_empty() {
            return Ok(guid.to_owned());
        }
    }
    Err(NativeError::AuthenticationFailed(
        "login requires a device GUID".to_owned(),
    ))
}

fn resolve_store_provision_identity(
    identity: &DeviceIdentity,
) -> Result<(Vec<u8>, String, String), NativeError> {
    if !identity.android_id.is_empty() {
        let hardware = identity
            .hardware_hash()
            .map_err(|error| NativeError::Protocol(format!("identity: {error}")))?;
        let store_guid = identity::store_guid_from_android_id(&identity.android_id);
        let device_id = if !identity.device_id.is_empty() {
            identity.device_id.clone()
        } else {
            identity::device_id_from_android_id(&identity.android_id)
        };
        return Ok((hardware.to_vec(), store_guid, device_id));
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
    let hardware =
        <sha1::Sha1 as sha1::Digest>::digest(format!("hiro:hardware:v1:{seed}").as_bytes());
    let store_guid = if identity.guid.len() == 12 {
        identity.guid.to_ascii_uppercase()
    } else {
        let digest =
            <sha1::Sha1 as sha1::Digest>::digest(format!("hiro:store-guid:v1:{seed}").as_bytes());
        let guid_hex = hex_lower(digest.as_slice());
        guid_hex[..12].to_ascii_uppercase()
    };
    if identity.device_id.is_empty() {
        return Err(NativeError::Protocol(
            "store provisioning needs a device id or android id".to_owned(),
        ));
    }
    Ok((
        hardware.as_slice().to_vec(),
        store_guid,
        identity.device_id.clone(),
    ))
}

/// Mirrors `isSPChallenge`: customer message prefix `AMD-Action::SP` or the
/// `X-Apple-AMD-Action: SP` response header.
pub fn is_sp_challenge(doc: &PlistValue, headers: &StoreHeaders) -> bool {
    if plist_string_field(doc, "customerMessage").starts_with("AMD-Action::SP") {
        return true;
    }
    headers
        .get(AMD_ACTION_HEADER)
        .map(|value| value.trim().eq_ignore_ascii_case("SP"))
        .unwrap_or(false)
}

/// Extracts the raw SPIM material from an `AMD-Action::SP` challenge:
/// preferring the base64 `X-Apple-AMD-Data` header, then a plist/JSON `spim`
/// field (data or base64 string).
pub fn extract_spim(doc: &PlistValue, headers: &StoreHeaders) -> Result<Vec<u8>, NativeError> {
    if let Some(blob) = headers
        .get(AMD_DATA_HEADER)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return decode_base64_loose(blob)
            .filter(|bytes| !bytes.is_empty())
            .ok_or_else(|| NativeError::Protocol("auth: decode AMD SPIM header".to_owned()));
    }
    if doc.get("spim").is_some() {
        let bytes = plist_bytes_field(doc, "spim")?;
        if !bytes.is_empty() {
            return Ok(bytes);
        }
    }
    Err(NativeError::Protocol(
        "AMD provisioning challenge carried no amd-data header".to_owned(),
    ))
}

fn extract_media_token(status: u16, doc: &PlistValue) -> Result<String, NativeError> {
    if let Some(token) = doc
        .get("token")
        .and_then(PlistValue::as_str)
        .filter(|value| !value.is_empty())
    {
        return Ok(token.to_owned());
    }
    if let Some(dict) = doc.as_dict() {
        for key in ["media-user-token", "mediaUserToken", "media_user_token"] {
            if let Some(token) = dict
                .get(key)
                .and_then(PlistValue::as_str)
                .filter(|value| !value.is_empty())
            {
                return Ok(token.to_owned());
            }
        }
        for (key, value) in dict.iter() {
            if key.ends_with("_token") {
                if let Some(token) = value.as_str().filter(|value| !value.is_empty()) {
                    return Ok(token.to_owned());
                }
            }
        }
    }
    if classify_session_failure(status, Some(doc)).is_some() {
        return Err(NativeError::SessionExpired);
    }
    if doc_has_code(doc, "5113") {
        return Err(NativeError::SubscriptionInactive);
    }
    if is_device_limit_doc(doc) {
        return Err(NativeError::DeviceLimitReached);
    }
    let customer_message = plist_string_field(doc, "customerMessage");
    let failure = plist_string_field(doc, "failureType");
    let customer_message = customer_message.trim();
    let failure = failure.trim();
    if !customer_message.is_empty() || !failure.is_empty() {
        let customer_display = truncate_chars(customer_message, 200);
        return Err(NativeError::Protocol(format!(
            "createMusicToken refused (failure={}, message={})",
            if failure.is_empty() { "-" } else { failure },
            if customer_display.is_empty() {
                "-"
            } else {
                customer_display.as_str()
            }
        )));
    }
    Err(NativeError::Unauthorized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use serde_json::json;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct SeenRequest {
        method: String,
        url: String,
        headers: StoreHeaders,
        body: Vec<u8>,
    }

    type FakeHandler = Box<
        dyn Fn(&StoreHttpRequest, usize) -> Result<StoreHttpResponse, NativeError> + Send + Sync,
    >;

    struct FakeHttp {
        seen: Mutex<Vec<SeenRequest>>,
        handler: FakeHandler,
        counter: AtomicUsize,
    }

    impl FakeHttp {
        fn new<F>(handler: F) -> Self
        where
            F: Fn(&StoreHttpRequest, usize) -> Result<StoreHttpResponse, NativeError>
                + Send
                + Sync
                + 'static,
        {
            Self {
                seen: Mutex::new(Vec::new()),
                handler: Box::new(handler),
                counter: AtomicUsize::new(0),
            }
        }

        fn seen(&self) -> Vec<SeenRequest> {
            lock_unpoison(&self.seen).clone()
        }

        fn request_count(&self) -> usize {
            lock_unpoison(&self.seen).len()
        }
    }

    impl StoreHttp for FakeHttp {
        fn execute<'a>(
            &'a self,
            request: StoreHttpRequest,
        ) -> BoxFuture<'a, Result<StoreHttpResponse, NativeError>> {
            Box::pin(async move {
                let index = self.counter.fetch_add(1, Ordering::SeqCst);
                lock_unpoison(&self.seen).push(SeenRequest {
                    method: request.method.clone(),
                    url: request.url.clone(),
                    headers: request.headers.clone(),
                    body: request.body.clone(),
                });
                (self.handler)(&request, index)
            })
        }
    }

    struct FakeCrypto;

    impl StoreDeviceCrypto for FakeCrypto {
        fn machine_id_header(&self, _profile: &DeviceProfile) -> Option<String> {
            Some("MID80".to_owned())
        }

        fn otp_header(
            &self,
            _profile: &DeviceProfile,
            unix_seconds: i64,
        ) -> Result<Option<String>, NativeError> {
            Ok(Some(format!("OTP-{}", unix_seconds / 30)))
        }
    }

    struct FakeEntropy;

    impl StoreEntropy for FakeEntropy {
        fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), NativeError> {
            for (index, byte) in dest.iter_mut().enumerate() {
                *byte = index as u8;
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecordingSigner {
        inputs: Mutex<Vec<Vec<u8>>>,
    }

    impl RecordingSigner {
        fn inputs(&self) -> Vec<Vec<u8>> {
            lock_unpoison(&self.inputs).clone()
        }
    }

    impl StoreRequestSigner for RecordingSigner {
        fn sign(&self, body: &[u8]) -> Result<Vec<u8>, String> {
            let mut inputs = lock_unpoison(&self.inputs);
            let call = inputs.len();
            inputs.push(body.to_vec());
            Ok(format!("fake-sig-{call}").into_bytes())
        }
    }

    fn signature_header_value(call: usize) -> String {
        STANDARD.encode(format!("fake-sig-{call}").as_bytes())
    }

    fn fixed_clock(unix_secs: u64) -> StoreClock {
        Arc::new(move || UNIX_EPOCH + Duration::from_secs(unix_secs))
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
    }

    fn unexpected_http(
        _request: &StoreHttpRequest,
        _index: usize,
    ) -> Result<StoreHttpResponse, NativeError> {
        Err(NativeError::Protocol("unexpected test request".to_owned()))
    }

    fn test_profile() -> DeviceProfile {
        DeviceProfile {
            android_id: "0123456789abcdef".to_owned(),
            device_id: "00000000-0000-4000-8000-000000000001".to_owned(),
            store_guid: "0123456789AB".to_owned(),
            guid:
                "00112233445566778899aabbccddeeff0011.22334455.66778899.aabbccdd.eeff0011.22334455"
                    .to_owned(),
            storefront: Some("143441-1,29".to_owned()),
            local_user_hash: String::new(),
            routing_info: String::new(),
            platform_name: "store".to_owned(),
            user_agent: String::new(),
            state: session_store::DeviceState {
                profile: u64::MAX,
                profile_data: "aa".repeat(60),
                secondary: "bb".repeat(272),
                encrypted_seed: "cc".repeat(32),
                extra_data: "dd".repeat(8),
                option: None,
            },
        }
    }

    fn test_identity() -> DeviceIdentity {
        identity::identity_from_username("firstboot@example.com").expect("identity")
    }

    fn pdict(pairs: Vec<(&str, PlistValue)>) -> PlistValue {
        let mut map = BTreeMap::new();
        for (key, value) in pairs {
            map.insert(key.to_owned(), value);
        }
        PlistValue::Dict(map)
    }

    fn pstr(value: &str) -> PlistValue {
        PlistValue::String(value.to_owned())
    }

    fn pint(value: i64) -> PlistValue {
        PlistValue::Integer(value)
    }

    fn pbool(value: bool) -> PlistValue {
        PlistValue::Bool(value)
    }

    fn pdata(bytes: &[u8]) -> PlistValue {
        PlistValue::Data(bytes.to_vec())
    }

    fn bag_body(entries: Vec<(&str, PlistValue)>) -> Vec<u8> {
        let root = pdict(vec![("urlBag", pdict(entries))]);
        plist::encode_xml(&root).into_bytes()
    }

    fn decode_body_plist(body: &[u8]) -> PlistValue {
        let text = String::from_utf8_lossy(body);
        decode_json_or_plist(text.as_ref()).expect("valid plist body")
    }

    fn json_response(status: u16, body: &str) -> StoreHttpResponse {
        StoreHttpResponse {
            status,
            headers: StoreHeaders::from_pairs([("Content-Type", "application/json")]),
            body: body.as_bytes().to_vec(),
            url: String::new(),
        }
    }

    fn plist_response(
        status: u16,
        doc: &PlistValue,
        extra_headers: Vec<(&str, &str)>,
    ) -> StoreHttpResponse {
        let mut headers = StoreHeaders::from_pairs(extra_headers);
        headers.set("Content-Type", "application/xml");
        StoreHttpResponse {
            status,
            headers,
            body: plist::encode_xml(doc).into_bytes(),
            url: String::new(),
        }
    }

    fn auth_bag_response(auth_url: &str) -> StoreHttpResponse {
        let bag = pdict(vec![(
            "urlBag",
            pdict(vec![("authenticateAccount", pstr(auth_url))]),
        )]);
        plist_response(200, &bag, Vec::new())
    }

    fn client_for(http: Arc<FakeHttp>, signer: Option<Arc<RecordingSigner>>) -> StoreAuthClient {
        let mut client = StoreAuthClient::new(http)
            .with_clock(fixed_clock(1_700_000_000))
            .with_device_crypto(Arc::new(FakeCrypto));
        if let Some(signer) = signer {
            client = client.with_signer(signer);
        }
        client
    }

    fn test_state() -> StoreSessionState {
        let mut session = SessionRecord::new("10002000300", "PT_SECRET");
        session.storefront = Some("143462-1,31".to_owned());
        session.user_agent = Some(DEFAULT_AGENT.to_owned());
        session.guid = Some("GUID-TEST".to_owned());
        session.machine_id = Some("MID80".to_owned());
        StoreSessionState::from_session(session, Some(test_profile()), "user@example.com")
    }

    fn seeded_token_bag(client: &StoreAuthClient, api_url: &str, create_url: &str) {
        client.seed_bag(StoreUrlBag::from_pairs([
            ("sf-api-token-service-url", api_url),
            ("createMusicToken", create_url),
        ]));
    }

    fn request_path(url: &str) -> &str {
        let url = url.split('?').next().unwrap_or(url);
        match url.find("://") {
            Some(index) => {
                let after_scheme = &url[index + 3..];
                match after_scheme.find('/') {
                    Some(slash) => &after_scheme[slash..],
                    None => "/",
                }
            }
            None => url,
        }
    }

    fn make_jwt(payload: &JsonValue) -> String {
        let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        let header = json!({"alg": "ES256", "kid": "TESTKID"});
        format!(
            "{}.{}.{}",
            encode(header.to_string().as_bytes()),
            encode(payload.to_string().as_bytes()),
            encode(b"fake-sig")
        )
    }

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let seq = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "am-light-store-auth-test-{}-{}-{}",
            std::process::id(),
            name,
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn store_url_bag_parse_accessors_and_storefront_defaults() {
        let body = br#"{
            "urlBag": {
                "authenticateAccount": "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate",
                "sign-sap-setup-cert": "https://buy.itunes.apple.com/cert",
                "sign-sap-setup": "https://buy.itunes.apple.com/sap",
                "createMusicToken": "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/createMusicToken",
                "sf-api-token-service-url": "https://sf-api-token-service.itunes.apple.com/apiToken",
                "amd-finish-provisioning": "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish",
                "storeFrontId": "143441",
                "storefront-header-suffix": "-1,29"
            }
        }"#;
        let bag = StoreUrlBag::parse(body).expect("bag parses");
        assert_eq!(
            bag.authenticate_account_url(),
            Some("https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate")
        );
        assert_eq!(
            bag.sign_sap_setup_cert_url(),
            Some("https://buy.itunes.apple.com/cert")
        );
        assert_eq!(
            bag.sign_sap_setup_url(),
            Some("https://buy.itunes.apple.com/sap")
        );
        assert_eq!(
            bag.create_music_token_url(),
            Some("https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/createMusicToken")
        );
        assert_eq!(
            bag.sf_api_token_service_url(),
            Some("https://sf-api-token-service.itunes.apple.com/apiToken")
        );
        assert_eq!(
            bag.amd_finish_provisioning_url(),
            Some("https://auth.itunes.apple.com/auth/v1/otp/1.5/finish")
        );
        assert_eq!(bag.storefront_from_bag().as_deref(), Some("143441-1,29"));

        let direct = StoreUrlBag::parse(br#"{"authenticateAccount":"https://auth.example/x"}"#)
            .expect("direct bag parses");
        assert_eq!(
            direct.authenticate_account_url(),
            Some("https://auth.example/x"),
        );
        assert_eq!(direct.storefront_from_bag(), None);

        assert!(matches!(
            StoreUrlBag::parse(b"not json or plist"),
            Err(NativeError::Protocol(_))
        ));
        assert!(matches!(
            StoreUrlBag::parse(b""),
            Err(NativeError::Protocol(_))
        ));

        let client = client_for(Arc::new(FakeHttp::new(unexpected_http)), None);
        assert_eq!(
            client.bag_request_url("143462-1,29"),
            format!("{STORE_BAG_URL}&format=json&locale=ja-JP")
        );
        assert_eq!(
            client.bag_request_url("143480-2,31"),
            format!("{STORE_BAG_URL}&format=json&locale=tr-TR")
        );
        assert_eq!(
            client.bag_request_url("143441-1,29"),
            format!("{STORE_BAG_URL}&format=json&locale=en-US")
        );
        let with_format = StoreAuthClient::new(Arc::new(FakeHttp::new(unexpected_http)))
            .with_bag_url("https://init.itunes.apple.com/bag.xml?ix=6&format=json")
            .with_protocol_windows(true);
        assert_eq!(
            with_format.bag_request_url("143462-1,29"),
            "https://init.itunes.apple.com/bag.xml?ix=6&format=json"
        );
        let windows = StoreAuthClient::new(Arc::new(FakeHttp::new(unexpected_http)))
            .with_protocol_windows(true);
        assert_eq!(windows.bag_request_url("143462-1,29"), STORE_BAG_URL);

        client.seed_bag(bag.clone());
        let cached = client.cached_bag().expect("cached bag");
        assert_eq!(cached.storefront_from_bag().as_deref(), Some("143441-1,29"));
        client.clear_bag_cache();
        assert!(client.cached_bag().is_none());
    }

    #[test]
    fn signed_actions_payload_matches_reference_vectors() {
        let body = br#"{
            "signed-actions": {
                "apiToken": {
                    "apiToken": {
                        "headers": [
                            "x-apple-store-front",
                            "x-apple-client-application",
                            "x-request-timestamp",
                            "x-apple-amd-m",
                            "x-dsid"
                        ],
                        "fields": ["clientId"]
                    }
                }
            }
        }"#;
        let bag = StoreUrlBag::parse(body).expect("bag parses");
        let url = format!("{SF_API_TOKEN_BASE_URL}?clientId={DEFAULT_CLIENT_ID}&version=1");
        let headers = StoreHeaders::from_pairs([
            ("X-Apple-Store-Front", " 143462-1,31 "),
            ("X-Apple-AMD-M", "AMDM_TOKEN_DATA"),
            ("X-Dsid", "12345678901"),
            ("Accept", "*/*"),
        ]);
        let got = build_signed_actions_payload(Some(&bag), &url, &headers, "apiToken");
        assert_eq!(
            String::from_utf8(got).expect("utf8 payload"),
            "143462-1,31AMDM_TOKEN_DATA12345678901musicAndroid"
        );
        let default_headers = StoreHeaders::from_pairs([
            ("X-Apple-Store-Front", "143441-1,29"),
            ("X-Apple-AMD-M", "MID80"),
            ("X-Dsid", "999"),
        ]);
        let got = build_signed_actions_payload(None, &url, &default_headers, "apiToken");
        assert_eq!(
            String::from_utf8(got).expect("utf8 payload"),
            "143441-1,29MID80999musicAndroid"
        );
        // An empty section name defaults to apiToken; an unknown section also
        // falls back to the default header/field lists.
        let got = build_signed_actions_payload(
            Some(&bag),
            &format!("{SF_API_TOKEN_BASE_URL}?clientId=other&version=1"),
            &default_headers,
            "",
        );
        assert_eq!(
            String::from_utf8(got).expect("utf8 payload"),
            "143441-1,29MID80999other"
        );
    }

    #[test]
    fn jwt_exp_and_token_freshness_helpers() {
        let token = make_jwt(&json!({
            "iss": "UDK28SN10P",
            "iat": 1700000000,
            "exp": 1702592000
        }));
        assert_eq!(parse_jwt_exp(&token), Some(1702592000.0));
        assert!(is_api_token_fresh(
            &token,
            0.0,
            1700000100.0,
            DEFAULT_TOKEN_EXPIRY_SKEW_SECS
        ));
        assert!(!is_api_token_fresh(
            &token,
            0.0,
            1702591900.0,
            DEFAULT_TOKEN_EXPIRY_SKEW_SECS
        ));
        assert_eq!(parse_jwt_exp("not-a-jwt"), None);
        assert!(!is_api_token_fresh(
            "",
            0.0,
            1700000000.0,
            DEFAULT_TOKEN_EXPIRY_SKEW_SECS
        ));
        assert_eq!(parse_jwt_exp("a.b"), None);
        assert_eq!(parse_jwt_exp("a.b.c.d"), None);
        assert_eq!(parse_jwt_exp("a.!!!.c"), None);
        let invalid_json = format!("a.{}.c", STANDARD.encode(b"no"));
        assert_eq!(parse_jwt_exp(&invalid_json), None);
        let no_exp = make_jwt(&json!({"iss": "x"}));
        assert_eq!(parse_jwt_exp(&no_exp), None);
        let string_exp = make_jwt(&json!({"exp": "soon"}));
        assert_eq!(parse_jwt_exp(&string_exp), None);

        let now = 1700000000.0;
        for exp in [-1i64, 0, now as i64 - 1] {
            let token = make_jwt(&json!({"exp": exp}));
            assert!(
                !is_api_token_fresh(&token, now + 3600.0, now, 0.0),
                "accepted expired JWT exp {exp}"
            );
        }
        assert!(!is_api_token_fresh(
            "opaque-token",
            now + 100.0,
            now,
            DEFAULT_TOKEN_EXPIRY_SKEW_SECS
        ));
        assert!(is_api_token_fresh(
            "opaque-token",
            now + 400.0,
            now,
            DEFAULT_TOKEN_EXPIRY_SKEW_SECS
        ));
        assert!(is_api_token_fresh("opaque-token", 0.0, now, 300.0));
        assert!(is_api_token_fresh("opaque-token", now + 0.5, now, -100.0));
        assert!(!is_api_token_fresh("opaque-token", now, now, -100.0));
        // Embedded expiry earlier than expires_at wins; later expires_at is ignored.
        let shorter = make_jwt(&json!({"exp": now + 10.0}));
        assert!(!is_api_token_fresh(&shorter, now + 3600.0, now + 20.0, 0.0));
    }

    #[test]
    fn media_token_deadlines_and_freshness_helpers() {
        let now = 1_700_000_000.0;
        let acquired = now - 10.0 * 3600.0;
        let (next, stale) = media_token_deadlines(acquired, now);
        assert!((next - (acquired + MEDIA_TOKEN_TTL_SECS)).abs() < 1e-6);
        assert!((stale - (acquired + MEDIA_TOKEN_USABLE_SECS)).abs() < 1e-6);
        assert!(is_media_token_fresh(acquired, now));
        assert!(is_media_token_usable(acquired, now));
        let at_next = acquired + MEDIA_TOKEN_TTL_SECS;
        assert!(!is_media_token_fresh(acquired, at_next));
        assert!(is_media_token_usable(acquired, at_next));
        let at_stale = acquired + MEDIA_TOKEN_USABLE_SECS;
        assert!(!is_media_token_fresh(acquired, at_stale));
        assert!(!is_media_token_usable(acquired, at_stale));

        let (next0, stale0) = media_token_deadlines(0.0, now);
        assert!((next0 - (now + MEDIA_TOKEN_TTL_SECS)).abs() < 1e-6);
        assert!((stale0 - (now + MEDIA_TOKEN_USABLE_SECS)).abs() < 1e-6);
        let future = now + 4.0 * 3600.0;
        let (next_future, stale_future) = media_token_deadlines(future, now);
        assert!((next_future - (now + MEDIA_TOKEN_TTL_SECS)).abs() < 1e-6);
        assert!((stale_future - (now + MEDIA_TOKEN_USABLE_SECS)).abs() < 1e-6);
        assert!(!is_media_token_fresh(
            acquired,
            acquired + MEDIA_TOKEN_TTL_SECS
        ));
        assert!(!is_media_token_usable(
            acquired,
            acquired + MEDIA_TOKEN_USABLE_SECS
        ));
    }

    #[test]
    fn http_date_clock_authority_and_sync() {
        assert_eq!(
            parse_http_date_unix("Fri, 01 Jan 2027 00:00:00 GMT"),
            Some(1_798_761_600)
        );
        assert_eq!(
            parse_http_date_unix("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_http_date_unix("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_http_date_unix("Sun Nov  6 08:49:37 1994"),
            Some(784_111_777)
        );
        assert_eq!(parse_http_date_unix("not a date"), None);
        assert_eq!(parse_http_date_unix(""), None);
        assert_eq!(parse_http_date_unix("Fri, 32 Jan 2027 00:00:00 GMT"), None);
        assert_eq!(parse_http_date_unix("Fri, 01 Jan 2027 25:00:00 GMT"), None);

        let mut headers = StoreHeaders::from_pairs([("Age", "0"), ("X-Cache", "MISS")]);
        assert!(is_clock_authoritative_response(
            "https://init.itunes.apple.com/bag.xml",
            &headers
        ));
        assert!(is_clock_authoritative_response(
            "https://p123-buy.itunes.apple.com/x",
            &StoreHeaders::new()
        ));
        assert!(!is_clock_authoritative_response(
            "https://example.com/bag.xml",
            &StoreHeaders::new()
        ));
        assert!(!is_clock_authoritative_response(
            "https://p123-other.itunes.apple.com/x",
            &StoreHeaders::new()
        ));
        headers.set("Age", "1");
        assert!(!is_clock_authoritative_response(
            "https://init.itunes.apple.com/bag.xml",
            &headers
        ));
        let mut cache_hit = StoreHeaders::from_pairs([("X-Cache-Lookup", "HIT from cdn")]);
        assert!(!is_clock_authoritative_response(
            "https://init.itunes.apple.com/bag.xml",
            &cache_hit
        ));
        cache_hit.set("X-Cache-Lookup", "MISS");
        assert!(is_clock_authoritative_response(
            "https://init.itunes.apple.com/bag.xml",
            &cache_hit
        ));

        let client = StoreAuthClient::new(Arc::new(FakeHttp::new(unexpected_http)))
            .with_clock(fixed_clock(1_700_000_000));
        assert_eq!(client.server_now_unix_secs(), 1_700_000_000);
        let server_headers = StoreHeaders::from_pairs([("Date", "Fri, 01 Jan 2027 00:00:00 GMT")]);
        assert!(client
            .sync_clock_from_response("https://init.itunes.apple.com/bag.xml", &server_headers));
        let expected_offset = 1_798_761_600.0 - 1_700_000_000.0;
        assert!((client.clock_offset_secs() - expected_offset).abs() < 1e-6);
        assert_eq!(client.server_now_unix_secs(), 1_798_761_600);
        let before = client.clock_offset_secs();
        assert!(!client.sync_clock_from_response("https://example.com/bag.xml", &server_headers));
        assert_eq!(client.clock_offset_secs(), before);
        let mut stale = StoreHeaders::from_pairs([("Date", "Fri, 01 Jan 2027 00:00:00 GMT")]);
        stale.set("Age", "3");
        assert!(!client.sync_clock_from_response("https://init.itunes.apple.com/bag.xml", &stale));
        assert_eq!(client.clock_offset_secs(), before);
        let invalid = StoreHeaders::from_pairs([("Date", "bogus")]);
        assert!(!client.sync_clock_from_response("https://init.itunes.apple.com/bag.xml", &invalid));
    }

    #[test]
    fn base_headers_provisioning_headers_and_debug_redaction() {
        let profile = test_profile();
        let client = client_for(Arc::new(FakeHttp::new(unexpected_http)), None);
        let expected_ua = identity::android_user_agent(&profile.android_id);
        let headers = client
            .base_headers(Some(&profile), "143462-1,29", "", 1_700_000_100)
            .expect("base headers");
        assert_eq!(headers.get("User-Agent"), Some(expected_ua.as_str()));
        assert_eq!(
            headers.get("Content-Type"),
            Some("application/x-apple-plist")
        );
        assert_eq!(headers.get("Accept-Language"), Some("ja-JP"));
        assert_eq!(headers.get("X-Apple-Store-Front"), Some("143462-1,29"));
        assert_eq!(headers.get("X-Apple-AMD-M"), Some("MID80"));
        let expected_otp = format!("OTP-{}", 1_700_000_100i64 / 30);
        assert_eq!(headers.get("X-Apple-AMD"), Some(expected_otp.as_str()));

        let first_boot = client
            .base_headers(None, "143465-2,29", "Music/6.0 test", 1_700_000_100)
            .expect("first boot headers");
        assert_eq!(first_boot.get("User-Agent"), Some("Music/6.0 test"));
        assert_eq!(first_boot.get("Accept-Language"), Some("zh-CN"));
        assert_eq!(first_boot.get("X-Apple-Store-Front"), Some("143465-2,29"));
        assert_eq!(first_boot.get("X-Apple-AMD-M"), None);
        assert_eq!(first_boot.get("X-Apple-AMD"), None);

        let mut legacy = profile.clone();
        legacy.user_agent =
            "Music/6.0 Android/13 model/CPH2451 build/TP1A.220905.001 (dt:64)".to_owned();
        assert_eq!(
            profile_user_agent(&legacy),
            "Music/6.0 Android/13 model/CPH2451 build/TP1A.220905.001 (dt:66)"
        );
        assert_eq!(
            profile_user_agent(&profile),
            identity::android_user_agent(&profile.android_id)
        );

        let windows = StoreAuthClient::new(Arc::new(FakeHttp::new(unexpected_http)))
            .with_protocol_windows(true);
        let win_headers = windows
            .base_headers(Some(&profile), "143462-1,29", "", 1_700_000_100)
            .expect("windows headers");
        assert_eq!(win_headers.get("Accept-Language"), Some("en-US"));
        assert_eq!(windows.bag_request_url("143462-1,29"), STORE_BAG_URL);

        let dev_identity = test_identity();
        let local_user_hash = sha256_hex_lower(dev_identity.device_id.as_bytes());
        let control = client.provisioning_headers(
            &dev_identity,
            &dev_identity.device_id,
            &local_user_hash,
            "143465-2,29",
            1_700_000_100,
        );
        assert_eq!(control.get("User-Agent"), Some("AppleMusic/6.0"));
        assert_eq!(
            control.get("Content-Type"),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(
            control.get("X-Mme-Device-Id"),
            Some(dev_identity.device_id.as_str())
        );
        assert_eq!(
            control.get("X-Apple-I-MD-LU"),
            Some(local_user_hash.as_str())
        );
        assert_eq!(control.get("X-Apple-Client-App-Name"), Some("Music"));
        assert_eq!(
            control.get("X-Apple-I-Client-Time"),
            Some("2023-11-14T22:15:00Z")
        );
        assert_eq!(control.get("X-Apple-I-TimeZone"), Some("Asia/Shanghai"));
        assert_eq!(control.get("X-Apple-Locale"), Some("zh_CN"));
        let want_client_info = identity::android_client_info(&dev_identity.android_id);
        assert_eq!(
            control.get("X-MMe-Client-Info"),
            Some(want_client_info.as_str())
        );
        let adi = StoreAuthClient::adi_headers("143462-1,29", "ua");
        assert_eq!(adi.get("User-Agent"), Some("ua"));
        assert_eq!(adi.get("Content-Type"), Some("application/x-apple-plist"));
        assert_eq!(adi.get("Accept-Language"), Some("ja-JP"));

        let mut sensitive = StoreHeaders::new();
        sensitive.set("Cookie", "secret-cookie");
        sensitive.set("X-Token", "secret-token");
        sensitive.set("Set-Cookie", "secret-set");
        sensitive.set("X-Apple-AMD", "secret-amd");
        sensitive.set("User-Agent", "visible-ua");
        let debug = format!("{sensitive:?}");
        for secret in ["secret-cookie", "secret-token", "secret-set", "secret-amd"] {
            assert!(!debug.contains(secret), "leaked {secret} in {debug}");
        }
        assert!(debug.contains("visible-ua"));

        let expected_mid = STANDARD.encode(vec![0xaa; 60]);
        assert_eq!(
            DefaultStoreDeviceCrypto.machine_id_header(&profile),
            Some(expected_mid)
        );
        assert_eq!(
            DefaultStoreDeviceCrypto
                .otp_header(&profile, 1)
                .expect("default otp"),
            None
        );
    }

    #[test]
    fn store_login_direct_confirmation_cookies_and_session_roundtrip() {
        let auth_calls = Arc::new(AtomicUsize::new(0));
        let auth_calls_handler = Arc::clone(&auth_calls);
        let http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response(
                        "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate",
                    ));
                }
                if request.url.contains("authenticate") {
                    auth_calls_handler.fetch_add(1, Ordering::SeqCst);
                    let doc = pdict(vec![
                        ("m-allowed", pbool(true)),
                        ("dsPersonId", pstr("99887766")),
                        ("passwordToken", pstr("pw-direct-tok")),
                        (
                            "cookies",
                            pdict(vec![
                                (
                                    "myacinfo",
                                    pdict(vec![
                                        ("value", pstr("body-cookie-val")),
                                        ("domain", pstr(".apple.com")),
                                        ("path", pstr("/")),
                                        ("expires", pstr("Wed, 01 Jan 2031 00:00:00 GMT")),
                                    ]),
                                ),
                                (
                                    "hostonly",
                                    pdict(vec![("value", pstr("fallback-host-val"))]),
                                ),
                                ("emptyval", pdict(vec![("value", pstr(""))])),
                            ]),
                        ),
                        (
                            "subscriptionStatus",
                            pdict(vec![
                                ("status", pstr("Enabled")),
                                ("secret", pstr("should-not-be-persisted")),
                                (
                                    "music",
                                    pdict(vec![
                                        ("status", pstr("Enabled")),
                                        ("isFamilySubscription", pbool(true)),
                                        ("email", pstr("user@example.com")),
                                    ]),
                                ),
                            ]),
                        ),
                        (
                            "accountFlags",
                            pdict(vec![
                                ("isDisabledAccount", pbool(false)),
                                ("isInFamily", pbool(true)),
                                ("unknownSensitive", pstr("drop-me")),
                            ]),
                        ),
                    ]);
                    return Ok(plist_response(
                        200,
                        &doc,
                        vec![
                            ("Set-Cookie", "itspod=12; Domain=.apple.com; Path=/"),
                            ("X-Set-Apple-Store-Front", "143462-1,31"),
                        ],
                    ));
                }
                Err(NativeError::Protocol("unexpected test request".to_owned()))
            },
        ));
        let signer = Arc::new(RecordingSigner::default());
        let client = client_for(Arc::clone(&http), Some(Arc::clone(&signer)));
        let result = runtime()
            .block_on(client.start_login(
                StoreLoginRequest::new("user@example.com", "secret").with_profile(test_profile()),
            ))
            .expect("login succeeds");
        assert_eq!(auth_calls.load(Ordering::SeqCst), 1);
        let state = match &result.outcome {
            StoreLoginOutcome::LoggedIn(state) => (**state).clone(),
            other => panic!("expected logged in, got {other:?}"),
        };
        let account = result.account.as_ref().expect("account info");
        assert_eq!(account.apple_id, "user@example.com");
        assert_eq!(account.storefront, "143462-1,31");
        assert_eq!(account.dsid, "99887766");
        assert_eq!(account.subscription_active, Some(true));
        assert_eq!(state.session.dsid, "99887766");
        assert_eq!(state.session.password_token, "pw-direct-tok");
        assert_eq!(state.session.storefront.as_deref(), Some("143462-1,31"));
        assert_eq!(state.session.machine_id.as_deref(), Some("MID80"));
        let expected_ua = identity::android_user_agent("0123456789abcdef");
        assert_eq!(
            state.session.user_agent.as_deref(),
            Some(expected_ua.as_str())
        );
        let cookie_header = state
            .session
            .cookies
            .header_for("https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate");
        for wanted in [
            "itspod=12",
            "myacinfo=body-cookie-val",
            "hostonly=fallback-host-val",
        ] {
            assert!(
                cookie_header.contains(wanted),
                "cookie header {cookie_header:?} missing {wanted}"
            );
        }
        assert!(!cookie_header.contains("emptyval="));
        assert_eq!(state.subscription.active, Some(true));
        assert!(state.subscription.is_family);
        assert!(state.check_subscription_active().is_ok());

        let seen = http.seen();
        let login_request = seen
            .iter()
            .find(|request| request.url.contains("authenticate"))
            .expect("login request");
        assert_eq!(login_request.method, "POST");
        let body = decode_body_plist(&login_request.body);
        assert_eq!(plist_string_field(&body, "attempt"), "1");
        assert_eq!(plist_string_field(&body, "appleId"), "user@example.com");
        assert_eq!(plist_string_field(&body, "password"), "secret");
        assert_eq!(plist_string_field(&body, "rmp"), "0");
        assert_eq!(plist_string_field(&body, "createSession"), "true");
        assert_eq!(plist_string_field(&body, "why"), "signIn");
        assert_eq!(plist_string_field(&body, "guid"), test_profile().guid);
        let expected_signature = signature_header_value(0);
        assert_eq!(
            login_request.headers.get("X-Apple-ActionSignature"),
            Some(expected_signature.as_str())
        );
        assert_eq!(
            login_request.headers.get("X-Apple-Store-Front"),
            Some("143441-1,29")
        );
        let signer_inputs = signer.inputs();
        assert_eq!(
            signer_inputs.first().map(|input| input.as_slice()),
            Some(login_request.body.as_slice())
        );

        let debug_state = format!("{state:?}");
        let debug_result = format!("{result:?}");
        for secret in [
            "secret",
            "pw-direct-tok",
            "body-cookie-val",
            "should-not-be-persisted",
        ] {
            assert!(
                !debug_state.contains(secret),
                "state Debug leaked {secret}: {debug_state}"
            );
            assert!(
                !debug_result.contains(secret),
                "result Debug leaked {secret}: {debug_result}"
            );
        }

        let dir = temp_dir("login");
        state.save_session(&dir).expect("save session");
        let raw = fs::read_to_string(session_store::session_path(&dir)).expect("read saved");
        for leaked in ["should-not-be-persisted", "user@example.com", "drop-me"] {
            assert!(!raw.contains(leaked), "session.json leaked {leaked}: {raw}");
        }
        assert!(raw.contains("subscriptionStatus"));
        assert!(raw.contains("accountFlags"));
        let loaded = session_store::load_session(&dir).expect("load session");
        assert_eq!(loaded.dsid, "99887766");
        assert_eq!(loaded.password_token, "pw-direct-tok");
        assert_eq!(loaded.storefront.as_deref(), Some("143462-1,31"));
        assert!(loaded.subscription_status.is_some());
        assert!(loaded.account_flags.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_rejections_surface_dialog_hints_and_device_limit() {
        let dialog_case = pdict(vec![
            ("m-allowed", pbool(false)),
            ("status", pint(2038)),
            (
                "dialog",
                pdict(vec![
                    ("kind", pstr("terms")),
                    ("message", pstr("Please accept updated iTunes terms.")),
                ]),
            ),
        ]);
        let detail = format_store_rejection(&dialog_case, "auth: store authentication rejected");
        for part in [
            "failure unknown",
            "status 2038",
            "dialog terms",
            "message \"Please accept updated iTunes terms.\"",
        ] {
            assert!(detail.contains(part), "detail {detail:?} missing {part:?}");
        }
        let hint_case = pdict(vec![
            ("m-allowed", pbool(false)),
            ("failureType", pstr("3058")),
            ("dialog", pstr("Device limit reached on this Apple ID")),
        ]);
        let hint_detail = format_store_rejection(&hint_case, "");
        for part in [
            "failure 3058",
            "dialog \"Device limit reached on this Apple ID\"",
            "[3058]",
        ] {
            assert!(
                hint_detail.contains(part),
                "hint detail {hint_detail:?} missing {part:?}"
            );
        }
        let action_case = pdict(vec![
            ("m-allowed", pbool(true)),
            ("dsPersonId", pstr("123")),
            ("passwordToken", pstr("tok")),
            ("action", pdict(vec![("kind", pstr("Buy"))])),
        ]);
        assert!(
            format_store_rejection(&action_case, "auth: store authentication rejected")
                .contains("action Buy")
        );
        assert!(service_error_hint(&["AMD-Action::SM"]).contains("system clock"));
        assert!(service_error_hint(&["AMD-Action::RP"]).contains("re-provision"));
        assert!(service_error_hint(&["-22947"])
            .contains("Two-factor authentication (2FA) code required"));
        assert!(service_error_hint(&["unknown", "3058"]).contains("[3058]"));

        fn run_rejection(doc: PlistValue) -> NativeError {
            let doc_for_handler = doc.clone();
            let http = Arc::new(FakeHttp::new(
                move |request: &StoreHttpRequest,
                      _index: usize|
                      -> Result<StoreHttpResponse, NativeError> {
                    if request.url.contains("bag.xml") {
                        return Ok(auth_bag_response(
                            "https://buy.itunes.apple.com/authenticate",
                        ));
                    }
                    Ok(plist_response(200, &doc_for_handler, vec![]))
                },
            ));
            let client = client_for(http, None);
            runtime()
                .block_on(
                    client.start_login(
                        StoreLoginRequest::new("user@example.com", "pw-secret")
                            .with_profile(test_profile()),
                    ),
                )
                .expect_err("login should fail")
        }

        let terms_err = run_rejection(dialog_case.clone());
        match &terms_err {
            NativeError::AuthenticationFailed(message) => {
                assert!(message.contains("dialog terms"));
                assert!(message.contains("Please accept updated iTunes terms."));
                assert!(!message.contains("pw-secret"));
            }
            other => panic!("expected AuthenticationFailed, got {other:?}"),
        }
        assert!(!terms_err.user_message().contains("pw-secret"));
        assert_eq!(run_rejection(hint_case), NativeError::DeviceLimitReached);
        let disabled_doc = pdict(vec![
            ("m-allowed", pbool(false)),
            (
                "accountFlags",
                pdict(vec![("isDisabledAccount", pbool(true))]),
            ),
        ]);
        let disabled_err = run_rejection(disabled_doc);
        match &disabled_err {
            NativeError::AuthenticationFailed(message) => {
                assert!(message.contains("account disabled"));
                assert!(message.contains("failure unknown"));
                assert!(!message.contains("pw-secret"));
            }
            other => panic!("expected AuthenticationFailed, got {other:?}"),
        }
        assert_eq!(
            classify_login_rejection(&pdict(vec![("failureType", pstr("5113"))])),
            NativeError::SubscriptionInactive
        );
        let session_failure = classify_session_failure(
            200,
            Some(&pdict(vec![
                ("failureType", pstr("2002")),
                ("errorCode", pstr("-5000")),
            ])),
        )
        .expect("session expired classification");
        assert!(session_failure.expired);
        assert!(session_failure.reason.contains("failure=2002"));
        assert_eq!(
            classify_session_failure(
                200,
                Some(&pdict(vec![
                    ("failureType", pstr("2002")),
                    ("errorCode", pstr("3058")),
                ]))
            ),
            None,
            "non-expired service code takes precedence"
        );
        assert_eq!(
            classify_session_failure(403, None),
            Some(StoreSessionFailure {
                expired: true,
                reason: "HTTP 403".to_owned(),
                http_status: 403,
                failure_type: String::new(),
                error_code: String::new(),
            })
        );
    }

    fn two_factor_test_client(
        accept_on: usize,
    ) -> (Arc<FakeHttp>, StoreAuthClient, Arc<AtomicUsize>) {
        let auth_calls = Arc::new(AtomicUsize::new(0));
        let calls_handler = Arc::clone(&auth_calls);
        let http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response(
                        "https://buy.itunes.apple.com/authenticate",
                    ));
                }
                let call = calls_handler.fetch_add(1, Ordering::SeqCst) + 1;
                let doc = if accept_on != 0 && call >= accept_on {
                    pdict(vec![
                        ("m-allowed", pbool(true)),
                        ("dsPersonId", pstr("555")),
                        ("passwordToken", pstr("tok-2fa")),
                    ])
                } else {
                    pdict(vec![
                        ("errorCode", pstr("-22947")),
                        (
                            "customerMessage",
                            pstr("MZFinance.BadLogin.Configurator_message"),
                        ),
                    ])
                };
                Ok(plist_response(200, &doc, vec![]))
            },
        ));
        let client = client_for(Arc::clone(&http), None);
        (http, client, auth_calls)
    }

    #[test]
    fn login_two_factor_required_rejected_and_submitted() {
        runtime().block_on(async {
            let (http, client, calls) = two_factor_test_client(2);
            let first = client
                .start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile()),
                )
                .await
                .expect("start login");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let pending = match &first.outcome {
                StoreLoginOutcome::NeedsTwoFactor(pending) => pending.clone(),
                other => panic!("expected 2FA, got {other:?}"),
            };
            assert_eq!(pending.login_id, account_id_for("user@example.com"));
            assert_eq!(pending.username, "user@example.com");
            assert_eq!(pending.storefront, "143441-1,29");
            let debug = format!("{pending:?}");
            assert!(
                !debug.contains("pw-secret"),
                "pending debug leaked: {debug}"
            );
            let submitted = client
                .submit_two_factor(&pending, "123456")
                .await
                .expect("submit 2fa");
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            match &submitted.outcome {
                StoreLoginOutcome::LoggedIn(state) => {
                    assert_eq!(state.session.password_token, "tok-2fa");
                    assert_eq!(state.session.dsid, "555");
                }
                other => panic!("expected logged in, got {other:?}"),
            }
            let seen = http.seen();
            let auth: Vec<&SeenRequest> = seen
                .iter()
                .filter(|request| request.url.contains("authenticate"))
                .collect();
            assert_eq!(auth.len(), 2);
            let first_body = decode_body_plist(&auth[0].body);
            assert_eq!(plist_string_field(&first_body, "attempt"), "1");
            assert_eq!(plist_string_field(&first_body, "password"), "pw-secret");
            let second_body = decode_body_plist(&auth[1].body);
            assert_eq!(plist_string_field(&second_body, "attempt"), "2");
            assert_eq!(
                plist_string_field(&second_body, "password"),
                "pw-secret123456"
            );
            assert_eq!(
                plist_string_field(&second_body, "appleId"),
                "user@example.com"
            );

            let (http2, client2, calls2) = two_factor_test_client(0);
            let first2 = client2
                .start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile()),
                )
                .await
                .expect("start login");
            let pending2 = match &first2.outcome {
                StoreLoginOutcome::NeedsTwoFactor(pending) => pending.clone(),
                other => panic!("expected 2FA, got {other:?}"),
            };
            assert_eq!(
                client2
                    .submit_two_factor(&pending2, "654321")
                    .await
                    .expect_err("rejected code"),
                NativeError::InvalidTwoStepCode
            );
            assert_eq!(calls2.load(Ordering::SeqCst), 2);
            assert_eq!(
                client2
                    .submit_two_factor(&pending2, "12ab56")
                    .await
                    .expect_err("invalid code"),
                NativeError::InvalidTwoStepCode
            );
            assert_eq!(
                calls2.load(Ordering::SeqCst),
                2,
                "invalid code must not reach network"
            );
            let seen2 = http2.seen();
            let auth2: Vec<&SeenRequest> = seen2
                .iter()
                .filter(|request| request.url.contains("authenticate"))
                .collect();
            assert_eq!(auth2.len(), 2);
            let attempt_start = decode_body_plist(&auth2[0].body);
            assert_eq!(plist_string_field(&attempt_start, "attempt"), "1");
            assert_eq!(plist_string_field(&attempt_start, "password"), "pw-secret");
            let attempt_rejected = decode_body_plist(&auth2[1].body);
            assert_eq!(plist_string_field(&attempt_rejected, "attempt"), "2");
            assert_eq!(
                plist_string_field(&attempt_rejected, "password"),
                "pw-secret654321"
            );

            let (http3, client3, calls3) = two_factor_test_client(1);
            let direct = client3
                .start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile())
                        .with_two_factor_code("123456"),
                )
                .await
                .expect("direct login with code");
            assert!(matches!(direct.outcome, StoreLoginOutcome::LoggedIn(_)));
            let seen3 = http3.seen();
            let direct_request = seen3
                .iter()
                .find(|request| request.url.contains("authenticate"))
                .expect("direct auth request");
            let direct_body = decode_body_plist(&direct_request.body);
            assert_eq!(plist_string_field(&direct_body, "attempt"), "2");
            assert_eq!(
                plist_string_field(&direct_body, "password"),
                "pw-secret123456"
            );
            assert_eq!(calls3.load(Ordering::SeqCst), 1);

            let (http4, client4, _) = two_factor_test_client(1);
            let invalid = client4
                .start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile())
                        .with_two_factor_code("12ab56"),
                )
                .await
                .expect_err("invalid supplied code");
            assert_eq!(invalid, NativeError::InvalidTwoStepCode);
            assert_eq!(http4.request_count(), 0);
        });
    }

    #[test]
    fn login_low_level_maps_two_factor_required() {
        let (_, client, _) = two_factor_test_client(0);
        let err = runtime()
            .block_on(
                client.login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile()),
                ),
            )
            .expect_err("needs two factor");
        assert_eq!(err, NativeError::TwoFactorRequired);
    }

    #[test]
    fn cross_storefront_set_user_and_reset_clears_consumed_code() {
        let auth_calls = Arc::new(AtomicUsize::new(0));
        let calls_handler = Arc::clone(&auth_calls);
        let http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    let body = bag_body(vec![
                        ("storeFrontId", pstr("143441")),
                        ("storefront-header-suffix", pstr("-1,29")),
                        ("authenticateAccount", pstr("https://auth.example/native")),
                    ]);
                    return Ok(plist_response(200, &decode_body_plist(&body), vec![]));
                }
                if request_path(&request.url).ends_with("/native") {
                    let call = calls_handler.fetch_add(1, Ordering::SeqCst) + 1;
                    if call == 1 {
                        let doc = pdict(vec![
                            ("action", pdict(vec![("kind", pstr("SetUserAndReset"))])),
                            ("m-allowed", pbool(false)),
                        ]);
                        return Ok(plist_response(
                            200,
                            &doc,
                            vec![
                                ("X-Set-Apple-Store-Front", "143480-2,31"),
                                ("Set-Cookie", "itspod=6; Path=/"),
                            ],
                        ));
                    }
                    let doc = pdict(vec![
                        ("action", pdict(vec![("kind", pstr("SetUserAndReset"))])),
                        ("m-allowed", pbool(true)),
                        ("dsPersonId", pstr("17741610157")),
                        ("passwordToken", pstr("tr-token")),
                    ]);
                    return Ok(plist_response(200, &doc, vec![]));
                }
                Err(NativeError::Protocol("unexpected test request".to_owned()))
            },
        ));
        let client = client_for(Arc::clone(&http), None);
        let result = runtime()
            .block_on(
                client.start_login(
                    StoreLoginRequest::new("user@example.com", "pw")
                        .with_profile(test_profile())
                        .with_two_factor_code("654321"),
                ),
            )
            .expect("login succeeds");
        assert_eq!(auth_calls.load(Ordering::SeqCst), 2);
        let state = match &result.outcome {
            StoreLoginOutcome::LoggedIn(state) => (**state).clone(),
            other => panic!("expected logged in, got {other:?}"),
        };
        assert_eq!(state.session.storefront.as_deref(), Some("143480-2,31"));
        assert_eq!(state.session.password_token, "tr-token");
        assert_eq!(
            state
                .profile
                .as_ref()
                .expect("profile")
                .storefront
                .as_deref(),
            Some("143480-2,31")
        );
        let seen = http.seen();
        let auth: Vec<&SeenRequest> = seen
            .iter()
            .filter(|request| request_path(&request.url).ends_with("/native"))
            .collect();
        assert_eq!(auth.len(), 2);
        assert_eq!(
            auth[0].headers.get("X-Apple-Store-Front"),
            Some("143441-1,29")
        );
        assert_eq!(
            auth[1].headers.get("X-Apple-Store-Front"),
            Some("143480-2,31")
        );
        assert_eq!(auth[0].headers.get("Accept-Language"), Some("en-US"));
        assert_eq!(auth[1].headers.get("Accept-Language"), Some("tr-TR"));
        let cookie = auth[1].headers.get("Cookie").unwrap_or("");
        assert!(
            cookie.contains("itspod=6"),
            "retry Cookie {cookie:?} missing itspod=6"
        );
        let first_body = decode_body_plist(&auth[0].body);
        assert_eq!(plist_string_field(&first_body, "attempt"), "2");
        assert_eq!(plist_string_field(&first_body, "password"), "pw654321");
        assert_eq!(
            plist_string_field(&first_body, "appleId"),
            "user@example.com"
        );
        let second_body = decode_body_plist(&auth[1].body);
        assert_eq!(plist_string_field(&second_body, "attempt"), "1");
        assert_eq!(plist_string_field(&second_body, "password"), "pw");
    }

    struct RecordingProvisionSession {
        request: StoreProvisionFinishRequest,
        profile: DeviceProfile,
        finish_seen: Arc<Mutex<Option<StoreProvisionFinish>>>,
    }

    impl StoreProvisioningSession for RecordingProvisionSession {
        fn finish_request(&self) -> StoreProvisionFinishRequest {
            self.request.clone()
        }

        fn finish(
            self: Box<Self>,
            finish: StoreProvisionFinish,
        ) -> Result<DeviceProfile, NativeError> {
            *lock_unpoison(&self.finish_seen) = Some(finish);
            Ok(self.profile.clone())
        }
    }

    struct RecordingProvisioner {
        begin_calls: AtomicUsize,
        explicit_calls: AtomicUsize,
        challenge: Mutex<Option<StoreProvisionChallenge>>,
        finish_seen: Arc<Mutex<Option<StoreProvisionFinish>>>,
    }

    impl RecordingProvisioner {
        fn new() -> Self {
            Self {
                begin_calls: AtomicUsize::new(0),
                explicit_calls: AtomicUsize::new(0),
                challenge: Mutex::new(None),
                finish_seen: Arc::new(Mutex::new(None)),
            }
        }
    }

    fn profile_from_challenge(challenge: &StoreProvisionChallenge) -> DeviceProfile {
        let identity = challenge.identity.as_ref().expect("identity");
        let mut profile = test_profile();
        profile.android_id = identity.android_id.clone();
        profile.guid = identity.guid.clone();
        profile.device_id = identity.device_id.clone();
        profile.store_guid = challenge.store_guid.clone();
        profile.storefront = Some(challenge.storefront.clone());
        profile
    }

    impl StoreProvisioner for RecordingProvisioner {
        fn begin<'a>(
            &'a self,
            challenge: StoreProvisionChallenge,
        ) -> BoxFuture<'a, Result<Box<dyn StoreProvisioningSession>, NativeError>> {
            Box::pin(async move {
                self.begin_calls.fetch_add(1, Ordering::SeqCst);
                let profile = profile_from_challenge(&challenge);
                *lock_unpoison(&self.challenge) = Some(challenge);
                let request = StoreProvisionFinishRequest {
                    client_data: b"client-data".to_vec(),
                    guid: "STORE-GUID-1".to_owned(),
                };
                let session = RecordingProvisionSession {
                    request,
                    profile,
                    finish_seen: Arc::clone(&self.finish_seen),
                };
                Ok::<Box<dyn StoreProvisioningSession>, NativeError>(
                    Box::new(session) as Box<dyn StoreProvisioningSession>
                )
            })
        }

        fn provision<'a>(
            &'a self,
            request: StoreExplicitProvisionRequest,
        ) -> BoxFuture<'a, Result<DeviceProfile, NativeError>> {
            Box::pin(async move {
                self.explicit_calls.fetch_add(1, Ordering::SeqCst);
                let mut profile = test_profile();
                profile.android_id = request.identity.android_id.clone();
                profile.guid = request.identity.guid.clone();
                profile.device_id = request.identity.device_id.clone();
                profile.store_guid =
                    identity::store_guid_from_android_id(&request.identity.android_id);
                profile.storefront = Some(request.storefront.clone());
                Ok::<DeviceProfile, NativeError>(profile)
            })
        }
    }

    #[test]
    fn first_boot_sp_challenge_provisions_and_retries_with_amd_headers() {
        let dev_id = test_identity();
        let want_spim = b"SPIM-CHALLENGE-BYTES-347".to_vec();
        let want_spim_b64 = STANDARD.encode(&want_spim);
        let auth_calls = Arc::new(AtomicUsize::new(0));
        let calls_handler = Arc::clone(&auth_calls);
        let seen_amds: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let amds_handler = Arc::clone(&seen_amds);
        let http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    let body = bag_body(vec![
                        (
                            "authenticateAccount",
                            pstr("https://buy.itunes.apple.com/authenticate"),
                        ),
                        (
                            "amd-finish-provisioning",
                            pstr("https://auth.itunes.apple.com/auth/v1/otp/1.5/finish"),
                        ),
                    ]);
                    return Ok(plist_response(200, &decode_body_plist(&body), vec![]));
                }
                if request.url.contains("authenticate") {
                    let call = calls_handler.fetch_add(1, Ordering::SeqCst) + 1;
                    let amd = request.headers.get("X-Apple-AMD").unwrap_or("").to_owned();
                    let amd_m = request
                        .headers
                        .get("X-Apple-AMD-M")
                        .unwrap_or("")
                        .to_owned();
                    lock_unpoison(&amds_handler).push((amd, amd_m));
                    if call == 1 {
                        let doc = pdict(vec![
                            ("m-allowed", pbool(false)),
                            ("customerMessage", pstr("AMD-Action::SP")),
                        ]);
                        return Ok(plist_response(
                            200,
                            &doc,
                            vec![
                                (AMD_DATA_HEADER, want_spim_b64.as_str()),
                                (AMD_ACTION_HEADER, "SP"),
                            ],
                        ));
                    }
                    let doc = pdict(vec![
                        ("m-allowed", pbool(true)),
                        ("dsPersonId", pstr("777888")),
                        ("passwordToken", pstr("pt-after-sp")),
                    ]);
                    return Ok(plist_response(200, &doc, vec![]));
                }
                if request_path(&request.url).ends_with("/finish") {
                    let body = decode_body_plist(&request.body);
                    assert_eq!(
                        plist_string_field(&body, "clientData"),
                        STANDARD.encode(b"client-data")
                    );
                    assert_eq!(plist_string_field(&body, "guid"), "STORE-GUID-1");
                    let doc = pdict(vec![
                        ("transportKey", pdata(b"transport-key")),
                        ("settingInfo", pdata(b"setting-info")),
                    ]);
                    return Ok(plist_response(200, &doc, vec![]));
                }
                Err(NativeError::Protocol("unexpected test request".to_owned()))
            },
        ));
        let provisioner = Arc::new(RecordingProvisioner::new());
        let client = client_for(Arc::clone(&http), None)
            .with_provisioner(provisioner.clone())
            .with_entropy(Arc::new(FakeEntropy));
        let result = runtime()
            .block_on(
                client.start_login(
                    StoreLoginRequest::new("firstboot@example.com", "secret")
                        .with_device_identity(dev_id.clone())
                        .with_storefront("143465-2,29"),
                ),
            )
            .expect("first-boot login succeeds");
        assert_eq!(auth_calls.load(Ordering::SeqCst), 2);
        let state = match &result.outcome {
            StoreLoginOutcome::LoggedIn(state) => (**state).clone(),
            other => panic!("expected logged in, got {other:?}"),
        };
        assert_eq!(state.session.dsid, "777888");
        assert_eq!(state.session.password_token, "pt-after-sp");
        assert_eq!(state.session.machine_id.as_deref(), Some("MID80"));
        assert_eq!(state.session.storefront.as_deref(), Some("143465-2,29"));
        let adopted = state.profile.as_ref().expect("adopted profile");
        assert_eq!(adopted.guid, dev_id.guid);
        assert_eq!(adopted.android_id, dev_id.android_id);
        assert_eq!(adopted.storefront.as_deref(), Some("143465-2,29"));
        assert_eq!(provisioner.begin_calls.load(Ordering::SeqCst), 1);
        assert_eq!(provisioner.explicit_calls.load(Ordering::SeqCst), 0);
        let challenge = lock_unpoison(&provisioner.challenge)
            .clone()
            .expect("challenge recorded");
        assert_eq!(challenge.spim, want_spim);
        assert_eq!(challenge.storefront, "143465-2,29");
        assert_eq!(challenge.now_unix, 1_700_000_000);
        assert_eq!(
            challenge.local_user_hash,
            sha256_hex_lower(dev_id.device_id.as_bytes())
        );
        let mut injected = [0u8; 4];
        challenge
            .entropy
            .fill_bytes(&mut injected)
            .expect("injected entropy");
        assert_eq!(injected, [0, 1, 2, 3]);
        let finish = lock_unpoison(&provisioner.finish_seen)
            .clone()
            .expect("finish recorded");
        assert_eq!(finish.transport_key, b"transport-key".to_vec());
        assert_eq!(finish.setting_info, b"setting-info".to_vec());
        assert_eq!(finish.storefront, "143465-2,29");
        let amds = lock_unpoison(&seen_amds).clone();
        assert_eq!(amds.len(), 2);
        assert_eq!(
            amds[0],
            (String::new(), String::new()),
            "first-boot attempt 1 omits AMD headers"
        );
        assert!(
            !amds[1].0.is_empty() && !amds[1].1.is_empty(),
            "retry after SP carries AMD headers"
        );
        assert!(amds[1].0.starts_with("OTP-"));
        assert_eq!(amds[1].1, "MID80");
    }

    #[test]
    fn sp_challenge_helpers_and_existing_profile_skip_provisioner() {
        let doc_header = pdict(vec![("customerMessage", pstr("AMD-Action::SP: details"))]);
        let headers = StoreHeaders::from_pairs([(AMD_ACTION_HEADER, " sp ")]);
        assert!(is_sp_challenge(&doc_header, &StoreHeaders::new()));
        assert!(is_sp_challenge(&pdict(vec![]), &headers));
        assert!(!is_sp_challenge(
            &pdict(vec![("customerMessage", pstr("nope"))]),
            &StoreHeaders::new()
        ));
        let spim_plist = pdict(vec![("spim", pdata(b"plist-spim"))]);
        assert_eq!(
            extract_spim(&spim_plist, &StoreHeaders::new()).expect("plist spim"),
            b"plist-spim".to_vec()
        );
        let header_spim = STANDARD.encode(b"header-spim");
        let spim_header = StoreHeaders::from_pairs([(AMD_DATA_HEADER, header_spim.as_str())]);
        assert_eq!(
            extract_spim(&pdict(vec![]), &spim_header).expect("header spim"),
            b"header-spim".to_vec()
        );
        let b64_doc = pdict(vec![("spim", pstr("aGVhZGVyLXNwaW0="))]);
        assert_eq!(
            extract_spim(&b64_doc, &StoreHeaders::new()).expect("base64 spim"),
            b"header-spim".to_vec()
        );
        assert!(extract_spim(&pdict(vec![]), &StoreHeaders::new()).is_err());
        let bad_header = StoreHeaders::from_pairs([(AMD_DATA_HEADER, "%%%bad")]);
        assert!(matches!(
            extract_spim(&pdict(vec![]), &bad_header),
            Err(NativeError::Protocol(_))
        ));

        let provisioner = Arc::new(RecordingProvisioner::new());
        let http = Arc::new(FakeHttp::new(
            |request: &StoreHttpRequest, _index: usize| -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response(
                        "https://buy.itunes.apple.com/authenticate",
                    ));
                }
                let spim_b64 = STANDARD.encode(b"spim-payload");
                let doc = pdict(vec![
                    ("m-allowed", pbool(false)),
                    ("customerMessage", pstr("AMD-Action::SP")),
                ]);
                Ok(plist_response(
                    200,
                    &doc,
                    vec![
                        (AMD_DATA_HEADER, spim_b64.as_str()),
                        (AMD_ACTION_HEADER, "SP"),
                    ],
                ))
            },
        ));
        let client = client_for(http, None).with_provisioner(provisioner.clone());
        let err = runtime()
            .block_on(
                client.start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile()),
                ),
            )
            .expect_err("existing profile must not reprovision");
        match &err {
            NativeError::AuthenticationFailed(message) => {
                assert!(message.contains("AMD-Action::SP"));
            }
            other => panic!("expected AuthenticationFailed, got {other:?}"),
        }
        assert_eq!(provisioner.begin_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn login_without_sp_runs_explicit_provisioning_fallback() {
        let identity = test_identity();
        let http = Arc::new(FakeHttp::new(
            |request: &StoreHttpRequest, _index: usize| -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response(
                        "https://buy.itunes.apple.com/authenticate",
                    ));
                }
                let doc = pdict(vec![
                    ("m-allowed", pbool(true)),
                    ("dsPersonId", pstr("424242")),
                    ("passwordToken", pstr("explicit-token")),
                ]);
                Ok(plist_response(200, &doc, vec![]))
            },
        ));
        let provisioner = Arc::new(RecordingProvisioner::new());
        let client = client_for(http, None).with_provisioner(provisioner.clone());
        let result = runtime()
            .block_on(
                client.start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_device_identity(identity.clone())
                        .with_storefront("143465-2,29"),
                ),
            )
            .expect("login succeeds");
        let state = match &result.outcome {
            StoreLoginOutcome::LoggedIn(state) => (**state).clone(),
            other => panic!("expected logged in, got {other:?}"),
        };
        assert_eq!(provisioner.begin_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provisioner.explicit_calls.load(Ordering::SeqCst), 1);
        let profile = state.profile.as_ref().expect("explicit profile");
        assert_eq!(profile.guid, identity.guid);
        assert_eq!(profile.android_id, identity.android_id);
        assert_eq!(profile.storefront.as_deref(), Some("143465-2,29"));
        assert_eq!(state.session.storefront.as_deref(), Some("143465-2,29"));
    }

    #[test]
    fn api_token_and_media_token_exchange_match_reference() {
        let api_jwt = make_jwt(&json!({"exp": 1_900_000_000}));
        let api_jwt_handler = api_jwt.clone();
        let http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request_path(&request.url).ends_with("/apiToken") {
                    return Ok(json_response(
                        200,
                        &format!("{{\"token\":\"{api_jwt_handler}\"}}"),
                    ));
                }
                if request_path(&request.url).ends_with("/apiTokenEmpty") {
                    return Ok(json_response(200, "{\"token\":\"\"}"));
                }
                if request_path(&request.url).ends_with("/apiTokenForbidden") {
                    return Ok(json_response(403, "{}"));
                }
                if request_path(&request.url).ends_with("/createMusicToken") {
                    return Ok(json_response(200, "{\"token\":\"MUT_LIVE_TOKEN\"}"));
                }
                if request_path(&request.url).ends_with("/createMusicTokenMedia") {
                    return Ok(json_response(200, "{\"media-user-token\":\"MUT_HYPHEN\"}"));
                }
                if request_path(&request.url).ends_with("/createMusicTokenRefused") {
                    return Ok(json_response(
                        200,
                        "{\"failureType\":\"2002\",\"customerMessage\":\"Session expired\"}",
                    ));
                }
                if request_path(&request.url).ends_with("/createMusicTokenInactive") {
                    return Ok(json_response(
                        200,
                        "{\"failureType\":\"5113\",\"customerMessage\":\"Subscription inactive\"}",
                    ));
                }
                Err(NativeError::Protocol(
                    "unexpected token test request".to_owned(),
                ))
            },
        ));
        let signer = Arc::new(RecordingSigner::default());
        let client = client_for(Arc::clone(&http), Some(Arc::clone(&signer)));
        seeded_token_bag(
            &client,
            "https://buy.itunes.test/apiToken",
            "https://buy.itunes.test/createMusicToken",
        );
        let mut state = test_state();
        // Missing profile.storefront must fall back to the session storefront.
        if let Some(profile) = state.profile.as_mut() {
            profile.storefront = None;
        }
        let api_token = runtime()
            .block_on(client.exchange_api_token(&mut state, None, 1))
            .expect("api token");
        assert_eq!(api_token, api_jwt);
        let seen = http.seen();
        assert_eq!(seen.len(), 1);
        let api_request = &seen[0];
        assert_eq!(api_request.method, "GET");
        assert_eq!(
            api_request.url,
            "https://buy.itunes.test/apiToken?clientId=musicAndroid&version=1"
        );
        assert_eq!(api_request.headers.get("Content-Type"), None);
        assert_eq!(api_request.headers.get("Accept"), Some("*/*"));
        assert_eq!(api_request.headers.get("X-Dsid"), Some("10002000300"));
        assert_eq!(api_request.headers.get("X-Token"), Some("PT_SECRET"));
        assert_eq!(
            api_request.headers.get("X-Apple-Store-Front"),
            Some("143462-1,31")
        );
        assert_eq!(api_request.headers.get("X-Apple-AMD-M"), Some("MID80"));
        let expected_sig = signature_header_value(0);
        assert_eq!(
            api_request.headers.get("X-Apple-ActionSignature"),
            Some(expected_sig.as_str())
        );
        assert!(api_request.body.is_empty());
        let signed_inputs = signer.inputs();
        assert_eq!(signed_inputs.len(), 1);
        assert_eq!(
            signed_inputs[0],
            b"143462-1,31MID8010002000300musicAndroid".to_vec()
        );

        let media_token = runtime()
            .block_on(client.exchange_media_user_token(
                &mut state,
                &api_token,
                Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
                None,
                None,
            ))
            .expect("media token");
        assert_eq!(media_token, "MUT_LIVE_TOKEN");
        let seen = http.seen();
        assert_eq!(seen.len(), 2);
        let create_request = &seen[1];
        assert_eq!(create_request.method, "POST");
        assert_eq!(
            create_request.url,
            "https://buy.itunes.test/createMusicToken"
        );
        assert_eq!(
            create_request.headers.get("X-Apple-ActionSignature"),
            None,
            "createMusicToken must not send X-Apple-ActionSignature"
        );
        let content_type = create_request.headers.get("Content-Type").unwrap_or("");
        assert!(content_type.starts_with("application/json"));
        assert_eq!(
            create_request.headers.get("X-Apple-Requesting-Bundle-Id"),
            Some(DEFAULT_BUNDLE_ID)
        );
        assert_eq!(
            create_request
                .headers
                .get("X-Apple-Requesting-Bundle-Version"),
            Some(DEFAULT_AGENT)
        );
        assert_eq!(
            create_request.headers.get("Accept"),
            Some("application/json")
        );
        assert_eq!(create_request.headers.get("X-Dsid"), Some("10002000300"));
        assert_eq!(create_request.headers.get("X-Token"), Some("PT_SECRET"));
        let body: JsonValue = serde_json::from_slice(&create_request.body).expect("json body");
        assert_eq!(
            body.get("guid").and_then(JsonValue::as_str),
            Some("GUID-TEST")
        );
        assert_eq!(
            body.get("assertion").and_then(JsonValue::as_str),
            Some(api_token.as_str())
        );
        assert_eq!(
            body.get("tcc-acceptance-date").and_then(JsonValue::as_str),
            Some("1700000000000")
        );
        assert_eq!(
            signer.inputs().len(),
            1,
            "createMusicToken must not invoke the signer"
        );

        client.seed_bag(StoreUrlBag::from_pairs([
            (
                "sf-api-token-service-url",
                "https://buy.itunes.test/apiToken",
            ),
            (
                "createMusicToken",
                "https://buy.itunes.test/createMusicTokenMedia",
            ),
        ]));
        let hyphen = runtime()
            .block_on(client.exchange_media_user_token(&mut state, &api_token, None, None, None))
            .expect("hyphen media token");
        assert_eq!(hyphen, "MUT_HYPHEN");

        client.seed_bag(StoreUrlBag::from_pairs([
            (
                "sf-api-token-service-url",
                "https://buy.itunes.test/apiToken",
            ),
            (
                "createMusicToken",
                "https://buy.itunes.test/createMusicTokenRefused",
            ),
        ]));
        let refused = runtime()
            .block_on(client.exchange_media_user_token(&mut state, &api_token, None, None, None))
            .expect_err("refused media token");
        assert_eq!(refused, NativeError::SessionExpired);

        client.seed_bag(StoreUrlBag::from_pairs([
            (
                "sf-api-token-service-url",
                "https://buy.itunes.test/apiToken",
            ),
            (
                "createMusicToken",
                "https://buy.itunes.test/createMusicTokenInactive",
            ),
        ]));
        let inactive = runtime()
            .block_on(client.exchange_media_user_token(&mut state, &api_token, None, None, None))
            .expect_err("inactive media token");
        assert_eq!(inactive, NativeError::SubscriptionInactive);

        client.seed_bag(StoreUrlBag::from_pairs([
            (
                "sf-api-token-service-url",
                "https://buy.itunes.test/apiTokenForbidden",
            ),
            (
                "createMusicToken",
                "https://buy.itunes.test/createMusicToken",
            ),
        ]));
        let forbidden = runtime()
            .block_on(client.exchange_api_token(&mut state, None, 1))
            .expect_err("forbidden api token");
        assert_eq!(forbidden, NativeError::SessionExpired);

        client.seed_bag(StoreUrlBag::from_pairs([
            (
                "sf-api-token-service-url",
                "https://buy.itunes.test/apiTokenEmpty",
            ),
            (
                "createMusicToken",
                "https://buy.itunes.test/createMusicToken",
            ),
        ]));
        let empty = runtime()
            .block_on(client.exchange_api_token(&mut state, None, 1))
            .expect_err("empty api token");
        assert_eq!(empty, NativeError::Unauthorized);
    }

    #[test]
    fn media_token_caching_freshness_persistence_and_reject() {
        let now_handle = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(1_700_000_000)));
        let clock_handle = Arc::clone(&now_handle);
        let clock: StoreClock = Arc::new(move || lock_unpoison(&clock_handle).clone());
        let api_jwt = make_jwt(&json!({"exp": 1_900_000_000}));
        let api_jwt_handler = api_jwt.clone();
        let api_calls = Arc::new(AtomicUsize::new(0));
        let api_calls_handler = Arc::clone(&api_calls);
        let media_calls = Arc::new(AtomicUsize::new(0));
        let media_calls_handler = Arc::clone(&media_calls);
        let http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request_path(&request.url).ends_with("/apiToken") {
                    api_calls_handler.fetch_add(1, Ordering::SeqCst);
                    return Ok(json_response(
                        200,
                        &format!("{{\"token\":\"{api_jwt_handler}\"}}"),
                    ));
                }
                if request_path(&request.url).ends_with("/createMusicToken") {
                    let call = media_calls_handler.fetch_add(1, Ordering::SeqCst) + 1;
                    return Ok(json_response(200, &format!("{{\"token\":\"MUT_{call}\"}}")));
                }
                Err(NativeError::Protocol(
                    "unexpected token test request".to_owned(),
                ))
            },
        ));
        let client = StoreAuthClient::new(Arc::clone(&http) as Arc<dyn StoreHttp>)
            .with_clock(clock)
            .with_device_crypto(Arc::new(FakeCrypto))
            .with_signer(Arc::new(RecordingSigner::default()));
        seeded_token_bag(
            &client,
            "https://buy.itunes.test/apiToken",
            "https://buy.itunes.test/createMusicToken",
        );
        let mut state = test_state();
        let dir = temp_dir("tokens");
        state.save_session(&dir).expect("save session");
        let first = runtime()
            .block_on(client.ensure_media_user_token(&mut state, Some(&dir), false))
            .expect("first media token");
        assert_eq!(first.music_token.expose(), "MUT_1");
        assert_eq!(api_calls.load(Ordering::SeqCst), 1);
        assert_eq!(media_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            first.refreshed_at,
            UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        );
        assert_eq!(
            first.next_refresh_at,
            UNIX_EPOCH + Duration::from_secs(1_700_000_000 + 12 * 3600)
        );
        assert_eq!(
            first.stale_after,
            UNIX_EPOCH + Duration::from_secs(1_700_000_000 + 24 * 3600)
        );
        assert!(first.is_fresh_at(UNIX_EPOCH + Duration::from_secs(1_700_000_000)));
        assert!(first.is_usable_at(UNIX_EPOCH + Duration::from_secs(1_700_000_000 + 12 * 3600 + 1)));
        assert!(!first.is_usable_at(UNIX_EPOCH + Duration::from_secs(1_700_000_000 + 24 * 3600)));
        let token_debug = format!("{first:?}");
        assert!(
            !token_debug.contains("MUT_1"),
            "media token leaked: {token_debug}"
        );
        let loaded = session_store::load_session(&dir).expect("load persisted session");
        assert_eq!(loaded.media_user_token.as_deref(), None);
        assert_eq!(loaded.api_token.as_deref(), None);
        assert_eq!(loaded.api_token_expires_at, None);
        assert_eq!(loaded.media_user_token_acquired_at, None);
        let raw_session = fs::read_to_string(session_store::session_path(&dir)).expect("session file");
        assert!(!raw_session.contains("MUT_1"));
        assert!(!raw_session.contains(&api_jwt));
        assert_eq!(loaded.dsid, "10002000300");
        assert_eq!(loaded.password_token, "PT_SECRET");

        *lock_unpoison(&now_handle) = UNIX_EPOCH + Duration::from_secs(1_700_000_000 + 13 * 3600);
        let refreshed = runtime()
            .block_on(client.ensure_media_user_token(&mut state, Some(&dir), false))
            .expect("refreshed token after 12h hint");
        assert_eq!(refreshed.music_token.expose(), "MUT_2");
        assert_eq!(api_calls.load(Ordering::SeqCst), 2);
        assert_eq!(media_calls.load(Ordering::SeqCst), 2);
        let loaded2 = session_store::load_session(&dir).expect("load refreshed session");
        assert_eq!(loaded2.media_user_token.as_deref(), None);
        assert_eq!(loaded2.media_user_token_acquired_at, None);

        let forced = runtime()
            .block_on(client.ensure_media_user_token(&mut state, Some(&dir), true))
            .expect("forced token");
        assert_eq!(forced.music_token.expose(), "MUT_3");
        assert_eq!(media_calls.load(Ordering::SeqCst), 3);

        client
            .clear_rejected_media_token(&mut state, "MUT_3", Some(&dir))
            .expect("reject media token");
        assert!(state.session.media_user_token.is_none());
        assert!(state.session.media_user_token_acquired_at.is_none());
        assert!(state.session.api_token.is_some());
        let loaded3 = session_store::load_session(&dir).expect("load rejected session");
        assert_eq!(loaded3.media_user_token, None);
        assert_eq!(loaded3.api_token.as_deref(), None);
        state.session.media_user_token = Some("MUT_OTHER".to_owned());
        client
            .clear_rejected_media_token(&mut state, "MUT_X", Some(&dir))
            .expect("mismatched reject is a no-op");
        assert_eq!(state.session.media_user_token.as_deref(), Some("MUT_OTHER"));

        let mapped = state.media_token(&first);
        assert_eq!(mapped.region, "jp");
        assert_eq!(mapped.account_id, account_id_for("user@example.com"));
        assert_eq!(mapped.account_name, "user@example.com");
        let public = first.clone().into_media_token("acct-1", "User");
        assert_eq!(public.account_id, "acct-1");
        assert_eq!(public.account_name, "User");
        assert_eq!(public.region, "jp");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_media_token_without_acquisition_time_anchors_fixed_deadlines() {
        let now_handle = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(1_700_000_000)));
        let clock_handle = Arc::clone(&now_handle);
        let clock: StoreClock = Arc::new(move || lock_unpoison(&clock_handle).clone());
        let api_jwt = make_jwt(&json!({"exp": 1_900_000_000}));
        let api_jwt_handler = api_jwt.clone();
        let create_calls = Arc::new(AtomicUsize::new(0));
        let create_calls_handler = Arc::clone(&create_calls);
        let http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request_path(&request.url).ends_with("/apiToken") {
                    return Ok(json_response(
                        200,
                        &format!("{{\"token\":\"{api_jwt_handler}\"}}"),
                    ));
                }
                if request_path(&request.url).ends_with("/createMusicToken") {
                    create_calls_handler.fetch_add(1, Ordering::SeqCst);
                    return Ok(json_response(200, "{\"token\":\"MUT_FIXED\"}"));
                }
                Err(NativeError::Protocol(
                    "unexpected legacy token request".to_owned(),
                ))
            },
        ));
        let client = StoreAuthClient::new(Arc::clone(&http) as Arc<dyn StoreHttp>)
            .with_clock(clock)
            .with_device_crypto(Arc::new(FakeCrypto))
            .with_signer(Arc::new(RecordingSigner::default()));
        seeded_token_bag(
            &client,
            "https://buy.itunes.test/apiToken",
            "https://buy.itunes.test/createMusicToken",
        );
        let mut session = SessionRecord::new("10002000300", "PT_SECRET");
        session.storefront = Some("143462-1,31".to_owned());
        session.media_user_token = Some("MUT_OLD".to_owned());
        session.media_user_token_acquired_at = None;
        let mut state =
            StoreSessionState::from_session(session, Some(test_profile()), "user@example.com");
        let first = runtime()
            .block_on(client.ensure_media_user_token(&mut state, None, false))
            .expect("legacy cached token");
        assert_eq!(first.music_token.expose(), "MUT_OLD");
        assert_eq!(first.refreshed_at, UNIX_EPOCH);
        assert_eq!(
            first.next_refresh_at,
            UNIX_EPOCH + Duration::from_secs(1_700_000_000 + 12 * 3600)
        );
        assert_eq!(
            first.stale_after,
            UNIX_EPOCH + Duration::from_secs(1_700_000_000 + 24 * 3600)
        );
        assert_eq!(create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(state.media_token_anchor_unix, Some(1_700_000_000.0));

        *lock_unpoison(&now_handle) = UNIX_EPOCH + Duration::from_secs(1_700_000_000 + 3600);
        let second = runtime()
            .block_on(client.ensure_media_user_token(&mut state, None, false))
            .expect("legacy cached token later");
        assert_eq!(second.music_token.expose(), "MUT_OLD");
        assert_eq!(
            second.next_refresh_at, first.next_refresh_at,
            "refresh hint must stay fixed"
        );
        assert_eq!(
            second.stale_after, first.stale_after,
            "stale deadline must stay fixed"
        );
        assert_eq!(create_calls.load(Ordering::SeqCst), 0);

        *lock_unpoison(&now_handle) =
            UNIX_EPOCH + Duration::from_secs(1_700_000_000 + 24 * 3600 + 1);
        let refreshed = runtime()
            .block_on(client.ensure_media_user_token(&mut state, None, false))
            .expect("legacy token refreshed after stale window");
        assert_eq!(refreshed.music_token.expose(), "MUT_FIXED");
        assert_eq!(create_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.media_token_anchor_unix, None);
        assert_eq!(
            state.session.media_user_token_acquired_at,
            Some(1_700_000_000.0 + 24.0 * 3600.0 + 1.0)
        );
    }

    #[test]
    fn unsigned_bag_get_retries_transient_eof_once_and_stops_at_two() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_handler = Arc::clone(&attempts);
        let http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    let attempt = attempts_handler.fetch_add(1, Ordering::SeqCst);
                    if attempt == 0 {
                        return Err(NativeError::Network("EOF".to_owned()));
                    }
                    return Ok(auth_bag_response(
                        "https://buy.itunes.apple.com/authenticate",
                    ));
                }
                Err(NativeError::Protocol("unexpected test request".to_owned()))
            },
        ));
        let client = client_for(http, None);
        let bag = runtime()
            .block_on(client.load_bag())
            .expect("bag after single EOF");
        assert_eq!(
            bag.authenticate_account_url(),
            Some("https://buy.itunes.apple.com/authenticate")
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        let persistent_attempts = Arc::new(AtomicUsize::new(0));
        let persistent_handler = Arc::clone(&persistent_attempts);
        let persistent_http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    persistent_handler.fetch_add(1, Ordering::SeqCst);
                    return Err(NativeError::Network("unexpected EOF".to_owned()));
                }
                Err(NativeError::Protocol("unexpected test request".to_owned()))
            },
        ));
        let persistent_client = client_for(persistent_http, None);
        let err = runtime()
            .block_on(persistent_client.load_bag())
            .expect_err("persistent EOF");
        match &err {
            NativeError::Network(message) => {
                assert!(message.contains("unexpected EOF"), "{message}");
            }
            other => panic!("expected Network, got {other:?}"),
        }
        assert_eq!(persistent_attempts.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn signed_get_retries_transient_eof_with_fresh_signatures_and_post_does_not() {
        let api_jwt = make_jwt(&json!({"exp": 1_900_000_000}));
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_handler = Arc::clone(&attempts);
        let jwt_handler = api_jwt.clone();
        let http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("/apiToken") {
                    let attempt = attempts_handler.fetch_add(1, Ordering::SeqCst);
                    if attempt == 0 {
                        return Err(NativeError::Network("unexpected EOF".to_owned()));
                    }
                    return Ok(json_response(
                        200,
                        &format!("{{\"token\":\"{jwt_handler}\"}}"),
                    ));
                }
                Err(NativeError::Protocol("unexpected test request".to_owned()))
            },
        ));
        let signer = Arc::new(RecordingSigner::default());
        let client = client_for(Arc::clone(&http), Some(Arc::clone(&signer)));
        seeded_token_bag(
            &client,
            "https://buy.itunes.test/apiToken",
            "https://buy.itunes.test/createMusicToken",
        );
        let mut state = test_state();
        let token = runtime()
            .block_on(client.exchange_api_token(&mut state, None, 1))
            .expect("retry succeeds");
        assert_eq!(token, api_jwt);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        let seen = http.seen();
        assert_eq!(seen.len(), 2);
        let sig0 = seen[0]
            .headers
            .get("X-Apple-ActionSignature")
            .expect("first signature")
            .to_owned();
        let sig1 = seen[1]
            .headers
            .get("X-Apple-ActionSignature")
            .expect("second signature")
            .to_owned();
        assert!(!sig0.is_empty() && !sig1.is_empty() && sig0 != sig1);
        assert_eq!(sig0, signature_header_value(0));
        assert_eq!(sig1, signature_header_value(1));
        let inputs = signer.inputs();
        assert_eq!(inputs.len(), 2);
        assert_eq!(inputs[0], inputs[1]);

        let persistent_attempts = Arc::new(AtomicUsize::new(0));
        let persistent_handler = Arc::clone(&persistent_attempts);
        let http_persistent = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("/apiToken") {
                    persistent_handler.fetch_add(1, Ordering::SeqCst);
                    return Err(NativeError::Network("unexpected EOF".to_owned()));
                }
                Err(NativeError::Protocol("unexpected test request".to_owned()))
            },
        ));
        let client_persistent = client_for(http_persistent, None);
        seeded_token_bag(
            &client_persistent,
            "https://buy.itunes.test/apiToken",
            "https://buy.itunes.test/createMusicToken",
        );
        let mut state_persistent = test_state();
        let persistent_err = runtime()
            .block_on(client_persistent.exchange_api_token(&mut state_persistent, None, 1))
            .expect_err("persistent EOF");
        match &persistent_err {
            NativeError::Network(message) => {
                assert!(message.contains("unexpected EOF"), "{message}");
            }
            other => panic!("expected Network, got {other:?}"),
        }
        assert_eq!(persistent_attempts.load(Ordering::SeqCst), 2);

        let post_attempts = Arc::new(AtomicUsize::new(0));
        let post_handler = Arc::clone(&post_attempts);
        let http_post = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("/createMusicToken") {
                    post_handler.fetch_add(1, Ordering::SeqCst);
                    return Err(NativeError::Network("unexpected EOF".to_owned()));
                }
                Err(NativeError::Protocol("unexpected test request".to_owned()))
            },
        ));
        let client_post = client_for(http_post, None);
        seeded_token_bag(
            &client_post,
            "https://buy.itunes.test/apiToken",
            "https://buy.itunes.test/createMusicToken",
        );
        let mut state_post = test_state();
        let post_jwt = make_jwt(&json!({"exp": 1_900_000_000}));
        let post_err = runtime()
            .block_on(client_post.exchange_media_user_token(
                &mut state_post,
                &post_jwt,
                None,
                None,
                None,
            ))
            .expect_err("POST EOF");
        match &post_err {
            NativeError::Network(message) => {
                assert!(message.contains("unexpected EOF"), "{message}");
            }
            other => panic!("expected Network, got {other:?}"),
        }
        assert_eq!(post_attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn login_follows_redirects_and_rejects_redirect_loops() {
        let http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response("https://auth.example/start"));
                }
                match request_path(&request.url) {
                    "/start" => {
                        let mut headers = StoreHeaders::new();
                        headers.set("Location", "/next");
                        headers.append("Set-Cookie", "redirected=yes; Path=/");
                        Ok(StoreHttpResponse {
                            status: 302,
                            headers,
                            body: Vec::new(),
                            url: request.url.clone(),
                        })
                    }
                    "/next" => {
                        let mut headers = StoreHeaders::new();
                        headers.set("Location", "https://auth.example/final");
                        Ok(StoreHttpResponse {
                            status: 307,
                            headers,
                            body: Vec::new(),
                            url: request.url.clone(),
                        })
                    }
                    "/final" => {
                        assert_eq!(request.headers.get("Cookie"), Some("redirected=yes"));
                        let doc = pdict(vec![
                            ("m-allowed", pbool(true)),
                            ("dsPersonId", pstr("13579")),
                            ("passwordToken", pstr("redirect-token")),
                        ]);
                        Ok(plist_response(200, &doc, vec![]))
                    }
                    _ => Err(NativeError::Protocol(
                        "unexpected redirect request".to_owned(),
                    )),
                }
            },
        ));
        let client = client_for(Arc::clone(&http), None);
        let result = runtime()
            .block_on(client.start_login(
                StoreLoginRequest::new("user@example.com", "pw").with_profile(test_profile()),
            ))
            .expect("redirect login succeeds");
        assert!(matches!(result.outcome, StoreLoginOutcome::LoggedIn(_)));
        let seen = http.seen();
        let auth_urls: Vec<String> = seen
            .iter()
            .filter(|request| !request.url.contains("bag.xml"))
            .map(|request| request.url.clone())
            .collect();
        assert_eq!(
            auth_urls,
            vec![
                "https://auth.example/start".to_owned(),
                "https://auth.example/next".to_owned(),
                "https://auth.example/final".to_owned(),
            ]
        );

        let loop_http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response("https://auth.example/loop"));
                }
                let mut headers = StoreHeaders::new();
                headers.set("Location", "/loop");
                Ok(StoreHttpResponse {
                    status: 302,
                    headers,
                    body: Vec::new(),
                    url: request.url.clone(),
                })
            },
        ));
        let loop_client = client_for(loop_http, None);
        let err = runtime()
            .block_on(loop_client.start_login(
                StoreLoginRequest::new("user@example.com", "pw").with_profile(test_profile()),
            ))
            .expect_err("redirect loop rejected");
        match &err {
            NativeError::Protocol(message) => assert!(message.contains("redirect")),
            other => panic!("expected Protocol, got {other:?}"),
        }

        let evil_http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response("https://auth.example/start"));
                }
                let mut headers = StoreHeaders::new();
                headers.set("Location", "https://evil.example/steal");
                Ok(StoreHttpResponse {
                    status: 302,
                    headers,
                    body: Vec::new(),
                    url: request.url.clone(),
                })
            },
        ));
        let evil_client = client_for(Arc::clone(&evil_http), None);
        let err = runtime()
            .block_on(evil_client.start_login(
                StoreLoginRequest::new("user@example.com", "pw").with_profile(test_profile()),
            ))
            .expect_err("cross-host redirect rejected");
        assert!(matches!(&err, NativeError::Protocol(message) if message.contains("redirect")));
        assert!(evil_http
            .seen()
            .iter()
            .all(|request| !request.url.contains("evil.example")));

        let slash_http = Arc::new(FakeHttp::new(
            move |request: &StoreHttpRequest,
                  _index: usize|
                  -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response("https://auth.example/start"));
                }
                let mut headers = StoreHeaders::new();
                headers.set("Location", r"https://evil.com\@apple.com/path");
                Ok(StoreHttpResponse {
                    status: 302,
                    headers,
                    body: Vec::new(),
                    url: request.url.clone(),
                })
            },
        ));
        let slash_client = client_for(Arc::clone(&slash_http), None);
        let err = runtime()
            .block_on(slash_client.start_login(
                StoreLoginRequest::new("user@example.com", "pw").with_profile(test_profile()),
            ))
            .expect_err("backslash-userinfo redirect rejected");
        assert!(matches!(&err, NativeError::Protocol(message) if message.contains("redirect")));
        assert!(slash_http
            .seen()
            .iter()
            .all(|request| !request.url.contains("evil.com")));
    }

    #[test]
    fn malformed_inputs_never_leak_secrets_or_panic() {
        let malformed_bag = Arc::new(FakeHttp::new(
            |request: &StoreHttpRequest, _index: usize| -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(StoreHttpResponse {
                        status: 200,
                        headers: StoreHeaders::new(),
                        body: b"not a bag".to_vec(),
                        url: request.url.clone(),
                    });
                }
                Err(NativeError::Protocol("unexpected test request".to_owned()))
            },
        ));
        let client = client_for(malformed_bag, None);
        let err = runtime()
            .block_on(
                client.start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile()),
                ),
            )
            .expect_err("malformed bag");
        match &err {
            NativeError::Protocol(message) => {
                assert!(message.contains("decode url bag"));
                assert!(!message.contains("pw-secret"));
            }
            other => panic!("expected Protocol, got {other:?}"),
        }

        let malformed_reply = Arc::new(FakeHttp::new(
            |request: &StoreHttpRequest, _index: usize| -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response(
                        "https://buy.itunes.apple.com/authenticate",
                    ));
                }
                Ok(StoreHttpResponse {
                    status: 200,
                    headers: StoreHeaders::new(),
                    body: b"<plist><dict><key>broken".to_vec(),
                    url: request.url.clone(),
                })
            },
        ));
        let client = client_for(malformed_reply, None);
        let err = runtime()
            .block_on(
                client.start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile()),
                ),
            )
            .expect_err("malformed login reply");
        match &err {
            NativeError::Protocol(message) => {
                assert!(message.contains("decode store login reply"));
                assert!(!message.contains("pw-secret"));
            }
            other => panic!("expected Protocol, got {other:?}"),
        }

        let missing_auth = Arc::new(FakeHttp::new(
            |_request: &StoreHttpRequest,
             _index: usize|
             -> Result<StoreHttpResponse, NativeError> {
                let bag = pdict(vec![(
                    "urlBag",
                    pdict(vec![("storeFrontId", pstr("143441"))]),
                )]);
                Ok(plist_response(200, &bag, vec![]))
            },
        ));
        let client = client_for(missing_auth, None);
        let err = runtime()
            .block_on(
                client.start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile()),
                ),
            )
            .expect_err("missing auth url");
        match &err {
            NativeError::Protocol(message) => {
                assert!(message.contains("authenticateAccount"));
                assert!(!message.contains("pw-secret"));
            }
            other => panic!("expected Protocol, got {other:?}"),
        }

        let non_https = Arc::new(FakeHttp::new(
            |request: &StoreHttpRequest, _index: usize| -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response(
                        "http://buy.itunes.apple.com/authenticate",
                    ));
                }
                Err(NativeError::Protocol("unexpected test request".to_owned()))
            },
        ));
        let client = client_for(non_https, None);
        let err = runtime()
            .block_on(
                client.start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile()),
                ),
            )
            .expect_err("non-https auth url");
        assert!(matches!(err, NativeError::Protocol(_)));

        let unused = client_for(Arc::new(FakeHttp::new(unexpected_http)), None);
        assert_eq!(
            runtime()
                .block_on(
                    unused.start_login(StoreLoginRequest::new("user:bad@example.com", "pw-secret"))
                )
                .expect_err("colon in username"),
            NativeError::CredentialsUnusable
        );
        assert_eq!(
            runtime()
                .block_on(
                    unused.start_login(StoreLoginRequest::new("user@example.com", "pw\nsecret"))
                )
                .expect_err("newline in password"),
            NativeError::CredentialsUnusable
        );
        assert_eq!(
            runtime()
                .block_on(unused.start_login(StoreLoginRequest::new("", "pw-secret")))
                .expect_err("empty username"),
            NativeError::CredentialsUnusable
        );

        let server_error = Arc::new(FakeHttp::new(
            |request: &StoreHttpRequest, _index: usize| -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response(
                        "https://buy.itunes.apple.com/authenticate",
                    ));
                }
                Ok(StoreHttpResponse {
                    status: 503,
                    headers: StoreHeaders::new(),
                    body: Vec::new(),
                    url: request.url.clone(),
                })
            },
        ));
        let client = client_for(server_error, None);
        let err = runtime()
            .block_on(
                client.start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile()),
                ),
            )
            .expect_err("HTTP 503");
        match &err {
            NativeError::Protocol(message) => {
                assert!(message.contains("store authentication HTTP 503"));
                assert!(!message.contains("pw-secret"));
            }
            other => panic!("expected Protocol, got {other:?}"),
        }
        let unauthorized = Arc::new(FakeHttp::new(
            |request: &StoreHttpRequest, _index: usize| -> Result<StoreHttpResponse, NativeError> {
                if request.url.contains("bag.xml") {
                    return Ok(auth_bag_response(
                        "https://buy.itunes.apple.com/authenticate",
                    ));
                }
                Ok(StoreHttpResponse {
                    status: 401,
                    headers: StoreHeaders::new(),
                    body: Vec::new(),
                    url: request.url.clone(),
                })
            },
        ));
        let client = client_for(unauthorized, None);
        let err = runtime()
            .block_on(
                client.start_login(
                    StoreLoginRequest::new("user@example.com", "pw-secret")
                        .with_profile(test_profile()),
                ),
            )
            .expect_err("HTTP 401");
        match &err {
            NativeError::AuthenticationFailed(message) => {
                assert!(message.contains("store authentication HTTP 401"));
                assert!(!message.contains("pw-secret"));
            }
            other => panic!("expected AuthenticationFailed, got {other:?}"),
        }

        let debug_request = StoreHttpRequest {
            method: "POST".to_owned(),
            url: "https://auth.example/path?token=url-secret".to_owned(),
            headers: StoreHeaders::from_pairs([("X-Token", "header-secret")]),
            body: b"body-secret".to_vec(),
            follow_redirects: false,
            timeout: Duration::from_secs(30),
        };
        let debug = format!("{debug_request:?}");
        assert!(!debug.contains("url-secret"));
        assert!(!debug.contains("header-secret"));
        assert!(!debug.contains("body-secret"));
        let debug_response = StoreHttpResponse {
            status: 200,
            headers: StoreHeaders::from_pairs([("Set-Cookie", "cookie-secret")]),
            body: b"token-secret".to_vec(),
            url: "https://auth.example/?token=url-secret".to_owned(),
        };
        let debug = format!("{debug_response:?}");
        assert!(!debug.contains("cookie-secret"));
        assert!(!debug.contains("token-secret"));
        assert!(!debug.contains("url-secret"));
        let debug_login = format!(
            "{:?}",
            StoreLoginRequest::new("user@example.com", "pw-secret").with_two_factor_code("123456")
        );
        assert!(!debug_login.contains("pw-secret"));
        assert!(!debug_login.contains("123456"));
    }
}
