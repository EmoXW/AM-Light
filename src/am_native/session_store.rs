//! Hiro/Ringo-compatible Apple Music account directory persistence.
//!
//! This module is a pure plaintext implementation of the storage described in
//! `auth.md` §2.1-§2.5. It owns:
//!
//! * account directory layout: `<state_dir>/accounts/<account_id>/` with
//!   `device.json`, `identity.json` and `session.json` (`store.json` is read as a
//!   legacy session fallback), plus `<state_dir>/default_account.txt`;
//! * per-account load/save helpers with atomic writes (temporary file + rename)
//!   and best-effort `0600` file permissions;
//! * the flat `session.json` schema including token edits that verify the saved
//!   `dsid`/`passwordToken` before writing;
//! * `Cookie`/`CookieJar` matching and header formatting equivalent to the
//!   reference Go implementation.
//!
//! Encrypted `$amdl_enc` envelopes are intentionally not decrypted here: loaders
//! and token edits return [`NativeError::CredentialLocked`], and savers refuse
//! to overwrite an existing encrypted envelope. New files are always plaintext
//! JSON matching Ringo/Hiro's Windows/plaintext mode.
//!
//! Secrets are never included in error messages, and the `Debug` implementations
//! for credential-bearing types redact secret fields. The public structs keep
//! `String` fields (rather than [`super::types::SecretString`]) so their JSON
//! representation stays schema-compatible with the reference files.
//!
//! Unknown top-level keys in `session.json` are preserved through
//! [`SessionRecord::extra`] and through the token-edit helpers. Unknown fields in
//! `device.json`/`identity.json` are dropped on rewrite, matching the reference
//! structs.

use super::types::NativeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const ACCOUNTS_DIR: &str = "accounts";
pub const DEVICE_FILE: &str = "device.json";
pub const IDENTITY_FILE: &str = "identity.json";
pub const SESSION_FILE: &str = "session.json";
pub const LEGACY_STORE_FILE: &str = "store.json";
pub const DEFAULT_ACCOUNT_FILE: &str = "default_account.txt";
pub const COMMIT_PENDING_FILE: &str = "commit.pending";

/// Store ADI profile selector (`0xFFFFFFFFFFFFFFFF`), serialized as a JSON uint64.
pub const PROFILE_STORE: u64 = u64::MAX;
/// Default storefront stored in an omitted `device.json` field.
pub const DEFAULT_STOREFRONT: &str = "143441-1,29";
/// Default storefront stored in an omitted `session.json` field.
pub const DEFAULT_SESSION_STOREFRONT: &str = "143441";
/// Default Android Store user agent used by the reference when none is stored.
pub const DEFAULT_AGENT: &str = "Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn storage_err(message: impl Into<String>) -> NativeError {
    NativeError::Storage(message.into())
}

/// Credential files are corrupt/malformed. Messages are deliberately generic or
/// contain only field names and lengths, never credential values.
fn corrupt(_message: &str) -> NativeError {
    NativeError::CredentialCorrupt
}

fn redacted_secret(value: &str) -> &'static str {
    if value.is_empty() {
        "<empty>"
    } else {
        "<redacted>"
    }
}

fn redacted_secret_opt(value: &Option<String>) -> &'static str {
    match value {
        None => "<none>",
        Some(value) if value.is_empty() => "<empty>",
        Some(_) => "<redacted>",
    }
}

fn redacted_hex(value: &str) -> String {
    format!("<{} hex chars>", value.len())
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

fn trimmed_opt(value: &Option<String>) -> Option<&str> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn non_empty_opt(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|value| !value.is_empty())
}

fn number_value(value: f64) -> Value {
    if !value.is_finite() {
        return Value::Null;
    }
    if value.fract() == 0.0 && value >= i64::MIN as f64 && value <= i64::MAX as f64 {
        return Value::from(value as i64);
    }
    Value::from(value)
}

fn now_unix_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

/// `stringField` equivalent from the reference: strings and JSON numbers coerce
/// to a string (numbers truncate toward zero, matching Go's `int64(float64)`),
/// while booleans/null/objects produce an empty string.
fn string_field(map: &Map<String, Value>, key: &str) -> String {
    match map.get(key) {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(number)) => {
            if let Some(value) = number.as_i64() {
                value.to_string()
            } else if let Some(value) = number.as_u64() {
                value.to_string()
            } else if let Some(value) = number.as_f64() {
                (value as i64).to_string()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

fn field_option(map: &Map<String, Value>, keys: &[&str], trim: bool) -> Option<String> {
    for key in keys {
        let mut value = string_field(map, key);
        if value.is_empty() {
            continue;
        }
        if trim {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                continue;
            }
            value = trimmed.to_owned();
        }
        return Some(value);
    }
    None
}

fn positive_float_field(map: &Map<String, Value>, keys: &[&str]) -> Option<f64> {
    for key in keys {
        if let Some(Value::Number(number)) = map.get(*key) {
            if let Some(value) = number.as_f64() {
                if value.is_finite() && value > 0.0 {
                    return Some(value);
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Account IDs and directory layout
// ---------------------------------------------------------------------------

/// Deterministic account directory identifier:
/// `hex(SHA-256(lower(trim(username)))[0..16])` (32 lowercase hex characters).
///
/// Matches `AccountID` in `manager.go:647-651`.
pub fn account_id_for(username: &str) -> String {
    let normalized = username.trim().to_lowercase();
    let digest = Sha256::digest(normalized.as_bytes());
    hex_lower(&digest[..16])
}

/// Returns whether `account_id` is safe to use as a single directory component.
///
/// The canonical value is 32 lowercase hex characters; legacy instance UUIDs
/// (letters, digits and `-`) are accepted as well. Path separators, dots, spaces
/// and non-ASCII characters are rejected.
pub fn is_safe_account_id(account_id: &str) -> bool {
    !account_id.is_empty()
        && account_id.len() <= 128
        && account_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

pub fn validate_account_id(account_id: &str) -> Result<(), NativeError> {
    if is_safe_account_id(account_id) {
        Ok(())
    } else {
        Err(storage_err(
            "invalid account id: expected 1..=128 ASCII letters, digits, '-' or '_'",
        ))
    }
}

pub fn accounts_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(ACCOUNTS_DIR)
}

/// Canonical account directory `<state_dir>/accounts/<account_id>/`. The
/// `account_id` is validated before it is joined so untrusted selectors cannot
/// escape the accounts directory.
pub fn account_dir(state_dir: &Path, account_id: &str) -> Result<PathBuf, NativeError> {
    validate_account_id(account_id)?;
    Ok(accounts_dir(state_dir).join(account_id))
}

pub fn account_dir_for_username(state_dir: &Path, username: &str) -> Result<PathBuf, NativeError> {
    account_dir(state_dir, &account_id_for(username))
}

pub fn device_profile_path(account_dir: &Path) -> PathBuf {
    account_dir.join(DEVICE_FILE)
}

pub fn identity_path(account_dir: &Path) -> PathBuf {
    account_dir.join(IDENTITY_FILE)
}

pub fn session_path(account_dir: &Path) -> PathBuf {
    account_dir.join(SESSION_FILE)
}

pub fn legacy_store_path(account_dir: &Path) -> PathBuf {
    account_dir.join(LEGACY_STORE_FILE)
}

pub fn default_account_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DEFAULT_ACCOUNT_FILE)
}

fn ensure_account_dir_arg(account_dir: &Path) -> Result<(), NativeError> {
    if account_dir.as_os_str().is_empty() {
        Err(storage_err("account directory path is empty"))
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Atomic file writes and plaintext-envelope guards
// ---------------------------------------------------------------------------

fn best_effort_file_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn best_effort_dir_0700(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn open_temp_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn sync_dir(path: &Path) {
    #[cfg(unix)]
    {
        if let Ok(directory) = File::open(path) {
            let _ = directory.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Atomically writes `data` to `path` through a unique temporary file in the
/// same directory, `fsync`s it, sets best-effort `0600` permissions, and renames
/// it over the target. Parent directories are created as needed. Leftover
/// temporary names follow `.device.json.<pid>.<seq>.tmp` and are removed by the
/// credential cleanup helpers.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), NativeError> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && *name != "." && *name != "..")
        .ok_or_else(|| storage_err("invalid target file path"))?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent_existed = parent.exists();
    fs::create_dir_all(parent)
        .map_err(|error| storage_err(format!("create directory {}: {error}", parent.display())))?;
    if !parent_existed {
        best_effort_dir_0700(parent);
    }

    for _ in 0..16 {
        let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(".{file_name}.{}.{}.tmp", std::process::id(), sequence);
        let temp_path = parent.join(temp_name);
        match open_temp_file(&temp_path) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(data).and_then(|_| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&temp_path);
                    return Err(storage_err(format!("write {}: {error}", path.display())));
                }
                drop(file);
                best_effort_file_0600(&temp_path);
                match fs::rename(&temp_path, path) {
                    Ok(()) => {
                        sync_dir(parent);
                        return Ok(());
                    }
                    Err(error) => {
                        let _ = fs::remove_file(&temp_path);
                        return Err(storage_err(format!("replace {}: {error}", path.display())));
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(storage_err(format!(
                    "create temporary file for {}: {error}",
                    path.display()
                )));
            }
        }
    }
    Err(storage_err(format!(
        "could not allocate a temporary file for {}",
        path.display()
    )))
}

pub fn write_json_atomic<T: Serialize + ?Sized>(path: &Path, value: &T) -> Result<(), NativeError> {
    let raw = serde_json::to_vec_pretty(value)
        .map_err(|error| storage_err(format!("encode {}: {error}", path.display())))?;
    write_atomic(path, &raw)
}

fn is_encrypted_envelope_bytes(raw: &[u8]) -> bool {
    let trimmed = match raw.iter().position(|byte| !byte.is_ascii_whitespace()) {
        Some(index) => &raw[index..],
        None => return false,
    };
    if trimmed.first().copied() != Some(b'{') {
        return false;
    }
    match serde_json::from_slice::<Value>(trimmed) {
        Ok(Value::Object(map)) => map.contains_key("$amdl_enc"),
        _ => false,
    }
}

fn check_plaintext_raw(raw: &[u8]) -> Result<(), NativeError> {
    if is_encrypted_envelope_bytes(raw) {
        Err(NativeError::CredentialLocked)
    } else {
        Ok(())
    }
}

fn ensure_plaintext_save_target(path: &Path) -> Result<(), NativeError> {
    match fs::read(path) {
        Ok(raw) => check_plaintext_raw(&raw),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(storage_err(format!("read {}: {error}", path.display()))),
    }
}

fn read_credential_file(path: &Path) -> Result<Vec<u8>, NativeError> {
    match fs::read(path) {
        Ok(raw) => Ok(raw),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Err(storage_err(format!("{}: file not found", path.display())))
        }
        Err(error) => Err(storage_err(format!("read {}: {error}", path.display()))),
    }
}

fn remove_file_if_exists(path: &Path) -> Result<(), NativeError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(storage_err(format!("remove {}: {error}", path.display()))),
    }
}

fn is_safe_stage_name(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.contains(':') {
        return false;
    }
    name.starts_with('.') && (name.ends_with(".stage") || name.ends_with(".staged"))
}

fn is_credential_marker_temp(name: &str) -> bool {
    if name.contains('/') || name.contains('\\') {
        return false;
    }
    if !(name.ends_with(".stage") || name.ends_with(".staged") || name.ends_with(".tmp")) {
        return false;
    }
    const PREFIXES: [&str; 6] = [
        ".device.json.",
        ".session.json.",
        ".store.json.",
        ".identity.json.",
        ".IC-Info.sids.",
        ".commit.pending.",
    ];
    PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

// ---------------------------------------------------------------------------
// Device profile / ADI state (`device.json`)
// ---------------------------------------------------------------------------

/// ADI state persisted inside `device.json`.
///
/// Hex fields are stored as strings and validated against the Store profile
/// invariants from `adi.go` / `auth.md` §2.3:
/// `profile_data` 60 bytes (120 hex), `secondary` 272 bytes (544 hex),
/// `encrypted_seed` 32 bytes (64 hex), `extra_data` 8 bytes (16 hex), and
/// `profile == u64::MAX`. GrandSlam profiles (secondary 208/384/400 bytes) are
/// outside this Store-auth slice and are rejected.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceState {
    pub profile: u64,
    pub profile_data: String,
    pub secondary: String,
    pub encrypted_seed: String,
    pub extra_data: String,
    pub option: Option<i64>,
}

impl DeviceState {
    fn normalize(&mut self) {
        self.profile_data = self.profile_data.to_ascii_lowercase();
        self.secondary = self.secondary.to_ascii_lowercase();
        self.encrypted_seed = self.encrypted_seed.to_ascii_lowercase();
        self.extra_data = self.extra_data.to_ascii_lowercase();
    }

    fn validate_internal(&self) -> Result<(), String> {
        if self.profile != PROFILE_STORE {
            return Err(
                "unsupported ADI profile: expected Store profile 0xffffffffffffffff".to_owned(),
            );
        }
        validate_hex_field(&self.profile_data, 60, "state.profile_data")?;
        validate_hex_field(&self.secondary, 272, "state.secondary")?;
        validate_hex_field(&self.encrypted_seed, 32, "state.encrypted_seed")?;
        validate_hex_field(&self.extra_data, 8, "state.extra_data")?;
        Ok(())
    }

    /// Validates the Store profile and exact hex lengths. Error messages contain
    /// only field names and lengths, never secret material.
    pub fn validate(&self) -> Result<(), NativeError> {
        self.validate_internal()
            .map_err(|message| NativeError::Storage(format!("invalid device state: {message}")))
    }

    /// Builds the Hiro-compatible JSON object. `profile` is emitted as a JSON
    /// integer and `option` is always present (`null` when unset).
    pub fn to_json_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("profile".to_owned(), Value::from(self.profile));
        map.insert(
            "profile_data".to_owned(),
            Value::String(self.profile_data.to_ascii_lowercase()),
        );
        map.insert(
            "secondary".to_owned(),
            Value::String(self.secondary.to_ascii_lowercase()),
        );
        map.insert(
            "encrypted_seed".to_owned(),
            Value::String(self.encrypted_seed.to_ascii_lowercase()),
        );
        map.insert(
            "extra_data".to_owned(),
            Value::String(self.extra_data.to_ascii_lowercase()),
        );
        map.insert(
            "option".to_owned(),
            match self.option {
                Some(value) => Value::from(value),
                None => Value::Null,
            },
        );
        Value::Object(map)
    }

    fn from_value(value: &Value) -> Result<Self, NativeError> {
        let Value::Object(map) = value else {
            return Err(corrupt("device state must be a JSON object"));
        };
        let null = Value::Null;
        let profile = parse_adi_profile(map.get("profile").unwrap_or(&null))
            .map_err(|message| corrupt(&message))?;
        let option = parse_state_option(map.get("option")).map_err(|message| corrupt(&message))?;
        let mut state = DeviceState {
            profile,
            profile_data: state_hex_field(map, "profile_data").map_err(|m| corrupt(&m))?,
            secondary: state_hex_field(map, "secondary").map_err(|m| corrupt(&m))?,
            encrypted_seed: state_hex_field(map, "encrypted_seed").map_err(|m| corrupt(&m))?,
            extra_data: state_hex_field(map, "extra_data").map_err(|m| corrupt(&m))?,
            option,
        };
        state.normalize();
        state
            .validate_internal()
            .map_err(|message| corrupt(&message))?;
        Ok(state)
    }
}

fn validate_hex_field(value: &str, expected_bytes: usize, field: &str) -> Result<(), String> {
    let expected_chars = expected_bytes * 2;
    if value.len() != expected_chars {
        return Err(format!(
            "{field} must be {expected_chars} hex characters ({expected_bytes} bytes), got {}",
            value.len()
        ));
    }
    if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{field} must contain only hexadecimal characters"));
    }
    Ok(())
}

fn parse_adi_profile(value: &Value) -> Result<u64, String> {
    match value {
        Value::Null => Ok(0),
        Value::Number(number) => {
            if let Some(value) = number.as_u64() {
                Ok(value)
            } else if let Some(value) = number.as_i64() {
                if value >= 0 {
                    Ok(value as u64)
                } else {
                    Err("invalid ADI profile".to_owned())
                }
            } else {
                Err("invalid ADI profile".to_owned())
            }
        }
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(0);
            }
            let (radix, digits) = if let Some(rest) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                (16, rest)
            } else if let Some(rest) = trimmed
                .strip_prefix("0o")
                .or_else(|| trimmed.strip_prefix("0O"))
            {
                (8, rest)
            } else if let Some(rest) = trimmed
                .strip_prefix("0b")
                .or_else(|| trimmed.strip_prefix("0B"))
            {
                (2, rest)
            } else {
                (10, trimmed)
            };
            if digits.is_empty() {
                return Err("invalid ADI profile".to_owned());
            }
            u64::from_str_radix(digits, radix).map_err(|_| "invalid ADI profile".to_owned())
        }
        _ => Err("invalid ADI profile".to_owned()),
    }
}

fn parse_state_option(value: Option<&Value>) -> Result<Option<i64>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => {
            if let Some(value) = number.as_i64() {
                Ok(Some(value))
            } else if let Some(value) = number.as_u64() {
                if value <= i64::MAX as u64 {
                    Ok(Some(value as i64))
                } else {
                    Err("invalid state.option".to_owned())
                }
            } else {
                Err("invalid state.option".to_owned())
            }
        }
        Some(_) => Err("invalid state.option".to_owned()),
    }
}

fn state_hex_field(map: &Map<String, Value>, key: &str) -> Result<String, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(format!("state.{key} must be a hex string")),
    }
}

impl fmt::Debug for DeviceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let profile_data = redacted_hex(&self.profile_data);
        let secondary = redacted_hex(&self.secondary);
        let encrypted_seed = redacted_hex(&self.encrypted_seed);
        let extra_data = redacted_hex(&self.extra_data);
        f.debug_struct("DeviceState")
            .field("profile", &self.profile)
            .field("profile_data", &profile_data)
            .field("secondary", &secondary)
            .field("encrypted_seed", &encrypted_seed)
            .field("extra_data", &extra_data)
            .field("option", &self.option)
            .finish()
    }
}

impl Serialize for DeviceState {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.to_json_value().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DeviceState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        DeviceState::from_value(&value)
            .map_err(|error| <D::Error as serde::de::Error>::custom(error))
    }
}

/// Provisioned Store device profile persisted as `device.json`.
///
/// `storefront == None` represents the reference's defaulted storefront
/// (`"143441-1,29"`) and is omitted when serializing; `Some` values are written
/// verbatim after trimming. Missing/blank `platform_name` loads as `"store"`.
/// Unknown `device.json` fields are dropped, matching the reference struct.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceProfile {
    pub android_id: String,
    pub device_id: String,
    pub store_guid: String,
    pub guid: String,
    pub storefront: Option<String>,
    pub local_user_hash: String,
    pub routing_info: String,
    pub platform_name: String,
    pub user_agent: String,
    pub state: DeviceState,
}

impl DeviceProfile {
    fn normalize_self(&mut self) {
        self.storefront = match self.storefront.as_deref().map(str::trim) {
            Some(value) if !value.is_empty() => Some(value.to_owned()),
            _ => None,
        };
        let platform = self.platform_name.trim();
        self.platform_name = if platform.is_empty() {
            "store".to_owned()
        } else {
            platform.to_owned()
        };
        self.state.normalize();
    }

    pub fn normalized(&self) -> Self {
        let mut profile = self.clone();
        profile.normalize_self();
        profile
    }

    /// Storefront effective for requests: stored non-empty value or the
    /// reference default `"143441-1,29"`.
    pub fn effective_storefront(&self) -> &str {
        match self.storefront.as_deref().map(str::trim) {
            Some(value) if !value.is_empty() => value,
            _ => DEFAULT_STOREFRONT,
        }
    }

    pub fn storefront_is_default(&self) -> bool {
        self.storefront
            .as_deref()
            .map(str::trim)
            .map_or(true, |value| value.is_empty())
    }

    pub fn validate(&self) -> Result<(), NativeError> {
        self.state.validate()
    }

    /// Hiro-compatible `device.json` object. The defaulted storefront field is
    /// omitted; `state.profile` is a JSON integer.
    pub fn to_json_value(&self) -> Value {
        let normalized = self.normalized();
        let mut map = Map::new();
        map.insert(
            "android_id".to_owned(),
            Value::String(normalized.android_id),
        );
        map.insert("device_id".to_owned(), Value::String(normalized.device_id));
        map.insert(
            "store_guid".to_owned(),
            Value::String(normalized.store_guid),
        );
        map.insert("guid".to_owned(), Value::String(normalized.guid));
        if let Some(storefront) = normalized.storefront {
            map.insert("storefront".to_owned(), Value::String(storefront));
        }
        map.insert(
            "local_user_hash".to_owned(),
            Value::String(normalized.local_user_hash),
        );
        map.insert(
            "routing_info".to_owned(),
            Value::String(normalized.routing_info),
        );
        map.insert(
            "platform_name".to_owned(),
            Value::String(normalized.platform_name),
        );
        map.insert(
            "user_agent".to_owned(),
            Value::String(normalized.user_agent),
        );
        map.insert("state".to_owned(), normalized.state.to_json_value());
        Value::Object(map)
    }

    fn from_value(value: &Value) -> Result<Self, NativeError> {
        let Value::Object(map) = value else {
            return Err(corrupt("device.json must be a JSON object"));
        };
        let state_value = map
            .get("state")
            .ok_or_else(|| corrupt("device.json is missing state"))?;
        let state = DeviceState::from_value(state_value)?;
        let mut profile = DeviceProfile {
            android_id: device_string_field(map, "android_id")?,
            device_id: device_string_field(map, "device_id")?,
            store_guid: device_string_field(map, "store_guid")?,
            guid: device_string_field(map, "guid")?,
            storefront: device_opt_string_field(map, "storefront")?,
            local_user_hash: device_string_field(map, "local_user_hash")?,
            routing_info: device_string_field(map, "routing_info")?,
            platform_name: device_string_field(map, "platform_name")?,
            user_agent: device_string_field(map, "user_agent")?,
            state,
        };
        profile.normalize_self();
        Ok(profile)
    }
}

fn device_string_field(map: &Map<String, Value>, key: &str) -> Result<String, NativeError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(corrupt(&format!(
            "device.json field {key} must be a string"
        ))),
    }
}

fn device_opt_string_field(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, NativeError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Some(_) => Err(corrupt(&format!(
            "device.json field {key} must be a string"
        ))),
    }
}

impl Serialize for DeviceProfile {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.to_json_value().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DeviceProfile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        DeviceProfile::from_value(&value)
            .map_err(|error| <D::Error as serde::de::Error>::custom(error))
    }
}

// ---------------------------------------------------------------------------
// Identity (`identity.json`)
// ---------------------------------------------------------------------------

/// Account identity persisted as `identity.json`, matching
/// `manager.go:2386-2391`. `username` is trimmed on load and save.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRecord {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub android_id: String,
    #[serde(default)]
    pub guid: String,
    #[serde(default)]
    pub device_id: String,
}

impl IdentityRecord {
    pub fn normalized(&self) -> Self {
        let mut identity = self.clone();
        identity.username = identity.username.trim().to_owned();
        identity
    }
}

// ---------------------------------------------------------------------------
// Cookies (`session.json` cookies and runtime CookieJar)
// ---------------------------------------------------------------------------

fn default_cookie_domain() -> String {
    ".apple.com".to_owned()
}

fn default_cookie_path() -> String {
    "/".to_owned()
}

/// One persisted HTTP cookie. `expires` is Unix epoch seconds and serializes as
/// `null` when absent, matching the reference Go struct (`json:"expires"`).
#[derive(Clone, PartialEq, Deserialize)]
pub struct Cookie {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
    #[serde(default = "default_cookie_domain")]
    pub domain: String,
    #[serde(default = "default_cookie_path")]
    pub path: String,
    #[serde(default)]
    pub expires: Option<f64>,
}

impl Cookie {
    /// Reference `Cookie.matches`: not expired, host equal or domain-suffix
    /// matched with one leading dot ignored, and request path starting with the
    /// cookie path (empty path treated as `/`).
    pub fn matches(&self, host: &str, path: &str, now_unix: f64) -> bool {
        if let Some(expires) = self.expires {
            if expires <= now_unix {
                return false;
            }
        }
        let domain = self
            .domain
            .strip_prefix('.')
            .unwrap_or(self.domain.as_str())
            .to_ascii_lowercase();
        let host_lower = host.to_ascii_lowercase();
        if host_lower != domain {
            let suffix = format!(".{domain}");
            if !host_lower.ends_with(suffix.as_str()) {
                return false;
            }
        }
        let cookie_path = if self.path.is_empty() {
            "/"
        } else {
            self.path.as_str()
        };
        let request_path = if path.is_empty() { "/" } else { path };
        request_path.starts_with(cookie_path)
    }

    /// Canonical persisted JSON object (`name`, `value`, `domain`, `path`,
    /// `expires`). `expires` is always present; whole epoch seconds are emitted
    /// as JSON integers.
    pub fn to_json_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("name".to_owned(), Value::String(self.name.clone()));
        map.insert("value".to_owned(), Value::String(self.value.clone()));
        map.insert("domain".to_owned(), Value::String(self.domain.clone()));
        map.insert("path".to_owned(), Value::String(self.path.clone()));
        map.insert(
            "expires".to_owned(),
            match self.expires {
                Some(expires) if expires.is_finite() => number_value(expires),
                _ => Value::Null,
            },
        );
        Value::Object(map)
    }
}

impl fmt::Debug for Cookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cookie")
            .field("name", &self.name)
            .field("value", &redacted_secret(&self.value))
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("expires", &self.expires)
            .finish()
    }
}

impl Serialize for Cookie {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.to_json_value().serialize(serializer)
    }
}

fn primitive_cookie_value(value: &Value) -> String {
    match value {
        Value::Null => "<nil>".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(value) => value.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn parse_cookie_list(items: &[Value]) -> Vec<Cookie> {
    let mut cookies = Vec::new();
    for item in items {
        let Some(map) = item.as_object() else {
            continue;
        };
        let name = string_field(map, "name");
        if name.is_empty() {
            continue;
        }
        let value = string_field(map, "value");
        let domain_raw = string_field(map, "domain");
        let domain = if domain_raw.is_empty() {
            ".apple.com".to_owned()
        } else {
            domain_raw
        };
        let path_raw = string_field(map, "path");
        let path = if path_raw.is_empty() {
            "/".to_owned()
        } else {
            path_raw
        };
        let expires = match map.get("expires") {
            Some(Value::Number(number)) => number.as_f64().filter(|value| value.is_finite()),
            _ => None,
        };
        cookies.push(Cookie {
            name,
            value,
            domain,
            path,
            expires,
        });
    }
    cookies
}

fn cookie_jar_from_value(raw: &Value) -> CookieJar {
    match raw {
        Value::Array(items) => CookieJar::from(parse_cookie_list(items)),
        Value::Object(map) => {
            if let Some(list) = map.get("list") {
                return CookieJar::from(match list {
                    Value::Array(items) => parse_cookie_list(items),
                    _ => Vec::new(),
                });
            }
            let mut cookies = Vec::new();
            for (name, value) in map.iter() {
                if name.is_empty() {
                    continue;
                }
                cookies.push(Cookie {
                    name: name.clone(),
                    value: primitive_cookie_value(value),
                    domain: ".apple.com".to_owned(),
                    path: "/".to_owned(),
                    expires: None,
                });
            }
            CookieJar::from(cookies)
        }
        _ => CookieJar::default(),
    }
}

/// Cookie store with the reference matching/header rules.
///
/// Serializes as a JSON array of [`Cookie`] objects; deserialization accepts
/// that array, the legacy `{"list": [...]}` wrapper, or a map of
/// `name -> primitive` (assigned domain `.apple.com`, path `/`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CookieJar {
    cookies: Vec<Cookie>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_cookies<I>(cookies: I) -> Self
    where
        I: IntoIterator<Item = Cookie>,
    {
        Self {
            cookies: cookies.into_iter().collect(),
        }
    }

    pub fn all(&self) -> &[Cookie] {
        &self.cookies
    }

    pub fn cookies(&self) -> &[Cookie] {
        &self.cookies
    }

    pub fn into_cookies(self) -> Vec<Cookie> {
        self.cookies
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// Adds cookies, replacing any existing cookie with the same `name` and
    /// `domain` (other cookies keep their relative order and the new cookie is
    /// appended, matching `UpdateFromHeaders`/`MergeBodyCookies`).
    pub fn merge<I>(&mut self, cookies: I)
    where
        I: IntoIterator<Item = Cookie>,
    {
        for cookie in cookies {
            self.merge_one(cookie);
        }
    }

    fn merge_one(&mut self, cookie: Cookie) {
        if cookie.name.is_empty() {
            return;
        }
        self.cookies
            .retain(|existing| !(existing.name == cookie.name && existing.domain == cookie.domain));
        self.cookies.push(cookie);
    }

    /// Formats the `Cookie` header for a URL using current time.
    pub fn header_for(&self, raw_url: &str) -> String {
        self.header_for_at(raw_url, now_unix_seconds())
    }

    /// Formats the `Cookie` header for a URL at a caller-supplied Unix time.
    pub fn header_for_at(&self, raw_url: &str, now_unix: f64) -> String {
        let (host, path) = split_url_host_path(raw_url);
        self.header_for_host_path_at(&host, &path, now_unix)
    }

    /// Formats the `Cookie` header for an explicit host and request path.
    pub fn header_for_host_path(&self, host: &str, path: &str) -> String {
        self.header_for_host_path_at(host, path, now_unix_seconds())
    }

    /// Formats the `Cookie` header for explicit host/path at a Unix time.
    /// Matching cookies are ordered longest stored path first (stable for equal
    /// path lengths) and joined as `name=value; ...`.
    pub fn header_for_host_path_at(&self, host: &str, path: &str, now_unix: f64) -> String {
        let request_path = if path.is_empty() { "/" } else { path };
        let mut matched: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|cookie| cookie.matches(host, request_path, now_unix))
            .collect();
        matched.sort_by(|left, right| right.path.len().cmp(&left.path.len()));
        let mut header = String::new();
        for (index, cookie) in matched.iter().enumerate() {
            if index > 0 {
                header.push_str("; ");
            }
            header.push_str(&cookie.name);
            header.push('=');
            header.push_str(&cookie.value);
        }
        header
    }

    /// Parses one `Set-Cookie` header value for a request URL and merges it.
    pub fn update_from_set_cookie(&mut self, raw_url: &str, set_cookie: &str) {
        let (host, request_path) = split_url_host_path(raw_url);
        self.ingest_set_cookie(&host, &request_path, set_cookie, now_unix_seconds());
    }

    /// Parses several `Set-Cookie` header values from one response.
    pub fn update_from_set_cookie_headers<I, S>(&mut self, raw_url: &str, headers: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (host, request_path) = split_url_host_path(raw_url);
        let now = now_unix_seconds();
        for header in headers {
            self.ingest_set_cookie(&host, &request_path, header.as_ref(), now);
        }
    }

    fn ingest_set_cookie(&mut self, host: &str, request_path: &str, set_cookie: &str, now: f64) {
        let mut parts = set_cookie.split(';');
        let first = match parts.next() {
            Some(part) => part,
            None => return,
        };
        let Some((raw_name, raw_value)) = first.trim().split_once('=') else {
            return;
        };
        let name = raw_name.trim();
        if name.is_empty() {
            return;
        }
        let mut cookie = Cookie {
            name: name.to_owned(),
            value: raw_value.trim().to_owned(),
            domain: host.to_owned(),
            path: request_path.to_owned(),
            expires: None,
        };
        let now_seconds = now.trunc();
        for attribute in parts {
            let trimmed = attribute.trim();
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("domain=") {
                cookie.domain = trimmed.get(7..).unwrap_or("").trim().to_owned();
            } else if lower.starts_with("path=") {
                cookie.path = trimmed.get(5..).unwrap_or("").trim().to_owned();
            } else if lower.starts_with("expires=") {
                if let Some(expires) = parse_cookie_time_str(trimmed.get(8..).unwrap_or("").trim())
                {
                    cookie.expires = Some(expires);
                }
            } else if lower.starts_with("max-age=") {
                if let Ok(seconds) = trimmed.get(8..).unwrap_or("").trim().parse::<i64>() {
                    cookie.expires = Some(now_seconds + seconds as f64);
                }
            }
        }
        self.merge_one(cookie);
    }

    /// Merges cookies returned in an Apple Store login response body:
    /// `{ "name": { "value": "...", "domain": "...", "path": "...", "expires": ... } }`.
    pub fn merge_body_cookies(&mut self, raw_url: &str, body_cookies: &Value) {
        let Some(dict) = body_cookies.as_object() else {
            return;
        };
        if dict.is_empty() {
            return;
        }
        let (fallback_host, _) = split_url_host_path(raw_url);
        for (name, raw_entry) in dict.iter() {
            if name.is_empty() {
                continue;
            }
            let Some(entry) = raw_entry.as_object() else {
                continue;
            };
            let value = match entry.get("value") {
                Some(Value::String(value)) if !value.is_empty() => value.clone(),
                _ => continue,
            };
            let mut domain = string_field(entry, "domain").trim().to_owned();
            if domain.is_empty() {
                domain = fallback_host.clone();
            }
            let mut path = string_field(entry, "path").trim().to_owned();
            if path.is_empty() {
                path = "/".to_owned();
            }
            let expires = entry.get("expires").and_then(parse_cookie_time_value);
            self.merge_one(Cookie {
                name: name.clone(),
                value,
                domain,
                path,
                expires,
            });
        }
    }
}

impl From<Vec<Cookie>> for CookieJar {
    fn from(cookies: Vec<Cookie>) -> Self {
        Self { cookies }
    }
}

impl From<CookieJar> for Vec<Cookie> {
    fn from(jar: CookieJar) -> Self {
        jar.cookies
    }
}

impl Serialize for CookieJar {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let values: Vec<Value> = self.cookies.iter().map(Cookie::to_json_value).collect();
        Value::Array(values).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CookieJar {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Ok(cookie_jar_from_value(&value))
    }
}

fn split_url_host_path(raw_url: &str) -> (String, String) {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return (String::new(), "/".to_owned());
    }
    let rest = match trimmed.find("://") {
        Some(index) => &trimmed[index + 3..],
        None => trimmed,
    };
    let delimiter =
        rest.find(|character: char| character == '/' || character == '?' || character == '#');
    let (authority, path_start) = match delimiter {
        Some(index) => (&rest[..index], index),
        None => (rest, rest.len()),
    };
    let path_and_more = &rest[path_start..];
    let path_end = path_and_more
        .find(|character: char| character == '?' || character == '#')
        .unwrap_or(path_and_more.len());
    let path_raw = &path_and_more[..path_end];
    let path = if path_raw.is_empty() {
        "/".to_owned()
    } else {
        path_raw.to_owned()
    };
    let authority = match authority.rfind('@') {
        Some(index) => &authority[index + 1..],
        None => authority,
    };
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        match stripped.find(']') {
            Some(end) => stripped[..end].to_owned(),
            None => authority.to_owned(),
        }
    } else {
        match authority.find(':') {
            Some(index) => authority[..index].to_owned(),
            None => authority.to_owned(),
        }
    };
    (host, path)
}

fn parse_cookie_time_value(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64().filter(|value| value.is_finite()),
        Value::String(text) => parse_cookie_time_str(text),
        _ => None,
    }
}

fn parse_cookie_time_str(raw: &str) -> Option<f64> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(position) = text.find(|character: char| character == 'T' || character == 't') {
        if let Some(timestamp) = parse_iso_datetime(text, position) {
            return Some(timestamp);
        }
    }
    if let Some(timestamp) = parse_http_datetime(text) {
        return Some(timestamp);
    }
    if let Ok(value) = text.parse::<f64>() {
        if value.is_finite() {
            return Some(value);
        }
    }
    None
}

fn parse_iso_datetime(text: &str, t_position: usize) -> Option<f64> {
    let date_part = &text[..t_position];
    let time_and_zone = &text[t_position + 1..];
    let mut date_parts = date_part.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: u32 = date_parts.next()?.parse().ok()?;
    let day: u32 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() || !valid_civil_date(year, month, day) {
        return None;
    }
    let (time_part, offset) = if let Some(stripped) = time_and_zone
        .strip_suffix('Z')
        .or_else(|| time_and_zone.strip_suffix('z'))
    {
        (stripped, 0)
    } else if let Some(index) =
        time_and_zone.find(|character: char| character == '+' || character == '-')
    {
        let offset = parse_tz_offset_token(&time_and_zone[index..])?;
        (&time_and_zone[..index], offset)
    } else {
        (time_and_zone, 0)
    };
    let mut time_parts = time_part.split(':');
    let hour: u32 = time_parts.next()?.parse().ok()?;
    let minute: u32 = time_parts.next()?.parse().ok()?;
    let seconds: f64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() || hour > 23 || minute > 59 || !(0.0..60.0).contains(&seconds) {
        return None;
    }
    Some(timestamp_from_parts(
        year, month, day, hour, minute, seconds, offset,
    ))
}

fn parse_http_datetime(text: &str) -> Option<f64> {
    let body = match text.find(',') {
        Some(index) => text[index + 1..].trim(),
        None => text,
    };
    if body.is_empty() {
        return None;
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut offset: Option<i64> = None;
    for raw_token in body.split_whitespace() {
        let token = raw_token.trim_matches(',');
        if token.is_empty() {
            continue;
        }
        if let Some(parsed) = parse_tz_offset_token(token) {
            offset = Some(parsed);
            continue;
        }
        if token.contains('-')
            && token
                .chars()
                .any(|character| character.is_ascii_alphabetic())
        {
            for part in token.split('-').filter(|part| !part.is_empty()) {
                tokens.push(part.to_owned());
            }
        } else {
            tokens.push(token.to_owned());
        }
    }
    let month_index = tokens
        .iter()
        .position(|token| parse_month_name(token).is_some())?;
    let month = parse_month_name(&tokens[month_index])?;
    let day_before = if month_index > 0 {
        parse_day_token(&tokens[month_index - 1])
    } else {
        None
    };
    let day_after = tokens
        .get(month_index + 1)
        .and_then(|token| parse_day_token(token));
    let (day, day_index) = if let Some(day) = day_before {
        (day, month_index - 1)
    } else if let Some(day) = day_after {
        (day, month_index + 1)
    } else {
        return None;
    };
    let (time_index, time_token) = tokens
        .iter()
        .enumerate()
        .find(|(_, token)| token.contains(':'))?;
    let time_clean =
        time_token.trim_end_matches(|character: char| character == 'Z' || character == 'z');
    let mut time_parts = time_clean.split(':');
    let hour: u32 = time_parts.next()?.parse().ok()?;
    let minute: u32 = time_parts.next()?.parse().ok()?;
    let seconds: f64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() || hour > 23 || minute > 59 || !(0.0..60.0).contains(&seconds) {
        return None;
    }
    let mut year: Option<i64> = None;
    for (index, token) in tokens.iter().enumerate() {
        if index == month_index || index == day_index || index == time_index {
            continue;
        }
        if let Some(value) = parse_year_token(token) {
            year = Some(value);
            break;
        }
    }
    let year = year?;
    if !valid_civil_date(year, month, day) {
        return None;
    }
    Some(timestamp_from_parts(
        year,
        month,
        day,
        hour,
        minute,
        seconds,
        offset.unwrap_or(0),
    ))
}

fn timestamp_from_parts(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    seconds: f64,
    offset_seconds: i64,
) -> f64 {
    let days = days_from_civil(year, month, day);
    days as f64 * 86_400.0 + hour as f64 * 3_600.0 + minute as f64 * 60.0 + seconds
        - offset_seconds as f64
}

fn valid_civil_date(year: i64, month: u32, day: u32) -> bool {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = (if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    }) / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_prime = if month > 2 {
        month as i64 - 3
    } else {
        month as i64 + 9
    };
    let day_of_year = (153 * month_prime + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn parse_tz_offset_token(token: &str) -> Option<i64> {
    let bytes = token.as_bytes();
    if bytes.len() < 5 {
        return None;
    }
    let sign = match bytes[0] {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => return None,
    };
    let digits: String = token[1..]
        .chars()
        .filter(|character| *character != ':')
        .collect();
    if digits.len() != 4 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let hours: i64 = digits[..2].parse().ok()?;
    let minutes: i64 = digits[2..].parse().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some(sign * (hours * 3_600 + minutes * 60))
}

fn parse_month_name(token: &str) -> Option<u32> {
    if token.len() < 3 || !token.is_ascii() {
        return None;
    }
    match token[..3].to_ascii_lowercase().as_str() {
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

fn parse_day_token(token: &str) -> Option<u32> {
    if token.is_empty() || token.len() > 2 || !token.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let value: u32 = token.parse().ok()?;
    if (1..=31).contains(&value) {
        Some(value)
    } else {
        None
    }
}

fn parse_year_token(token: &str) -> Option<i64> {
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    match token.len() {
        2 => {
            let value: i64 = token.parse().ok()?;
            Some(if value >= 69 {
                1900 + value
            } else {
                2000 + value
            })
        }
        4 => {
            let value: i64 = token.parse().ok()?;
            if value >= 100 {
                Some(value)
            } else {
                None
            }
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// AMP tokens
// ---------------------------------------------------------------------------

/// AMP token set persisted into `session.json` by the token-edit helpers and
/// returned by the token exchange flow. The all-empty value (`Default`) is the
/// reference's empty token set.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AmpTokens {
    pub media_user_token: String,
    pub api_token: String,
    pub api_token_expires_at: f64,
    pub media_user_token_acquired_at: f64,
}

impl AmpTokens {
    /// True when all fields equal the Go zero value `AMPTokens{}` (empty
    /// strings and zero floats).
    pub fn is_empty(&self) -> bool {
        self.media_user_token.is_empty()
            && self.api_token.is_empty()
            && self.api_token_expires_at == 0.0
            && self.media_user_token_acquired_at == 0.0
    }
}

impl fmt::Debug for AmpTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AmpTokens")
            .field("media_user_token", &redacted_secret(&self.media_user_token))
            .field("api_token", &redacted_secret(&self.api_token))
            .field("api_token_expires_at", &self.api_token_expires_at)
            .field(
                "media_user_token_acquired_at",
                &self.media_user_token_acquired_at,
            )
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Session (`session.json`)
// ---------------------------------------------------------------------------

/// Flat Hiro-compatible `session.json` record.
///
/// Canonical serialization emits:
/// `dsid`, `passwordToken`, optional `storefront`, `cookies` (list),
/// optional `userAgent`, optional `guid`, optional `machine_id`,
/// whitelist-sanitized `subscriptionStatus`/`accountFlags` (when present),
/// optional `mediaUserToken`, `apiToken`, `apiTokenExpiresAt`,
/// `mediaUserTokenAcquiredAt`, plus any unknown top-level keys preserved in
/// [`SessionRecord::extra`].
///
/// Loading accepts the flat format, the nested legacy `store.json` shape
/// (`account.dsPersonId`/`account.passwordToken`, `cookies.list`), snake_case
/// aliases (`password_token`, `user_agent`, `machineId`, `media_user_token`,
/// `api_token`, ...), numeric `dsid`, and cookie maps. `dsid` and
/// `passwordToken` must both be non-empty after loading.
#[derive(Clone, PartialEq)]
pub struct SessionRecord {
    pub dsid: String,
    pub password_token: String,
    pub storefront: Option<String>,
    pub cookies: CookieJar,
    pub user_agent: Option<String>,
    pub guid: Option<String>,
    pub machine_id: Option<String>,
    pub subscription_status: Option<Value>,
    pub account_flags: Option<Value>,
    pub media_user_token: Option<String>,
    pub api_token: Option<String>,
    pub api_token_expires_at: Option<f64>,
    pub media_user_token_acquired_at: Option<f64>,
    /// Unknown top-level keys preserved across load/save and token edits.
    pub extra: Map<String, Value>,
}

fn is_known_session_key(key: &str) -> bool {
    matches!(
        key,
        "$amdl_enc"
            | "dsid"
            | "passwordToken"
            | "password_token"
            | "account"
            | "storefront"
            | "cookies"
            | "user_agent"
            | "userAgent"
            | "guid"
            | "machine_id"
            | "machineId"
            | "subscriptionStatus"
            | "accountFlags"
            | "mediaUserToken"
            | "media_user_token"
            | "apiToken"
            | "api_token"
            | "apiTokenExpiresAt"
            | "api_token_expires_at"
            | "mediaUserTokenAcquiredAt"
            | "media_user_token_acquired_at"
    )
}

impl SessionRecord {
    pub fn new(dsid: impl Into<String>, password_token: impl Into<String>) -> Self {
        Self {
            dsid: dsid.into(),
            password_token: password_token.into(),
            storefront: None,
            cookies: CookieJar::default(),
            user_agent: None,
            guid: None,
            machine_id: None,
            subscription_status: None,
            account_flags: None,
            media_user_token: None,
            api_token: None,
            api_token_expires_at: None,
            media_user_token_acquired_at: None,
            extra: Map::new(),
        }
    }

    /// Validates the fields required by the reference loader.
    pub fn validate(&self) -> Result<(), NativeError> {
        if self.dsid.trim().is_empty() {
            return Err(storage_err("store session is missing dsid"));
        }
        if self.password_token.trim().is_empty() {
            return Err(storage_err("store session is missing passwordToken"));
        }
        Ok(())
    }

    /// Effective storefront for protocol use: stored value or `"143441"`.
    pub fn effective_storefront(&self) -> &str {
        match self.storefront.as_deref().map(str::trim) {
            Some(value) if !value.is_empty() => value,
            _ => DEFAULT_SESSION_STOREFRONT,
        }
    }

    /// Effective user agent for protocol use: stored value or [`DEFAULT_AGENT`].
    pub fn effective_user_agent(&self) -> &str {
        match self.user_agent.as_deref().map(str::trim) {
            Some(value) if !value.is_empty() => value,
            _ => DEFAULT_AGENT,
        }
    }

    /// Canonical flat `session.json` JSON object. Unknown keys are copied from
    /// `extra`; known/alias keys in `extra` are dropped so stale aliases cannot
    /// shadow canonical fields. Subscription/account flag values are sanitized
    /// through the reference whitelists on write (loaded values are preserved
    /// raw in memory until the next write).
    pub fn to_json_value(&self) -> Value {
        let mut map = Map::new();
        for (key, value) in self.extra.iter() {
            if !is_known_session_key(key) {
                map.insert(key.clone(), value.clone());
            }
        }
        map.insert("dsid".to_owned(), Value::String(self.dsid.clone()));
        map.insert(
            "passwordToken".to_owned(),
            Value::String(self.password_token.clone()),
        );
        if let Some(storefront) = self
            .storefront
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            map.insert(
                "storefront".to_owned(),
                Value::String(storefront.to_owned()),
            );
        }
        let cookies: Vec<Value> = self
            .cookies
            .all()
            .iter()
            .map(Cookie::to_json_value)
            .collect();
        map.insert("cookies".to_owned(), Value::Array(cookies));
        if let Some(user_agent) = trimmed_opt(&self.user_agent) {
            map.insert("userAgent".to_owned(), Value::String(user_agent.to_owned()));
        }
        if let Some(guid) = non_empty_opt(&self.guid) {
            map.insert("guid".to_owned(), Value::String(guid.to_owned()));
        }
        if let Some(machine_id) = non_empty_opt(&self.machine_id) {
            map.insert(
                "machine_id".to_owned(),
                Value::String(machine_id.to_owned()),
            );
        }
        if let Some(subscription) = self
            .subscription_status
            .as_ref()
            .and_then(sanitize_subscription_status)
        {
            map.insert("subscriptionStatus".to_owned(), subscription);
        }
        if let Some(flags) = self.account_flags.as_ref().and_then(sanitize_account_flags) {
            map.insert("accountFlags".to_owned(), flags);
        }
        if let Some(token) = trimmed_opt(&self.media_user_token) {
            map.insert("mediaUserToken".to_owned(), Value::String(token.to_owned()));
        }
        if let Some(token) = trimmed_opt(&self.api_token) {
            map.insert("apiToken".to_owned(), Value::String(token.to_owned()));
        }
        if let Some(expires_at) = self
            .api_token_expires_at
            .filter(|value| value.is_finite() && *value > 0.0)
        {
            map.insert("apiTokenExpiresAt".to_owned(), number_value(expires_at));
        }
        if let Some(acquired_at) = self
            .media_user_token_acquired_at
            .filter(|value| value.is_finite() && *value > 0.0)
        {
            map.insert(
                "mediaUserTokenAcquiredAt".to_owned(),
                number_value(acquired_at),
            );
        }
        Value::Object(map)
    }

    /// Parses a flat or nested legacy session JSON value, validating required
    /// credentials and normalizing optional fields.
    pub fn from_json_value(value: Value) -> Result<Self, NativeError> {
        let Value::Object(map) = value else {
            return Err(corrupt("session document must be a JSON object"));
        };
        if map.contains_key("$amdl_enc") {
            return Err(NativeError::CredentialLocked);
        }
        let account = match map.get("account") {
            Some(Value::Object(object)) => Some(object),
            _ => None,
        };

        let mut dsid = string_field(&map, "dsid");
        if dsid.is_empty() {
            if let Some(account) = account {
                dsid = string_field(account, "dsPersonId");
            }
        }
        let mut password_token = string_field(&map, "passwordToken");
        if password_token.is_empty() {
            password_token = string_field(&map, "password_token");
        }
        if password_token.is_empty() {
            if let Some(account) = account {
                password_token = string_field(account, "passwordToken");
                if password_token.is_empty() {
                    password_token = string_field(account, "password_token");
                }
            }
        }
        if dsid.trim().is_empty() || password_token.trim().is_empty() {
            return Err(corrupt("store session missing dsid or passwordToken"));
        }

        let storefront = field_option(&map, &["storefront"], true);
        let cookies = cookie_jar_from_value(map.get("cookies").unwrap_or(&Value::Null));
        let user_agent = field_option(&map, &["user_agent", "userAgent"], true);
        let guid = field_option(&map, &["guid"], false);
        let machine_id = field_option(&map, &["machine_id", "machineId"], false);
        let subscription_status = status_field(&map, account, "subscriptionStatus");
        let account_flags = status_field(&map, account, "accountFlags");
        let media_user_token = field_option(&map, &["mediaUserToken", "media_user_token"], true);
        let api_token = field_option(&map, &["apiToken", "api_token"], true);
        let api_token_expires_at =
            positive_float_field(&map, &["apiTokenExpiresAt", "api_token_expires_at"]);
        let media_user_token_acquired_at = positive_float_field(
            &map,
            &["mediaUserTokenAcquiredAt", "media_user_token_acquired_at"],
        );

        let mut extra = Map::new();
        for (key, value) in map.iter() {
            if !is_known_session_key(key) {
                extra.insert(key.clone(), value.clone());
            }
        }

        Ok(Self {
            dsid,
            password_token,
            storefront,
            cookies,
            user_agent,
            guid,
            machine_id,
            subscription_status,
            account_flags,
            media_user_token,
            api_token,
            api_token_expires_at,
            media_user_token_acquired_at,
            extra,
        })
    }

    /// Atomically updates AMP token fields in the active session file
    /// (`session.json`, or legacy `store.json` when `session.json` is absent)
    /// after verifying the saved `dsid`/`passwordToken` match this record.
    ///
    /// Mirrors `(*StoreSession).PersistAMPTokensWithCodec`: a missing session
    /// file or a replaced login (changed dsid or passwordToken) returns
    /// [`NativeError::Closed`]. Passing an empty [`AmpTokens`] removes the
    /// rejected media token fields only when the stored media token matches this
    /// record's media token; otherwise it is a no-op.
    pub fn persist_amp_tokens(
        &self,
        account_dir: &Path,
        tokens: &AmpTokens,
    ) -> Result<(), NativeError> {
        edit_session_tokens(account_dir, Some(self), tokens, false)
    }

    /// Clears the rejected media token for this login using the empty token set
    /// semantics of [`Self::persist_amp_tokens`].
    pub fn clear_rejected_media_token(&self, account_dir: &Path) -> Result<(), NativeError> {
        self.persist_amp_tokens(account_dir, &AmpTokens::default())
    }

    /// Verifies this login against the active session file and removes all AMP
    /// token fields.
    pub fn clear_amp_tokens(&self, account_dir: &Path) -> Result<(), NativeError> {
        edit_session_tokens(account_dir, Some(self), &AmpTokens::default(), true)
    }
}

fn status_field(
    map: &Map<String, Value>,
    account: Option<&Map<String, Value>>,
    key: &str,
) -> Option<Value> {
    if let Some(account) = account {
        if account.contains_key(key) {
            return object_field(account, key);
        }
    }
    object_field(map, key)
}

fn object_field(map: &Map<String, Value>, key: &str) -> Option<Value> {
    match map.get(key) {
        Some(Value::Object(object)) => Some(Value::Object(object.clone())),
        _ => None,
    }
}

impl fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let extra_keys: Vec<&String> = self.extra.keys().collect();
        f.debug_struct("SessionRecord")
            .field("dsid", &self.dsid)
            .field("password_token", &redacted_secret(&self.password_token))
            .field("storefront", &self.storefront)
            .field("cookies", &self.cookies)
            .field("user_agent", &self.user_agent)
            .field("guid", &self.guid)
            .field("machine_id", &self.machine_id)
            .field("subscription_status", &self.subscription_status)
            .field("account_flags", &self.account_flags)
            .field(
                "media_user_token",
                &redacted_secret_opt(&self.media_user_token),
            )
            .field("api_token", &redacted_secret_opt(&self.api_token))
            .field("api_token_expires_at", &self.api_token_expires_at)
            .field(
                "media_user_token_acquired_at",
                &self.media_user_token_acquired_at,
            )
            .field("extra_keys", &extra_keys)
            .finish()
    }
}

impl Serialize for SessionRecord {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.to_json_value().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionRecord {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        SessionRecord::from_json_value(value)
            .map_err(|error| <D::Error as serde::de::Error>::custom(error))
    }
}

// Reference `sanitizeSubscriptionStatus` / `sanitizeAccountFlags` whitelists.
const SAFE_ACCOUNT_FLAG_KEYS: [&str; 9] = [
    "isDisabledAccount",
    "isRestrictedAccount",
    "isInBadCredit",
    "isInRestrictedRegion",
    "isManagedAccount",
    "underThirteen",
    "hasAgreedToTerms",
    "isInFamily",
    "hasSubscriptionFamilySharingEnabled",
];

const SAFE_MUSIC_SUB_KEYS: [&str; 12] = [
    "status",
    "reason",
    "expirationDate",
    "isAutoRenewEnabled",
    "isInFreeTrial",
    "isInFreePeriod",
    "isFamilySubscription",
    "isPurchaser",
    "isActive",
    "isSubscribed",
    "active",
    "subscribed",
];

fn sanitize_account_flags(raw: &Value) -> Option<Value> {
    let object = raw.as_object()?;
    let mut out = Map::new();
    for key in SAFE_ACCOUNT_FLAG_KEYS {
        if let Some(Value::Bool(value)) = object.get(key) {
            out.insert(key.to_owned(), Value::Bool(*value));
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

fn parse_epoch_millis(value: &Value) -> Option<i64> {
    let number = match value {
        Value::Number(number) => number.as_f64()?,
        Value::String(text) => text.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if !number.is_finite() || number <= 0.0 {
        return None;
    }
    let mut seconds = number;
    if seconds > 1e11 {
        seconds /= 1000.0;
    }
    let whole = seconds.trunc();
    let nanos = ((seconds - whole) * 1e9) as i64;
    let millis = whole as i64 * 1000 + nanos / 1_000_000;
    Some(millis)
}

fn sanitize_subscription_status(raw: &Value) -> Option<Value> {
    let object = raw.as_object()?;
    if object.is_empty() {
        return None;
    }
    let mut out = Map::new();
    match object.get("status") {
        Some(Value::String(value)) if !value.trim().is_empty() => {
            out.insert("status".to_owned(), Value::String(value.clone()));
        }
        Some(Value::Number(value)) => {
            out.insert("status".to_owned(), Value::Number(value.clone()));
        }
        _ => {}
    }
    for key in [
        "isSubscribed",
        "isActive",
        "active",
        "subscribed",
        "isFamilySubscription",
        "isPurchaser",
    ] {
        if let Some(Value::Bool(value)) = object.get(key) {
            out.insert(key.to_owned(), Value::Bool(*value));
        }
    }
    if let Some(millis) = object.get("expirationDate").and_then(parse_epoch_millis) {
        out.insert("expirationDate".to_owned(), Value::from(millis));
    }
    if let Some(Value::Object(music)) = object.get("music") {
        let mut clean_music = Map::new();
        for key in SAFE_MUSIC_SUB_KEYS {
            if let Some(value) = music.get(key) {
                match value {
                    Value::Bool(_) | Value::Number(_) => {
                        clean_music.insert(key.to_owned(), value.clone());
                    }
                    Value::String(text) if text.len() <= 64 && !text.contains('@') => {
                        clean_music.insert(key.to_owned(), Value::String(text.clone()));
                    }
                    _ => {}
                }
            }
        }
        if !clean_music.is_empty() {
            out.insert("music".to_owned(), Value::Object(clean_music));
        }
    }
    if let Some(Value::Object(family)) = object.get("family") {
        if let Some(Value::Bool(has_family)) = family.get("hasFamily") {
            let mut clean_family = Map::new();
            clean_family.insert("hasFamily".to_owned(), Value::Bool(*has_family));
            out.insert("family".to_owned(), Value::Object(clean_family));
        }
    }
    if let Some(Value::Array(terms)) = object.get("terms") {
        let mut clean_terms = Vec::new();
        for item in terms.iter().take(4) {
            let Some(term) = item.as_object() else {
                continue;
            };
            let mut entry = Map::new();
            if let Some(Value::String(kind)) = term.get("type") {
                if kind.len() <= 32 {
                    entry.insert("type".to_owned(), Value::String(kind.clone()));
                }
            }
            for key in ["agreedToTerms", "latestTerms"] {
                if let Some(Value::Number(number)) = term.get(key) {
                    if let Some(value) = number.as_i64() {
                        entry.insert(key.to_owned(), Value::from(value));
                    } else if let Some(value) = number.as_u64() {
                        if value <= i64::MAX as u64 {
                            entry.insert(key.to_owned(), Value::from(value as i64));
                        }
                    } else if let Some(value) = number.as_f64() {
                        if value.fract() == 0.0
                            && value >= i64::MIN as f64
                            && value <= i64::MAX as f64
                        {
                            entry.insert(key.to_owned(), Value::from(value as i64));
                        }
                    }
                }
            }
            if !entry.is_empty() {
                clean_terms.push(Value::Object(entry));
            }
        }
        if !clean_terms.is_empty() {
            out.insert("terms".to_owned(), Value::Array(clean_terms));
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

// ---------------------------------------------------------------------------
// Per-account load/save/remove
// ---------------------------------------------------------------------------

/// Saves `device.json` atomically. The profile is normalized (lowercase hex,
/// defaulted storefront omitted, blank platform becomes `"store"`) and
/// validated before writing. Existing encrypted envelopes are never overwritten.
pub fn save_device_profile(account_dir: &Path, profile: &DeviceProfile) -> Result<(), NativeError> {
    ensure_account_dir_arg(account_dir)?;
    let normalized = profile.normalized();
    normalized.state.validate()?;
    let path = device_profile_path(account_dir);
    ensure_plaintext_save_target(&path)?;
    write_json_atomic(&path, &normalized.to_json_value())
}

/// Loads and validates `device.json`. Missing fields default like the reference
/// loader: blank/absent `storefront` -> `None` (default storefront), blank/absent
/// `platform_name` -> `"store"`, uppercase hex is normalized to lowercase.
pub fn load_device_profile(account_dir: &Path) -> Result<DeviceProfile, NativeError> {
    ensure_account_dir_arg(account_dir)?;
    let path = device_profile_path(account_dir);
    let raw = read_credential_file(&path)?;
    check_plaintext_raw(&raw)?;
    serde_json::from_slice::<DeviceProfile>(&raw).map_err(|_| corrupt("invalid device.json"))
}

/// Saves `identity.json` atomically with the username trimmed.
pub fn save_identity(account_dir: &Path, identity: &IdentityRecord) -> Result<(), NativeError> {
    ensure_account_dir_arg(account_dir)?;
    let normalized = identity.normalized();
    let path = identity_path(account_dir);
    ensure_plaintext_save_target(&path)?;
    write_json_atomic(&path, &normalized)
}

/// Loads `identity.json`; missing fields default to empty strings and the
/// username is trimmed.
pub fn load_identity(account_dir: &Path) -> Result<IdentityRecord, NativeError> {
    ensure_account_dir_arg(account_dir)?;
    let path = identity_path(account_dir);
    let raw = read_credential_file(&path)?;
    check_plaintext_raw(&raw)?;
    let identity = serde_json::from_slice::<IdentityRecord>(&raw)
        .map_err(|_| corrupt("invalid identity.json"))?;
    Ok(identity.normalized())
}

fn read_active_session(account_dir: &Path) -> Result<(PathBuf, Vec<u8>), NativeError> {
    let path = session_path(account_dir);
    match fs::read(&path) {
        Ok(raw) => Ok((path, raw)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let legacy = legacy_store_path(account_dir);
            match fs::read(&legacy) {
                Ok(raw) => Ok((legacy, raw)),
                Err(legacy_error) if legacy_error.kind() == io::ErrorKind::NotFound => {
                    Err(storage_err(format!(
                        "store session not found in {}",
                        account_dir.display()
                    )))
                }
                Err(legacy_error) => Err(storage_err(format!(
                    "read {}: {legacy_error}",
                    legacy.display()
                ))),
            }
        }
        Err(error) => Err(storage_err(format!("read {}: {error}", path.display()))),
    }
}

/// Saves the flat `session.json` atomically after validating non-empty
/// `dsid`/`passwordToken`. Existing encrypted envelopes are never overwritten.
pub fn save_session(account_dir: &Path, session: &SessionRecord) -> Result<(), NativeError> {
    ensure_account_dir_arg(account_dir)?;
    session.validate()?;
    let path = session_path(account_dir);
    ensure_plaintext_save_target(&path)?;
    write_json_atomic(&path, &session.to_json_value())
}

/// Loads `session.json`, falling back to legacy `store.json` only when
/// `session.json` does not exist. A corrupt/locked `session.json` never falls
/// back to `store.json`. The loaded nested legacy format is normalized into a
/// flat [`SessionRecord`].
pub fn load_session(account_dir: &Path) -> Result<SessionRecord, NativeError> {
    ensure_account_dir_arg(account_dir)?;
    let (_, raw) = read_active_session(account_dir)?;
    check_plaintext_raw(&raw)?;
    let value: Value = serde_json::from_slice(&raw).map_err(|_| corrupt("invalid session.json"))?;
    SessionRecord::from_json_value(value)
}

#[derive(Deserialize)]
struct CommitPendingRecord {
    #[serde(default)]
    files: Vec<CommitPendingEntry>,
}

#[derive(Deserialize)]
struct CommitPendingEntry {
    #[serde(default)]
    stage: String,
}

fn remove_commit_stages_and_temps(account_dir: &Path) -> Result<(), NativeError> {
    let marker_path = account_dir.join(COMMIT_PENDING_FILE);
    match fs::read(&marker_path) {
        Ok(raw) => {
            if let Ok(record) = serde_json::from_slice::<CommitPendingRecord>(&raw) {
                for entry in record.files {
                    if is_safe_stage_name(&entry.stage) {
                        remove_file_if_exists(&account_dir.join(&entry.stage))?;
                    }
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(storage_err(format!(
                "read {}: {error}",
                marker_path.display()
            )));
        }
    }
    remove_file_if_exists(&marker_path)?;
    let entries = match fs::read_dir(account_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(storage_err(format!(
                "read directory {}: {error}",
                account_dir.display()
            )));
        }
    };
    for entry in entries {
        let entry = entry.map_err(|error| storage_err(format!("read directory entry: {error}")))?;
        let file_type = entry
            .file_type()
            .map_err(|error| storage_err(format!("inspect directory entry: {error}")))?;
        if file_type.is_file() {
            if let Some(name) = entry.file_name().to_str() {
                if is_credential_marker_temp(name) {
                    remove_file_if_exists(&entry.path())?;
                }
            }
        }
    }
    sync_dir(account_dir);
    Ok(())
}

/// Removes `session.json`, legacy `store.json`, `commit.pending`, and staged or
/// temporary commit files while keeping `device.json`, `identity.json`, and
/// unrelated files (reference logout behavior). A missing directory/file is not
/// an error.
pub fn remove_session_files(account_dir: &Path) -> Result<(), NativeError> {
    ensure_account_dir_arg(account_dir)?;
    remove_commit_stages_and_temps(account_dir)?;
    for name in [LEGACY_STORE_FILE, SESSION_FILE] {
        remove_file_if_exists(&account_dir.join(name))?;
    }
    sync_dir(account_dir);
    Ok(())
}

/// Removes `device.json`, `identity.json`, `session.json`, legacy `store.json`,
/// `commit.pending`, and staged/temporary credential files. The directory itself
/// is left in place; unrelated files are preserved. A missing directory is not
/// an error.
pub fn remove_all_credential_files(account_dir: &Path) -> Result<(), NativeError> {
    ensure_account_dir_arg(account_dir)?;
    remove_commit_stages_and_temps(account_dir)?;
    for name in [
        DEVICE_FILE,
        SESSION_FILE,
        LEGACY_STORE_FILE,
        IDENTITY_FILE,
        COMMIT_PENDING_FILE,
    ] {
        remove_file_if_exists(&account_dir.join(name))?;
    }
    sync_dir(account_dir);
    Ok(())
}

/// Lists safe account directory names under `<state_dir>/accounts/`, sorted.
/// A missing `accounts` directory returns an empty list.
pub fn list_accounts(state_dir: &Path) -> Result<Vec<String>, NativeError> {
    let dir = accounts_dir(state_dir);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(storage_err(format!(
                "read directory {}: {error}",
                dir.display()
            )));
        }
    };
    let mut accounts = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| storage_err(format!("read directory entry: {error}")))?;
        let file_type = entry
            .file_type()
            .map_err(|error| storage_err(format!("inspect directory entry: {error}")))?;
        if !file_type.is_dir() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            if is_safe_account_id(name) {
                accounts.push(name.to_owned());
            }
        }
    }
    accounts.sort();
    Ok(accounts)
}

/// Reads `default_account.txt`, returning `None` for a missing/blank file.
pub fn load_default_account(state_dir: &Path) -> Result<Option<String>, NativeError> {
    let path = default_account_path(state_dir);
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(storage_err(format!("read {}: {error}", path.display()))),
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    validate_account_id(trimmed)?;
    Ok(Some(trimmed.to_owned()))
}

/// Writes `default_account.txt` atomically as `"<id>\n"`, or `"\n"` when no
/// account is selected.
pub fn save_default_account(state_dir: &Path, account_id: Option<&str>) -> Result<(), NativeError> {
    let selected = match account_id {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                validate_account_id(trimmed)?;
                Some(trimmed)
            }
        }
        None => None,
    };
    let data = match selected {
        Some(id) => format!("{id}\n"),
        None => "\n".to_owned(),
    };
    write_atomic(&default_account_path(state_dir), data.as_bytes())
}

// ---------------------------------------------------------------------------
// Token-edit operations
// ---------------------------------------------------------------------------

fn active_session_file(account_dir: &Path) -> Option<PathBuf> {
    let session = session_path(account_dir);
    if session.exists() {
        return Some(session);
    }
    let legacy = legacy_store_path(account_dir);
    if legacy.exists() {
        return Some(legacy);
    }
    None
}

/// Atomically caches AMP token fields into the active session JSON file while
/// preserving all other fields and unknown keys. This is the unverified
/// `UpdateSessionAMPTokens` variant: returns `Ok(())` without creating a file if
/// no session file exists.
pub fn update_session_amp_tokens(
    account_dir: &Path,
    tokens: &AmpTokens,
) -> Result<(), NativeError> {
    edit_session_tokens(account_dir, None, tokens, false)
}

/// Removes all AMP token fields (`mediaUserToken`, `media_user_token`,
/// `apiToken`, `api_token`, `apiTokenExpiresAt`, `api_token_expires_at`,
/// `mediaUserTokenAcquiredAt`, `media_user_token_acquired_at`) from the active
/// session file while preserving every other field. Returns `Ok(())` without
/// creating a file if no session file exists.
pub fn clear_session_amp_tokens(account_dir: &Path) -> Result<(), NativeError> {
    edit_session_tokens(account_dir, None, &AmpTokens::default(), true)
}

fn edit_session_tokens(
    account_dir: &Path,
    login: Option<&SessionRecord>,
    tokens: &AmpTokens,
    clear_all: bool,
) -> Result<(), NativeError> {
    ensure_account_dir_arg(account_dir)?;
    let path = match active_session_file(account_dir) {
        Some(path) => path,
        None => {
            return if login.is_some() {
                Err(NativeError::Closed)
            } else {
                Ok(())
            };
        }
    };
    let raw = match fs::read(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return if login.is_some() {
                Err(NativeError::Closed)
            } else {
                Ok(())
            };
        }
        Err(error) => return Err(storage_err(format!("read {}: {error}", path.display()))),
    };
    check_plaintext_raw(&raw)?;
    let mut value: Value =
        serde_json::from_slice(&raw).map_err(|_| corrupt("invalid session document"))?;
    if !value.is_object() {
        return Err(corrupt("invalid session document"));
    }

    let mut clear_rejected_media_token = false;
    if let Some(login) = login {
        let saved = SessionRecord::from_json_value(value.clone())?;
        if saved.dsid != login.dsid || saved.password_token != login.password_token {
            return Err(NativeError::Closed);
        }
        if !clear_all && tokens.is_empty() {
            let current = saved.media_user_token.as_deref().unwrap_or("").trim();
            let expected = login.media_user_token.as_deref().unwrap_or("").trim();
            if current != expected {
                return Ok(());
            }
            clear_rejected_media_token = true;
        }
    }

    let Value::Object(map) = &mut value else {
        return Err(corrupt("invalid session document"));
    };

    if clear_all {
        for key in [
            "mediaUserToken",
            "media_user_token",
            "apiToken",
            "api_token",
            "apiTokenExpiresAt",
            "api_token_expires_at",
            "mediaUserTokenAcquiredAt",
            "media_user_token_acquired_at",
        ] {
            map.remove(key);
        }
    } else {
        if clear_rejected_media_token {
            for key in [
                "mediaUserToken",
                "media_user_token",
                "mediaUserTokenAcquiredAt",
                "media_user_token_acquired_at",
            ] {
                map.remove(key);
            }
        }
        let media_token = tokens.media_user_token.trim();
        if !media_token.is_empty() {
            map.insert(
                "mediaUserToken".to_owned(),
                Value::String(media_token.to_owned()),
            );
        }
        let api_token = tokens.api_token.trim();
        if !api_token.is_empty() {
            map.insert("apiToken".to_owned(), Value::String(api_token.to_owned()));
        }
        if tokens.api_token_expires_at.is_finite() && tokens.api_token_expires_at > 0.0 {
            map.insert(
                "apiTokenExpiresAt".to_owned(),
                number_value(tokens.api_token_expires_at),
            );
        }
        if tokens.media_user_token_acquired_at.is_finite()
            && tokens.media_user_token_acquired_at > 0.0
        {
            map.insert(
                "mediaUserTokenAcquiredAt".to_owned(),
                number_value(tokens.media_user_token_acquired_at),
            );
        }
    }

    let output = serde_json::to_vec_pretty(&value)
        .map_err(|error| storage_err(format!("encode {}: {error}", path.display())))?;
    write_atomic(&path, &output)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "am_native_session_store_{}_{}_{}",
                name,
                std::process::id(),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_state() -> DeviceState {
        DeviceState {
            profile: PROFILE_STORE,
            profile_data: "ab".repeat(60),
            secondary: "cd".repeat(272),
            encrypted_seed: "ef".repeat(32),
            extra_data: "00".repeat(8),
            option: None,
        }
    }

    fn sample_profile() -> DeviceProfile {
        DeviceProfile {
            android_id: "0123456789abcdef".to_owned(),
            device_id: "12345678-1234-1234-1234-123456789abc".to_owned(),
            store_guid: "ABCDEF012345".to_owned(),
            guid: format!(
                "{}.{}.{}.{}.{}.{}",
                "a".repeat(36),
                "b".repeat(14),
                "0".repeat(14),
                "c".repeat(14),
                "0".repeat(14),
                "0".repeat(14)
            ),
            storefront: None,
            local_user_hash: String::new(),
            routing_info: String::new(),
            platform_name: "store".to_owned(),
            user_agent: DEFAULT_AGENT.to_owned(),
            state: sample_state(),
        }
    }

    fn sample_identity(username: &str) -> IdentityRecord {
        IdentityRecord {
            username: username.to_owned(),
            android_id: "0123456789abcdef".to_owned(),
            guid: sample_profile().guid,
            device_id: "12345678-1234-1234-1234-123456789abc".to_owned(),
        }
    }

    #[test]
    fn account_id_matches_sha256_prefix_of_lower_trimmed_username() {
        assert_eq!(
            account_id_for("Test@Example.com"),
            "973dfe463ec85785f5f95af5ba3906ee"
        );
        assert_eq!(
            account_id_for("  Test@Example.com  "),
            "973dfe463ec85785f5f95af5ba3906ee"
        );
        assert_eq!(
            account_id_for("user@example.com"),
            "b4c9a289323b21a01c3e940f150eb9b8"
        );
        assert_eq!(
            account_id_for("token@example.com"),
            "468e548d889b080ab96fd70c28277c0c"
        );
        assert_eq!(
            account_id_for("α@EXAMPLE.com"),
            "8a8e06122007e07e3336315ac6805ab2"
        );
        let id = account_id_for("Test@Example.com");
        assert_eq!(id.len(), 32);
        assert!(id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
    }

    #[test]
    fn account_directory_layout_and_safe_ids() {
        let temp = TestDir::new("layout");
        let id = account_id_for("Test@Example.com");
        let dir = account_dir(&temp.path, &id).expect("account dir");
        assert_eq!(dir, temp.path.join("accounts").join(&id));
        assert_eq!(dir, accounts_dir(&temp.path).join(&id));
        assert_eq!(
            account_dir_for_username(&temp.path, "  TEST@example.com ").unwrap(),
            dir
        );
        assert_eq!(device_profile_path(&dir), dir.join("device.json"));
        assert_eq!(identity_path(&dir), dir.join("identity.json"));
        assert_eq!(session_path(&dir), dir.join("session.json"));
        assert_eq!(legacy_store_path(&dir), dir.join("store.json"));
        assert_eq!(
            default_account_path(&temp.path),
            temp.path.join("default_account.txt")
        );
        for bad in [
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            "with space",
            "a:b",
            "x\0y",
        ] {
            assert!(account_dir(&temp.path, bad).is_err(), "accepted {bad:?}");
        }
        assert!(account_dir(&temp.path, "legacy-UUID_123").is_ok());
        assert!(is_safe_account_id(&id));
        assert!(!is_safe_account_id("../x"));
    }

    #[test]
    fn device_profile_round_trip_defaults_and_validation() {
        let temp = TestDir::new("device");
        let dir = account_dir_for_username(&temp.path, "device@example.com").unwrap();
        let profile = sample_profile();

        save_device_profile(&dir, &profile).unwrap();
        let raw_text = fs::read_to_string(device_profile_path(&dir)).unwrap();
        let raw: Value = serde_json::from_str(&raw_text).unwrap();
        assert_eq!(raw["state"]["profile"], Value::from(PROFILE_STORE));
        assert_eq!(raw["state"]["profile"].as_u64(), Some(u64::MAX));
        assert!(raw_text.contains("18446744073709551615"));
        assert!(raw.get("storefront").is_none());
        assert!(raw["state"]
            .get("option")
            .map(|value| value.is_null())
            .unwrap_or(false));
        assert_eq!(raw["platform_name"], Value::String("store".to_owned()));
        assert_eq!(raw["state"]["profile_data"], "ab".repeat(60));
        assert_eq!(raw["state"]["secondary"], "cd".repeat(272));
        assert_eq!(raw["state"]["encrypted_seed"], "ef".repeat(32));
        assert_eq!(raw["state"]["extra_data"], "00".repeat(8));

        let loaded = load_device_profile(&dir).unwrap();
        assert_eq!(loaded, profile);
        assert_eq!(loaded.effective_storefront(), DEFAULT_STOREFRONT);
        assert!(loaded.storefront_is_default());

        let mut explicit = profile.clone();
        explicit.storefront = Some("143441-1,29".to_owned());
        explicit.state.option = Some(7);
        save_device_profile(&dir, &explicit).unwrap();
        let raw2: Value =
            serde_json::from_str(&fs::read_to_string(device_profile_path(&dir)).unwrap()).unwrap();
        assert_eq!(raw2["storefront"], Value::String("143441-1,29".to_owned()));
        assert_eq!(raw2["state"]["option"], Value::from(7));
        assert_eq!(load_device_profile(&dir).unwrap(), explicit);

        // Missing/blank storefront + platform_name defaults, null strings, and
        // uppercase hex normalization on load.
        let mut stripped = raw2.clone();
        let object = stripped.as_object_mut().unwrap();
        object.remove("platform_name");
        object.insert("storefront".to_owned(), Value::String(String::new()));
        object.insert("device_id".to_owned(), Value::Null);
        object
            .get_mut("state")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("profile_data".to_owned(), Value::String("AB".repeat(60)));
        fs::write(
            device_profile_path(&dir),
            serde_json::to_vec_pretty(&stripped).unwrap(),
        )
        .unwrap();
        let normalized = load_device_profile(&dir).unwrap();
        assert_eq!(normalized.platform_name, "store");
        assert_eq!(normalized.storefront, None);
        assert!(normalized.storefront_is_default());
        assert_eq!(normalized.device_id, "");
        assert_eq!(normalized.state.profile_data, "ab".repeat(60));
        assert_eq!(normalized.effective_storefront(), DEFAULT_STOREFRONT);

        // Profile number forms accepted on load; writer emits a JSON integer.
        for form in [
            Value::String("18446744073709551615".to_owned()),
            Value::String("0xffffffffffffffff".to_owned()),
        ] {
            let mut value = raw2.clone();
            value["state"]["profile"] = form;
            let parsed: DeviceProfile = serde_json::from_value(value).unwrap();
            assert_eq!(parsed.state.profile, PROFILE_STORE);
            assert_eq!(
                parsed.to_json_value()["state"]["profile"],
                Value::from(PROFILE_STORE)
            );
        }
        let mut bad_value = raw2.clone();
        bad_value["state"]["profile"] = Value::String("not-a-profile".to_owned());
        assert!(serde_json::from_value::<DeviceProfile>(bad_value).is_err());

        // Validation failures on save (lengths, profile, hex alphabet).
        let mut invalid = profile.clone();
        invalid.state.profile_data = "ab".repeat(59);
        assert!(matches!(
            save_device_profile(&dir, &invalid),
            Err(NativeError::Storage(_))
        ));
        let mut invalid = profile.clone();
        invalid.state.profile = PROFILE_STORE - 1;
        assert!(matches!(
            save_device_profile(&dir, &invalid),
            Err(NativeError::Storage(_))
        ));
        let mut invalid = profile.clone();
        invalid.state.secondary = "zz".repeat(272);
        assert!(matches!(
            save_device_profile(&dir, &invalid),
            Err(NativeError::Storage(_))
        ));
        let mut invalid = profile.clone();
        invalid.state.secondary = "cd".repeat(271);
        assert!(matches!(
            save_device_profile(&dir, &invalid),
            Err(NativeError::Storage(_))
        ));
        let mut invalid = profile.clone();
        invalid.state.encrypted_seed = "ef".repeat(31);
        assert!(matches!(
            save_device_profile(&dir, &invalid),
            Err(NativeError::Storage(_))
        ));
        let mut invalid = profile.clone();
        invalid.state.extra_data = "00".repeat(7);
        assert!(matches!(
            save_device_profile(&dir, &invalid),
            Err(NativeError::Storage(_))
        ));

        // Invalid / corrupt device files are rejected.
        fs::write(device_profile_path(&dir), br#"{"android_id":"x"}"#).unwrap();
        assert!(matches!(
            load_device_profile(&dir),
            Err(NativeError::CredentialCorrupt)
        ));
        fs::write(device_profile_path(&dir), br#"{"$amdl_enc":{"version":1}}"#).unwrap();
        assert!(matches!(
            load_device_profile(&dir),
            Err(NativeError::CredentialLocked)
        ));
        assert!(matches!(
            save_device_profile(&dir, &profile),
            Err(NativeError::CredentialLocked)
        ));
    }

    #[test]
    fn identity_round_trip_trims_username() {
        let temp = TestDir::new("identity");
        let dir = account_dir_for_username(&temp.path, "identity@example.com").unwrap();
        let identity = sample_identity("  Test@Example.com  ");
        save_identity(&dir, &identity).unwrap();
        let raw: Value =
            serde_json::from_str(&fs::read_to_string(identity_path(&dir)).unwrap()).unwrap();
        assert_eq!(raw.as_object().unwrap().len(), 4);
        assert_eq!(
            raw["username"],
            Value::String("Test@Example.com".to_owned())
        );
        let loaded = load_identity(&dir).unwrap();
        assert_eq!(loaded.username, "Test@Example.com");
        assert_eq!(loaded.android_id, identity.android_id);
        assert_eq!(loaded.guid, identity.guid);
        assert_eq!(loaded.device_id, identity.device_id);

        // Missing optional fields default to empty strings; username trims.
        fs::write(
            identity_path(&dir),
            br#"{"username":"  spaced@example.com "}"#,
        )
        .unwrap();
        let partial = load_identity(&dir).unwrap();
        assert_eq!(partial.username, "spaced@example.com");
        assert_eq!(partial.android_id, "");
        assert_eq!(partial.guid, "");
        assert_eq!(partial.device_id, "");
    }

    #[test]
    fn session_round_trip_preserves_unknown_keys_and_sanitizes_status() {
        let temp = TestDir::new("session");
        let dir = account_dir_for_username(&temp.path, "session@example.com").unwrap();

        let mut extra = Map::new();
        extra.insert("customFlag".to_owned(), Value::Bool(true));
        extra.insert(
            "bigIdentifier".to_owned(),
            Value::from(9_007_199_254_740_993_123u64),
        );
        extra.insert("nested".to_owned(), json!({"keep": [1, 2, 3]}));

        let mut session = SessionRecord::new("4001", "ptok-secret-fixture");
        session.cookies = CookieJar::from(vec![
            Cookie {
                name: "itspod".to_owned(),
                value: "42".to_owned(),
                domain: ".apple.com".to_owned(),
                path: "/".to_owned(),
                expires: None,
            },
            Cookie {
                name: "mz_at0-123".to_owned(),
                value: "tokval".to_owned(),
                domain: ".itunes.apple.com".to_owned(),
                path: "/WebObjects".to_owned(),
                expires: Some(1_700_000_000.0),
            },
        ]);
        session.user_agent = Some(DEFAULT_AGENT.to_owned());
        session.guid = Some("guid-fixture".to_owned());
        session.machine_id = Some("bWFjaGluZS1pZA==".to_owned());
        session.subscription_status = Some(json!({
            "status": "enabled",
            "email": "private@example.com",
            "music": {
                "status": "enabled",
                "isFamilySubscription": true,
                "leak": "x@y"
            },
            "family": {"hasFamily": true},
            "expirationDate": 1_700_000_000_000u64,
            "terms": [{"type": "t", "agreedToTerms": 1.0, "extra": "drop"}]
        }));
        session.account_flags = Some(json!({
            "isInFamily": true,
            "isDisabledAccount": false,
            "email": "private@example.com"
        }));
        session.media_user_token = Some("mut-fixture".to_owned());
        session.api_token = Some("api-fixture".to_owned());
        session.api_token_expires_at = Some(1_702_592_000.0);
        session.media_user_token_acquired_at = Some(1_700_000_000.0);
        session.extra = extra.clone();

        save_session(&dir, &session).unwrap();
        let raw_text = fs::read_to_string(session_path(&dir)).unwrap();
        let raw: Value = serde_json::from_str(&raw_text).unwrap();
        assert_eq!(raw["dsid"], Value::String("4001".to_owned()));
        assert_eq!(
            raw["passwordToken"],
            Value::String("ptok-secret-fixture".to_owned())
        );
        assert!(raw.get("storefront").is_none());
        assert_eq!(raw["cookies"].as_array().unwrap().len(), 2);
        assert_eq!(
            raw["cookies"][0]["name"],
            Value::String("itspod".to_owned())
        );
        assert_eq!(
            raw["cookies"][0]["domain"],
            Value::String(".apple.com".to_owned())
        );
        assert_eq!(raw["cookies"][0]["expires"], Value::Null);
        assert_eq!(raw["cookies"][1]["expires"].as_f64(), Some(1_700_000_000.0));
        assert_eq!(raw["userAgent"], Value::String(DEFAULT_AGENT.to_owned()));
        assert_eq!(raw["guid"], Value::String("guid-fixture".to_owned()));
        assert_eq!(
            raw["machine_id"],
            Value::String("bWFjaGluZS1pZA==".to_owned())
        );
        assert_eq!(raw["apiTokenExpiresAt"].as_i64(), Some(1_702_592_000));
        assert_eq!(
            raw["mediaUserTokenAcquiredAt"].as_i64(),
            Some(1_700_000_000)
        );
        assert!(raw_text.contains("9007199254740993123"));

        let subscription = raw["subscriptionStatus"].as_object().unwrap();
        assert_eq!(subscription.get("email"), None);
        assert_eq!(
            subscription.get("status"),
            Some(&Value::String("enabled".to_owned()))
        );
        assert_eq!(
            subscription.get("expirationDate"),
            Some(&Value::from(1_700_000_000_000i64))
        );
        let music = subscription.get("music").unwrap().as_object().unwrap();
        assert_eq!(
            music.get("status"),
            Some(&Value::String("enabled".to_owned()))
        );
        assert_eq!(music.get("isFamilySubscription"), Some(&Value::Bool(true)));
        assert_eq!(music.get("leak"), None);
        assert_eq!(
            subscription.get("family"),
            Some(&json!({"hasFamily": true}))
        );
        let terms = subscription.get("terms").unwrap().as_array().unwrap();
        assert_eq!(terms.len(), 1);
        assert_eq!(terms[0]["type"], Value::String("t".to_owned()));
        assert_eq!(terms[0]["agreedToTerms"], Value::from(1));
        assert!(terms[0].get("extra").is_none());
        let flags = raw["accountFlags"].as_object().unwrap();
        assert_eq!(flags.get("email"), None);
        assert_eq!(flags.get("isInFamily"), Some(&Value::Bool(true)));
        assert_eq!(flags.get("isDisabledAccount"), Some(&Value::Bool(false)));
        assert_eq!(raw["customFlag"], Value::Bool(true));
        assert_eq!(
            raw["bigIdentifier"].as_u64(),
            Some(9_007_199_254_740_993_123u64)
        );
        assert_eq!(raw["nested"], json!({"keep": [1, 2, 3]}));

        let loaded = load_session(&dir).unwrap();
        assert_eq!(loaded.dsid, "4001");
        assert_eq!(loaded.password_token, "ptok-secret-fixture");
        assert_eq!(loaded.storefront, None);
        assert_eq!(loaded.effective_storefront(), DEFAULT_SESSION_STOREFRONT);
        assert_eq!(loaded.effective_user_agent(), DEFAULT_AGENT);
        assert_eq!(loaded.cookies, session.cookies);
        assert_eq!(loaded.user_agent, session.user_agent);
        assert_eq!(loaded.guid, session.guid);
        assert_eq!(loaded.machine_id, session.machine_id);
        assert_eq!(
            loaded.subscription_status,
            raw.get("subscriptionStatus").cloned()
        );
        assert_eq!(loaded.account_flags, raw.get("accountFlags").cloned());
        assert_eq!(loaded.media_user_token.as_deref(), Some("mut-fixture"));
        assert_eq!(loaded.api_token.as_deref(), Some("api-fixture"));
        assert_eq!(loaded.api_token_expires_at, Some(1_702_592_000.0));
        assert_eq!(loaded.media_user_token_acquired_at, Some(1_700_000_000.0));
        assert_eq!(loaded.extra, extra);
        assert_eq!(
            serde_json::to_value(&session).unwrap(),
            session.to_json_value()
        );
    }

    #[test]
    fn session_loader_accepts_flat_nested_and_cookie_maps() {
        let flat = r#"{"dsid":"12345","passwordToken":"tok","storefront":"143441-1,29","guid":"abc","cookies":[{"name":"a","value":"b","domain":".apple.com","path":"/"}]}"#;
        let flat_session: SessionRecord = serde_json::from_str(flat).unwrap();
        assert_eq!(flat_session.dsid, "12345");
        assert_eq!(flat_session.password_token, "tok");
        assert_eq!(flat_session.guid.as_deref(), Some("abc"));
        assert_eq!(flat_session.storefront.as_deref(), Some("143441-1,29"));
        assert_eq!(flat_session.cookies.all().len(), 1);
        assert_eq!(flat_session.cookies.all()[0].name, "a");
        assert_eq!(flat_session.cookies.all()[0].value, "b");

        let cookie_map_session: SessionRecord =
            serde_json::from_str(r#"{"dsid":"1","passwordToken":"p","cookies":{"a":"1","b":2}}"#)
                .unwrap();
        let cookies = cookie_map_session.cookies.all();
        assert_eq!(cookies.len(), 2);
        assert_eq!(cookies[0].name, "a");
        assert_eq!(cookies[0].value, "1");
        assert_eq!(cookies[0].domain, ".apple.com");
        assert_eq!(cookies[0].path, "/");
        assert_eq!(cookies[1].name, "b");
        assert_eq!(cookies[1].value, "2");

        let nested = r#"{"guid":"xyz","storefront":"143441","account":{"dsPersonId":99999,"passwordToken":"ptok"},"cookies":{"list":[{"name":"k","value":"v"}]}}"#;
        let nested_direct: SessionRecord = serde_json::from_str(nested).unwrap();
        assert_eq!(nested_direct.dsid, "99999");
        assert_eq!(nested_direct.password_token, "ptok");
        assert_eq!(nested_direct.guid.as_deref(), Some("xyz"));
        assert_eq!(nested_direct.cookies.all().len(), 1);
        assert_eq!(nested_direct.cookies.all()[0].name, "k");
        assert_eq!(nested_direct.cookies.all()[0].domain, ".apple.com");
        assert_eq!(nested_direct.cookies.all()[0].path, "/");

        let temp = TestDir::new("legacy");
        let dir = account_dir_for_username(&temp.path, "legacy@example.com").unwrap();
        fs::create_dir_all(&dir).unwrap();
        fs::write(legacy_store_path(&dir), nested).unwrap();
        let nested_loaded = load_session(&dir).unwrap();
        assert_eq!(nested_loaded.dsid, "99999");
        assert_eq!(nested_loaded.password_token, "ptok");
        assert_eq!(nested_loaded.storefront.as_deref(), Some("143441"));
        assert_eq!(nested_loaded.cookies, nested_direct.cookies);

        // Missing dsid/passwordToken is rejected.
        assert!(
            serde_json::from_str::<SessionRecord>(r#"{"dsid":"","passwordToken":"x"}"#).is_err()
        );
        assert!(serde_json::from_str::<SessionRecord>(r#"{"dsid":"1"}"#).is_err());
        let empty_dir = account_dir_for_username(&temp.path, "missing@example.com").unwrap();
        assert!(matches!(
            load_session(&empty_dir),
            Err(NativeError::Storage(_))
        ));

        // Corrupt session.json must not fall back to a valid store.json.
        let corrupt_dir = account_dir_for_username(&temp.path, "corrupt@example.com").unwrap();
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(session_path(&corrupt_dir), b"{not json").unwrap();
        fs::write(legacy_store_path(&corrupt_dir), nested).unwrap();
        assert!(matches!(
            load_session(&corrupt_dir),
            Err(NativeError::CredentialCorrupt)
        ));
    }

    #[test]
    fn session_token_updates_verify_login_and_preserve_unknown_fields() {
        let temp = TestDir::new("tokens");
        let dir = account_dir_for_username(&temp.path, "tokens@example.com").unwrap();
        let mut session = SessionRecord::new("4001", "ptok-fixture");
        session.media_user_token = Some("mut-old".to_owned());
        session.api_token = Some("api-old".to_owned());
        session.api_token_expires_at = Some(1_600_000_000.0);
        session.media_user_token_acquired_at = Some(1_500_000_000.0);
        session
            .extra
            .insert("keepMe".to_owned(), Value::String("yes".to_owned()));
        session
            .extra
            .insert("big".to_owned(), Value::from(9_007_199_254_740_993_123u64));
        save_session(&dir, &session).unwrap();

        let loaded = load_session(&dir).unwrap();
        let tokens = AmpTokens {
            media_user_token: "  mut-new  ".to_owned(),
            api_token: " api-new ".to_owned(),
            api_token_expires_at: 1_702_592_000.0,
            media_user_token_acquired_at: 1_700_000_100.0,
        };
        loaded.persist_amp_tokens(&dir, &tokens).unwrap();
        let updated = load_session(&dir).unwrap();
        assert_eq!(updated.media_user_token.as_deref(), Some("mut-new"));
        assert_eq!(updated.api_token.as_deref(), Some("api-new"));
        assert_eq!(updated.api_token_expires_at, Some(1_702_592_000.0));
        assert_eq!(updated.media_user_token_acquired_at, Some(1_700_000_100.0));
        assert_eq!(updated.extra, session.extra);
        assert_eq!(updated.dsid, "4001");
        let updated_raw: Value =
            serde_json::from_str(&fs::read_to_string(session_path(&dir)).unwrap()).unwrap();
        assert_eq!(
            updated_raw["big"].as_u64(),
            Some(9_007_199_254_740_993_123u64)
        );
        assert_eq!(updated_raw["keepMe"], Value::String("yes".to_owned()));
        let updated_object = updated_raw.as_object().unwrap();
        for alias in [
            "password_token",
            "user_agent",
            "machineId",
            "media_user_token",
            "api_token",
            "api_token_expires_at",
            "media_user_token_acquired_at",
        ] {
            assert!(
                !updated_object.contains_key(alias),
                "unexpected alias {alias}"
            );
        }

        // Stale login (changed passwordToken or dsid) is refused with Closed and
        // the file is untouched.
        let before_stale = fs::read(session_path(&dir)).unwrap();
        let stale_password = SessionRecord::new("4001", "ptok-other");
        assert_eq!(
            stale_password.persist_amp_tokens(
                &dir,
                &AmpTokens {
                    media_user_token: "stale".to_owned(),
                    ..AmpTokens::default()
                }
            ),
            Err(NativeError::Closed)
        );
        assert_eq!(fs::read(session_path(&dir)).unwrap(), before_stale);
        let stale_dsid = SessionRecord::new("9999", "ptok-fixture");
        assert_eq!(
            stale_dsid.persist_amp_tokens(&dir, &AmpTokens::default()),
            Err(NativeError::Closed)
        );
        assert_eq!(fs::read(session_path(&dir)).unwrap(), before_stale);

        // Empty token set from a login whose media token does not match the
        // stored media token is a no-op.
        let mut distractor = SessionRecord::new("4001", "ptok-fixture");
        distractor.media_user_token = None;
        distractor
            .persist_amp_tokens(&dir, &AmpTokens::default())
            .unwrap();
        assert_eq!(fs::read(session_path(&dir)).unwrap(), before_stale);

        // Matching empty token set removes only the media-token fields.
        let current = load_session(&dir).unwrap();
        assert_eq!(current.media_user_token.as_deref(), Some("mut-new"));
        current
            .persist_amp_tokens(&dir, &AmpTokens::default())
            .unwrap();
        let cleared = load_session(&dir).unwrap();
        assert_eq!(cleared.media_user_token, None);
        assert_eq!(cleared.media_user_token_acquired_at, None);
        assert_eq!(cleared.api_token.as_deref(), Some("api-new"));
        assert_eq!(cleared.api_token_expires_at, Some(1_702_592_000.0));
        let cleared_raw: Value =
            serde_json::from_str(&fs::read_to_string(session_path(&dir)).unwrap()).unwrap();
        let cleared_object = cleared_raw.as_object().unwrap();
        for key in [
            "mediaUserToken",
            "media_user_token",
            "mediaUserTokenAcquiredAt",
            "media_user_token_acquired_at",
        ] {
            assert!(
                !cleared_object.contains_key(key),
                "key {key} should be cleared"
            );
        }
        assert!(cleared_object.contains_key("apiToken"));
        assert!(cleared_object.contains_key("apiTokenExpiresAt"));

        // Missing session with a login returns Closed; unverified update is a
        // no-op and never creates a file.
        let missing_dir = account_dir_for_username(&temp.path, "missing@example.com").unwrap();
        let login = SessionRecord::new("1", "2");
        assert_eq!(
            login.persist_amp_tokens(&missing_dir, &AmpTokens::default()),
            Err(NativeError::Closed)
        );
        update_session_amp_tokens(&missing_dir, &AmpTokens::default()).unwrap();
        assert!(!session_path(&missing_dir).exists());
        clear_session_amp_tokens(&missing_dir).unwrap();
        assert!(!session_path(&missing_dir).exists());

        // Unverified update, verified clear, standalone clear (including snake
        // aliases), and login binding.
        let dir2 = account_dir_for_username(&temp.path, "tokens2@example.com").unwrap();
        let mut session2 = SessionRecord::new("777", "ptok2");
        session2.guid = Some("g".to_owned());
        save_session(&dir2, &session2).unwrap();
        update_session_amp_tokens(
            &dir2,
            &AmpTokens {
                media_user_token: "mut2".to_owned(),
                api_token: "api2".to_owned(),
                api_token_expires_at: 0.0,
                media_user_token_acquired_at: 1_700_000_000.5,
            },
        )
        .unwrap();
        let updated2 = load_session(&dir2).unwrap();
        assert_eq!(updated2.dsid, "777");
        assert_eq!(updated2.guid.as_deref(), Some("g"));
        assert_eq!(updated2.media_user_token.as_deref(), Some("mut2"));
        assert_eq!(updated2.api_token.as_deref(), Some("api2"));
        assert_eq!(updated2.api_token_expires_at, None);
        assert_eq!(updated2.media_user_token_acquired_at, Some(1_700_000_000.5));

        let before_clear = fs::read(session_path(&dir2)).unwrap();
        let stale = SessionRecord::new("777", "wrong-password");
        assert_eq!(stale.clear_amp_tokens(&dir2), Err(NativeError::Closed));
        assert_eq!(fs::read(session_path(&dir2)).unwrap(), before_clear);
        load_session(&dir2)
            .unwrap()
            .clear_amp_tokens(&dir2)
            .unwrap();
        let cleared2 = load_session(&dir2).unwrap();
        assert_eq!(cleared2.dsid, "777");
        assert_eq!(cleared2.password_token, "ptok2");
        assert_eq!(cleared2.guid.as_deref(), Some("g"));
        assert_eq!(cleared2.media_user_token, None);
        assert_eq!(cleared2.api_token, None);
        assert_eq!(cleared2.api_token_expires_at, None);
        assert_eq!(cleared2.media_user_token_acquired_at, None);

        update_session_amp_tokens(
            &dir2,
            &AmpTokens {
                media_user_token: "mut3".to_owned(),
                api_token: "api3".to_owned(),
                api_token_expires_at: 1_800_000_000.0,
                media_user_token_acquired_at: 1_700_000_001.0,
            },
        )
        .unwrap();
        let mut legacy_value: Value =
            serde_json::from_str(&fs::read_to_string(session_path(&dir2)).unwrap()).unwrap();
        let legacy_object = legacy_value.as_object_mut().unwrap();
        legacy_object.insert(
            "media_user_token".to_owned(),
            Value::String("legacy-mut".to_owned()),
        );
        legacy_object.insert(
            "api_token".to_owned(),
            Value::String("legacy-api".to_owned()),
        );
        legacy_object.insert("api_token_expires_at".to_owned(), Value::from(123i64));
        legacy_object.insert(
            "media_user_token_acquired_at".to_owned(),
            Value::from(456i64),
        );
        fs::write(
            session_path(&dir2),
            serde_json::to_vec_pretty(&legacy_value).unwrap(),
        )
        .unwrap();
        clear_session_amp_tokens(&dir2).unwrap();
        let final_raw: Value =
            serde_json::from_str(&fs::read_to_string(session_path(&dir2)).unwrap()).unwrap();
        let final_object = final_raw.as_object().unwrap();
        for key in [
            "mediaUserToken",
            "media_user_token",
            "apiToken",
            "api_token",
            "apiTokenExpiresAt",
            "api_token_expires_at",
            "mediaUserTokenAcquiredAt",
            "media_user_token_acquired_at",
        ] {
            assert!(!final_object.contains_key(key), "key {key} survived clear");
        }
        assert_eq!(final_raw["dsid"], Value::String("777".to_owned()));
        assert_eq!(
            final_raw["passwordToken"],
            Value::String("ptok2".to_owned())
        );
        assert_eq!(final_raw["guid"], Value::String("g".to_owned()));
    }

    #[test]
    fn encrypted_envelopes_are_refused_without_modification() {
        let temp = TestDir::new("envelope");
        let dir = account_dir_for_username(&temp.path, "encrypted@example.com").unwrap();
        fs::create_dir_all(&dir).unwrap();
        let envelope = br#"{"$amdl_enc":"v1","data":"opaque"}"#.to_vec();

        fs::write(device_profile_path(&dir), &envelope).unwrap();
        assert!(matches!(
            load_device_profile(&dir),
            Err(NativeError::CredentialLocked)
        ));
        assert!(matches!(
            save_device_profile(&dir, &sample_profile()),
            Err(NativeError::CredentialLocked)
        ));
        assert_eq!(fs::read(device_profile_path(&dir)).unwrap(), envelope);

        fs::write(session_path(&dir), &envelope).unwrap();
        assert!(matches!(
            load_session(&dir),
            Err(NativeError::CredentialLocked)
        ));
        assert!(matches!(
            save_session(&dir, &SessionRecord::new("1", "2")),
            Err(NativeError::CredentialLocked)
        ));
        let session = SessionRecord::new("1", "2");
        assert!(matches!(
            session.persist_amp_tokens(&dir, &AmpTokens::default()),
            Err(NativeError::CredentialLocked)
        ));
        assert!(matches!(
            update_session_amp_tokens(&dir, &AmpTokens::default()),
            Err(NativeError::CredentialLocked)
        ));
        assert!(matches!(
            clear_session_amp_tokens(&dir),
            Err(NativeError::CredentialLocked)
        ));
        assert_eq!(fs::read(session_path(&dir)).unwrap(), envelope);

        fs::write(identity_path(&dir), &envelope).unwrap();
        assert!(matches!(
            load_identity(&dir),
            Err(NativeError::CredentialLocked)
        ));
        assert!(matches!(
            save_identity(&dir, &sample_identity("encrypted@example.com")),
            Err(NativeError::CredentialLocked)
        ));
        assert_eq!(fs::read(identity_path(&dir)).unwrap(), envelope);
    }

    #[test]
    fn cookie_jar_matching_expiry_and_header_order() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.header_for("https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps"),
            ""
        );
        let play_url = "https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps";
        jar.update_from_set_cookie(play_url, "itspod=42; Domain=.apple.com; Path=/");
        jar.update_from_set_cookie(
            play_url,
            "mz_at0-123=tokval; Domain=.itunes.apple.com; Path=/WebObjects",
        );
        assert_eq!(jar.header_for(play_url), "mz_at0-123=tokval; itspod=42");
        assert_eq!(
            jar.header_for_host_path("play.itunes.apple.com", "/WebObjects/MZPlay.woa/music/fps"),
            "mz_at0-123=tokval; itspod=42"
        );
        assert_eq!(jar.header_for_host_path("evil-apple.com", "/"), "");
        assert_eq!(jar.header_for_host_path("notapple.com", "/"), "");
        assert_eq!(
            jar.header_for_host_path("play.itunes.apple.com", "/WebObjects"),
            "mz_at0-123=tokval; itspod=42"
        );
        assert_eq!(
            jar.header_for_host_path("play.itunes.apple.com", "/other"),
            "itspod=42"
        );
        assert_eq!(jar.header_for_host_path("apple.com", "/"), "itspod=42");
        assert_eq!(
            jar.header_for_host_path("music.apple.com", "/"),
            "itspod=42"
        );

        let timed = CookieJar::from(vec![
            Cookie {
                name: "old".to_owned(),
                value: "1".to_owned(),
                domain: ".apple.com".to_owned(),
                path: "/".to_owned(),
                expires: Some(100.0),
            },
            Cookie {
                name: "edge".to_owned(),
                value: "2".to_owned(),
                domain: ".apple.com".to_owned(),
                path: "/".to_owned(),
                expires: Some(100.0),
            },
            Cookie {
                name: "fresh".to_owned(),
                value: "3".to_owned(),
                domain: ".apple.com".to_owned(),
                path: "/".to_owned(),
                expires: Some(101.0),
            },
            Cookie {
                name: "permanent".to_owned(),
                value: "4".to_owned(),
                domain: ".apple.com".to_owned(),
                path: "/".to_owned(),
                expires: None,
            },
        ]);
        assert_eq!(
            timed.header_for_host_path_at("music.apple.com", "/", 100.0),
            "fresh=3; permanent=4"
        );
        assert_eq!(
            timed.header_for_host_path_at("music.apple.com", "/", 101.0),
            "permanent=4"
        );
        assert_eq!(
            timed.header_for_host_path_at("music.apple.com", "/", 99.0),
            "old=1; edge=2; fresh=3; permanent=4"
        );

        let ordered = CookieJar::from(vec![
            Cookie {
                name: "root".to_owned(),
                value: "r".to_owned(),
                domain: ".apple.com".to_owned(),
                path: "/".to_owned(),
                expires: None,
            },
            Cookie {
                name: "deep".to_owned(),
                value: "d".to_owned(),
                domain: ".apple.com".to_owned(),
                path: "/a/b".to_owned(),
                expires: None,
            },
            Cookie {
                name: "mid1".to_owned(),
                value: "m1".to_owned(),
                domain: ".apple.com".to_owned(),
                path: "/a".to_owned(),
                expires: None,
            },
            Cookie {
                name: "mid2".to_owned(),
                value: "m2".to_owned(),
                domain: ".apple.com".to_owned(),
                path: "/a".to_owned(),
                expires: None,
            },
        ]);
        assert_eq!(
            ordered.header_for_host_path_at("www.apple.com", "/a/b/c", 1.0),
            "deep=d; mid1=m1; mid2=m2; root=r"
        );

        let mut replace_jar = CookieJar::from(vec![
            Cookie {
                name: "a".to_owned(),
                value: "1".to_owned(),
                domain: ".apple.com".to_owned(),
                path: "/".to_owned(),
                expires: None,
            },
            Cookie {
                name: "b".to_owned(),
                value: "2".to_owned(),
                domain: ".apple.com".to_owned(),
                path: "/".to_owned(),
                expires: None,
            },
        ]);
        replace_jar.update_from_set_cookie(
            "https://music.apple.com/x",
            "a=9; Domain=.apple.com; Path=/",
        );
        assert_eq!(replace_jar.all().len(), 2);
        assert_eq!(replace_jar.all()[0].name, "b");
        assert_eq!(replace_jar.all()[1].name, "a");
        assert_eq!(replace_jar.all()[1].value, "9");
        assert_eq!(
            replace_jar.header_for_host_path("music.apple.com", "/x"),
            "b=2; a=9"
        );

        let mut sc = CookieJar::new();
        sc.update_from_set_cookie(
            "https://play.itunes.apple.com/WebObjects/x?y=1",
            "sid=abc; Path=/WebObjects; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Secure",
        );
        sc.update_from_set_cookie(
            "https://play.itunes.apple.com/WebObjects/x",
            "temp=gone; Max-Age=0; Path=/",
        );
        sc.update_from_set_cookie("https://play.itunes.apple.com/WebObjects/x", "hostonly=yes");
        let sc_cookies = sc.all();
        assert_eq!(sc_cookies.len(), 3);
        assert_eq!(sc_cookies[0].name, "sid");
        assert_eq!(sc_cookies[0].domain, "play.itunes.apple.com");
        assert_eq!(sc_cookies[0].path, "/WebObjects");
        assert!(sc_cookies[0].expires.unwrap() > 2_000_000_000.0);
        assert_eq!(sc_cookies[1].name, "temp");
        assert_eq!(sc_cookies[1].path, "/");
        assert!(sc_cookies[1].expires.unwrap() < 2_000_000_000.0);
        assert_eq!(sc_cookies[2].name, "hostonly");
        assert_eq!(sc_cookies[2].path, "/WebObjects/x");
        assert_eq!(
            sc.header_for_host_path_at("play.itunes.apple.com", "/WebObjects/x", 2_100_000_000.0),
            "hostonly=yes; sid=abc"
        );
        sc.update_from_set_cookie_headers(
            "https://play.itunes.apple.com/WebObjects/x",
            ["a=1; Path=/", "b=2; Path=/"],
        );
        assert_eq!(
            sc.header_for_host_path_at("play.itunes.apple.com", "/WebObjects/x", 2_100_000_000.0),
            "hostonly=yes; sid=abc; a=1; b=2"
        );
        sc.clear();
        assert!(sc.is_empty());

        let mut body_jar = CookieJar::new();
        body_jar.merge_body_cookies(
            "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate",
            &json!({
                "x": {"value": "xv", "domain": ".apple.com", "path": "/WebObjects", "expires": 1_900_000_000.0},
                "fallback": {"value": "fv"},
                "empty": {"value": ""},
                "no_value": {"domain": ".apple.com"}
            }),
        );
        let body_cookies = body_jar.all();
        assert_eq!(body_cookies.len(), 2);
        let x_cookie = body_cookies
            .iter()
            .find(|cookie| cookie.name == "x")
            .unwrap();
        assert_eq!(x_cookie.value, "xv");
        assert_eq!(x_cookie.domain, ".apple.com");
        assert_eq!(x_cookie.path, "/WebObjects");
        assert_eq!(x_cookie.expires, Some(1_900_000_000.0));
        let fallback_cookie = body_cookies
            .iter()
            .find(|cookie| cookie.name == "fallback")
            .unwrap();
        assert_eq!(fallback_cookie.domain, "buy.itunes.apple.com");
        assert_eq!(fallback_cookie.path, "/");
        assert_eq!(fallback_cookie.expires, None);

        let value = serde_json::to_value(&body_jar).unwrap();
        assert!(value.is_array());
        let round_trip: CookieJar = serde_json::from_value(value).unwrap();
        assert_eq!(round_trip, body_jar);
        let map_jar: CookieJar = serde_json::from_str(r#"{"a":"1","b":2}"#).unwrap();
        assert_eq!(map_jar.all().len(), 2);
        assert_eq!(map_jar.all()[0].name, "a");
        assert_eq!(map_jar.all()[0].value, "1");
        assert_eq!(map_jar.all()[0].domain, ".apple.com");
        assert_eq!(map_jar.all()[0].path, "/");
        assert_eq!(map_jar.all()[1].value, "2");

        assert_eq!(
            parse_cookie_time_str("Thu, 01 Jan 1970 00:00:00 GMT"),
            Some(0.0)
        );
        assert_eq!(parse_cookie_time_str("1970-01-01T00:00:00Z"), Some(0.0));
        assert!(parse_cookie_time_str("Wed, 21 Oct 2037 07:28:00 GMT").unwrap() > 2_000_000_000.0);
        assert_eq!(parse_cookie_time_str("not-a-date"), None);
    }

    #[test]
    fn logout_removes_session_and_commit_markers_but_keeps_device_and_identity() {
        let temp = TestDir::new("logout");
        let dir = account_dir_for_username(&temp.path, "logout@example.com").unwrap();
        let profile = sample_profile();
        let identity = sample_identity("logout@example.com");
        let session = SessionRecord::new("4001", "ptok-fixture");
        save_device_profile(&dir, &profile).unwrap();
        save_identity(&dir, &identity).unwrap();
        save_session(&dir, &session).unwrap();
        fs::write(
            legacy_store_path(&dir),
            br#"{"dsid":"4001","passwordToken":"legacy"}"#,
        )
        .unwrap();
        let stage = dir.join(".session.json.fixture.stage");
        fs::write(&stage, b"staged").unwrap();
        let marker = dir.join(COMMIT_PENDING_FILE);
        fs::write(
            &marker,
            br#"{"files":[{"target":"session.json","stage":".session.json.fixture.stage"},{"target":"session.json","stage":"../outside"}]}"#,
        )
        .unwrap();
        let device_temp = dir.join(".device.json.fixture.tmp");
        fs::write(&device_temp, b"tmp").unwrap();
        let unrelated = dir.join("notes.txt");
        fs::write(&unrelated, b"keep").unwrap();
        let outside = dir.parent().unwrap().join("outside");
        fs::write(&outside, b"do not delete").unwrap();

        remove_session_files(&dir).unwrap();
        for path in [
            session_path(&dir),
            legacy_store_path(&dir),
            stage,
            marker,
            device_temp,
        ] {
            assert!(!path.exists(), "should be removed: {}", path.display());
        }
        assert!(device_profile_path(&dir).is_file());
        assert!(identity_path(&dir).is_file());
        assert!(unrelated.is_file());
        assert!(outside.is_file(), "traversal stage must not be removed");
        assert_eq!(load_device_profile(&dir).unwrap(), profile);
        assert_eq!(load_identity(&dir).unwrap().username, "logout@example.com");
        assert!(load_session(&dir).is_err());

        let missing = account_dir_for_username(&temp.path, "missing-logout@example.com").unwrap();
        remove_session_files(&missing).unwrap();
    }

    #[test]
    fn remove_all_credential_files_removes_device_identity_and_session() {
        let temp = TestDir::new("remove-all");
        let dir = account_dir_for_username(&temp.path, "remove@example.com").unwrap();
        save_device_profile(&dir, &sample_profile()).unwrap();
        save_identity(&dir, &sample_identity("remove@example.com")).unwrap();
        save_session(&dir, &SessionRecord::new("1", "2")).unwrap();
        fs::write(legacy_store_path(&dir), b"{}").unwrap();
        let staged = dir.join(".identity.json.fixture.staged");
        fs::write(&staged, b"staged").unwrap();
        let unrelated = dir.join("notes.txt");
        fs::write(&unrelated, b"keep").unwrap();

        remove_all_credential_files(&dir).unwrap();
        assert!(!device_profile_path(&dir).exists());
        assert!(!identity_path(&dir).exists());
        assert!(!session_path(&dir).exists());
        assert!(!legacy_store_path(&dir).exists());
        assert!(!dir.join(COMMIT_PENDING_FILE).exists());
        assert!(!staged.exists());
        assert!(unrelated.is_file());
        assert!(dir.is_dir(), "directory itself is left in place");
        assert!(load_device_profile(&dir).is_err());
        assert!(load_identity(&dir).is_err());
        assert!(load_session(&dir).is_err());
    }

    #[test]
    fn account_listing_and_default_account_file() {
        let temp = TestDir::new("defaults");
        assert_eq!(list_accounts(&temp.path).unwrap(), Vec::<String>::new());
        assert_eq!(load_default_account(&temp.path).unwrap(), None);

        let id1 = account_id_for("one@example.com");
        let id2 = account_id_for("two@example.com");
        fs::create_dir_all(account_dir(&temp.path, &id1).unwrap()).unwrap();
        fs::create_dir_all(account_dir(&temp.path, &id2).unwrap()).unwrap();
        fs::create_dir_all(accounts_dir(&temp.path).join("bad name")).unwrap();
        fs::write(accounts_dir(&temp.path).join("file.txt"), b"x").unwrap();
        let mut expected = vec![id1.clone(), id2.clone()];
        expected.sort();
        assert_eq!(list_accounts(&temp.path).unwrap(), expected);

        save_default_account(&temp.path, Some(id1.as_str())).unwrap();
        assert_eq!(
            fs::read_to_string(default_account_path(&temp.path)).unwrap(),
            format!("{id1}\n")
        );
        assert_eq!(load_default_account(&temp.path).unwrap(), Some(id1.clone()));
        save_default_account(&temp.path, None).unwrap();
        assert_eq!(
            fs::read_to_string(default_account_path(&temp.path)).unwrap(),
            "\n"
        );
        assert_eq!(load_default_account(&temp.path).unwrap(), None);
        fs::write(default_account_path(&temp.path), "   \n").unwrap();
        assert_eq!(load_default_account(&temp.path).unwrap(), None);
        fs::write(default_account_path(&temp.path), "../bad\n").unwrap();
        assert!(load_default_account(&temp.path).is_err());
        assert!(save_default_account(&temp.path, Some("../bad")).is_err());
    }

    #[test]
    fn credential_files_use_best_effort_0600_and_leave_no_temp_files() {
        let temp = TestDir::new("perms");
        let dir = account_dir_for_username(&temp.path, "perms@example.com").unwrap();
        save_device_profile(&dir, &sample_profile()).unwrap();
        save_identity(&dir, &sample_identity("perms@example.com")).unwrap();
        save_session(&dir, &SessionRecord::new("1", "2")).unwrap();
        let perms_id = account_id_for("perms@example.com");
        save_default_account(&temp.path, Some(perms_id.as_str())).unwrap();

        let paths = [
            device_profile_path(&dir),
            identity_path(&dir),
            session_path(&dir),
            default_account_path(&temp.path),
        ];
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in &paths {
                assert!(path.is_file());
                let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "unexpected mode for {}", path.display());
            }
        }
        #[cfg(not(unix))]
        {
            for path in &paths {
                assert!(path.is_file());
            }
        }

        let leftovers: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.ends_with(".tmp") || name.ends_with(".stage"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }
}
