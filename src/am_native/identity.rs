//! Deterministic Hiro/Ringo-compatible Apple Music Android device identity.
//!
//! Ported from the reference Go implementation (`fairplay/identity.go`,
//! `fairplay/guid.go` and the generated `fairplay/guid_f1_gen.go`). Every value
//! is a pure deterministic function of the Apple ID username or the 16-hex
//! `android_id`; no secrets are involved.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Non-standard FNV-1a 64 offset basis matching the reference implementation
/// (not the standard `14695981039346656037`).
const FNV1A64_OFFSET_BASIS: u64 = 1469598103934665603;
const FNV1A64_PRIME: u64 = 1099511628211;

/// Android Music `deviceInfo` prefix.
pub const DEVICE_INFO_PREFIX: &str = "amp/5.0.2/Android/10/Pixel 8/7663314/en-US/en-US";

/// Default all-zero F2 GUID segment.
pub const DEFAULT_F2: &str = "00000000000000";

/// F2 segment observed on the verified device/library.
pub const OBSERVED_F2: &str = "97cccc9966e22c";

const ZERO_SEG_14: &str = "00000000000000";
const ANDROID_UA_SALT: &str = "hiro:ua-model:v1:";
const GUID_SEGMENT_LENGTHS: [usize; 6] = [36, 14, 14, 14, 14, 14];

/// Error returned by device identity derivation and GUID validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    EmptyUsername,
    EmptyAndroidId,
    InvalidLowercaseAndroidId(String),
    InvalidAndroidIdHex(String),
    InvalidGuidSegment {
        name: &'static str,
        value: String,
    },
    InvalidGuidSegmentCount {
        got: usize,
    },
    InvalidGuidSegmentLength {
        index: usize,
        got: usize,
        expected: usize,
    },
    UnexpectedGuidLength {
        got: usize,
    },
    GuidF1Mismatch,
    GuidF4Mismatch,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyUsername => f.write_str("identity: username must not be empty"),
            Self::EmptyAndroidId => f.write_str("identity: android_id must not be empty"),
            Self::InvalidLowercaseAndroidId(value) => write!(
                f,
                "identity: android_id must be 16 lowercase hex chars, got {value:?}"
            ),
            Self::InvalidAndroidIdHex(value) => write!(
                f,
                "identity: android_id must be exactly 16 hex characters, got {value:?}"
            ),
            Self::InvalidGuidSegment { name, value } => write!(
                f,
                "identity: {name} must be exactly 14 printable ASCII characters other than '.', got {value:?}"
            ),
            Self::InvalidGuidSegmentCount { got } => write!(
                f,
                "identity: a GUID has 6 dot-separated segments, got {got}"
            ),
            Self::InvalidGuidSegmentLength {
                index,
                got,
                expected,
            } => write!(
                f,
                "identity: GUID segment {index} has length {got}, want {expected}"
            ),
            Self::UnexpectedGuidLength { got } => {
                write!(f, "identity: unexpected GUID length {got}")
            }
            Self::GuidF1Mismatch => f.write_str("identity: GUID f1 mismatch"),
            Self::GuidF4Mismatch => f.write_str("identity: GUID f4 mismatch"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// One realistic Android handset entry used to derive deterministic per-device
/// User-Agent and AuthKit Client-Info headers. All entries use `dt: "66"`,
/// matching Apple's AMS Android Music device type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct AndroidDeviceModel {
    pub model: &'static str,
    pub os_version: &'static str,
    pub build: &'static str,
    pub dt: &'static str,
}

/// Rotating table of real Android handsets aligned with the reference
/// `identity.ANDROID_DEVICE_MODELS` table.
pub const ANDROID_DEVICE_MODELS: [AndroidDeviceModel; 10] = [
    AndroidDeviceModel {
        model: "Pixel 7",
        os_version: "13",
        build: "TQ3A.230805.001",
        dt: "66",
    },
    AndroidDeviceModel {
        model: "Pixel 8",
        os_version: "14",
        build: "UQ1A.240205.004",
        dt: "66",
    },
    AndroidDeviceModel {
        model: "Pixel 8 Pro",
        os_version: "14",
        build: "UQ1A.240205.004",
        dt: "66",
    },
    AndroidDeviceModel {
        model: "SM-S918B",
        os_version: "14",
        build: "UP1A.231005.007",
        dt: "66",
    },
    AndroidDeviceModel {
        model: "SM-G991B",
        os_version: "13",
        build: "TP1A.220624.014",
        dt: "66",
    },
    AndroidDeviceModel {
        model: "22081212C",
        os_version: "13",
        build: "TP1A.220624.014",
        dt: "66",
    },
    AndroidDeviceModel {
        model: "V2134A",
        os_version: "13",
        build: "TP1A.220624.014",
        dt: "66",
    },
    AndroidDeviceModel {
        model: "SM-A536B",
        os_version: "14",
        build: "UP1A.231005.007",
        dt: "66",
    },
    AndroidDeviceModel {
        model: "moto g84 5G",
        os_version: "14",
        build: "U1SMS34.102-13-6",
        dt: "66",
    },
    AndroidDeviceModel {
        model: "CPH2451",
        os_version: "13",
        build: "TP1A.220905.001",
        dt: "66",
    },
];

/// Derived or imported Android device identifiers.
///
/// `origin` mirrors the reference field (`"derived"` or `"username"` for the
/// constructors in this module) and is omitted from serialization when empty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub android_id: String,
    pub guid: String,
    pub device_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
}

impl DeviceIdentity {
    /// Returns the 36-hex first segment of the GUID.
    pub fn f1_segment(&self) -> &str {
        self.guid
            .split_once('.')
            .map_or(self.guid.as_str(), |(segment, _)| segment)
    }

    /// Returns the slash-separated amp device info string.
    pub fn device_info(&self) -> String {
        format!("{DEVICE_INFO_PREFIX}/{}", self.android_id)
    }

    /// Returns the 20-byte hardware hash derived from `android_id`.
    pub fn hardware_hash(&self) -> Result<[u8; 20], IdentityError> {
        hardware_hash_from_android_id(&self.android_id)
    }
}

/// The six dot-separated segments of a 111-character GUID.
///
/// Segment `f2` is the reference's exported `F2` field; the remaining segment
/// names correspond to the reference's `f1`, `F3`, `f4`, `F5` and `F6`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuidSegments {
    pub f1: String,
    pub f2: String,
    pub f3: String,
    pub f4: String,
    pub f5: String,
    pub f6: String,
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    use sha1::{Digest, Sha1};
    let digest = Sha1::digest(data);
    let mut out = [0u8; 20];
    out.copy_from_slice(digest.as_slice());
    out
}

fn sha1_prefixed(prefix: &str, value: &str) -> [u8; 20] {
    let mut data = Vec::with_capacity(prefix.len() + value.len());
    data.extend_from_slice(prefix.as_bytes());
    data.extend_from_slice(value.as_bytes());
    sha1_bytes(&data)
}

/// Derives a 16-char lowercase hex `android_id` from an Apple ID username using
/// FNV-1a 64 with the reference's non-standard offset basis.
pub fn android_id_from_username(username: &str) -> Result<String, IdentityError> {
    if username.is_empty() {
        return Err(IdentityError::EmptyUsername);
    }
    let mut hash = FNV1A64_OFFSET_BASIS;
    for &byte in username.as_bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(FNV1A64_PRIME);
    }
    Ok(format!("{hash:016x}"))
}

/// Derives the 12-char uppercase hex Android store GUID.
pub fn store_guid_from_android_id(android_id: &str) -> String {
    let digest = sha1_prefixed("hiro:store-guid:v1:", android_id);
    let hex = hex_lower(&digest);
    hex[..12].to_ascii_uppercase()
}

/// Derives the 36-char UUID-shaped store device ID.
pub fn device_id_from_android_id(android_id: &str) -> String {
    let digest = sha1_prefixed("hiro:device-id:v1:", android_id);
    let hex = hex_lower(&digest);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Derives a deterministic per-device 14-char lowercase hex F2 GUID segment.
pub fn f2_from_android_id(android_id: &str) -> Result<String, IdentityError> {
    if android_id.is_empty() {
        return Err(IdentityError::EmptyAndroidId);
    }
    let digest = sha1_prefixed("hiro:guid-f2:v1:", android_id);
    let hex = hex_lower(&digest);
    Ok(hex[..14].to_string())
}

/// Extracts the 14-character F2 segment from a valid 111-character GUID.
pub fn guid_f2(guid: &str) -> Option<&str> {
    if guid.len() != 111 || guid.bytes().filter(|&byte| byte == b'.').count() != 5 {
        return None;
    }
    let f2 = guid.split('.').nth(1)?;
    if f2.len() != 14 {
        return None;
    }
    Some(f2)
}

/// Derives the 20-byte SHA-1 hardware hash.
pub fn hardware_hash_from_android_id(android_id: &str) -> Result<[u8; 20], IdentityError> {
    if android_id.is_empty() {
        return Err(IdentityError::EmptyAndroidId);
    }
    Ok(sha1_prefixed("hiro:hardware:v1:", android_id))
}

fn is_regex_space(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

/// Matches the reference pattern `^(Music/\S+\s+Android/.*)\(dt:(\d+)\)$`
/// without pulling in the optional regex dependency.
fn split_android_ua_dt(ua: &str) -> Option<(&str, &str)> {
    let bytes = ua.as_bytes();
    if !bytes.starts_with(b"Music/") {
        return None;
    }
    let mut index = b"Music/".len();
    let token_start = index;
    while index < bytes.len() && !is_regex_space(bytes[index]) {
        index += 1;
    }
    if index == token_start {
        return None;
    }
    let space_start = index;
    while index < bytes.len() && is_regex_space(bytes[index]) {
        index += 1;
    }
    if index == space_start {
        return None;
    }
    if !bytes[index..].starts_with(b"Android/") {
        return None;
    }
    let header_len = index + b"Android/".len();
    let remainder = &ua[header_len..];
    if remainder.contains('\n') {
        return None;
    }
    let remainder_bytes = remainder.as_bytes();
    let last = remainder_bytes.len().checked_sub(1)?;
    if remainder_bytes[last] != b')' {
        return None;
    }
    let digits_end = last;
    let mut digits_start = last;
    while digits_start > 0 && remainder_bytes[digits_start - 1].is_ascii_digit() {
        digits_start -= 1;
    }
    if digits_start == digits_end || digits_start < 4 {
        return None;
    }
    if &remainder_bytes[digits_start - 4..digits_start] != b"(dt:" {
        return None;
    }
    let suffix_start = header_len + digits_start - 4;
    Some((&ua[..suffix_start], &remainder[digits_start..digits_end]))
}

/// Rewrites legacy persisted Android Music UAs carrying a non-66 dt token back
/// to `(dt:66)`. Non-matching agents only lose surrounding whitespace unless
/// the trimmed agent is empty, in which case the original is returned.
pub fn normalize_android_user_agent(ua: &str) -> String {
    let trimmed = ua.trim();
    if trimmed.is_empty() {
        return ua.to_string();
    }
    match split_android_ua_dt(trimmed) {
        Some((prefix, dt)) if dt != "66" => format!("{prefix}(dt:66)"),
        _ => trimmed.to_string(),
    }
}

/// Deterministically selects an Android handset profile for `android_id` using
/// the big-endian SHA-1 modulo used by the reference.
pub fn android_device_model_for(android_id: &str) -> AndroidDeviceModel {
    let digest = sha1_prefixed(ANDROID_UA_SALT, android_id);
    let n = ANDROID_DEVICE_MODELS.len();
    let mut index = 0usize;
    for byte in digest {
        index = (index * 256 + byte as usize) % n;
    }
    ANDROID_DEVICE_MODELS[index]
}

/// Builds the per-device AMS Store User-Agent for `android_id`.
pub fn android_user_agent(android_id: &str) -> String {
    let model = android_device_model_for(android_id);
    format!(
        "Music/6.0 Android/{} model/{} build/{} (dt:{})",
        model.os_version, model.model, model.build, model.dt
    )
}

/// Builds the per-device AuthKit `X-MMe-Client-Info` value for `android_id`.
pub fn android_client_info(android_id: &str) -> String {
    let model = android_device_model_for(android_id);
    format!(
        "<{}> <Android;{};{}> <com.apple.AuthKit/1 (com.apple.android.music/6.0)>",
        model.model, model.os_version, model.build
    )
}

fn normalize_android_id(android_id: &str) -> Result<&str, IdentityError> {
    if android_id.len() != 16 || !android_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(IdentityError::InvalidAndroidIdHex(android_id.to_string()));
    }
    Ok(android_id)
}

fn check_segment_14(value: &str, name: &'static str) -> Result<(), IdentityError> {
    if value.len() != 14
        || !value
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'.')
    {
        return Err(IdentityError::InvalidGuidSegment {
            name,
            value: value.to_string(),
        });
    }
    Ok(())
}

fn f4(android_id: &str) -> Result<String, IdentityError> {
    let aid = normalize_android_id(android_id)?;
    let full = hex_lower(&sha1_bytes(aid.as_bytes()));
    Ok(full[full.len() - 14..].to_string())
}

/// Builds the full 111-character GUID for `android_id`.
///
/// `android_id` must be exactly 16 hex characters (case is accepted and hashed
/// verbatim). Empty `f2`/`conf2` use all-zero 14-character segments. The first
/// segment is derived by the ported f1 key engine.
pub fn build_guid(android_id: &str, f2: &str, conf2: &str) -> Result<String, IdentityError> {
    let aid = normalize_android_id(android_id)?;
    let f2 = if f2.is_empty() { DEFAULT_F2 } else { f2 };
    check_segment_14(f2, "f2")?;
    let f3 = if conf2.is_empty() { ZERO_SEG_14 } else { conf2 };
    check_segment_14(f3, "conf2")?;
    let digest = f1_digest20(aid)?;
    let f1 = hex_lower(&digest[..18]);
    let f4 = f4(aid)?;
    Ok(format!("{f1}.{f2}.{f3}.{f4}.{ZERO_SEG_14}.{ZERO_SEG_14}"))
}

/// Splits a 111-character GUID into its six segments and validates lengths.
pub fn parse_guid(guid: &str) -> Result<GuidSegments, IdentityError> {
    let parts: Vec<&str> = guid.split('.').collect();
    if parts.len() != 6 {
        return Err(IdentityError::InvalidGuidSegmentCount { got: parts.len() });
    }
    for (index, part) in parts.iter().enumerate() {
        if part.len() != GUID_SEGMENT_LENGTHS[index] {
            return Err(IdentityError::InvalidGuidSegmentLength {
                index: index + 1,
                got: part.len(),
                expected: GUID_SEGMENT_LENGTHS[index],
            });
        }
    }
    Ok(GuidSegments {
        f1: parts[0].to_string(),
        f2: parts[1].to_string(),
        f3: parts[2].to_string(),
        f4: parts[3].to_string(),
        f5: parts[4].to_string(),
        f6: parts[5].to_string(),
    })
}

/// Checks that the GUID's f1 and f4 segments match `android_id`.
///
/// Returns `Ok(true)` on a match and an error on f1/f4 mismatches, matching
/// the reference behavior.
pub fn verify_guid(guid: &str, android_id: &str) -> Result<bool, IdentityError> {
    let aid = normalize_android_id(android_id)?;
    let segments = parse_guid(guid)?;
    let digest = f1_digest20(aid)?;
    let expected_f1 = hex_lower(&digest[..18]);
    let expected_f4 = f4(aid)?;
    if !segments.f1.eq_ignore_ascii_case(&expected_f1) {
        return Err(IdentityError::GuidF1Mismatch);
    }
    if !segments.f4.eq_ignore_ascii_case(&expected_f4) {
        return Err(IdentityError::GuidF4Mismatch);
    }
    Ok(true)
}

/// Constructs a `DeviceIdentity` from a 16-char lowercase hex `android_id`.
///
/// The `android_id` is trimmed first; empty `f2` uses `DEFAULT_F2` and empty
/// `origin` uses `"derived"`.
pub fn build_identity(
    android_id: &str,
    f2: &str,
    origin: &str,
) -> Result<DeviceIdentity, IdentityError> {
    let android_id = android_id.trim();
    if android_id.len() != 16
        || !android_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(IdentityError::InvalidLowercaseAndroidId(
            android_id.to_string(),
        ));
    }
    let f2 = if f2.is_empty() { DEFAULT_F2 } else { f2 };
    let origin = if origin.is_empty() { "derived" } else { origin };
    let guid = build_guid(android_id, f2, "")?;
    if guid.len() != 111 {
        return Err(IdentityError::UnexpectedGuidLength { got: guid.len() });
    }
    Ok(DeviceIdentity {
        android_id: android_id.to_string(),
        guid,
        device_id: device_id_from_android_id(android_id),
        origin: origin.to_string(),
    })
}

/// Derives a full `DeviceIdentity` from an Apple ID username, deriving a
/// deterministic per-device F2 segment from the derived `android_id`.
pub fn identity_from_username(username: &str) -> Result<DeviceIdentity, IdentityError> {
    identity_from_username_with_f2(username, "")
}

/// Derives a full `DeviceIdentity` from `username`, using `f2` when non-empty
/// (to preserve an existing device's F2) or deriving it otherwise.
pub fn identity_from_username_with_f2(
    username: &str,
    f2: &str,
) -> Result<DeviceIdentity, IdentityError> {
    let android_id = android_id_from_username(username)?;
    let f2 = if f2.is_empty() {
        f2_from_android_id(&android_id)?
    } else {
        f2.to_string()
    };
    build_identity(&android_id, &f2, "username")
}

// ---------------------------------------------------------------------------
// f1 key-engine port (from the generated `guid_f1_gen.go`; tables and round
// behavior are opaque and must remain bit-exact).
// ---------------------------------------------------------------------------

const F1_K1_INIT: [u8; 64] = [
    0x9e, 0xfa, 0xd4, 0xbd, 0xc5, 0x0e, 0x2b, 0xf2, 0x73, 0x0d, 0x90, 0x99, 0x7a, 0x60, 0xaa, 0x38,
    0x7d, 0xb9, 0x58, 0xb4, 0x80, 0x71, 0x7c, 0x5e, 0x2d, 0xa8, 0x08, 0x7d, 0x79, 0xf0, 0x3e, 0x8f,
    0xee, 0x7b, 0xf2, 0x09, 0x56, 0xd4, 0xbd, 0xb8, 0x4d, 0xa5, 0x58, 0x4b, 0xbf, 0x38, 0x29, 0xae,
    0xfb, 0xb8, 0xcc, 0xd3, 0x9b, 0x5d, 0xfe, 0x87, 0xf3, 0xb6, 0x50, 0xa7, 0x3c, 0x7d, 0xd5, 0x5e,
];

const F1_TBL1: [u8; 64] = [
    0xaa, 0x55, 0xa0, 0x33, 0xff, 0x98, 0xe7, 0xf1, 0x9a, 0xe0, 0x43, 0x81, 0x62, 0x3b, 0x1c, 0x90,
    0xb2, 0xe9, 0x11, 0xa8, 0xbc, 0x70, 0x5b, 0xe1, 0xae, 0xaf, 0x04, 0x25, 0xd6, 0x2a, 0x7d, 0x3d,
    0x67, 0x42, 0xdf, 0x1c, 0xd8, 0xf8, 0xd1, 0x1e, 0xc9, 0xd1, 0x23, 0xc7, 0xed, 0x0e, 0x18, 0x06,
    0xb6, 0x1d, 0x8b, 0x09, 0x14, 0xa1, 0xe3, 0x28, 0x91, 0x1a, 0x9c, 0xe8, 0x90, 0xe3, 0x71, 0x46,
];

const F1_K2_INIT: [u8; 64] = [
    0xb7, 0x69, 0x22, 0x26, 0x93, 0x2f, 0xcb, 0x35, 0xbe, 0x34, 0xd7, 0x2f, 0x2b, 0x54, 0x27, 0x0e,
    0xd1, 0xf2, 0x07, 0xe6, 0x7b, 0x4e, 0xa1, 0x3a, 0xd1, 0x09, 0x79, 0xbc, 0xff, 0x90, 0x58, 0x25,
    0x63, 0x3f, 0xc6, 0xc1, 0x21, 0xe4, 0xd5, 0x9e, 0x81, 0xbb, 0xe5, 0x99, 0x96, 0x53, 0xb2, 0xf9,
    0x95, 0xf8, 0x9c, 0x45, 0xad, 0x5d, 0x2e, 0x99, 0xe5, 0x44, 0x75, 0xd0, 0xee, 0x9a, 0xb1, 0x66,
];

const F1_TBL2: [u8; 64] = [
    0x5c, 0xa3, 0x85, 0xc6, 0x50, 0x29, 0xe7, 0x91, 0x5d, 0x93, 0x3b, 0xce, 0x7d, 0x2a, 0x85, 0x90,
    0xa4, 0xb8, 0x62, 0xa7, 0x3a, 0x54, 0x7d, 0x07, 0x70, 0xe5, 0x41, 0x3f, 0xe4, 0xdf, 0x19, 0xad,
    0xc9, 0xb7, 0xb8, 0x39, 0x74, 0xed, 0xdb, 0xef, 0x28, 0xcb, 0xbb, 0x62, 0xaa, 0xe9, 0x65, 0xe7,
    0x8c, 0x88, 0xb1, 0x7e, 0x8c, 0x7b, 0xde, 0x94, 0xfa, 0x15, 0x56, 0x7f, 0x28, 0x30, 0xe9, 0xf0,
];

const F1_S1_ENC: [u8; 64] = [
    0x2a, 0x17, 0x80, 0x0c, 0x06, 0x9b, 0x21, 0x4f, 0x78, 0x17, 0x4e, 0x11, 0x97, 0x99, 0xab, 0x8b,
    0xd0, 0xda, 0x71, 0x80, 0xd2, 0xcf, 0xf7, 0x61, 0xe7, 0xac, 0x6c, 0x3e, 0x6c, 0xfc, 0x96, 0xdd,
    0x0f, 0x96, 0x54, 0xb6, 0x7f, 0x6d, 0x66, 0xd2, 0x67, 0x00, 0x2d, 0x1f, 0x98, 0xda, 0xc2, 0xfd,
    0x60, 0x8e, 0x38, 0xb6, 0x98, 0x65, 0xb9, 0xd2, 0xd4, 0x19, 0x35, 0x08, 0x56, 0xfc, 0x8f, 0x04,
];

const F1_S2_ENC: [u8; 64] = [
    0x13, 0x11, 0x09, 0xfc, 0xd6, 0xee, 0x6e, 0x5a, 0xe5, 0xf8, 0x76, 0xc7, 0xce, 0x37, 0xb6, 0x03,
    0x1a, 0xe5, 0x05, 0x5d, 0xdf, 0xa3, 0x1c, 0xcc, 0xa2, 0xb4, 0x0e, 0x1a, 0xec, 0x33, 0xd6, 0x6a,
    0x40, 0x5e, 0xd5, 0x3f, 0xe9, 0xe8, 0x0d, 0xd0, 0xcd, 0x66, 0x40, 0x8e, 0x91, 0xc7, 0xba, 0x32,
    0x74, 0x7a, 0x0f, 0x44, 0xe9, 0xaf, 0xef, 0xf9, 0xa1, 0x0b, 0x5f, 0xe3, 0xe4, 0xfd, 0x0d, 0xc1,
];

const fn xor_table(table: &[u8; 64], mask: u8) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut index = 0;
    while index < 64 {
        out[index] = table[index] ^ mask;
        index += 1;
    }
    out
}

const F1_S1_PLAIN: [u8; 64] = xor_table(&F1_S1_ENC, 0x54);
const F1_S2_PLAIN: [u8; 64] = xor_table(&F1_S2_ENC, 0x47);
const F1_K1_PLAIN: [u8; 64] = xor_table(&F1_K1_INIT, 0x54);
const F1_TBL1_PLAIN: [u8; 64] = xor_table(&F1_TBL1, 0x54);
const F1_K2_PLAIN: [u8; 64] = xor_table(&F1_K2_INIT, 0x47);
const F1_TBL2_PLAIN: [u8; 64] = xor_table(&F1_TBL2, 0x47);

fn f1_rol(value: u8, amount: u32) -> u8 {
    value.rotate_left(amount & 7)
}

fn f1_ror(value: u8, amount: u32) -> u8 {
    value.rotate_right(amount & 7)
}

fn f1_rol_nz(value: u8, amount: u32) -> u8 {
    let amount = amount & 7;
    if amount == 0 {
        0
    } else {
        value.rotate_left(amount)
    }
}

fn f1_ror_nz(value: u8, amount: u32) -> u8 {
    let amount = amount & 7;
    if amount == 0 {
        0
    } else {
        value.rotate_right(amount)
    }
}

fn f1_maj(a: u8, b: u8, c: u8) -> u8 {
    (a & b) | (c & (a | b))
}

fn f1_mux(sel: u8, a: u8, b: u8) -> u8 {
    (sel & a) | ((!sel) & b)
}

fn f1_cube(value: u8) -> u32 {
    let value = value as u32;
    value.wrapping_mul(value).wrapping_mul(value)
}

fn f1_calc_n(aid_bytes: &[u8]) -> usize {
    let mut total: i32 = 0;
    for index in 0..371 {
        total += aid_bytes[index % aid_bytes.len()] as i32;
    }
    let rem = (5 - total).rem_euclid(121);
    80 + rem as usize
}

fn f1_mix1312(input: &[u8], xor_mask: u8) -> [u8; 328] {
    let mut buffer = [0u8; 328];
    let n = input.len();
    for index in 0..328 {
        buffer[index] = input[index % n];
    }
    for index in 0..1312 {
        let slot = index % 328;
        let a = f1_rol(buffer[(slot + 315) % 328], 3);
        let c = f1_rol(buffer[(slot + 271) % 328], 5);
        let d = f1_ror(buffer[(slot + 173) % 328], 1);
        buffer[slot] = (a ^ buffer[slot]).wrapping_add(c).wrapping_sub(d);
    }
    for byte in buffer.iter_mut() {
        *byte ^= xor_mask;
    }
    buffer
}

fn f1_absorb_xor(out: &mut [u8], s: &[u8], k: &[u8], b: &[u8]) {
    let n = out.len();
    for array in [s, k, b] {
        for (index, &value) in array.iter().enumerate() {
            out[index % n] ^= value;
        }
    }
}

fn f1_diffuse256_stage1(input: &[u8]) -> Vec<u8> {
    let n = input.len();
    let mut output = input.to_vec();
    for index in 0..256 {
        let slot = index % n;
        let a = f1_rol(output[(index + n - (7 % n)) % n], 1);
        let b = f1_rol(output[(index + n - (37 % n)) % n], 6);
        let c = f1_rol(output[(index + n - (177 % n)) % n], 5);
        output[slot] ^= a ^ b ^ c;
    }
    output
}

fn f1_diffuse256_stage2(output: &mut [u8; 20]) -> [u8; 20] {
    for index in 0..256u32 {
        let slot = (index % 20) as usize;
        let c = 20u32 + index;
        let a = f1_rol(output[((c - 7) % 20) as usize], 1);
        let b = f1_rol(output[(c.wrapping_sub(37) % 20) as usize], 6);
        let d = f1_rol(output[(c.wrapping_sub(177) % 20) as usize], 5);
        output[slot] ^= a ^ b ^ d;
    }
    *output
}

fn f1_stage1_core(
    b328: &[u8; 328],
    n_out: usize,
    k64: &[u8; 64],
) -> ([u8; 328], [u8; 64], [u8; 64], Vec<u8>) {
    let mut bb = *b328;
    let mut k = *k64;
    let mut s = F1_S1_PLAIN;
    let mut m = vec![0x35u8; n_out];

    let lk0 = s[(b328[63] & 0x3F) as usize];
    bb[69] = 0xB4;
    let lk1 = k[(b328[114] & 0x3F) as usize];
    s[58] = (b328[92] >> 1) ^ (((lk1 as u32).wrapping_mul(3) & 0xFF) as u8) ^ 0x61;
    let lk2 = s[(b328[247] & 0x3F) as usize];
    k[30] = k64[30] ^ ((f1_cube(lk2).wrapping_mul(k64[40] as u32) & 0xFF) as u8);
    let lk3 = F1_TBL1_PLAIN[(b328[17] & 0x3F) as usize];
    let t18: u32 = {
        let value = (k64[34] & 0xCF) as u32;
        value.wrapping_mul(value) & 0xFF
    };
    let sc0 = 0x36u32.wrapping_sub(t18) as u8;
    let lk4 = F1_TBL1_PLAIN[(b328[235] & 0x3F) as usize];
    k[4] = k64[4].wrapping_add(f1_mux(t18.wrapping_add(0xC9) as u8, k64[20] / 3, 0xAC));
    let t25_inner = (((k64[3] ^ 0x0C) & (k64[6] ^ 0x60)) ^ 0x0C) ^ (((k64[3] ^ k64[6]) & lk3) & 3);
    let t25 = (lk4 / 5).wrapping_add(t25_inner);
    let lk5 = s[(t25 & 0x3F) as usize];
    let lk6 = s[(b328[78] & 0x3F) as usize];
    let v15 = 0xB7u8.wrapping_sub(f1_maj((k64[3] & 0xB3) | 4, k64[42], f1_rol(b328[106], 6)));
    let lk7 = F1_TBL1_PLAIN[(v15 & 0x3F) as usize];
    let lk8 = k[(b328[147] & 0x3F) as usize];
    let lk9 = F1_TBL1_PLAIN[(b328[138] & 0x3F) as usize];
    k[21] = (lk8 & 0x42) ^ (((lk9 as u32).wrapping_mul(0x67) & 0xB1) as u8);
    let lk10 = s[(b328[92] & 0x3F) as usize];
    let lk11 = F1_TBL1_PLAIN[(b328[208] & 0x3F) as usize];
    s[60] = f1_rol_nz(f1_ror_nz(0xCE, lk10 as u32), lk11 as u32) ^ 2;
    let lk12 = k[(b328[43] & 0x3F) as usize];
    let lk13 = s[(b328[59] & 0x3F) as usize];
    let lk14 = F1_TBL1_PLAIN[(b328[176] & 0x3F) as usize];
    let s26 = (f1_mux(0x8E, lk13, lk14) ^ 0xD4) & ((k64[43] & (lk12 ^ 0x42)) ^ 0x96);
    s[26] = (s26 ^ 0x2B).wrapping_add(0x39);
    bb[105] = b328[105].wrapping_add(0xC0).wrapping_sub(b328[44] & 0x0B);
    bb[109] = b328[109].wrapping_sub(b328[160]);
    s[48] = 0x00;
    let lk15 = k[(b328[247] & 0x3F) as usize];
    bb[119] = b328[119].wrapping_add(f1_cube(b328[223] | lk15) as u8);
    let lk16 = k[(b328[219] & 0x3F) as usize];
    s[21] = F1_TBL1_PLAIN[(lk16 & 0x17) as usize] ^ 0x9B;
    let lk18 = k[(v15 & 0x3F) as usize];
    s[25] = (b328[176] & 0xF4).wrapping_sub(lk18).wrapping_add(2);
    bb[248] = 0x49;
    let lk19 = F1_TBL1_PLAIN[(sc0 & 0x3F) as usize];
    bb[149] = b328[149].wrapping_add(lk19).wrapping_add(1);
    let lk20 = F1_TBL1_PLAIN[(b328[158] & 0x3F) as usize];
    s[18] = f1_maj(lk20, k[21] >> 1, v15);
    let lk21 = k[(b328[120] & 0x3F) as usize];
    bb[108] = b328[108] ^ f1_rol(f1_maj(k64[43], lk21, 0x26), 1);
    let lk22 = s[(b328[168] & 0x3F) as usize];
    let lk23 = s[(v15 & 0x3F) as usize];
    let sc4 = 0xBCu8.wrapping_sub(f1_maj(k64[32] ^ 0x8D, f1_maj(k64[54], lk0, 0xB8), 0x72));
    let lk24 = k[(b328[184] & 0x3F) as usize];
    bb[180] = b328[180].wrapping_sub(f1_mux(v15, 0xC2, lk23 >> 1));
    k[45] = k64[45] ^ F1_TBL1_PLAIN[(b328[32] & 0x3F) as usize];
    bb[222] = F1_TBL1_PLAIN[(b328[187] & 0x2B) as usize];
    s[63] = 0xD6;
    let lk27 = F1_TBL1_PLAIN[(b328[63] & 0x3F) as usize];
    let c9 = {
        let cube = (sc4 as u64) * (sc4 as u64) * (sc4 as u64);
        0x62u32.wrapping_sub((cube as u32) >> 1) as u8
    };
    k[10] = k64[10]
        .wrapping_add(f1_mux(0xC4, lk19, lk27) ^ (c9 ^ 0xFF))
        .wrapping_add(1);
    bb[177] = s[(b328[130] & 0x3F) as usize];
    let u29 = f1_maj(
        k64[17],
        (lk5 & 0x8E) | 0x11,
        (((lk7 as u32).wrapping_mul(lk6 as u32)) & 0xFF) as u8,
    ) ^ 0x75;
    let lk29 = F1_TBL1_PLAIN[(u29 & 0x3F) as usize];
    k[36] = lk29 ^ 0xFF;
    let lk30 = F1_TBL1_PLAIN[(b328[73] & 0x3F) as usize];
    let lk31 = k[(b328[147] & 0x3F) as usize];
    s[53] = ((lk31 / 5) & 0x0C)
        .wrapping_add(lk30 & 0x33)
        .wrapping_add(0x31);
    let lk32 = k[(b328[241] & 0x3F) as usize];
    let lk33 = F1_TBL1_PLAIN[(f1_maj(lk32, sc4, 3) & 0x3F) as usize];
    k[0] = k64[0] ^ (k64[56] & 0xC8) ^ (lk7 & 0x37);
    k[62] = lk29;
    k[20] = bb[109] ^ k64[20];
    let lk34 = k[(b328[94] & 0x3F) as usize];
    bb[238] = f1_cube(f1_rol(lk34, 6)) as u8;
    let lk35 = k[(b328[192] & 0x3F) as usize];
    let lk36 = s[(sc0 & 0x3F) as usize];
    s[21] = s[21].wrapping_add(f1_maj(bb[149], k64[57], lk36));
    bb[234] = b328[234] ^ s[(b328[46] & 0x3F) as usize];
    k[27] = k64[27].wrapping_add(f1_maj(lk35 << 1, k64[55], 0x42));
    let lk39 = s[(b328[221] & 0x3F) as usize];
    let lk40 = k[(b328[224] & 0x3F) as usize];
    let lk41 = F1_TBL1_PLAIN[(b328[104] & 0x3F) as usize];
    let sc12 = lk24 ^ 0x0D;
    let t24 = f1_mux(k64[63], b328[41].wrapping_add(lk41), sc12);
    let lk42 = F1_TBL1_PLAIN[(b328[113] & 0x3F) as usize];
    s[31] = 0x89u8.wrapping_sub(f1_ror(lk42 ^ sc0, 4 + (b328[103] & 3) as u32));
    let lk43 = F1_TBL1_PLAIN[(b328[12] & 0x3F) as usize];
    let lk44 = k[(b328[33] & 0x3F) as usize];
    let lk45 = F1_TBL1_PLAIN[(b328[162] & 0x3F) as usize];
    let lk46 = k[((lk24 & 0x3F) ^ 0x0D) as usize];
    let sc15 = lk43.wrapping_add(0x8C);
    k[31] = k64[31]
        .wrapping_add(f1_maj(sc15, t25, 0x70) ^ 0x50)
        .wrapping_add(1);
    bb[115] = (k64[60] & 0xC8) | 0x17;
    let lk47 = k[(b328[171] & 0x3F) as usize];
    k[26] = (4u32.wrapping_mul(k[31] as u32).wrapping_mul(k[31] as u32) & 0xFF) as u8;
    let lk48 = k[((lk24 & 0x3F) ^ 0x0D) as usize];
    let lk49 = k[(b328[23] & 0x3F) as usize];
    let t26 = ((((lk45 as u32).wrapping_mul(k64[31] as u32)) & 0x33) as u8)
        | ((((k64[7] | lk44) as u32) & 0xC8) as u8)
        | (((((!k64[7]) & lk44) as u32) & 4) as u8);
    bb[200] = b328[200]
        ^ f1_mux(
            k64[17],
            (((lk48 as u32).wrapping_mul(0x79)) & 0xFF) as u8,
            (((lk49 as u32).wrapping_mul(lk49 as u32)) & 0xFF) as u8,
        );
    k[5] = b328[81].wrapping_add(k64[5]);

    m[0] = 0xB8;
    m[1] = sc15.wrapping_add(0x35);
    m[2] = 0x6C;
    m[3] = 0x49;
    m[4] = sc12.wrapping_add(0x35);
    m[5] = sc0.wrapping_add(0x35);
    m[6] = lk46.wrapping_add(0x35);
    m[7] = t25.wrapping_add(0x35);
    m[8] = f1_maj(bb[238], k64[16], 0x18)
        .wrapping_mul(lk47 & 0xB3)
        .wrapping_add(0x35);
    m[9] = c9.wrapping_add(0x35);
    m[10] = 0xA1;
    m[11] = 0xED;
    m[12] = (lk33 ^ 0x78).wrapping_add(0x35);
    m[13] = 0xDD;
    m[14] = 0xBA;
    m[15] = (k64[55] / 15).wrapping_add(0x35);
    m[16] = 0x57;
    m[17] = 0x19;
    m[18] = (f1_cube(!lk22).wrapping_add(0xEE) & 0xFF) as u8;
    m[19] = (bb[105] ^ sc4)
        .wrapping_sub(f1_mux(0x39, b328[58], f1_maj(k64[57], lk39, lk40)))
        .wrapping_add(0x4B);
    m[20] = t26.wrapping_add(0x35);
    m[21] = sc4.wrapping_add(0x35);
    m[22] = 0x54;
    m[23] = 0x98;
    m[24] = 0xA6;
    m[25] = v15.wrapping_add(0x35);
    m[26] = 0x33;
    m[27] = 0x4D;
    m[28] = 0x05;
    m[29] = ((b328[171] >> 1) ^ 0x57)
        .wrapping_add(b328[171] & 0xAE)
        .wrapping_add(0xF3);
    m[30] = 0xBBu8.wrapping_sub(t24);
    m[31] = u29.wrapping_add(0x35);

    (bb, k, s, m)
}

fn f1_stage2_core(b328: &[u8; 328], k64: &[u8; 64]) -> ([u8; 328], [u8; 64], [u8; 64], [u8; 20]) {
    let mut bb = *b328;
    let mut k = *k64;
    let mut s = F1_S2_PLAIN;
    let mut out = [0u8; 20];

    let lk0 = F1_TBL2_PLAIN[(b328[250] & 0x3F) as usize];
    let lk1 = F1_TBL2_PLAIN[(lk0 & 0x3F) as usize];
    bb[233] = b328[233].wrapping_add(f1_mux(k64[49], lk1, f1_maj(b328[249], k64[0] ^ 0x51, 0x51)));
    let lk2 = F1_TBL2_PLAIN[(b328[168] & 0x3F) as usize];
    let lk3 = F1_TBL2_PLAIN[(b328[38] & 0x3F) as usize];
    {
        let left = ((lk2 & 0xBE) as u32)
            .wrapping_add(((lk2 >> 1) ^ 0x5F) as u32)
            .wrapping_sub(lk3 as u32)
            .wrapping_add(0xA0);
        bb[103] = b328[103] ^ (left as u8);
    }
    k[58] = k64[58].wrapping_add(0x99);
    let lk4 = k[(b328[46] & 0x3F) as usize];
    let lk5 = s[(b328[153] & 0x3F) as usize];
    let lk6 = F1_TBL2_PLAIN[(b328[151] & 0x3F) as usize];
    bb[154] = b328[154] ^ F1_TBL2_PLAIN[((!b328[251]) & 0x3F) as usize];
    let lk8 = s[(b328[114] & 0x3F) as usize];
    bb[34] = lk8;
    k[8] = k64[8] ^ 0x42;
    let lk9 = s[(lk8 & 0x3F) as usize];
    let lk10 = F1_TBL2_PLAIN[(b328[108] & 0x3F) as usize];
    k[28] = k64[28]
        .wrapping_add(f1_maj(k64[34], lk10, lk9) & 0x10)
        .wrapping_add(0xAF);
    k[61] = k64[23] ^ k64[61];
    let sc0 = ((lk5 ^ 1) & (lk6 ^ 1) & 0x11) ^ 0x19;
    s[49] = (b328[124] & sc0) ^ 0x3D;
    let lk11 = F1_TBL2_PLAIN[(b328[61] & 0x3F) as usize];
    bb[3] = b328[3].wrapping_sub(f1_maj(
        k64[31] & 0xBD,
        (((lk11 as u32).wrapping_mul(0xD5)) & 0xFF) as u8,
        0x33,
    ));
    let lk12 = k[(b328[164] & 0x3F) as usize];
    bb[107] = b328[107]
        .wrapping_sub(f1_mux(k64[31], lk12, b328[71]) & 0x2F)
        .wrapping_sub(0x40);
    bb[214] = (b328[111] & 0x5D) ^ 0xA2 ^ b328[214];
    k[16] = k64[16].wrapping_add(F1_TBL2_PLAIN[sc0 as usize]);
    let lk14 = s[(b328[70] & 0x3F) as usize];
    let lk15 = s[(b328[7] & 0x3F) as usize];
    k[4] = F1_TBL2_PLAIN[(b328[75] & 0x3F) as usize];
    k[40] = k64[40].wrapping_add(f1_ror_nz((lk14 & 0xAD) ^ 0x42, (lk15 & 3) as u32));
    k[35] = k64[35]
        .wrapping_sub(F1_TBL2_PLAIN[(b328[111] & 0x3F) as usize] & 0x6B)
        .wrapping_add(0x80);
    let lk18 = s[(b328[202] & 0x3F) as usize];
    k[11] = k64[11].wrapping_sub((f1_mux(k64[39], lk18 ^ 0x2A, 0x67) & k64[54]) ^ 0x2A);
    let sc1 = (((b328[131] & 0x84) | ((b328[131] >> 1) & 0x62)) ^ 0x24).wrapping_add(0xE6);
    let lk19 = s[(b328[101] & 0x3F) as usize];
    let lk20 = k[(b328[164] & 0x3F) as usize];
    k[21] = b328[102];
    let lk21 = k[(b328[83] & 0x3F) as usize];
    s[51] = 0x59u8.wrapping_sub(lk21 & 0x55);
    k[12] = k64[12].wrapping_add(s[(b328[188] & 0x3F) as usize]);
    bb[17] = b328[148].wrapping_add(b328[17]);
    let lk23 = k[(b328[243] & 0x3F) as usize];
    s[6] = f1_rol_nz((f1_cube(k64[42]) & 0xFF) as u8, (lk23 / 3) as u32);
    bb[142] = b328[142] ^ 0xF7;
    let lk24 = k[(b328[23] & 0x3F) as usize];
    bb[176] = b328[176].wrapping_add(0xAC).wrapping_sub(lk24 & 0x28);
    bb[147] = 0x18;
    let lk25 = {
        let index = (((((lk19 >> 1) ^ 0x3B) & (lk20 ^ 0x3B)) ^ 0x24).wrapping_add(0x36)) & 0x3F;
        F1_TBL2_PLAIN[index as usize]
    };
    bb[242] = 0x2D;
    let lk26 = F1_TBL2_PLAIN[(bb[103] & 0x3F) as usize];
    k[59] = k64[59]
        .wrapping_add((((lk25 as u32).wrapping_mul(0x6E)) & 0x9E) as u8)
        .wrapping_add(0x61);
    k[57] = k64[57]
        .wrapping_add(f1_ror_nz(
            0xAF,
            (f1_ror_nz(lk26, b328[115] as u32) & 7) as u32,
        ))
        .wrapping_add(0x10);
    s[15] = s[(b328[151] & 0x3F) as usize] ^ 0x44;
    k[17] = k64[17].wrapping_add(0xD3);
    k[15] = k64[15].wrapping_sub(b328[173].wrapping_mul(b328[173]));
    let lk28 = s[(b328[67] & 0x3F) as usize];
    bb[119] = b328[119] ^ F1_TBL2_PLAIN[(b328[0] & 0x3F) as usize];
    let sc4 = (((k64[42] << 1) & 0x74) | ((lk28 << 1) & 0x8A)).wrapping_add(0x3B);
    k[46] = k64[46] ^ f1_maj(b328[125] & 0xF7, k64[54], 0xCE);
    bb[171] = 0xA2;
    k[40] ^= F1_TBL2_PLAIN[((sc4.wrapping_add(0x17)) & 0x3E) as usize];
    let lk31 = k[((sc1.wrapping_add(0x3A)) & 0x26) as usize];
    k[29] = k64[29].wrapping_add(lk31.wrapping_mul(2));
    let lk32 = F1_TBL2_PLAIN[(b328[51] & 0x3F) as usize];
    k[15] = k[15].wrapping_add((lk10 / 3) & f1_mux(0x19, b328[61], lk32));
    k[41] = k64[41].wrapping_sub(k64[23]);
    let lk34 = k[(b328[45] & 0x3F) as usize];
    let lk35 = k[(b328[46] & 0x3F) as usize];
    k[5] = lk34.wrapping_add(0xE7).wrapping_mul(lk35 >> 1);
    let lk36 = k[(b328[193] & 0x3F) as usize];
    let sc5 = f1_maj(0x19u8.wrapping_sub(lk36), f1_mux(6, k[40], k64[6]), 0xF6) ^ 0x3D;
    k[36] = (k64[31] & 3) ^ (sc5 & 0x78) ^ 0xEC;
    {
        let value = ((s[(b328[97] & 0x3F) as usize] / 3) as u32).wrapping_mul(4);
        bb[73] = value.wrapping_neg() as u8;
    }
    s[59] = b328[32];
    let lk38 = F1_TBL2_PLAIN[(b328[100] & 0x3F) as usize];
    s[50] = 0xC2u8.wrapping_sub(((b328[248] & 1) ^ 0x68) & f1_ror_nz(b328[29], lk38 as u32));
    k[39] = k64[39] ^ F1_TBL2_PLAIN[(b328[229] & 0x3F) as usize];
    let lk40 = s[(b328[237] & 0x3F) as usize];
    let lk41 = s[(b328[35] & 0x3F) as usize];
    bb[61] = b328[61] ^ (f1_maj(lk40, lk41 | 6, 0x18) | 0x60);
    s[8] = 0x6A;
    let rot_a9 = f1_ror_nz(0xA9, (lk4 / 5) as u32);
    let sc7 = rot_a9 ^ 0xDA;
    k[6] = k64[6].wrapping_add(((rot_a9 & 0x52) ^ 0xFF).wrapping_mul(0x91));
    let lk42 = s[((b328[248] & 0x11) ^ 0x0A) as usize];
    let lk43 = F1_TBL2_PLAIN[(b328[120] & 0x3F) as usize];
    s[52] = 0xAEu8.wrapping_sub(f1_mux(
        k64[23],
        lk42.wrapping_sub(b328[88]),
        f1_mux(k64[33], lk43, b328[63]),
    ));
    k[43] = (b328[27] & 0x10) | 0xC0;

    out[0] = (f1_cube(sc7.wrapping_sub(b328[6])).wrapping_add(0x57) & 0xFF) as u8;
    out[1] = 0xE0;
    out[2] = sc7.wrapping_add(0x33);
    out[3] = 0x3F;
    out[4] = 0xC7;
    out[5] = (b328[248] & 0x51).wrapping_add(0x7F);
    out[6] = 0xD6;
    out[7] = 0xB1;
    out[8] = sc1.wrapping_sub(b328[226] & 0x1B).wrapping_add(0x19);
    out[9] = sc4.wrapping_add(0xC6);
    out[10] = (sc5 ^ 0x6A).wrapping_sub(1);
    out[11] = sc0.wrapping_add(0x2D);
    out[12] = 0x98;
    out[13] = 0xDE;
    out[14] = 0xBE;
    out[15] = 0x59;
    out[16] = 0xC1;
    out[17] = 0x08;
    out[18] = 0xB9;
    out[19] = 0x24;

    (bb, k, s, out)
}

fn f1_digest20(android_id: &str) -> Result<[u8; 20], IdentityError> {
    if android_id.is_empty() {
        return Err(IdentityError::EmptyAndroidId);
    }
    let aid_bytes = android_id.as_bytes();
    let n_out = f1_calc_n(aid_bytes);
    let b1_in = f1_mix1312(aid_bytes, 0);
    let (b1, k1, s1, m_raw) = f1_stage1_core(&b1_in, n_out, &F1_K1_PLAIN);
    let mut m = m_raw;
    f1_absorb_xor(&mut m, &s1, &k1, &b1);
    let m_plain = f1_diffuse256_stage1(&m);

    let b2_in = f1_mix1312(&m_plain, 0);
    let (b2, k2, s2, mut out) = f1_stage2_core(&b2_in, &F1_K2_PLAIN);
    f1_absorb_xor(&mut out, &s2, &k2, &b2);
    Ok(f1_diffuse256_stage2(&mut out))
}

#[cfg(test)]
mod tests {
    use super::*;

    const F1_DIGEST_VECTORS: [(&str, &str); 20] = [
        (
            "3a37dfe702393e0f",
            "8a0db2a59374e4c016e92a9cafeed374c6f7e111",
        ),
        (
            "a6c8bbc2a299e490",
            "d2cb55c152a5c03099689cd4f0dfa714008354b6",
        ),
        (
            "bbed2cf3dfc8df07",
            "75c065505b0506e771d5cf05d94b7b6647c717fa",
        ),
        (
            "413df4f73ef8c9fc",
            "3c63831112bbb9b4885015deea1840e701464516",
        ),
        (
            "d698014efb68fefd",
            "cc31826a60f33a73753ef2cf88a4cde6a2afc567",
        ),
        (
            "19ae3e8e5df28fb3",
            "54d9d6c17cd11b79693fa51c4bbdc11095536286",
        ),
        (
            "6d4e020e267318b4",
            "3247a400d9a078bc1dc205870c3e6194dc120db7",
        ),
        (
            "0af47f492d549dc4",
            "98238adbdf7ebdb742e698c7149839eb8f41fbb0",
        ),
        (
            "6c03c21bb00fa9ea",
            "5419129394c0ba856b0ccfb45a6c961c76668c00",
        ),
        (
            "3fe546dae72c1651",
            "3272b2637989a7f7f4740209deef5d102e77b3ce",
        ),
        (
            "1e6f046455c8dd2c",
            "0abcf6821a2752659183d2f61f13aefe8958a8fd",
        ),
        (
            "95b58efd9e5afe38",
            "41d57369d1bac64155e13ebdc3708560e6178c58",
        ),
        (
            "36702ead50b5b638",
            "8f4d9875434c1442d48fd6967e5952a58828e21d",
        ),
        (
            "6984383d531b53a8",
            "7030dce666179a9fb591e50b08f35b649559eefd",
        ),
        (
            "29a58820d8d01370",
            "3c7e86d665bf88caf2af4fafbf81e7aa2f738e2e",
        ),
        (
            "933bae1ca6ed3b8c",
            "c4e1deef7f38c0068f43bfb890484e380f5ea4e1",
        ),
        (
            "9b1d09a939da0a61",
            "a11179220c8539ff38ba6989fc1aa0ee277b449a",
        ),
        (
            "353314b90d4bdcc7",
            "a89dfd25adb170a04300799ef927dadf3aa0c353",
        ),
        (
            "d7450c847008fd8a",
            "01ec0059df40216c411c7e4993a4b87f682678f9",
        ),
        (
            "42518aa107f174cb",
            "9781a7a6dda63813c1d656fa6e7d1ee8c116f84e",
        ),
    ];

    const GUID_VECTORS: [(&str, &str, &str); 5] = [
        (
            "4b83c5e60a33f2d6",
            "2c3362d531abd4c8b7ad8024e64f1d0a63caf312",
            "2c3362d531abd4c8b7ad8024e64f1d0a63ca.00000000000000.00000000000000.56630dc1f5028e.00000000000000.00000000000000",
        ),
        (
            "0000000000000000",
            "8b8b4e6a39ef24afd3bd1de82b7c0ccebfd0bc3f",
            "8b8b4e6a39ef24afd3bd1de82b7c0ccebfd0.00000000000000.00000000000000.e6c2e29326a662.00000000000000.00000000000000",
        ),
        (
            "ffffffffffffffff",
            "d2acbf71a51822f7a3c82a5f91f1089d5ccd42aa",
            "d2acbf71a51822f7a3c82a5f91f1089d5ccd.00000000000000.00000000000000.66b06ade021c3f.00000000000000.00000000000000",
        ),
        (
            "1234567890abcdef",
            "f7ac910086890f9e8e87bf596475f7555929ee19",
            "f7ac910086890f9e8e87bf596475f7555929.00000000000000.00000000000000.368e44c8916e9c.00000000000000.00000000000000",
        ),
        (
            "deadbeefcafebabe",
            "1b3ab6cab41bc775742b2b664a973067b53062f9",
            "1b3ab6cab41bc775742b2b664a973067b530.00000000000000.00000000000000.27116ee176270d.00000000000000.00000000000000",
        ),
    ];

    struct IdentityVector {
        user: &'static str,
        aid: &'static str,
        f1: &'static str,
        f2: &'static str,
        f4: &'static str,
        dev_id: &'static str,
        hw_hash: &'static str,
        store_guid: &'static str,
        legacy_guid: &'static str,
    }

    const IDENTITY_VECTORS: [IdentityVector; 2] = [
        IdentityVector {
            user: "alice@example.com",
            aid: "0eb37c145f84e3a8",
            f1: "76263e599f02ef886032754b434efcafebfd",
            f2: "eb8f46d11003b8",
            f4: "633f87b7520755",
            dev_id: "10bf36e7-bc51-3d0b-53f4-6dc45a6bfaa1",
            hw_hash: "688c67e6d108e620ce9bb6575b733815b8c919fb",
            store_guid: "59DD0BABE68D",
            legacy_guid: "76263e599f02ef886032754b434efcafebfd.00000000000000.00000000000000.633f87b7520755.00000000000000.00000000000000",
        },
        IdentityVector {
            user: "test-user",
            aid: "a8191118ede3d7a1",
            f1: "cef574988d2d119376bae97c2e2bccf5367b",
            f2: "22c462ec132d78",
            f4: "e6d7cc314d98a1",
            dev_id: "4ce9a6cd-163e-e465-ad3b-0ad749342c00",
            hw_hash: "b304eb5100c4e5d69a82bed523c3dca78290b15f",
            store_guid: "86CE8232FEC1",
            legacy_guid: "cef574988d2d119376bae97c2e2bccf5367b.00000000000000.00000000000000.e6d7cc314d98a1.00000000000000.00000000000000",
        },
    ];

    #[test]
    fn f1_digest20_matches_go_vectors() {
        for (aid, expected) in F1_DIGEST_VECTORS {
            let digest = f1_digest20(aid).expect("f1 digest");
            assert_eq!(hex_lower(&digest), expected, "aid {aid}");
        }
    }

    #[test]
    fn guid_and_f1_match_go_vectors() {
        for (aid, digest20, expected_guid) in GUID_VECTORS {
            let digest = f1_digest20(aid).expect("f1 digest");
            assert_eq!(hex_lower(&digest), digest20, "aid {aid}");
            assert_eq!(digest.len(), 20);
            assert_eq!(hex_lower(&digest[..18]), &expected_guid[..36]);

            let guid = build_guid(aid, "", "").expect("build guid");
            assert_eq!(guid, expected_guid, "aid {aid}");
            assert_eq!(guid.len(), 111);
            assert_eq!(verify_guid(&guid, aid), Ok(true), "aid {aid}");
            assert_eq!(guid_f2(&guid), Some("00000000000000"));

            let segments = parse_guid(&guid).expect("parse guid");
            assert_eq!(segments.f1.len(), 36);
            assert_eq!(segments.f3, "00000000000000");
            assert_eq!(segments.f5, "00000000000000");
            assert_eq!(segments.f6, "00000000000000");
        }
    }

    #[test]
    fn identity_from_username_matches_go_vectors() {
        let mut f2_seen = Vec::new();
        for vector in &IDENTITY_VECTORS {
            let identity = identity_from_username(vector.user).expect("identity from username");
            let expected_f2 = f2_from_android_id(vector.aid).expect("f2");
            assert_eq!(identity.android_id, vector.aid, "user {}", vector.user);
            assert_eq!(f2_from_android_id(vector.aid), Ok(vector.f2.to_string()));
            assert_eq!(expected_f2.len(), 14);
            assert_ne!(expected_f2, DEFAULT_F2);
            let expected_guid = format!(
                "{}.{}.00000000000000.{}.00000000000000.00000000000000",
                vector.f1, vector.f2, vector.f4
            );
            assert_eq!(identity.guid, expected_guid, "user {}", vector.user);
            assert_eq!(identity.device_id, vector.dev_id, "user {}", vector.user);
            assert_eq!(identity.origin, "username");
            assert_eq!(identity.f1_segment(), vector.f1);
            assert_eq!(
                identity.device_info(),
                format!("{DEVICE_INFO_PREFIX}/{}", vector.aid)
            );
            assert_eq!(
                hex_lower(&identity.hardware_hash().expect("hardware hash")),
                vector.hw_hash,
                "user {}",
                vector.user
            );
            assert_eq!(guid_f2(&identity.guid), Some(vector.f2));
            assert_eq!(
                store_guid_from_android_id(vector.aid),
                vector.store_guid,
                "user {}",
                vector.user
            );
            assert_eq!(device_id_from_android_id(vector.aid), vector.dev_id);

            let legacy =
                identity_from_username_with_f2(vector.user, DEFAULT_F2).expect("legacy identity");
            assert_eq!(legacy.guid, vector.legacy_guid, "user {}", vector.user);
            assert_eq!(legacy.origin, "username");

            let rederived =
                identity_from_username_with_f2(vector.user, "").expect("rederived identity");
            assert_eq!(rederived, identity);
            f2_seen.push(expected_f2);
        }
        assert_eq!(f2_seen.len(), IDENTITY_VECTORS.len());
        assert_ne!(f2_seen[0], f2_seen[1]);
    }

    #[test]
    fn device_models_and_android_headers() {
        assert_eq!(ANDROID_DEVICE_MODELS.len(), 10);
        let expected_models = [
            ("Pixel 7", "13", "TQ3A.230805.001", "66"),
            ("Pixel 8", "14", "UQ1A.240205.004", "66"),
            ("Pixel 8 Pro", "14", "UQ1A.240205.004", "66"),
            ("SM-S918B", "14", "UP1A.231005.007", "66"),
            ("SM-G991B", "13", "TP1A.220624.014", "66"),
            ("22081212C", "13", "TP1A.220624.014", "66"),
            ("V2134A", "13", "TP1A.220624.014", "66"),
            ("SM-A536B", "14", "UP1A.231005.007", "66"),
            ("moto g84 5G", "14", "U1SMS34.102-13-6", "66"),
            ("CPH2451", "13", "TP1A.220905.001", "66"),
        ];
        for (entry, expected) in ANDROID_DEVICE_MODELS.iter().zip(expected_models) {
            assert_eq!(
                (entry.model, entry.os_version, entry.build, entry.dt),
                expected
            );
            assert_eq!(entry.dt, "66");
        }

        let aid = "4b83c5e60a33f2d6";
        let model = android_device_model_for(aid);
        assert_eq!(model.model, "moto g84 5G");
        let ua = android_user_agent(aid);
        let ci = android_client_info(aid);
        assert_eq!(
            ua,
            "Music/6.0 Android/14 model/moto g84 5G build/U1SMS34.102-13-6 (dt:66)"
        );
        assert_eq!(
            ci,
            "<moto g84 5G> <Android;14;U1SMS34.102-13-6> <com.apple.AuthKit/1 (com.apple.android.music/6.0)>"
        );
        assert_eq!(
            ua,
            format!(
                "Music/6.0 Android/{} model/{} build/{} (dt:{})",
                model.os_version, model.model, model.build, model.dt
            )
        );
        assert_eq!(
            ci,
            format!(
                "<{}> <Android;{};{}> <com.apple.AuthKit/1 (com.apple.android.music/6.0)>",
                model.model, model.os_version, model.build
            )
        );

        assert_eq!(
            normalize_android_user_agent(
                "Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:65) "
            ),
            "Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:66)"
        );
        assert_eq!(
            normalize_android_user_agent("CustomAgent/1.0 (dt:65)"),
            "CustomAgent/1.0 (dt:65)"
        );
        assert_eq!(
            normalize_android_user_agent(
                " Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:66) "
            ),
            "Music/6.0 Android/13 model/Pixel 7 build/TQ3A.230805.001 (dt:66)"
        );
        assert_eq!(normalize_android_user_agent("   "), "   ");
        assert_eq!(
            normalize_android_user_agent("Music/6.0 Android/13 x (dt:abc)"),
            "Music/6.0 Android/13 x (dt:abc)"
        );
    }

    #[test]
    fn fnv_and_identity_errors_and_guid_shape() {
        assert_eq!(
            android_id_from_username("alice@example.com"),
            Ok("0eb37c145f84e3a8".to_string())
        );
        assert_eq!(
            android_id_from_username("test-user"),
            Ok("a8191118ede3d7a1".to_string())
        );
        assert_eq!(
            android_id_from_username(""),
            Err(IdentityError::EmptyUsername)
        );

        assert_eq!(f2_from_android_id(""), Err(IdentityError::EmptyAndroidId));
        assert_eq!(
            hardware_hash_from_android_id(""),
            Err(IdentityError::EmptyAndroidId)
        );
        assert_eq!(f1_digest20(""), Err(IdentityError::EmptyAndroidId));

        assert!(matches!(
            build_identity("0EB37C145F84E3A8", "", ""),
            Err(IdentityError::InvalidLowercaseAndroidId(_))
        ));
        assert!(matches!(
            build_identity("0eb37c145f84e3a", "", ""),
            Err(IdentityError::InvalidLowercaseAndroidId(_))
        ));
        let trimmed = build_identity(" 0eb37c145f84e3a8 ", "", "").expect("trimmed identity");
        assert_eq!(trimmed.android_id, "0eb37c145f84e3a8");
        assert_eq!(trimmed.origin, "derived");
        assert_eq!(
            trimmed.guid,
            "76263e599f02ef886032754b434efcafebfd.00000000000000.00000000000000.633f87b7520755.00000000000000.00000000000000"
        );

        let imported = build_identity("0eb37c145f84e3a8", "11111111111111", "imported")
            .expect("imported identity");
        assert_eq!(imported.origin, "imported");
        let parsed = parse_guid(&imported.guid).expect("parse imported");
        assert_eq!(parsed.f2, "11111111111111");
        let explicit_conf2 = build_guid("0eb37c145f84e3a8", "11111111111111", "22222222222222")
            .expect("explicit conf2");
        let parsed_conf2 = parse_guid(&explicit_conf2).expect("parse conf2");
        assert_eq!(parsed_conf2.f3, "22222222222222");
        assert!(matches!(
            build_guid("0eb37c145f84e3a8", "short", ""),
            Err(IdentityError::InvalidGuidSegment { name: "f2", .. })
        ));
        assert!(matches!(
            build_guid("0eb37c145f84e3a8", "", "bad.segment.14"),
            Err(IdentityError::InvalidGuidSegment { name: "conf2", .. })
        ));
        assert!(matches!(
            build_guid("0eb37c145f84e3a8", "", "                 "),
            Err(IdentityError::InvalidGuidSegment { name: "conf2", .. })
        ));
        assert!(matches!(
            build_guid("nothex", "", ""),
            Err(IdentityError::InvalidAndroidIdHex(_))
        ));

        let upper_hex_guid = build_guid("0EB37C145F84E3A8", "", "").expect("uppercase aid");
        assert_eq!(upper_hex_guid.len(), 111);
        assert!(parse_guid(&upper_hex_guid).is_ok());

        let alice_guid = IDENTITY_VECTORS[0].legacy_guid;
        assert!(matches!(
            verify_guid(alice_guid, "0000000000000000"),
            Err(IdentityError::GuidF1Mismatch)
        ));
        let forged_f4 = format!(
            "{}.00000000000000.00000000000000.00000000000000.00000000000000.00000000000000",
            IDENTITY_VECTORS[0].f1
        );
        assert!(matches!(
            verify_guid(&forged_f4, IDENTITY_VECTORS[0].aid),
            Err(IdentityError::GuidF4Mismatch)
        ));
        assert!(matches!(
            verify_guid("short", IDENTITY_VECTORS[0].aid),
            Err(IdentityError::InvalidGuidSegmentCount { .. })
        ));
        assert!(matches!(
            verify_guid(
                "abc.00000000000000.00000000000000.633f87b7520755.00000000000000.00000000000000",
                IDENTITY_VECTORS[0].aid
            ),
            Err(IdentityError::InvalidGuidSegmentLength {
                index: 1,
                got: 3,
                expected: 36
            })
        ));
        assert!(matches!(
            verify_guid(alice_guid, "bad"),
            Err(IdentityError::InvalidAndroidIdHex(_))
        ));
        assert_eq!(guid_f2("not-a-guid"), None);
        assert_eq!(guid_f2(&format!("{alice_guid}x")), None);
    }

    #[test]
    fn identity_guid_is_stable_and_device_id_is_uuid_shaped() {
        let identity = identity_from_username("alice@example.com").expect("identity");
        let again = identity_from_username("alice@example.com").expect("identity again");
        assert_eq!(identity, again);
        let parts: Vec<&str> = identity.device_id.split('-').collect();
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0].len(), 8);
        assert_eq!(parts[1].len(), 4);
        assert_eq!(parts[2].len(), 4);
        assert_eq!(parts[3].len(), 4);
        assert_eq!(parts[4].len(), 12);
        assert!(parts
            .iter()
            .all(|part| part.bytes().all(|byte| byte.is_ascii_hexdigit())));
        assert_eq!(identity.guid.split('.').count(), 6);
        assert_eq!(identity.f1_segment().len(), 36);
        assert_eq!(identity.f1_segment(), IDENTITY_VECTORS[0].f1);
    }
}
