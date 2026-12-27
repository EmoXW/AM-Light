//! Pure-Rust FairPlay wire primitives: CKC v1 key unwrap, 708-byte SBSync
//! packet building/decryption and 164-byte KBSync packet building/verification.
//!
//! Reference protocol layout, constants and test vectors:
//! `amcore-hiro-go/fairplay/{ckc.go,sbsync.go,kbsync.go,key.go}` and their
//! `*_test.go` files (exact source line citations are given throughout this
//! file). This module is the pure-Rust port for AM-Light.
//!
//! Scope notes:
//! * `ContentKey` is the same 16-byte key + 16-byte IV pair consumed by the
//!   existing [`crate::am_native::fmp4::FairPlayKey`] (AES-128-CBC over the
//!   16-byte aligned prefix only); conversion is provided via
//!   [`ContentKey::to_fairplay_key`] so sample decryption is not duplicated.
//! * CKC v1 (`CKCTagEncryptedCK`) is implemented. The video `ExtendedCK`
//!   (`0x657f8b8da628ef83`) key-schedule (Go `UnwrapCKCVideo` / `video_key.go`)
//!   is intentionally out of scope: its block is parsed for diagnostics and
//!   rejected with a descriptive error.
//! * SBSync and KBSync are protocol packet builders, not content-key inputs;
//!   SBSync is sent to `subPlaybackDispatch`, KBSync is the legacy 164-byte
//!   parallel packet format.
//! * Entropy is injected through `&mut dyn FnMut(&mut [u8]) -> Result<(), FairPlayError>`
//!   so deterministic tests never depend on OS randomness. Production callers
//!   can pass [`os_random`] (or use the `*_os` convenience wrappers).
//! * All multi-byte protocol integers are big-endian, matching the reference
//!   `binary.BigEndian` calls. Byte arithmetic that wraps in Go (`byte`/`uint32`)
//!   is written with explicit `wrapping_*` operations or `as u8` truncation so
//!   debug builds never panic on byte overflow for arbitrary inputs.
//! * Temporary key material is zeroized on drop where it is owned by a typed
//!   value (`ContentKey`, `SbsSyncKeys`, `KbSyncKeys`) and best-effort zeroized
//!   in locals after use.

use std::fmt;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use hmac::{Hmac, Mac};
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// AES-128 key length used by FairPlay content keys.
pub const KEY_LEN: usize = 16;
/// AES-128-CBC IV length used by FairPlay content keys.
pub const IV_LEN: usize = 16;

const AES_BLOCK_LEN: usize = 16;

/// Errors returned by the FairPlay wire primitives. Every malformed/truncated
/// input yields an error instead of a panic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FairPlayError {
    /// Malformed or unexpected input (bad length, truncated TLV, bad field).
    Invalid(String),
    /// Cryptographic authentication/echo check failed.
    Verify(String),
    /// Well-formed but unsupported (for example ExtendedCK video key format).
    Unsupported(String),
    /// Entropy source failure.
    Random(String),
    /// Internal cryptographic primitive failure (should not be reachable with
    /// validated fixed-size keys).
    Crypto(String),
}

impl fmt::Display for FairPlayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg) => write!(f, "invalid FairPlay input: {msg}"),
            Self::Verify(msg) => write!(f, "FairPlay verification failed: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported FairPlay format: {msg}"),
            Self::Random(msg) => write!(f, "FairPlay entropy failure: {msg}"),
            Self::Crypto(msg) => write!(f, "FairPlay crypto failure: {msg}"),
        }
    }
}

impl std::error::Error for FairPlayError {}

/// Unwrapped FairPlay AES-128-CBC content key and fixed per-sample IV.
///
/// Mirrors Go `CKCKey.Key`/`CKCKey.IV` (`ckc.go:126-132,364-369`) without the
/// diagnostic `R1`/`Slabs` fields. The key is zeroized on drop and redacted in
/// `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct ContentKey {
    pub key: [u8; KEY_LEN],
    pub iv: [u8; IV_LEN],
}

impl ContentKey {
    pub fn new(key: [u8; KEY_LEN], iv: [u8; IV_LEN]) -> Self {
        Self { key, iv }
    }

    /// Builds the existing `fmp4` key type without duplicating its sample
    /// decryption logic.
    pub fn to_fairplay_key(&self) -> crate::am_native::fmp4::FairPlayKey {
        crate::am_native::fmp4::FairPlayKey::new(self.key, self.iv)
    }
}

impl fmt::Debug for ContentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentKey")
            .field("key", &"<redacted>")
            .field("iv", &"<redacted>")
            .finish()
    }
}

impl Zeroize for ContentKey {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
    }
}

impl Drop for ContentKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for ContentKey {}

impl From<&ContentKey> for crate::am_native::fmp4::FairPlayKey {
    fn from(value: &ContentKey) -> Self {
        value.to_fairplay_key()
    }
}

// ---------------------------------------------------------------------------
// Shared crypto / encoding helpers
// ---------------------------------------------------------------------------

fn new_aes128(key: &[u8]) -> Result<Aes128, FairPlayError> {
    Aes128::new_from_slice(key).map_err(|_| {
        FairPlayError::Crypto(format!("AES-128 key must be 16 bytes, got {}", key.len()))
    })
}

fn aes128_block_encrypt(cipher: &Aes128, input: &[u8; AES_BLOCK_LEN]) -> [u8; AES_BLOCK_LEN] {
    let mut block = GenericArray::clone_from_slice(input);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; AES_BLOCK_LEN];
    out.copy_from_slice(&block[..]);
    out
}

fn aes128_block_decrypt(cipher: &Aes128, input: &[u8; AES_BLOCK_LEN]) -> [u8; AES_BLOCK_LEN] {
    let mut block = GenericArray::clone_from_slice(input);
    cipher.decrypt_block(&mut block);
    let mut out = [0u8; AES_BLOCK_LEN];
    out.copy_from_slice(&block[..]);
    out
}

/// AES-128-ECB encryption of a multiple-of-16 buffer. Matches Go
/// `aesECBEncrypt` (`session_key.go:46-59`): empty input is allowed, key is
/// validated by the AES key schedule, non-aligned input is rejected.
#[allow(dead_code)]
pub(crate) fn aes128_ecb_encrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>, FairPlayError> {
    if data.len() % AES_BLOCK_LEN != 0 {
        return Err(FairPlayError::Invalid(format!(
            "ECB block length {} not multiple of 16",
            data.len()
        )));
    }
    let cipher = new_aes128(key)?;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(AES_BLOCK_LEN) {
        let mut block = [0u8; AES_BLOCK_LEN];
        block.copy_from_slice(chunk);
        out.extend_from_slice(&aes128_block_encrypt(&cipher, &block));
    }
    Ok(out)
}

/// AES-128-ECB decryption of a multiple-of-16 buffer (`session_key.go:61-74`).
#[allow(dead_code)]
pub(crate) fn aes128_ecb_decrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>, FairPlayError> {
    if data.len() % AES_BLOCK_LEN != 0 {
        return Err(FairPlayError::Invalid(format!(
            "ECB block length {} not multiple of 16",
            data.len()
        )));
    }
    let cipher = new_aes128(key)?;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(AES_BLOCK_LEN) {
        let mut block = [0u8; AES_BLOCK_LEN];
        block.copy_from_slice(chunk);
        out.extend_from_slice(&aes128_block_decrypt(&cipher, &block));
    }
    Ok(out)
}

/// AES-128-CBC encryption without padding; requires non-empty, 16-aligned
/// plaintext and a 16-byte IV (`session_key.go:76-90`).
pub(crate) fn aes128_cbc_encrypt(
    key: &[u8],
    iv: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, FairPlayError> {
    if iv.len() != AES_BLOCK_LEN {
        return Err(FairPlayError::Invalid(format!(
            "CBC IV must be 16 bytes, got {}",
            iv.len()
        )));
    }
    if plain.is_empty() || plain.len() % AES_BLOCK_LEN != 0 {
        return Err(FairPlayError::Invalid(format!(
            "CBC plaintext length {} must be positive multiple of 16",
            plain.len()
        )));
    }
    let cipher = new_aes128(key)?;
    let mut prev = [0u8; AES_BLOCK_LEN];
    prev.copy_from_slice(iv);
    let mut out = Vec::with_capacity(plain.len());
    for chunk in plain.chunks_exact(AES_BLOCK_LEN) {
        let mut block = [0u8; AES_BLOCK_LEN];
        for i in 0..AES_BLOCK_LEN {
            block[i] = chunk[i] ^ prev[i];
        }
        let ct = aes128_block_encrypt(&cipher, &block);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    Ok(out)
}

/// AES-128-CBC decryption without unpadding; requires non-empty, 16-aligned
/// ciphertext and a 16-byte IV (`session_key.go:92-106`).
pub(crate) fn aes128_cbc_decrypt(
    key: &[u8],
    iv: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, FairPlayError> {
    if iv.len() != AES_BLOCK_LEN {
        return Err(FairPlayError::Invalid(format!(
            "CBC IV must be 16 bytes, got {}",
            iv.len()
        )));
    }
    if ct.is_empty() || ct.len() % AES_BLOCK_LEN != 0 {
        return Err(FairPlayError::Invalid(format!(
            "CBC ciphertext length {} must be positive multiple of 16",
            ct.len()
        )));
    }
    let cipher = new_aes128(key)?;
    let mut prev = [0u8; AES_BLOCK_LEN];
    prev.copy_from_slice(iv);
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks_exact(AES_BLOCK_LEN) {
        let mut ciphertext = [0u8; AES_BLOCK_LEN];
        ciphertext.copy_from_slice(chunk);
        let dec = aes128_block_decrypt(&cipher, &ciphertext);
        let mut plain_block = [0u8; AES_BLOCK_LEN];
        for i in 0..AES_BLOCK_LEN {
            plain_block[i] = dec[i] ^ prev[i];
        }
        out.extend_from_slice(&plain_block);
        prev = ciphertext;
    }
    Ok(out)
}

pub(crate) fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let digest = Sha1::digest(data);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..]);
    out
}

/// HMAC-SHA1 with the exact digest size used throughout the wire formats.
pub(crate) fn hmac_sha1(key: &[u8], data: &[u8]) -> Result<[u8; 20], FairPlayError> {
    type HmacSha1 = Hmac<Sha1>;
    // Disambiguate from `KeyInit::new_from_slice` (also in scope for AES).
    let mut mac = <HmacSha1 as Mac>::new_from_slice(key).map_err(|_| {
        FairPlayError::Crypto(format!("HMAC-SHA1 rejected key length {}", key.len()))
    })?;
    mac.update(data);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&tag[..]);
    Ok(out)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

fn read_u16_be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn read_u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn read_u64_be(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn hex_decode(s: &str) -> Result<Vec<u8>, FairPlayError> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(FairPlayError::Invalid(format!(
            "hex string has odd length {}",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i]).ok_or_else(|| {
            FairPlayError::Invalid(format!("invalid hex character at offset {}", i))
        })?;
        let lo = hex_nibble(bytes[i + 1]).ok_or_else(|| {
            FairPlayError::Invalid(format!("invalid hex character at offset {}", i + 1))
        })?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// CKC v1: parse, decrypt slabs, unwrap EncryptedCK
// Reference: fairplay/ckc.go, ckc_test.go, kotone_test.go:177-222
// ---------------------------------------------------------------------------

/// Canonical CKC message version (`ckc.go:216-237`).
pub const CKC_VERSION_V1: u32 = 1;
/// CKC header length: version(4) + reserved(4) + IV(16) + payloadLen(4).
pub const CKC_HEADER_LEN: usize = 28;
/// CKC TLV slab header length: tag(8) + total(4) + vlen(4).
pub const CKC_SLAB_HEADER_LEN: usize = 16;

pub const CKC_TAG_R1: u64 = 0xEA74_C464_5D5E_FEE9;
pub const CKC_TAG_ENCRYPTED_CK: u64 = 0x58B3_8165_AF0E_3D5A;
pub const CKC_TAG_EXTENDED_CK: u64 = 0x657F_8B8D_A628_EF83;
pub const CKC_TAG_SESSION_KEY_VERSION_USED: u64 = 0x42CA_089E_8E9F_A924;
pub const CKC_TAG_DURATION_CK: u64 = 0x47AC_F6A4_18CD_091A;
pub const CKC_TAG_HDCP: u64 = 0x2E52_F153_0D8D_DB4A;
pub const CKC_TAG_SECURITY_LEVEL_REQUIRED: u64 = 0x644C_B1DA_C031_3250;
pub const CKC_TAG_OFFLINE_KEY: u64 = 0x6375_D972_7060_218C;

pub const CKC_SESSION_KEY_GENERIC: u64 = 0x182B_0BB9_F373_83D1;
pub const CKC_SESSION_KEY_VIDEO: u64 = 0x02A6_9D25_F4B9_4C7C;

pub const CKC_HDCP_NOT_REQUIRED: u64 = 0xEF72_894C_A789_5B78;
pub const CKC_HDCP_TYPE_0: u64 = 0x4079_1AC7_8BD5_C571;
pub const CKC_HDCP_TYPE_1: u64 = 0x285A_0863_BBA8_E1D3;

pub const CKC_SECURITY_LEVEL_AUDIO: u64 = 0x17D9_9D57_4EED_567D;
pub const CKC_SECURITY_LEVEL_BASELINE: u64 = 0x32F0_0049_66A5_C4F8;
pub const CKC_SECURITY_LEVEL_MAIN: u64 = 0x4E7F_D924_21D5_88B4;

pub const CKC_EXTENDED_PRIMARY_LEN: u32 = 0x20;
pub const CKC_EXTENDED_HEADER_LEN: usize = 32;

/// Parsed CKC container header + opaque (still encrypted) payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CkcMessage {
    pub version: u32,
    pub reserved: u32,
    pub iv: [u8; 16],
    pub payload: Vec<u8>,
}

impl CkcMessage {
    /// Rejects messages whose version is not canonical v1.
    ///
    /// Reference `ParseCKC` (`ckc.go:216-237`) records `Version`/`Reserved`
    /// without validating them; [`parse_ckc`] mirrors that. The key-unwrap
    /// entry point [`unwrap_ckc`] requires v1 before attempting decryption.
    /// `Reserved` is preserved but not rejected, matching `ckc.go`.
    pub fn require_v1(&self) -> Result<(), FairPlayError> {
        if self.version != CKC_VERSION_V1 {
            return Err(FairPlayError::Unsupported(format!(
                "CKC version {} is not v1",
                self.version
            )));
        }
        Ok(())
    }
}

/// One TLV slab from a decrypted CKC payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CkcSlab {
    pub tag: u64,
    pub value: Vec<u8>,
    pub total: u32,
}

impl CkcSlab {
    /// Known symbolic slab name or lowercase hex (`ckc.go:82-88`).
    pub fn name(&self) -> String {
        match self.tag {
            CKC_TAG_R1 => "R1".to_string(),
            CKC_TAG_ENCRYPTED_CK => "EncryptedCK".to_string(),
            CKC_TAG_EXTENDED_CK => "ExtendedCK".to_string(),
            CKC_TAG_SESSION_KEY_VERSION_USED => "SessionKeyVersionUsed".to_string(),
            CKC_TAG_DURATION_CK => "DurationCK".to_string(),
            CKC_TAG_HDCP => "HDCPEnforcement".to_string(),
            CKC_TAG_SECURITY_LEVEL_REQUIRED => "SecurityLevelRequired".to_string(),
            CKC_TAG_OFFLINE_KEY => "OfflineKey".to_string(),
            other => format!("0x{:x}", other),
        }
    }
}

/// Parsed `SessionKeyVersionUsed` slab value (`ckc.go:90-103,134-144`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionKeyVersionInfo {
    pub version: u32,
    pub reserved: u32,
    pub value: u64,
}

impl SessionKeyVersionInfo {
    /// Symbolic key kind (`generic`, `video`, or hex; `ckc.go:97-103`).
    pub fn kind(&self) -> String {
        match self.value {
            CKC_SESSION_KEY_GENERIC => "generic".to_string(),
            CKC_SESSION_KEY_VIDEO => "video".to_string(),
            other => format!("0x{:x}", other),
        }
    }
}

/// Parsed ExtendedCK slab value (`ckc.go:105-115,146-171`). The video key
/// derivation itself is out of scope for this v1 module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCkPayload {
    pub primary_len: u32,
    pub extended_len: u32,
    pub content_iv: [u8; 16],
    pub wrapped_key: [u8; 16],
    pub header_version: u32,
    pub header_magic: u32,
    pub header_extra: [u8; 24],
    pub extended_blob: Vec<u8>,
}

/// Metadata extracted from decrypted CKC slabs (`ckc.go:117-124,173-214`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CkcMetadata {
    pub key_format_tag: u64,
    pub session_key_version: Option<SessionKeyVersionInfo>,
    pub hdcp_level: String,
    pub security_level_required: String,
    pub extended_ck: Option<ExtendedCkPayload>,
}

/// Parses a raw CKC binary message.
///
/// Mirrors Go `ParseCKC` (`ckc.go:216-237`): requires at least the 28-byte
/// header, validates that `payloadLen` is 16-byte aligned and that the message
/// length is exactly `28 + payloadLen`, copies the 16-byte IV and payload.
/// Like the reference it does **not** reject non-1 versions or non-zero
/// reserved fields; callers that require v1 call [`CkcMessage::require_v1`].
pub fn parse_ckc(data: &[u8]) -> Result<CkcMessage, FairPlayError> {
    if data.len() < CKC_HEADER_LEN {
        return Err(FairPlayError::Invalid(format!(
            "CKC shorter than header ({} < {})",
            data.len(),
            CKC_HEADER_LEN
        )));
    }
    let version = read_u32_be(&data[0..4]);
    let reserved = read_u32_be(&data[4..8]);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&data[8..24]);
    let payload_len = read_u32_be(&data[24..28]);
    if payload_len % 16 != 0 {
        return Err(FairPlayError::Invalid(format!(
            "CKC payload length {} not 16-byte aligned",
            payload_len
        )));
    }
    let declared = CKC_HEADER_LEN as u64 + u64::from(payload_len);
    if declared != data.len() as u64 {
        return Err(FairPlayError::Invalid(format!(
            "CKC declared {} bytes, got {}",
            declared,
            data.len()
        )));
    }
    Ok(CkcMessage {
        version,
        reserved,
        iv,
        payload: data[CKC_HEADER_LEN..].to_vec(),
    })
}

/// Parses a decrypted CKC TLV stream (`ckc.go:239-268`).
///
/// Each slab is `tag: u64 BE || total: u32 BE || vlen: u32 BE || value || pad`,
/// where `total` is a multiple of 16, `vlen <= total`, and the slab occupies
/// `16 + total` bytes.
pub fn parse_ckc_slabs(buf: &[u8]) -> Result<Vec<CkcSlab>, FairPlayError> {
    let mut slabs = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        if buf.len() - off < CKC_SLAB_HEADER_LEN {
            return Err(FairPlayError::Invalid(format!(
                "truncated CKC TLV header at offset {}",
                off
            )));
        }
        let tag = read_u64_be(&buf[off..off + 8]);
        let total = read_u32_be(&buf[off + 8..off + 12]);
        let vlen = read_u32_be(&buf[off + 12..off + 16]);
        if total % 16 != 0 {
            return Err(FairPlayError::Invalid(format!(
                "CKC TLV 0x{:016x} total {} not 16-byte aligned",
                tag, total
            )));
        }
        if vlen > total {
            return Err(FairPlayError::Invalid(format!(
                "CKC TLV 0x{:016x} vlen {} > total {}",
                tag, vlen, total
            )));
        }
        let end = off
            .checked_add(CKC_SLAB_HEADER_LEN)
            .and_then(|v| v.checked_add(total as usize))
            .ok_or_else(|| {
                FairPlayError::Invalid(format!(
                    "CKC TLV 0x{:016x} length overflow at offset {}",
                    tag, off
                ))
            })?;
        if end > buf.len() {
            return Err(FairPlayError::Invalid(format!(
                "CKC TLV 0x{:016x} overruns buffer at offset {}",
                tag, off
            )));
        }
        let value_start = off + CKC_SLAB_HEADER_LEN;
        let value_end = value_start + vlen as usize;
        slabs.push(CkcSlab {
            tag,
            value: buf[value_start..value_end].to_vec(),
            total,
        });
        off = end;
    }
    Ok(slabs)
}

/// Computes `AES-128-ECB(SHA1(R1)[:16], antiReplaySeed)` (`ckc.go:270-280`).
///
/// Note the argument order from the reference: the first 16 bytes of SHA-1 over
/// `r1` are the AES key, and the 16-byte anti-replay seed is the plaintext
/// block that is encrypted.
pub fn ckc_wrap_key(r1: &[u8], anti_replay_seed: &[u8]) -> Result<[u8; 16], FairPlayError> {
    if anti_replay_seed.len() != 16 {
        return Err(FairPlayError::Invalid(format!(
            "anti-replay seed must be 16 bytes, got {}",
            anti_replay_seed.len()
        )));
    }
    if r1.is_empty() {
        return Err(FairPlayError::Invalid("R1 is empty".to_string()));
    }
    let mut digest = sha1_digest(r1);
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    digest.zeroize();
    let mut seed = [0u8; 16];
    seed.copy_from_slice(anti_replay_seed);
    let cipher = new_aes128(&key)?;
    let out = aes128_block_encrypt(&cipher, &seed);
    key.zeroize();
    seed.zeroize();
    Ok(out)
}

fn parse_session_key_version(value: &[u8]) -> Result<SessionKeyVersionInfo, FairPlayError> {
    if value.len() != 16 {
        return Err(FairPlayError::Invalid(format!(
            "SessionKeyVersionUsed must be 16 bytes, got {}",
            value.len()
        )));
    }
    Ok(SessionKeyVersionInfo {
        version: read_u32_be(&value[0..4]),
        reserved: read_u32_be(&value[4..8]),
        value: read_u64_be(&value[8..16]),
    })
}

/// Parses an ExtendedCK TLV value (`ckc.go:146-171`). Used only to report
/// unsupported video-key responses diagnostically; no video key derivation.
pub fn parse_extended_ck(value: &[u8]) -> Result<ExtendedCkPayload, FairPlayError> {
    let min_len = 8 + CKC_EXTENDED_PRIMARY_LEN as usize + CKC_EXTENDED_HEADER_LEN;
    if value.len() < min_len {
        return Err(FairPlayError::Invalid(format!(
            "ExtendedCK block is truncated ({} < {})",
            value.len(),
            min_len
        )));
    }
    let primary_len = read_u32_be(&value[0..4]);
    let extended_len = read_u32_be(&value[4..8]);
    if primary_len != CKC_EXTENDED_PRIMARY_LEN {
        return Err(FairPlayError::Invalid(format!(
            "ExtendedCK primary block length must be 32 bytes, got {}",
            primary_len
        )));
    }
    let expected_len = 8usize
        .checked_add(primary_len as usize)
        .and_then(|v| v.checked_add(CKC_EXTENDED_HEADER_LEN))
        .and_then(|v| v.checked_add(extended_len as usize))
        .ok_or_else(|| FairPlayError::Invalid("ExtendedCK length overflow".to_string()))?;
    if expected_len != value.len() {
        return Err(FairPlayError::Invalid(format!(
            "ExtendedCK length mismatch (declared={} actual={} primary={} extended={})",
            expected_len,
            value.len(),
            primary_len,
            extended_len
        )));
    }
    let mut content_iv = [0u8; 16];
    content_iv.copy_from_slice(&value[8..24]);
    let mut wrapped_key = [0u8; 16];
    wrapped_key.copy_from_slice(&value[24..40]);
    let header_version = read_u32_be(&value[40..44]);
    let header_magic = read_u32_be(&value[44..48]);
    let mut header_extra = [0u8; 24];
    header_extra.copy_from_slice(&value[48..72]);
    let blob_end = 72 + extended_len as usize;
    Ok(ExtendedCkPayload {
        primary_len,
        extended_len,
        content_iv,
        wrapped_key,
        header_version,
        header_magic,
        header_extra,
        extended_blob: value[72..blob_end].to_vec(),
    })
}

fn last_slab<'a>(slabs: &'a [CkcSlab], tag: u64) -> Option<&'a CkcSlab> {
    // Go builds a map in slice order, so the last occurrence of a tag wins.
    slabs.iter().rev().find(|slab| slab.tag == tag)
}

/// Extracts key-format, session-key, HDCP and security-level metadata from
/// decrypted slabs (`ckc.go:173-214`).
pub fn inspect_ckc_slabs(slabs: &[CkcSlab]) -> Result<CkcMetadata, FairPlayError> {
    let mut meta = CkcMetadata {
        key_format_tag: 0,
        session_key_version: None,
        hdcp_level: String::new(),
        security_level_required: String::new(),
        extended_ck: None,
    };
    if last_slab(slabs, CKC_TAG_ENCRYPTED_CK).is_some() {
        meta.key_format_tag = CKC_TAG_ENCRYPTED_CK;
    } else if let Some(ext_slab) = last_slab(slabs, CKC_TAG_EXTENDED_CK) {
        meta.key_format_tag = CKC_TAG_EXTENDED_CK;
        meta.extended_ck = Some(parse_extended_ck(&ext_slab.value)?);
    }
    if let Some(sk_slab) = last_slab(slabs, CKC_TAG_SESSION_KEY_VERSION_USED) {
        meta.session_key_version = Some(parse_session_key_version(&sk_slab.value)?);
    }
    if let Some(hdcp_slab) = last_slab(slabs, CKC_TAG_HDCP) {
        if hdcp_slab.value.len() == 16 {
            let hdcp_val = read_u64_be(&hdcp_slab.value[0..8]);
            meta.hdcp_level = match hdcp_val {
                CKC_HDCP_NOT_REQUIRED => "none".to_string(),
                CKC_HDCP_TYPE_0 => "type-0".to_string(),
                CKC_HDCP_TYPE_1 => "type-1".to_string(),
                other => format!("0x{:x}", other),
            };
        }
    }
    if let Some(sec_slab) = last_slab(slabs, CKC_TAG_SECURITY_LEVEL_REQUIRED) {
        if sec_slab.value.len() == 16 {
            let sec_val = read_u64_be(&sec_slab.value[8..16]);
            meta.security_level_required = match sec_val {
                CKC_SECURITY_LEVEL_AUDIO => "audio".to_string(),
                CKC_SECURITY_LEVEL_BASELINE => "baseline".to_string(),
                CKC_SECURITY_LEVEL_MAIN => "main".to_string(),
                other => format!("0x{:x}", other),
            };
        }
    }
    Ok(meta)
}

/// Decrypts `msg.payload` with the anti-replay wrap key, parses its TLV slabs
/// and verifies that any `CKCTagR1` slab echoes `r1` (`ckc.go:282-305`).
pub fn decrypt_ckc_slabs(
    msg: &CkcMessage,
    r1: &[u8],
    anti_replay_seed: &[u8],
) -> Result<Vec<CkcSlab>, FairPlayError> {
    let mut wrap_key = ckc_wrap_key(r1, anti_replay_seed)?;
    let decrypt_result = aes128_cbc_decrypt(&wrap_key, &msg.iv, &msg.payload);
    wrap_key.zeroize();
    let mut plain = decrypt_result?;
    let parse_result = parse_ckc_slabs(&plain);
    plain.zeroize();
    let slabs = parse_result?;
    for slab in &slabs {
        if slab.tag == CKC_TAG_R1 && slab.value.as_slice() != r1 {
            return Err(FairPlayError::Verify(
                "CKC R1 does not echo the SPC R1".to_string(),
            ));
        }
    }
    Ok(slabs)
}

fn extended_ck_error(slabs: &[CkcSlab]) -> FairPlayError {
    if let Ok(meta) = inspect_ckc_slabs(slabs) {
        if let Some(ext) = meta.extended_ck.as_ref() {
            let sk_kind = meta
                .session_key_version
                .as_ref()
                .map(SessionKeyVersionInfo::kind)
                .unwrap_or_default();
            return FairPlayError::Unsupported(format!(
                "CKC uses extended video key format (0x{:x}) instead of v1 EncryptedCK (sessionKey={} hdcp={} securityLevel={} primaryLen={} extendedLen={} headerMagic=0x{:x} contentIV={})",
                CKC_TAG_EXTENDED_CK,
                sk_kind,
                meta.hdcp_level,
                meta.security_level_required,
                ext.primary_len,
                ext.extended_len,
                ext.header_magic,
                hex_encode(&ext.content_iv),
            ));
        }
    }
    FairPlayError::Unsupported(format!(
        "CKC uses extended video key format (0x{:x}) instead of v1 EncryptedCK",
        CKC_TAG_EXTENDED_CK
    ))
}

/// Unwraps a parsed CKC message with the SPC materials (`r1`, anti-replay seed,
/// 16-byte session key `sk`) (`ckc.go:323-370`).
///
/// `sk` must be 16 bytes; the `CKCTagEncryptedCK` slab must be exactly 32
/// bytes: `contentIV[16] || AES-128-ECB-Decrypt(sk, encContentKey)[16]`.
pub fn unwrap_ckc_message(
    msg: &CkcMessage,
    r1: &[u8],
    anti_replay_seed: &[u8],
    sk: &[u8],
) -> Result<ContentKey, FairPlayError> {
    if sk.len() != 16 {
        return Err(FairPlayError::Invalid(format!(
            "session key must be 16 bytes, got {}",
            sk.len()
        )));
    }
    let slabs = decrypt_ckc_slabs(msg, r1, anti_replay_seed)?;
    let Some(enc_slab) = last_slab(&slabs, CKC_TAG_ENCRYPTED_CK) else {
        if last_slab(&slabs, CKC_TAG_EXTENDED_CK).is_some() {
            return Err(extended_ck_error(&slabs));
        }
        return Err(FairPlayError::Invalid(
            "CKC has no EncryptedCK block".to_string(),
        ));
    };
    if enc_slab.value.len() != 32 {
        return Err(FairPlayError::Invalid(format!(
            "EncryptedCK must be 32 bytes, got {}",
            enc_slab.value.len()
        )));
    }
    let mut content_iv = [0u8; 16];
    content_iv.copy_from_slice(&enc_slab.value[0..16]);
    let mut enc_key = [0u8; 16];
    enc_key.copy_from_slice(&enc_slab.value[16..32]);
    let cipher = new_aes128(sk)?;
    let content_key = aes128_block_decrypt(&cipher, &enc_key);
    enc_key.zeroize();
    Ok(ContentKey {
        key: content_key,
        iv: content_iv,
    })
}

/// Parses and unwraps a raw CKC v1 response.
///
/// Equivalent to Go `ParseCKC` + `UnwrapCKC` (`ckc.go:216-237,323-370`) with
/// the explicit v1 requirement from the protocol version (`version == 1`).
/// Inputs match the reference: `r1` is the SPC SessionKeyR1 plaintext R1 (44
/// bytes for SPC v2), `anti_replay_seed` is the 16-byte TLLV AntiReplaySeed,
/// and `sk` is the 16-byte SPC session key SK.
pub fn unwrap_ckc(
    ckc: &[u8],
    r1: &[u8],
    anti_replay_seed: &[u8],
    sk: &[u8],
) -> Result<ContentKey, FairPlayError> {
    let msg = parse_ckc(ckc)?;
    msg.require_v1()?;
    unwrap_ckc_message(&msg, r1, anti_replay_seed, sk)
}

// ---------------------------------------------------------------------------
// SBSync: 708-byte packet (628-byte bootstrap variant)
// Reference: fairplay/sbsync.go, sbsync_test.go
// ---------------------------------------------------------------------------

pub const SBSYNC_SYNC_TYPE_TRACK: u32 = 302;
pub const SBSYNC_SYNC_TYPE_LEASE: u32 = 308;

/// Normal SBSync packet length (`sbsync.go:25`).
pub const SBSYNC_PACKET_LEN: usize = 708;
/// Normal SBSync plaintext length (`sbsync.go:26`).
pub const SBSYNC_PLAINTEXT_LEN: usize = 672;
/// Bootstrap SBSync packet length (`sbsync.go:27`).
pub const SBSYNC_BOOTSTRAP_PACKET_LEN: usize = 628;
/// Bootstrap SBSync plaintext length (`sbsync.go:28`).
pub const SBSYNC_BOOTSTRAP_PLAINTEXT_LEN: usize = 592;
pub const SBSYNC_FSI_EXPIRY_WINDOW_SECONDS: u64 = 30 * 86400;
pub const SBSYNC_PROV_BLOB_DEFAULT_LEN: usize = 103;
pub const SBSYNC_HEADER_LEN: usize = 4;
pub const SBSYNC_CONTEXT_LEN: usize = 12;
pub const SBSYNC_MAC_LEN: usize = 20;
pub const SBSYNC_TLV_HEADER_LEN: usize = 16;

pub const SBSYNC_HEADER_4B: [u8; 4] = [0x04, 0x02, 0x00, 0x01];

const SBSYNC_MAC_KEY_MASK_20B: [u8; 20] = [
    0x29, 0x8b, 0x81, 0xfb, 0xf2, 0x21, 0x8c, 0xfd, 0xf4, 0xda, 0xfd, 0x4f, 0x09, 0x99, 0x0e, 0xa5,
    0xc6, 0x7a, 0x26, 0xc1,
];
const SBSYNC_WB3_MASTER_KEY: [u8; 16] = [
    0x7a, 0x95, 0x7c, 0x7b, 0xca, 0x06, 0xe4, 0x62, 0x2d, 0x6c, 0xea, 0xaa, 0xc9, 0x39, 0xc6, 0x90,
];
const SBSYNC_INNER_IV_16B: [u8; 16] = [
    0x26, 0xec, 0x5a, 0xf1, 0x2f, 0x71, 0xab, 0x6a, 0xd2, 0x94, 0x3e, 0xae, 0x68, 0x4d, 0xd8, 0xc3,
];
const SBSYNC_TLV2_CONST_42: [u8; 4] = [0x00, 0x00, 0x00, 0x42];
const SBSYNC_TLV3_CONST_0: [u8; 4] = [0x00, 0x00, 0x00, 0x00];
const SBSYNC_TLV4_VERSION: [u8; 4] = [0x01, 0x49, 0x00, 0x00];
const SBSYNC_TLV12_CONST: [u8; 16] = [
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const SBSYNC_TLV13_CONST: [u8; 12] = [
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x02,
];
const SBSYNC_BOOTSTRAP_TLV10: [u8; 17] = [
    0x00, 0x00, 0x00, 0x00, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10,
];
const SBSYNC_BOOTSTRAP_TLV13: [u8; 4] = [0, 0, 0, 0];

/// One of the 14 fixed SBSync TLV slots (`sbsync.go:58-80`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbsSyncTlvSpec {
    pub name: &'static str,
    pub tag: [u8; 8],
    pub padded_len: usize,
    pub default_vlen: usize,
}

/// The 14 SBSync TLV descriptors in wire order (`sbsync.go:65-80`).
pub const SBSYNC_TLV_SPECS: [SbsSyncTlvSpec; 14] = [
    SbsSyncTlvSpec {
        name: "sync_type",
        tag: [0x0f, 0xce, 0x65, 0x14, 0xf2, 0xff, 0x48, 0x60],
        padded_len: 16,
        default_vlen: 4,
    },
    SbsSyncTlvSpec {
        name: "dsid",
        tag: [0x8e, 0x33, 0x8e, 0xd8, 0xf2, 0x5c, 0x1c, 0xa1],
        padded_len: 16,
        default_vlen: 8,
    },
    SbsSyncTlvSpec {
        name: "const_42",
        tag: [0x5f, 0xca, 0xc2, 0xce, 0x0b, 0x03, 0xac, 0x4a],
        padded_len: 16,
        default_vlen: 4,
    },
    SbsSyncTlvSpec {
        name: "const_0",
        tag: [0x31, 0xae, 0xc4, 0x9c, 0x4e, 0x24, 0xb1, 0x22],
        padded_len: 16,
        default_vlen: 4,
    },
    SbsSyncTlvSpec {
        name: "version_0149",
        tag: [0x99, 0x1c, 0xf0, 0x4a, 0xdd, 0xdb, 0x79, 0x3e],
        padded_len: 16,
        default_vlen: 4,
    },
    SbsSyncTlvSpec {
        name: "unix_ts",
        tag: [0x19, 0x12, 0x44, 0xa8, 0x20, 0x46, 0x60, 0x3d],
        padded_len: 16,
        default_vlen: 8,
    },
    SbsSyncTlvSpec {
        name: "in_payload_60",
        tag: [0x7c, 0xec, 0x55, 0x8d, 0x74, 0x1c, 0xf3, 0xf5],
        padded_len: 64,
        default_vlen: 60,
    },
    SbsSyncTlvSpec {
        name: "nonce_4b",
        tag: [0x2c, 0x23, 0xca, 0xc3, 0xac, 0x54, 0x1d, 0x05],
        padded_len: 16,
        default_vlen: 4,
    },
    SbsSyncTlvSpec {
        name: "token_48b",
        tag: [0x9c, 0x89, 0xd5, 0x89, 0x22, 0x4c, 0x9b, 0x38],
        padded_len: 64,
        default_vlen: 48,
    },
    SbsSyncTlvSpec {
        name: "field_16b",
        tag: [0x55, 0x81, 0xca, 0xa1, 0xd0, 0xa8, 0x45, 0xb3],
        padded_len: 32,
        default_vlen: 16,
    },
    SbsSyncTlvSpec {
        name: "prov_blob_103",
        tag: [0x8a, 0xe0, 0x76, 0xc3, 0xbc, 0xdf, 0xd5, 0xd8],
        padded_len: 112,
        default_vlen: 103,
    },
    SbsSyncTlvSpec {
        name: "fsi_expiry",
        tag: [0x38, 0xed, 0x59, 0x84, 0xca, 0x76, 0x52, 0x9d],
        padded_len: 16,
        default_vlen: 8,
    },
    SbsSyncTlvSpec {
        name: "const_16b",
        tag: [0xc4, 0x82, 0x73, 0x00, 0x0e, 0x5f, 0x48, 0x95],
        padded_len: 32,
        default_vlen: 16,
    },
    SbsSyncTlvSpec {
        name: "const_12b",
        tag: [0xbd, 0xc3, 0x67, 0x84, 0x3c, 0xf5, 0x68, 0x53],
        padded_len: 16,
        default_vlen: 12,
    },
];

/// Derived SBSync keys (`sbsync.go:102-123`). Zeroized on drop.
pub struct SbsSyncKeys {
    pub h20: [u8; 20],
    pub mac_key: [u8; 20],
    pub raw_k16: [u8; 16],
}

impl fmt::Debug for SbsSyncKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SbsSyncKeys(<redacted>)")
    }
}

impl Drop for SbsSyncKeys {
    fn drop(&mut self) {
        self.h20.zeroize();
        self.mac_key.zeroize();
        self.raw_k16.zeroize();
    }
}

/// Input fields for [`build_sbsync`]. Optional `None` fields are filled from
/// the injected entropy callback; `Some(0)` timestamp is treated as "now" to
/// mirror Go `SBSyncOptions.Timestamp` (`sbsync.go:125-139`).
#[derive(Clone, Copy, Debug)]
pub struct SbsSyncInput<'a> {
    pub dsid: u64,
    pub sync_type: u32,
    /// 60-byte Store `ProfileData` (`in60`).
    pub profile_data: &'a [u8],
    /// 18-byte machine ID derived from the GUID first segment.
    pub machine_id18: &'a [u8],
    /// 12-byte random context; generated when `None`.
    pub context: Option<&'a [u8]>,
    /// Unix seconds; `None` (or `Some(0)`) uses the current system clock.
    pub timestamp: Option<u64>,
    /// 4-byte random nonce; generated when `None`.
    pub nonce4: Option<&'a [u8]>,
    /// 48-byte random TLV8 payload; generated when `None`.
    pub tlv8: Option<&'a [u8]>,
    /// TLV9 (16 zero + timestamp) override.
    pub tlv9: Option<&'a [u8]>,
    /// TLV10 (103-byte provisioning blob) override.
    pub tlv10: Option<&'a [u8]>,
    /// TLV11 (8-byte expiry) override.
    pub tlv11: Option<&'a [u8]>,
    /// TLV12 (16-byte constant) override.
    pub tlv12: Option<&'a [u8]>,
    /// TLV13 (12-byte constant) override.
    pub tlv13: Option<&'a [u8]>,
    /// Optional deterministic padding for all 14 TLV slots.
    pub tlv_pads: Option<&'a [Vec<u8>]>,
    /// Bootstrap variant: 628-byte packet with zeroed TLV9/11/13 and the
    /// bootstrap TLV10 constant (`sbsync.go:199-204,266-275`).
    pub bootstrap: bool,
}

impl<'a> SbsSyncInput<'a> {
    /// Creates an input with all optional overrides unset (normal 708-byte
    /// packet, entropy from the callback).
    pub fn new(dsid: u64, sync_type: u32, profile_data: &'a [u8], machine_id18: &'a [u8]) -> Self {
        Self {
            dsid,
            sync_type,
            profile_data,
            machine_id18,
            context: None,
            timestamp: None,
            nonce4: None,
            tlv8: None,
            tlv9: None,
            tlv10: None,
            tlv11: None,
            tlv12: None,
            tlv13: None,
            tlv_pads: None,
            bootstrap: false,
        }
    }
}

/// Entropy callback type used by all builders in this module. The callback
/// must fill the entire provided slice; a non-`Ok(())` result aborts the
/// builder with that error.
pub type RandomFill<'a> = dyn FnMut(&mut [u8]) -> Result<(), FairPlayError> + 'a;

/// OS CSPRNG callback adapter using `getrandom` (`getrandom 0.2`).
pub fn os_random(buf: &mut [u8]) -> Result<(), FairPlayError> {
    getrandom::getrandom(buf)
        .map_err(|err| FairPlayError::Random(format!("OS CSPRNG failed: {err}")))
}

fn rand_bytes(
    rand: &mut dyn FnMut(&mut [u8]) -> Result<(), FairPlayError>,
    n: usize,
) -> Result<Vec<u8>, FairPlayError> {
    let mut out = vec![0u8; n];
    rand(&mut out)?;
    Ok(out)
}

fn now_unix_seconds() -> Result<u64, FairPlayError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|err| FairPlayError::Random(format!("system clock is before Unix epoch: {err}")))
}

/// Extracts the 18-byte machine ID from the 36-hex first GUID segment
/// (`sbsync.go:82-100`).
pub fn machine_id18_from_guid(guid: &str) -> Result<[u8; 18], FairPlayError> {
    let trimmed = guid.trim();
    if trimmed.is_empty() {
        return Err(FairPlayError::Invalid(
            "sbsync: guid must be non-empty".to_string(),
        ));
    }
    let first = match trimmed.split_once('.') {
        Some((head, _)) => head,
        None => trimmed,
    };
    if first.len() != 36 {
        return Err(FairPlayError::Invalid(format!(
            "sbsync: guid first segment must be 36 hex chars, got {}",
            first.len()
        )));
    }
    let raw = hex_decode(first).map_err(|err| {
        FairPlayError::Invalid(format!("sbsync: invalid hex in guid first segment: {err}"))
    })?;
    if raw.len() != 18 {
        return Err(FairPlayError::Invalid(format!(
            "sbsync: machine_id18 must be 18 bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 18];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Derives `H20 = SHA1(header4 || machineID18 || dsid_be || context12)`,
/// `MACKey = H20 XOR mask`, and `rawK16 = AES-128-ECB(wb3MasterKey, H20[:16])`
/// (`sbsync.go:102-123`).
pub fn derive_sbsync_keys(
    context12: &[u8],
    dsid: u64,
    machine_id18: &[u8],
) -> Result<SbsSyncKeys, FairPlayError> {
    if context12.len() != 12 || machine_id18.len() != 18 {
        return Err(FairPlayError::Invalid(
            "sbsync: context must be 12B and machineID18 must be 18B".to_string(),
        ));
    }
    let mut msg42 = [0u8; 42];
    msg42[0..4].copy_from_slice(&SBSYNC_HEADER_4B);
    msg42[4..22].copy_from_slice(machine_id18);
    msg42[22..30].copy_from_slice(&dsid.to_be_bytes());
    msg42[30..42].copy_from_slice(context12);
    let h20 = sha1_digest(&msg42);
    let mut mac_key = [0u8; 20];
    for i in 0..20 {
        mac_key[i] = h20[i] ^ SBSYNC_MAC_KEY_MASK_20B[i];
    }
    let mut h16 = [0u8; 16];
    h16.copy_from_slice(&h20[..16]);
    let cipher = new_aes128(&SBSYNC_WB3_MASTER_KEY)?;
    let raw_k16 = aes128_block_encrypt(&cipher, &h16);
    h16.zeroize();
    Ok(SbsSyncKeys {
        h20,
        mac_key,
        raw_k16,
    })
}

/// Builds a 708-byte SBSync packet (or 628-byte bootstrap packet when
/// `input.bootstrap` is set) exactly as Go `GenerateSBSync`
/// (`sbsync.go:155-324`).
///
/// Layout:
/// * `0..4`: header `04 02 00 01`
/// * `4..16`: 12-byte context
/// * `16..16+plainLen`: AES-128-CBC(rawK16, innerIV16B, plaintext)
/// * last 20 bytes: HMAC-SHA1(MACKey, bytes before MAC)
///
/// Plaintext is 14 TLV blocks, each `tag: u64 BE || paddedLen: u32 BE ||
/// vlen: u32 BE || value || random padding`. Padding is random unless the
/// caller supplies `tlv_pads` (used by the golden tests).
pub fn build_sbsync(
    input: &SbsSyncInput<'_>,
    rand: &mut dyn FnMut(&mut [u8]) -> Result<(), FairPlayError>,
) -> Result<Vec<u8>, FairPlayError> {
    if input.profile_data.len() != 60 {
        return Err(FairPlayError::Invalid(format!(
            "sbsync: in60 must be 60 bytes, got {}",
            input.profile_data.len()
        )));
    }
    if input.machine_id18.len() != 18 {
        return Err(FairPlayError::Invalid(format!(
            "sbsync: machineID18 must be 18 bytes, got {}",
            input.machine_id18.len()
        )));
    }

    let ctx: Vec<u8> = match input.context {
        Some(ctx) => {
            if ctx.len() != 12 {
                return Err(FairPlayError::Invalid(format!(
                    "sbsync: context must be 12 bytes, got {}",
                    ctx.len()
                )));
            }
            ctx.to_vec()
        }
        None => rand_bytes(rand, 12)?,
    };

    let ts = match input.timestamp {
        Some(0) | None => now_unix_seconds()?,
        Some(ts) => ts,
    };
    let n4: Vec<u8> = match input.nonce4 {
        Some(n) => n.to_vec(),
        None => rand_bytes(rand, 4)?,
    };
    let t8: Vec<u8> = match input.tlv8 {
        Some(t) => t.to_vec(),
        None => rand_bytes(rand, 48)?,
    };

    let (t9, t10, t11, t12, t13): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) = if input.bootstrap
    {
        (
            vec![0u8; 16],
            SBSYNC_BOOTSTRAP_TLV10.to_vec(),
            vec![0u8; 8],
            SBSYNC_TLV12_CONST.to_vec(),
            SBSYNC_BOOTSTRAP_TLV13.to_vec(),
        )
    } else {
        let t9 = match input.tlv9 {
            Some(t) => t.to_vec(),
            None => {
                let mut t = vec![0u8; 16];
                t[8..16].copy_from_slice(&ts.to_be_bytes());
                t
            }
        };
        let t10 = match input.tlv10 {
            Some(t) => t.to_vec(),
            None => rand_bytes(rand, SBSYNC_PROV_BLOB_DEFAULT_LEN)?,
        };
        let t11 = match input.tlv11 {
            Some(t) => t.to_vec(),
            None => {
                let exp = if input.sync_type == 303 {
                    ts
                } else {
                    ts.wrapping_add(SBSYNC_FSI_EXPIRY_WINDOW_SECONDS)
                };
                exp.to_be_bytes().to_vec()
            }
        };
        let t12 = match input.tlv12 {
            Some(t) => t.to_vec(),
            None => SBSYNC_TLV12_CONST.to_vec(),
        };
        let t13 = match input.tlv13 {
            Some(t) => t.to_vec(),
            None => SBSYNC_TLV13_CONST.to_vec(),
        };
        (t9, t10, t11, t12, t13)
    };

    if n4.len() != 4
        || t8.len() != 48
        || t9.len() != 16
        || t10.is_empty()
        || t10.len() > 112
        || t11.len() != 8
        || t12.len() != 16
        || t13.is_empty()
        || t13.len() > 16
    {
        return Err(FairPlayError::Invalid(
            "sbsync: invalid TLV field lengths".to_string(),
        ));
    }

    let sync_buf = input.sync_type.to_be_bytes();
    let dsid_buf = input.dsid.to_be_bytes();
    let ts_buf = ts.to_be_bytes();
    let values: [&[u8]; 14] = [
        &sync_buf,
        &dsid_buf,
        &SBSYNC_TLV2_CONST_42,
        &SBSYNC_TLV3_CONST_0,
        &SBSYNC_TLV4_VERSION,
        &ts_buf,
        input.profile_data,
        &n4,
        &t8,
        &t9,
        &t10,
        &t11,
        &t12,
        &t13,
    ];

    if let Some(pads) = input.tlv_pads {
        if pads.len() != 14 {
            return Err(FairPlayError::Invalid(format!(
                "sbsync: TLVPads must have 14 entries, got {}",
                pads.len()
            )));
        }
    }

    let plain_cap = if input.bootstrap {
        SBSYNC_BOOTSTRAP_PLAINTEXT_LEN
    } else {
        SBSYNC_PLAINTEXT_LEN
    };
    let mut plain = Vec::with_capacity(plain_cap);
    for (i, spec) in SBSYNC_TLV_SPECS.iter().enumerate() {
        let val = values[i];
        let mut padded_len = spec.padded_len;
        if input.bootstrap && i == 10 {
            padded_len = 32;
        }
        let pad_len = padded_len.checked_sub(val.len()).ok_or_else(|| {
            FairPlayError::Invalid(format!(
                "sbsync: TLV #{} value len {} exceeds padded len {}",
                i,
                val.len(),
                padded_len
            ))
        })?;
        let pad: Vec<u8> = match input.tlv_pads {
            Some(pads) => {
                let pad = &pads[i];
                if pad.len() != pad_len {
                    return Err(FairPlayError::Invalid(format!(
                        "sbsync: TLV #{} pad len {} != {}",
                        i,
                        pad.len(),
                        pad_len
                    )));
                }
                pad.clone()
            }
            None if pad_len > 0 => rand_bytes(rand, pad_len)?,
            None => Vec::new(),
        };
        let mut hdr = [0u8; SBSYNC_TLV_HEADER_LEN];
        hdr[0..8].copy_from_slice(&spec.tag);
        hdr[8..12].copy_from_slice(&(padded_len as u32).to_be_bytes());
        hdr[12..16].copy_from_slice(&(val.len() as u32).to_be_bytes());
        plain.extend_from_slice(&hdr);
        plain.extend_from_slice(val);
        plain.extend_from_slice(&pad);
    }
    if plain.len() != plain_cap {
        return Err(FairPlayError::Invalid(format!(
            "sbsync: internal plaintext length {} != {}",
            plain.len(),
            plain_cap
        )));
    }

    let keys = derive_sbsync_keys(&ctx, input.dsid, input.machine_id18)?;
    let encrypt_result = aes128_cbc_encrypt(&keys.raw_k16, &SBSYNC_INNER_IV_16B, &plain);
    plain.zeroize();
    let ct = encrypt_result?;

    let pkt_len = SBSYNC_HEADER_LEN + SBSYNC_CONTEXT_LEN + ct.len() + SBSYNC_MAC_LEN;
    let mut pkt = Vec::with_capacity(pkt_len);
    pkt.extend_from_slice(&SBSYNC_HEADER_4B);
    pkt.extend_from_slice(&ctx);
    pkt.extend_from_slice(&ct);
    let mac = hmac_sha1(&keys.mac_key, &pkt)?;
    pkt.extend_from_slice(&mac);
    if pkt.len() != pkt_len {
        return Err(FairPlayError::Crypto(
            "sbsync: internal packet length mismatch".to_string(),
        ));
    }
    Ok(pkt)
}

/// Convenience wrapper around [`build_sbsync`] using [`os_random`].
pub fn build_sbsync_os(input: &SbsSyncInput<'_>) -> Result<Vec<u8>, FairPlayError> {
    build_sbsync(input, &mut |buf: &mut [u8]| os_random(buf))
}

/// One parsed TLV from a decrypted SBSync plaintext (`sbsync.go:326-335`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedSbsSyncTlv {
    pub index: usize,
    pub name: &'static str,
    pub tag_ok: bool,
    pub plen_ok: bool,
    pub vlen_default_ok: bool,
    pub value: Vec<u8>,
    pub pad: Vec<u8>,
}

/// Result of [`decrypt_sbsync`] (`sbsync.go:337-349`). The derived key
/// material is intentionally not retained here; use [`derive_sbsync_keys`]
/// when the raw derived values are needed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedSbsSync {
    pub header_ok: bool,
    pub mac_ok: bool,
    pub bootstrap: bool,
    pub context: [u8; 12],
    pub plaintext: Vec<u8>,
    pub tlvs: Vec<DecodedSbsSyncTlv>,
}

/// Parses a decrypted SBSync plaintext into its 14 TLV slots, recording the
/// same structural flags as Go `parsePlaintext` (`sbsync.go:399-446`).
pub fn parse_sbsync_plaintext(
    plain: &[u8],
    bootstrap: bool,
) -> Result<Vec<DecodedSbsSyncTlv>, FairPlayError> {
    let want_len = if bootstrap {
        SBSYNC_BOOTSTRAP_PLAINTEXT_LEN
    } else {
        SBSYNC_PLAINTEXT_LEN
    };
    if plain.len() != want_len {
        return Err(FairPlayError::Invalid(format!(
            "sbsync: plaintext must be {} bytes",
            want_len
        )));
    }
    let mut out = Vec::with_capacity(SBSYNC_TLV_SPECS.len());
    let mut off = 0usize;
    for (i, spec) in SBSYNC_TLV_SPECS.iter().enumerate() {
        if off + SBSYNC_TLV_HEADER_LEN > want_len {
            return Err(FairPlayError::Invalid(format!(
                "sbsync: TLV #{} truncated",
                i
            )));
        }
        let tag_slice = &plain[off..off + 8];
        let plen = read_u32_be(&plain[off + 8..off + 12]) as usize;
        let vlen = read_u32_be(&plain[off + 12..off + 16]) as usize;
        let block_end = match off
            .checked_add(SBSYNC_TLV_HEADER_LEN)
            .and_then(|v| v.checked_add(plen))
        {
            Some(end) if vlen <= plen && end <= want_len => end,
            _ => {
                return Err(FairPlayError::Invalid(format!(
                    "sbsync: TLV #{} invalid plen={} vlen={}",
                    i, plen, vlen
                )));
            }
        };
        let mut exp_plen = spec.padded_len;
        if bootstrap && i == 10 {
            exp_plen = 32;
        }
        let mut exp_vlen = spec.default_vlen;
        if bootstrap {
            if i == 10 {
                exp_vlen = SBSYNC_BOOTSTRAP_TLV10.len();
            } else if i == 13 {
                exp_vlen = SBSYNC_BOOTSTRAP_TLV13.len();
            }
        }
        let value_start = off + SBSYNC_TLV_HEADER_LEN;
        let value_end = value_start + vlen;
        out.push(DecodedSbsSyncTlv {
            index: i,
            name: spec.name,
            tag_ok: tag_slice == &spec.tag[..],
            plen_ok: plen == exp_plen,
            vlen_default_ok: vlen == exp_vlen,
            value: plain[value_start..value_end].to_vec(),
            pad: plain[value_end..block_end].to_vec(),
        });
        off = block_end;
    }
    if off != want_len {
        return Err(FairPlayError::Invalid(format!(
            "sbsync: trailing bytes at offset {}",
            off
        )));
    }
    Ok(out)
}

/// Verifies a 628/708-byte SBSync packet and decrypts its plaintext
/// (`sbsync.go:351-397`).
///
/// Matching Go, a failed MAC alone does not turn the result into an error;
/// callers must check [`DecodedSbsSync::mac_ok`]. If the MAC is valid but TLV
/// parsing fails, the parse error is returned. A packet with both a bad MAC
/// and unparsable plaintext is returned with `mac_ok = false` and empty
/// `tlvs` (the Go reference behavior).
pub fn decrypt_sbsync(
    pkt: &[u8],
    dsid: u64,
    machine_id18: &[u8],
) -> Result<DecodedSbsSync, FairPlayError> {
    let (plain_len, bootstrap) = match pkt.len() {
        SBSYNC_BOOTSTRAP_PACKET_LEN => (SBSYNC_BOOTSTRAP_PLAINTEXT_LEN, true),
        SBSYNC_PACKET_LEN => (SBSYNC_PLAINTEXT_LEN, false),
        other => {
            return Err(FairPlayError::Invalid(format!(
                "sbsync: packet must be 628 or 708 bytes, got {}",
                other
            )));
        }
    };
    let mut ctx = [0u8; 12];
    ctx.copy_from_slice(&pkt[4..16]);
    let keys = derive_sbsync_keys(&ctx, dsid, machine_id18)?;
    let mac_offset = pkt.len() - SBSYNC_MAC_LEN;
    let computed = hmac_sha1(&keys.mac_key, &pkt[..mac_offset])?;
    let mac_ok = constant_time_eq(&computed, &pkt[mac_offset..]);
    let mut plain = aes128_cbc_decrypt(
        &keys.raw_k16,
        &SBSYNC_INNER_IV_16B,
        &pkt[16..16 + plain_len],
    )?;
    let tlvs = match parse_sbsync_plaintext(&plain, bootstrap) {
        Ok(tlvs) => tlvs,
        Err(err) => {
            if mac_ok {
                return Err(err);
            }
            plain.zeroize();
            Vec::new()
        }
    };
    let header_ok = &pkt[..4] == &SBSYNC_HEADER_4B[..];
    Ok(DecodedSbsSync {
        header_ok,
        mac_ok,
        bootstrap,
        context: ctx,
        plaintext: plain,
        tlvs,
    })
}

// ---------------------------------------------------------------------------
// KBSync: legacy 164-byte packet (implemented, no production caller upstream)
// Reference: fairplay/kbsync.go, kbsync_test.go
// ---------------------------------------------------------------------------

/// Full KBSync packet length (`kbsync.go:20,503-524`).
pub const KBSYNC_LENGTH: usize = 164;
/// KBSync context length (`kbsync.go:21`).
pub const KBSYNC_CONTEXT_LENGTH: usize = 12;
/// KBSync inner AES-CBC plaintext length (`kbsync.go:22`).
pub const KBSYNC_INNER_LENGTH: usize = 128;
/// KBSync HMAC-SHA1 tag length (`kbsync.go:23`).
pub const KBSYNC_MAC_LENGTH: usize = 20;
/// Fixed magic in the inner record (`kbsync.go:24`).
pub const KBSYNC_FIXED_MAGIC: u32 = 0x92DA_105C;

const KBSYNC_HEADER: [u8; 4] = [0x00, 0x04, 0x00, 0x04];
const KBSYNC_POSTHASH_INPUT_MASK: [u8; 16] = [
    0x0e, 0x14, 0x63, 0x5d, 0xc4, 0x26, 0xfc, 0xd7, 0x60, 0xc7, 0x3a, 0x14, 0xde, 0xc4, 0x16, 0xdc,
];
const KBSYNC_POSTHASH_KEY: [u8; 16] = [
    0x9e, 0xa3, 0x84, 0x99, 0x61, 0x02, 0x0c, 0x95, 0xfd, 0x51, 0xe2, 0x96, 0xfe, 0x1b, 0x72, 0x0c,
];
const KBSYNC_PACKET_IV: [u8; 16] = [
    0x93, 0x4d, 0xb6, 0x40, 0xfb, 0x20, 0x35, 0xa1, 0x35, 0xf9, 0x8d, 0xd6, 0xbb, 0xdf, 0xb2, 0xab,
];
const KBSYNC_MAC_KEY_MASK: [u8; 16] = [
    0x02, 0xc1, 0x40, 0xa3, 0x9e, 0xaf, 0xbd, 0x1a, 0x71, 0x1d, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d,
];

const KB_PREHASH_TEMPLATE: [u8; 255] = [
    0x18, 0x7c, 0x22, 0x47, 0x32, 0x92, 0xa7, 0x56, 0xc0, 0xe8, 0xe8, 0xd4, 0x96, 0x36, 0x6e, 0xde,
    0x6d, 0x0a, 0x41, 0x88, 0xf6, 0xa0, 0xe4, 0x61, 0xec, 0x3e, 0x03, 0x66, 0x13, 0xa8, 0x91, 0x86,
    0x73, 0xbf, 0x9f, 0xbd, 0x38, 0xa9, 0x86, 0x8c, 0xba, 0x42, 0x5b, 0x4c, 0xf2, 0x3e, 0xc9, 0xe9,
    0x60, 0x75, 0xf8, 0x05, 0x7d, 0xbc, 0xba, 0xff, 0x40, 0x34, 0x4b, 0x48, 0x32, 0xe1, 0x11, 0x89,
    0xad, 0xad, 0x5d, 0x15, 0x2e, 0x4d, 0x46, 0xbe, 0xe0, 0x4e, 0xed, 0x5d, 0x2f, 0x0a, 0xf5, 0xc5,
    0xcf, 0x03, 0x72, 0x59, 0x09, 0xcc, 0x7c, 0xd7, 0x53, 0x5b, 0x28, 0x48, 0xf2, 0xca, 0x28, 0x2a,
    0xdd, 0x00, 0x54, 0x33, 0x41, 0x57, 0xa9, 0xdb, 0x24, 0xbd, 0xde, 0xf3, 0x5a, 0xe1, 0x54, 0xe4,
    0x26, 0xf4, 0xb6, 0x66, 0x5c, 0xcf, 0x28, 0x76, 0x11, 0x72, 0x9c, 0xc5, 0xe5, 0xe0, 0x33, 0x9c,
    0xe5, 0xbe, 0x60, 0x67, 0xec, 0xea, 0x4c, 0x0d, 0xd6, 0x4a, 0x87, 0xbc, 0x0a, 0x94, 0xd3, 0x6a,
    0xa9, 0x95, 0xd3, 0xb8, 0x0c, 0x46, 0x29, 0xc7, 0x89, 0x05, 0x92, 0x74, 0xec, 0x22, 0x7f, 0xce,
    0x20, 0x18, 0x7d, 0xc5, 0xd0, 0xea, 0x92, 0x0c, 0x55, 0xd4, 0xf1, 0xc4, 0x0a, 0xfb, 0x3f, 0xcc,
    0x83, 0x6a, 0xce, 0xe0, 0xa7, 0xb9, 0x7b, 0xe6, 0xb3, 0xdf, 0x72, 0x7c, 0x2c, 0x39, 0xc2, 0x25,
    0x97, 0xdb, 0xb4, 0x90, 0xe1, 0x65, 0xa8, 0x90, 0x76, 0xd7, 0xe2, 0x2d, 0x45, 0x1d, 0x71, 0x1d,
    0x92, 0x5c, 0x46, 0x97, 0xec, 0x24, 0xf2, 0x2f, 0x6d, 0xa9, 0x44, 0x8a, 0xc4, 0x4c, 0x0b, 0x94,
    0x33, 0xde, 0xf6, 0x18, 0x59, 0xcb, 0x6b, 0x15, 0xe0, 0xf8, 0x46, 0xf4, 0x3c, 0xd7, 0x71, 0x85,
    0x79, 0x5d, 0x43, 0x4c, 0x74, 0x4e, 0xf8, 0xbf, 0x82, 0xc9, 0xc7, 0x1b, 0xfa, 0x8f, 0x81,
];

const KB_PREHASH_TABLE: [u8; 64] = [
    0x20, 0xdd, 0xa3, 0xb8, 0xb9, 0xf8, 0xdc, 0x2a, 0xab, 0xa4, 0x17, 0xdb, 0x86, 0xa8, 0xb7, 0x31,
    0x63, 0xcf, 0xd3, 0xcf, 0xfc, 0x43, 0xa8, 0x55, 0x99, 0x38, 0xdd, 0xa0, 0x47, 0xce, 0x3d, 0x31,
    0x3c, 0x75, 0x53, 0x87, 0x1d, 0x2f, 0x08, 0xc2, 0x40, 0x49, 0x88, 0xa0, 0x88, 0x3a, 0x61, 0xa3,
    0x6b, 0xb3, 0x29, 0xab, 0xc1, 0x6b, 0xfe, 0x68, 0x59, 0x9e, 0x33, 0x28, 0x99, 0x77, 0x9e, 0xbf,
];

const KB_PREHASH_PAD: [u8; 64] = [
    0xdd, 0x25, 0xbc, 0x38, 0x9d, 0x4f, 0x3e, 0x1e, 0xd4, 0xbc, 0xc4, 0x01, 0x1c, 0x86, 0x66, 0x91,
    0xb6, 0x10, 0x19, 0xb9, 0x72, 0x5f, 0xaf, 0x95, 0xdf, 0x30, 0x7e, 0xc2, 0x1e, 0x3e, 0x35, 0x84,
    0x3d, 0x1d, 0x56, 0x03, 0xc3, 0x0d, 0xa9, 0x89, 0xd1, 0x35, 0x91, 0x41, 0xb1, 0xcc, 0x6d, 0xbd,
    0x24, 0x13, 0x7e, 0x36, 0x53, 0x1a, 0x8b, 0xbe, 0x32, 0x1b, 0x20, 0xe1, 0xac, 0xa2, 0xc0, 0x4c,
];

const KB_K_SCRAMBLE: [u8; 28] = [
    0x3d, 0x35, 0x39, 0x39, 0x3d, 0x35, 0x39, 0x39, 0x3d, 0x55, 0x59, 0x59, 0x5d, 0x55, 0x59, 0x59,
    0x5d, 0x55, 0x59, 0x59, 0x5d, 0x55, 0x59, 0x59, 0x5d, 0x75, 0x79, 0x79,
];

const KB_PREHASH_FIXED_TABLE: [u8; 64] = [
    0x99, 0x3a, 0xe5, 0x4f, 0x4b, 0x74, 0xa3, 0xbf, 0xbe, 0x23, 0x75, 0x3b, 0xd5, 0x27, 0xbf, 0xb5,
    0x0a, 0xb4, 0x8f, 0xcb, 0x71, 0x87, 0x5a, 0x3b, 0x6e, 0x7e, 0x91, 0x30, 0x72, 0x91, 0x83, 0xea,
    0x50, 0xd6, 0x4a, 0xde, 0x7f, 0x0f, 0x54, 0x22, 0x43, 0xd7, 0x71, 0x2e, 0xf3, 0x98, 0x46, 0xce,
    0xfb, 0x6f, 0xff, 0xbd, 0xe1, 0xab, 0x34, 0x52, 0x9b, 0xb0, 0xfd, 0x5f, 0x56, 0x8c, 0x53, 0x5d,
];

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// RFC 1321 MD5 (used only by KBSync key derivation; the crate has no MD5
/// dependency). Returns the raw 16-byte digest.
fn md5_digest(input: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(((input.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let b = &chunk[i * 4..i * 4 + 4];
            *word = read_u32_le(b);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(MD5_S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    msg.zeroize();

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn read_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn kb_rol8(v: u8, r: u32) -> u8 {
    let r = r & 7;
    if r == 0 {
        v
    } else {
        (v << r) | (v >> (8 - r))
    }
}

fn kb_maj(a: u8, b: u8, c: u8) -> u8 {
    (a & b) | (c & (a | b))
}

fn kb_mux(s: u8, t: u8, f: u8) -> u8 {
    (s & t) | ((!s) & f)
}

/// KBSync prehash 319-byte expansion/mix (`kbsync.go:138-155`).
///
/// Note the reference casts the loop index to `uint32` before subtracting
/// 13/57/155, so for small `i` the subtraction wraps modulo 2^32 before the
/// `% 319`; `wrapping_sub` on `u32` reproduces that exactly.
fn kbsync_prehash_mix319(inp: &[u8]) -> Result<[u8; 319], FairPlayError> {
    if inp.is_empty() {
        return Err(FairPlayError::Invalid(
            "kbsync: prehash input must not be empty".to_string(),
        ));
    }
    let n = inp.len();
    let mut st = [0u8; 319];
    for (i, slot) in st.iter_mut().enumerate() {
        *slot = inp[i % n];
    }
    let add_end: u8 = ((-(0x41i32) * 0xA7) & 0xFF) as u8;
    for i in 0..1276u32 {
        let a = st[(i % 319) as usize];
        let b = st[(i.wrapping_sub(13) % 319) as usize];
        let c = st[(i.wrapping_sub(57) % 319) as usize];
        let d = st[(i.wrapping_sub(155) % 319) as usize];
        let val = u32::from(a ^ kb_rol8(b, 3))
            .wrapping_add(u32::from(kb_rol8(c, 5)))
            .wrapping_add(0x67)
            .wrapping_sub(u32::from(kb_rol8(d, 7)))
            .wrapping_add(u32::from(add_end));
        st[(i % 319) as usize] = val as u8;
    }
    Ok(st)
}

/// KBSync prehash byte kernel, a mechanical port of `kbsync.go:162-337`.
///
/// Every Go `byte(...)`/`uint32` wrap is reproduced explicitly. This function
/// is pure and verified against the golden `KBSyncVectorParity` vectors.
fn kbsync_prehash_byte_kernel(
    state319: &[u8; 319],
    table64: &[u8; 64],
    pad64: &[u8; 64],
) -> ([u8; 319], [u8; 64], [u8; 64], [u8; 16]) {
    let mut st = *state319;
    let mut tab = *table64;
    let mut pad = *pad64;
    let mut out = [0xEDu8; 16];

    let cube75 = {
        let x = u32::from(state319[75]);
        x * x * x
    };

    tab[15] = (pad64[12] & 0x90).wrapping_add(0x2Du8.wrapping_sub(kb_mux(
        pad64[4],
        table64[20],
        state319[7],
    )));
    let lk0 = KB_PREHASH_FIXED_TABLE[(state319[43] & 0x3F) as usize];
    pad[41] = 0x11u8.wrapping_sub((lk0 << 2) & 0xE0);
    let expr14 = ((u32::from(state319[56]) ^ 0x87) & (u32::from(table64[62]) ^ 0xFF)) ^ 0x87;
    pad[14] = pad64[14].wrapping_add((0u32.wrapping_sub(expr14 / 3)) as u8);
    let lk1 = KB_PREHASH_FIXED_TABLE[(state319[48] & 0x3F) as usize];
    pad[43] = pad64[43].wrapping_add(0xF4);
    let lk2 = pad[(state319[148] & 0x3F) as usize];
    pad[3] = lk2 ^ pad64[3];
    st[123] = state319[123].wrapping_add(0xBD);
    let sc0 = (cube75 * 3 + 0x7F) as u8;
    pad[23] = pad64[23].wrapping_add(0xEA);
    let lk3 = pad[(state319[212] & 0x3F) as usize];
    let lk4 = pad[(state319[108] & 0x3F) as usize];
    st[66] =
        state319[66].wrapping_add((table64[20] & 0x9D).wrapping_add(((lk3 | lk4) & 0x62) ^ 0x63));
    let lk5 = pad[(state319[247] & 0x3F) as usize];
    let lk6 = pad[(state319[221] & 0x3F) as usize];
    pad[19] = (lk6 / 5).wrapping_mul(lk5);
    let sc1 = 0x24u8.wrapping_sub(state319[232]);
    let lk7 = KB_PREHASH_FIXED_TABLE[(state319[35] & 0x3F) as usize];
    pad[55] = lk7 ^ pad64[55];
    let lk1_prod = u64::from(lk1) * u64::from(state319[146]);
    let lk1_cube = lk1_prod.wrapping_mul(lk1_prod).wrapping_mul(lk1_prod);
    let lk8 = pad[((lk1_cube.wrapping_add(7)) & 0x3F) as usize];
    tab[50] = table64[50]
        .wrapping_add((((lk8 & table64[47]) & 0x0C) ^ 0xB3) ^ (lk8 & 0x0C) ^ (table64[47] & 0x91));
    tab[13] = state319[133].wrapping_add(table64[13].wrapping_add(0x0A));
    let lk9 = pad[(state319[69] & 0x3F) as usize];
    let lk10 = pad[(state319[144] & 0x3F) as usize];
    let rot_sc2 = if (lk10 & 7) != 0 {
        kb_rol8(0x91, u32::from(lk10 & 7))
    } else {
        0
    };
    let sc2 = 0x81u8.wrapping_sub(kb_mux(
        pad64[36],
        kb_maj(pad64[53], state319[82], 0x54),
        rot_sc2,
    ));
    tab[40] = pad64[12];
    let lk11 = KB_PREHASH_FIXED_TABLE[(state319[144] & 0x3F) as usize];
    let lk12 = KB_PREHASH_FIXED_TABLE[(state319[149] & 0x3F) as usize];
    let t253 = ((u32::from(lk11) >> 1) & 0x55) ^ ((u32::from(lk12) * u32::from(lk12)) & 0x28);
    st[253] = state319[253].wrapping_add((0u32.wrapping_sub(t253)) as u8);
    let lk13 = pad[(sc0.wrapping_add(0x0D) & 0x3F) as usize];
    let u13 = lk13.wrapping_add(0x38);
    tab[30] = ((table64[7] & u13) & 0x8E) | (u13 & 0x70) | (table64[7] & 0x40);
    let lk14 = pad[(state319[55] & 0x3F) as usize];
    let t11 = ((lk14 ^ 0x0C) & (pad64[12] ^ 0x0C)) ^ 0x0C;
    tab[11] = table64[11].wrapping_add(t11 / 5);
    tab[28] = table64[28].wrapping_add(0x5E);
    let lk15 = KB_PREHASH_FIXED_TABLE[(state319[177] & 0x3F) as usize];
    tab[62] = ((lk13 & lk15) & 0x4C) ^ 0x22;
    let lk16 = KB_PREHASH_FIXED_TABLE[(state319[100] & 0x3F) as usize];
    tab[55] = 0u8.wrapping_sub(lk16 / 5).wrapping_add(table64[55]);
    let lk17 = tab[(state319[31] & 0x3F) as usize];
    let lk18 = KB_PREHASH_FIXED_TABLE[(sc2.wrapping_add(0x0B) & 0x3F) as usize];
    pad[23] = ((lk17 & 0x43) ^ 0x47) ^ (lk18 & 0xBC);
    tab[30] = (cube75 * 3 + 0x0C) as u8;
    pad[0] = pad64[0].wrapping_add(0xEF);
    let lk19 = KB_PREHASH_FIXED_TABLE[(sc1.wrapping_add(0x0B) & 0x3F) as usize];
    let lk20 = pad[(state319[80] & 0x3F) as usize];
    let st182_shift_r = u32::from(lk20 & 7);
    let st182_shift_l = u32::from(lk20.wrapping_neg() & 7);
    st[182] = (lk19 >> st182_shift_r) ^ (lk19.wrapping_shl(st182_shift_l) ^ 0x44);
    let lk21 = pad[(state319[110] & 0x3F) as usize];
    let lk22 = KB_PREHASH_FIXED_TABLE[(lk21 & 0x3F) as usize];
    pad[16] = pad64[16].wrapping_add(((lk22 ^ 0x56) & (pad64[32] ^ 0x56)) ^ 0x56);
    let lk23 = tab[(state319[6] & 0x3F) as usize];
    pad[53] = pad64[47].wrapping_mul(pad64[47]) ^ pad64[53] ^ kb_maj(lk23, tab[11], 0xAA);
    let lk24 = pad[(state319[38] & 0x3F) as usize];
    pad[20] = pad64[20].wrapping_sub(kb_maj(
        table64[12],
        kb_maj(lk24, table64[20], 0xA2),
        pad64[33],
    ));
    st[30] = state319[60].wrapping_add(0x7F);
    let lk25 = tab[(state319[145] & 0x3F) as usize];
    let lk26 = tab[(state319[119] & 0x3F) as usize];
    let t36 = ((u32::from(lk25) * 0x31) & 0xFD) as u8;
    st[36] = state319[36].wrapping_add(lk26 & 2).wrapping_add(t36);
    let sc3 = (((((u32::from(sc0) + 0x8D) & 0x8A) | 0x54) / 3) ^ 0x16) as u8;
    let lk27 = tab[((sc3 ^ 0x16) & 0x3F) as usize];
    let sc4_inner = (kb_mux(table64[29], lk27, state319[244]) & pad[0])
        | ((!pad[0]) & state319[12].wrapping_add(2));
    let sc4 = sc4_inner.wrapping_add(0xD7);
    let lk28 = pad[(sc1.wrapping_add(0x0B) & 0x3F) as usize];
    let lk29 = tab[(state319[142] & 0x3F) as usize];
    let lk30 = KB_PREHASH_FIXED_TABLE[(lk29 & 0x3F) as usize];
    pad[47] = 0u8
        .wrapping_sub(kb_maj(
            kb_mux(pad64[47], table64[7], lk28),
            lk30,
            table64[4],
        ))
        .wrapping_add(pad64[47]);
    let lk31 = tab[(state319[155] & 0x3F) as usize];
    let lk32 = tab[(sc0.wrapping_add(0x0D) & 0x3F) as usize];
    let lk33 = tab[(state319[127] & 0x3F) as usize];
    pad[38] = 0u8.wrapping_sub(lk33).wrapping_add(pad64[38]);
    let v200_low = state319[248].wrapping_sub(lk9);
    let cube_byte = lk1_cube.wrapping_add(7) as u8;
    let v200 = (table64[10] & v200_low) ^ (cube_byte ^ 0x07);
    st[200] = state319[200]
        .wrapping_add((v200 & 0x91) ^ 0x5E)
        .wrapping_add(0xDB);
    let maj31 = kb_maj(lk31, lk32, table64[51]);
    let idx34 = (state319[125].wrapping_add(maj31) & 0x3F) as usize;
    let lk34 = tab[idx34];
    tab[5] = lk34 ^ table64[5];
    let lk35 = KB_PREHASH_FIXED_TABLE[idx34];
    let rot67 = (((0x67u32 << u32::from(lk35 & 7)) & 0xFF) as u8)
        ^ ((0x67u32 >> u32::from(lk35.wrapping_neg() & 7)) as u8);
    pad[20] = pad[20]
        ^ (((!table64[0]) & kb_mux(table64[37], state319[72], table64[47])) | (table64[0] & rot67));
    let lk36 = pad[(sc4.wrapping_add(0x29) & 0x3F) as usize];
    tab[3] = 0u8.wrapping_sub(lk36).wrapping_add(table64[3]);
    let lk37 = KB_PREHASH_FIXED_TABLE[(state319[210] & 0x3F) as usize];
    st[173] = lk37;
    let lk38 = KB_PREHASH_FIXED_TABLE[(state319[168] & 0x3F) as usize];
    pad[43] = lk38.wrapping_mul(0x33) ^ (pad[43] ^ state319[219]);
    st[28] = state319[28]
        .wrapping_add((((sc3 & table64[51]) & 0x15) ^ 0x04) ^ (sc3 & 0x05) ^ (table64[51] & 0x11));
    let lk39 = KB_PREHASH_FIXED_TABLE[(state319[165] & 0x3F) as usize];
    let lk40_idx = ((lk39 >> u32::from((sc0 & 7) ^ 3))
        | lk39.wrapping_shl(u32::from(sc0.wrapping_add(5) & 7)))
        & 0x3F;
    let lk40 = KB_PREHASH_FIXED_TABLE[lk40_idx as usize];
    let sc5 = (u32::from(lk40) * 0x17 + 0x62) as u8;
    let q116 = ((u32::from(state319[116]) & 0x8B) | 4) / 3;
    let sc6 = (q116 ^ 0xFA) as u8;
    let sc7 = ((q116 << 1) & 0x0A) as u8;
    let lk41 = KB_PREHASH_FIXED_TABLE[(state319[120] & 0x3F) as usize];
    let lk42 = pad[(state319[8] & 0x3F) as usize];
    let sc8 = (lk41 | lk42).wrapping_add(0x85);
    let lk43 = pad[(sc1.wrapping_add(0x0B) & 0x3F) as usize];
    pad[34] = pad64[34] ^ kb_maj(lk43 / 3, pad64[49], state319[27]);
    tab[7] = 0;
    let q19 = (u32::from(lk19) & 0xAF) | 0x10;
    let lk44 = pad[(((q19 * q19) & 0x3F) ^ 0x2F) as usize];
    st[221] =
        (lk44 & 0xEB).wrapping_mul(kb_mux(state319[125].wrapping_add(maj31), pad[20], st[253]));
    let lk45 = pad[(state319[70] & 0x3F) as usize];
    let cube139 = {
        let x = u32::from(state319[139]);
        x * x * x
    };
    let sc9 = state319[125]
        .wrapping_add(maj31)
        .wrapping_add(0x7Eu8.wrapping_sub(kb_maj(cube139 as u8, lk45, 0x54)));
    tab[12] = table64[12].wrapping_add(table64[20].wrapping_mul(table64[20]));
    tab[37] = state319[20];
    pad[6] = pad64[6].wrapping_add((state319[183] & 0x25) | 0x50);
    let lk46 = KB_PREHASH_FIXED_TABLE[(state319[128] & 0x3F) as usize];
    let sc10 = (pad64[47] ^ 0x6F).wrapping_add(0x92);
    let s11_inner = (pad64[47] ^ 0x6F)
        .wrapping_add(0x91)
        .wrapping_add(state319[119].wrapping_add(0xEF));
    let sc11 = ((lk46 ^ 0xEF) & s11_inner) ^ 0xDF;
    let sc12 = ((lk46 ^ 0xEF) & s11_inner).wrapping_shl(1) & 0xBE;
    let lk47 = KB_PREHASH_FIXED_TABLE[(sc4.wrapping_add(0x29) & 0x3F) as usize];
    st[244] = ((u32::from(lk47) * u32::from(lk47)) / 3) as u8;
    let lk48 = KB_PREHASH_FIXED_TABLE[(sc8.wrapping_add(0x3B) & 0x3F) as usize];
    let lk49 = pad[(state319[226] & 0x3F) as usize];
    tab[45] = table64[45].wrapping_add(kb_maj(lk49.wrapping_mul(lk49), lk48, pad64[22]));
    let lk50 = KB_PREHASH_FIXED_TABLE[(state319[76] & 0x3F) as usize];
    let sc13 = lk50 / 5;
    let sc14 = ((u32::from(lk50) / 5) * 0xFE) as u8;
    let sc15 = (((pad[20] ^ 0xF6) & (pad[41] ^ 0xFF)).wrapping_shl(1) & 0xEE) ^ 0xEC;
    let lk51 = tab[(state319[164] & 0x3F) as usize];
    let lk52 = tab[(state319[186] & 0x3F) as usize];
    let lk53 = tab[(sc1.wrapping_add(0x0B) & 0x3F) as usize];
    let sc16 = ((pad[20] ^ 0xF6) & (pad[41] ^ 0xFF)) ^ 0x01;
    let sl = ((lk52 >> u32::from(lk53 & 7)) & 0xDA)
        ^ ((lk52.wrapping_shl(u32::from(lk53.wrapping_neg() & 7)) & 0xDA) ^ 0x05);
    pad[29] = (lk51 & 0x25) ^ sl;
    let lk54 = KB_PREHASH_FIXED_TABLE[(state319[111] & 0x3F) as usize];
    let sc17 = ((lk54 ^ 0xC0) & (tab[7] ^ 0xC0)) ^ 0xC4;
    let sc18 = (((lk54 ^ 0xC0) & (tab[7] ^ 0xC0)).wrapping_shl(1) & 0xF6) ^ 0x7F;
    let lk19sq = q19 * q19;

    let term0 = (u32::from(lk19) * u32::from(lk19) * 0x58 + ((lk19sq ^ 0x6F) * 0x59) + 0x58) as u8;
    out[0] = out[0].wrapping_add(term0);
    out[1] = out[1].wrapping_add(sc8.wrapping_add(0x7B));
    out[2] = out[2].wrapping_add(sc10.wrapping_add(0xEE));
    out[3] = out[3].wrapping_add(0xEF);
    out[4] = out[4].wrapping_add((u32::from(sc5) * 0xA7 + 0x12) as u8);
    out[5] = out[5].wrapping_add(sc1.wrapping_add(0xCB));
    out[6] = out[6].wrapping_add(0xEF);
    out[7] = out[7].wrapping_add(sc9.wrapping_add(0x82));
    out[8] = out[8].wrapping_add(0x54);
    out[9] = out[9].wrapping_add(sc6.wrapping_add(0x5Au8.wrapping_sub(sc7)));
    out[10] = out[10].wrapping_add(0x54);
    out[11] = out[11].wrapping_add(0x54);
    out[12] = out[12].wrapping_add(0x54);
    out[13] = out[13].wrapping_add(0x54);
    out[14] = out[14].wrapping_add(0x54);
    out[15] = out[15].wrapping_add(0x54);
    out[0] = out[0].wrapping_add(0x0C);
    out[1] = out[1].wrapping_add(sc3 ^ 0x16);
    out[2] = out[2].wrapping_add(sc2.wrapping_add(0x8B));
    out[3] = out[3].wrapping_add(0x0C);
    out[4] = out[4].wrapping_add(sc0.wrapping_add(0x8D));
    out[5] = out[5].wrapping_add(
        sc13.wrapping_add(sc14.wrapping_add(sc15.wrapping_add(sc16.wrapping_add(0x15)))),
    );
    out[6] = out[6].wrapping_add(0x0C);
    out[7] = out[7].wrapping_add(sc4.wrapping_add(0x29));
    out[8] = out[8].wrapping_add(0x87);
    out[9] = out[9].wrapping_add(0x87);
    out[10] = out[10].wrapping_add(0x87);
    out[11] = out[11].wrapping_add(0x87);
    out[12] = out[12].wrapping_add(
        sc11.wrapping_add(sc12.wrapping_add(sc17.wrapping_add(sc18.wrapping_add(0x1E)))),
    );
    out[13] = out[13].wrapping_add(0x87);
    out[14] = out[14].wrapping_add(0x87);
    out[15] = out[15].wrapping_add(0x87);
    (st, tab, pad, out)
}

/// Derives the 255-byte MD5 key body from hardware bytes (6, 18 or 20) and
/// the 12-byte context (`kbsync.go:339-376`).
fn prepare_kbsync_key_body(hardware: &[u8], context: &[u8]) -> Result<[u8; 255], FairPlayError> {
    let hlen = hardware.len();
    if hlen != 6 && hlen != 18 && hlen != 20 {
        return Err(FairPlayError::Invalid(format!(
            "kbsync: hardware must be 6, 18, or 20 bytes, got {}",
            hlen
        )));
    }
    if context.len() != KBSYNC_CONTEXT_LENGTH {
        return Err(FairPlayError::Invalid(format!(
            "kbsync: context must be {} bytes, got {}",
            KBSYNC_CONTEXT_LENGTH,
            context.len()
        )));
    }
    let mut body = KB_PREHASH_TEMPLATE;
    for i in 0..hlen {
        body[i] ^= hardware[i];
    }
    for i in 0..KBSYNC_CONTEXT_LENGTH {
        body[hlen + i] ^= context[i];
    }
    for i in 0..(hlen + 8) {
        body[i] = body[i].wrapping_add(KB_K_SCRAMBLE[i]);
    }
    let mut st = kbsync_prehash_mix319(&body[..hlen + 20])?;
    let (mut st2, mut tab2, mut pad2, out) =
        kbsync_prehash_byte_kernel(&st, &KB_PREHASH_TABLE, &KB_PREHASH_PAD);
    let mut acc = out;
    for i in 0..64 {
        acc[i & 15] ^= pad2[i];
    }
    for i in 0..64 {
        acc[i & 15] ^= tab2[i];
    }
    for i in 0..319 {
        acc[i & 15] ^= st2[i];
    }
    for i in 0..256usize {
        let rhs = kb_rol8(acc[i.wrapping_sub(7) & 15], 1)
            ^ kb_rol8(acc[i.wrapping_sub(37) & 15], 6)
            ^ kb_rol8(acc[i.wrapping_sub(177) & 15], 5);
        acc[i & 15] ^= rhs;
    }
    body[..16].copy_from_slice(&acc);
    acc.zeroize();
    st.zeroize();
    st2.zeroize();
    tab2.zeroize();
    pad2.zeroize();
    Ok(body)
}

struct KbSyncKeys {
    inner_key: [u8; 16],
    mac_key: [u8; 16],
}

impl Drop for KbSyncKeys {
    fn drop(&mut self) {
        self.inner_key.zeroize();
        self.mac_key.zeroize();
    }
}

impl fmt::Debug for KbSyncKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KbSyncKeys(<redacted>)")
    }
}

/// Derives `(innerKey, macKey)` for a 00040004 KBSync packet
/// (`kbsync.go:378-408`): `MD5(dsid_be || body) XOR mask` is encrypted with
/// AES-128-ECB under the posthash key; `macKey = innerKey XOR macKeyMask`.
fn derive_kbsync_keys(
    dsid: u64,
    hardware: &[u8],
    context: &[u8],
) -> Result<KbSyncKeys, FairPlayError> {
    if dsid == 0 {
        return Err(FairPlayError::Invalid(
            "kbsync: dsid must be non-zero".to_string(),
        ));
    }
    let mut body = prepare_kbsync_key_body(hardware, context)?;
    let dsid_be = dsid.to_be_bytes();
    let mut md5_input = [0u8; 8 + 255];
    md5_input[..8].copy_from_slice(&dsid_be);
    md5_input[8..].copy_from_slice(&body);
    body.zeroize();
    let mut digest = md5_digest(&md5_input);
    md5_input.zeroize();
    let mut masked = [0u8; 16];
    for i in 0..16 {
        masked[i] = digest[i] ^ KBSYNC_POSTHASH_INPUT_MASK[i];
    }
    digest.zeroize();
    let cipher = new_aes128(&KBSYNC_POSTHASH_KEY)?;
    let inner_key = aes128_block_encrypt(&cipher, &masked);
    masked.zeroize();
    let mut mac_key = [0u8; 16];
    for i in 0..16 {
        mac_key[i] = inner_key[i] ^ KBSYNC_MAC_KEY_MASK[i];
    }
    Ok(KbSyncKeys { inner_key, mac_key })
}

/// Extracts raw hardware bytes (6, 18 or 20) from the first `.`-separated
/// segment of a GUID (`kbsync.go:99-114`).
pub fn hardware_from_guid(guid: &str) -> Result<Vec<u8>, FairPlayError> {
    let s = guid.trim();
    if s.is_empty() {
        return Err(FairPlayError::Invalid(
            "kbsync: guid must not be empty".to_string(),
        ));
    }
    let head = match s.split_once('.') {
        Some((head, _)) => head,
        None => s,
    };
    let raw = hex_decode(head.trim()).map_err(|err| {
        FairPlayError::Invalid(format!("kbsync: guid prefix is not valid hex: {err}"))
    })?;
    if raw.len() != 6 && raw.len() != 18 && raw.len() != 20 {
        return Err(FairPlayError::Invalid(format!(
            "kbsync: hardware length must be 6, 18, or 20 bytes, got {}",
            raw.len()
        )));
    }
    Ok(raw)
}

/// Encodes a 1..27-bit unsigned integer into the 32-bit padded KBSync record
/// format (`kbsync.go:116-126`). Width is `bits.Len32(value)` with `0 -> 1`.
pub fn padded_integer(value: u32, rand_bits: u32) -> Result<u32, FairPlayError> {
    let width = if value == 0 {
        1u32
    } else {
        32 - value.leading_zeros()
    };
    if width > 27 {
        return Err(FairPlayError::Invalid(format!(
            "kbsync: padded integer value 0x{:x} exceeds 27 bits",
            value
        )));
    }
    Ok(((rand_bits.wrapping_shl(width)) & 0x07FF_FFFF) | (width << 27) | value)
}

/// Decodes a 32-bit padded KBSync record integer into `(value, randBits)`
/// (`kbsync.go:128-136`).
pub fn decode_padded_integer(word: u32) -> Result<(u32, u32), FairPlayError> {
    let width = (word >> 27) & 0x1F;
    if width == 0 || width > 27 {
        return Err(FairPlayError::Invalid(format!(
            "kbsync: invalid padded integer width {}",
            width
        )));
    }
    let mask = (1u32 << width) - 1;
    Ok((word & mask, (word & 0x07FF_FFFF) >> width))
}

/// Input fields for [`build_kbsync`].
#[derive(Clone, Copy, Debug)]
pub struct KbSyncInput<'a> {
    pub dsid: u64,
    /// 6, 18 or 20 raw hardware bytes (extract from GUID with
    /// [`hardware_from_guid`] or [`machine_id18_from_guid`]).
    pub hardware: &'a [u8],
    /// 12-byte context; non-empty `Some` is used verbatim (and must be 12
    /// bytes), `None`/empty is sampled from nonzero random bytes.
    pub context: Option<&'a [u8]>,
    /// Transaction type; `0` becomes `1` (`kbsync.go:435-438`).
    pub tx_type: u32,
    pub rand1: Option<u32>,
    pub rand52: Option<u32>,
    pub nonce31: Option<u32>,
    /// 48-byte payload; `None`/empty is sampled from nonzero random bytes.
    pub payload48: Option<&'a [u8]>,
    /// 16-byte trailer; `None`/empty is sampled from nonzero random bytes.
    pub trailer16: Option<&'a [u8]>,
}

impl<'a> KbSyncInput<'a> {
    /// Creates an input with default (random) options.
    pub fn new(dsid: u64, hardware: &'a [u8]) -> Self {
        Self {
            dsid,
            hardware,
            context: None,
            tx_type: 0,
            rand1: None,
            rand52: None,
            nonce31: None,
            payload48: None,
            trailer16: None,
        }
    }
}

/// Parsed fields of a verified, decrypted 164-byte KBSync packet
/// (`kbsync.go:567-592`). Derived `innerKey`/`macKey` are intentionally not
/// retained in this decoded struct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedKbSync {
    pub header: [u8; 4],
    pub context: [u8; 12],
    pub record_length: u32,
    pub magic_hi: u16,
    pub zero8: [u8; 8],
    pub field42: u16,
    pub tlv_tag: u16,
    pub tlv_len: u16,
    pub tx_type: u32,
    pub sub_len: u32,
    pub sub_version: u8,
    pub padded1_val: u32,
    pub padded1_rand: u32,
    pub fixed_magic: u32,
    pub padded52_val: u32,
    pub padded52_rand: u32,
    pub nonce31: u32,
    pub payload48: [u8; 48],
    pub trailer16: [u8; 16],
    pub padding19: [u8; 19],
    pub plaintext128: [u8; 128],
}

fn kbsync_sample_nonzero(
    n: usize,
    rand: &mut dyn FnMut(&mut [u8]) -> Result<(), FairPlayError>,
) -> Result<Vec<u8>, FairPlayError> {
    let mut out = Vec::with_capacity(n);
    let mut buf = vec![0u8; (n + 8).max(16)];
    while out.len() < n {
        rand(&mut buf)?;
        for &b in &buf {
            if b != 0 {
                out.push(b);
                if out.len() == n {
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn kbsync_random_u32(
    rand: &mut dyn FnMut(&mut [u8]) -> Result<(), FairPlayError>,
) -> Result<u32, FairPlayError> {
    let mut b = [0u8; 4];
    rand(&mut b)?;
    Ok(u32::from_be_bytes(b))
}

fn build_kbsync_inner_plaintext(
    input: &KbSyncInput<'_>,
    rand: &mut dyn FnMut(&mut [u8]) -> Result<(), FairPlayError>,
) -> Result<[u8; 128], FairPlayError> {
    let tx_type = if input.tx_type == 0 { 1 } else { input.tx_type };
    let r1 = match input.rand1 {
        Some(v) => v,
        None => kbsync_random_u32(rand)?,
    };
    let r52 = match input.rand52 {
        Some(v) => v,
        None => kbsync_random_u32(rand)?,
    };
    let u31 = match input.nonce31 {
        Some(v) => v & 0x7FFF_FFFF,
        None => kbsync_random_u32(rand)? & 0x7FFF_FFFF,
    };
    let mut p48 = match input.payload48 {
        Some(v) if !v.is_empty() => v.to_vec(),
        _ => kbsync_sample_nonzero(48, rand)?,
    };
    if p48.len() != 48 {
        return Err(FairPlayError::Invalid(format!(
            "kbsync: payload48 must be 48 bytes, got {}",
            p48.len()
        )));
    }
    let mut t16 = match input.trailer16 {
        Some(v) if !v.is_empty() => v.to_vec(),
        _ => kbsync_sample_nonzero(16, rand)?,
    };
    if t16.len() != 16 {
        return Err(FairPlayError::Invalid(format!(
            "kbsync: trailer16 must be 16 bytes, got {}",
            t16.len()
        )));
    }
    let w1 = padded_integer(1, r1)?;
    let w52 = padded_integer(52, r52)?;
    let mut buf = [0u8; KBSYNC_INNER_LENGTH];
    buf[0..4].copy_from_slice(&0x0000_0069u32.to_be_bytes());
    buf[4..6].copy_from_slice(&0x0149u16.to_be_bytes());
    buf[14..16].copy_from_slice(&0x0042u16.to_be_bytes());
    buf[16..18].copy_from_slice(&0x0006u16.to_be_bytes());
    buf[18..20].copy_from_slice(&0x0004u16.to_be_bytes());
    buf[20..24].copy_from_slice(&tx_type.to_be_bytes());
    buf[24..28].copy_from_slice(&0x0000_0041u32.to_be_bytes());
    buf[28] = 0x01;
    buf[29..33].copy_from_slice(&w1.to_be_bytes());
    buf[33..37].copy_from_slice(&KBSYNC_FIXED_MAGIC.to_be_bytes());
    buf[37..41].copy_from_slice(&w52.to_be_bytes());
    buf[41..45].copy_from_slice(&u31.to_be_bytes());
    buf[45..93].copy_from_slice(&p48);
    buf[93..109].copy_from_slice(&t16);
    p48.zeroize();
    t16.zeroize();
    Ok(buf)
}

fn assemble_kbsync_packet(
    dsid: u64,
    hardware: &[u8],
    context: &[u8],
    plaintext128: &[u8; KBSYNC_INNER_LENGTH],
) -> Result<[u8; KBSYNC_LENGTH], FairPlayError> {
    let keys = derive_kbsync_keys(dsid, hardware, context)?;
    let mut ct = aes128_cbc_encrypt(&keys.inner_key, &KBSYNC_PACKET_IV, plaintext128)?;
    if ct.len() != KBSYNC_INNER_LENGTH {
        ct.zeroize();
        return Err(FairPlayError::Crypto(
            "kbsync: internal ciphertext length mismatch".to_string(),
        ));
    }
    let mut pkt = Vec::with_capacity(KBSYNC_LENGTH);
    pkt.extend_from_slice(&KBSYNC_HEADER);
    pkt.extend_from_slice(context);
    pkt.extend_from_slice(&ct);
    ct.zeroize();
    let mac = hmac_sha1(&keys.mac_key, &pkt)?;
    pkt.extend_from_slice(&mac);
    if pkt.len() != KBSYNC_LENGTH {
        return Err(FairPlayError::Crypto(
            "kbsync: internal packet length mismatch".to_string(),
        ));
    }
    let mut out = [0u8; KBSYNC_LENGTH];
    out.copy_from_slice(&pkt);
    Ok(out)
}

/// Builds a fresh 164-byte 00040004 KBSync packet (`kbsync.go:503-542`).
///
/// Layout: `header 00 04 00 04 || ctx12 || AES-128-CBC(innerKey, fixedIV,
/// plaintext128) || HMAC-SHA1(macKey, first 144 bytes)`. Missing option
/// fields are filled from `rand` with the reference nonzero sampling.
pub fn build_kbsync(
    input: &KbSyncInput<'_>,
    rand: &mut dyn FnMut(&mut [u8]) -> Result<(), FairPlayError>,
) -> Result<[u8; KBSYNC_LENGTH], FairPlayError> {
    let context: Vec<u8> = match input.context {
        Some(ctx) if !ctx.is_empty() => ctx.to_vec(),
        _ => kbsync_sample_nonzero(KBSYNC_CONTEXT_LENGTH, rand)?,
    };
    let mut plaintext = build_kbsync_inner_plaintext(input, rand)?;
    let result = assemble_kbsync_packet(input.dsid, input.hardware, &context, &plaintext);
    plaintext.zeroize();
    result
}

/// Convenience wrapper around [`build_kbsync`] using [`os_random`].
pub fn build_kbsync_os(input: &KbSyncInput<'_>) -> Result<[u8; KBSYNC_LENGTH], FairPlayError> {
    build_kbsync(input, &mut |buf: &mut [u8]| os_random(buf))
}

/// Verifies header, length and the 20-byte HMAC-SHA1 of a 164-byte KBSync
/// packet (`kbsync.go:553-565`).
pub fn verify_kbsync(packet: &[u8], dsid: u64, hardware: &[u8]) -> bool {
    if packet.len() != KBSYNC_LENGTH || &packet[..4] != &KBSYNC_HEADER[..] {
        return false;
    }
    let keys = match derive_kbsync_keys(dsid, hardware, &packet[4..16]) {
        Ok(keys) => keys,
        Err(_) => return false,
    };
    let computed = match hmac_sha1(&keys.mac_key, &packet[..144]) {
        Ok(mac) => mac,
        Err(_) => return false,
    };
    constant_time_eq(&computed, &packet[144..164])
}

/// Verifies and decrypts a 164-byte KBSync packet (`kbsync.go:594-649`).
pub fn decrypt_kbsync(
    packet: &[u8],
    dsid: u64,
    hardware: &[u8],
) -> Result<DecodedKbSync, FairPlayError> {
    if packet.len() != KBSYNC_LENGTH {
        return Err(FairPlayError::Invalid(format!(
            "kbsync: expected {}B packet, got {}B",
            KBSYNC_LENGTH,
            packet.len()
        )));
    }
    if &packet[..4] != &KBSYNC_HEADER[..] {
        return Err(FairPlayError::Invalid(format!(
            "kbsync: unexpected header {}",
            hex_encode(&packet[..4])
        )));
    }
    let mut header = [0u8; 4];
    header.copy_from_slice(&packet[..4]);
    let mut context = [0u8; KBSYNC_CONTEXT_LENGTH];
    context.copy_from_slice(&packet[4..16]);
    let keys = derive_kbsync_keys(dsid, hardware, &context)?;
    let computed = hmac_sha1(&keys.mac_key, &packet[..144])?;
    if !constant_time_eq(&computed, &packet[144..164]) {
        return Err(FairPlayError::Verify(
            "kbsync: HMAC-SHA1 verification failed".to_string(),
        ));
    }
    let mut pt_vec = aes128_cbc_decrypt(&keys.inner_key, &KBSYNC_PACKET_IV, &packet[16..144])?;
    if pt_vec.len() != KBSYNC_INNER_LENGTH {
        pt_vec.zeroize();
        return Err(FairPlayError::Invalid(format!(
            "kbsync: decrypted plaintext must be 128 bytes, got {}",
            pt_vec.len()
        )));
    }
    let mut pt = [0u8; KBSYNC_INNER_LENGTH];
    pt.copy_from_slice(&pt_vec);
    pt_vec.zeroize();
    let (p1_val, p1_rand) = decode_padded_integer(read_u32_be(&pt[29..33]))?;
    let (p52_val, p52_rand) = decode_padded_integer(read_u32_be(&pt[37..41]))?;
    let mut zero8 = [0u8; 8];
    zero8.copy_from_slice(&pt[6..14]);
    let mut payload48 = [0u8; 48];
    payload48.copy_from_slice(&pt[45..93]);
    let mut trailer16 = [0u8; 16];
    trailer16.copy_from_slice(&pt[93..109]);
    let mut padding19 = [0u8; 19];
    padding19.copy_from_slice(&pt[109..128]);
    let out = DecodedKbSync {
        header,
        context,
        record_length: read_u32_be(&pt[0..4]),
        magic_hi: read_u16_be(&pt[4..6]),
        zero8,
        field42: read_u16_be(&pt[14..16]),
        tlv_tag: read_u16_be(&pt[16..18]),
        tlv_len: read_u16_be(&pt[18..20]),
        tx_type: read_u32_be(&pt[20..24]),
        sub_len: read_u32_be(&pt[24..28]),
        sub_version: pt[28],
        padded1_val: p1_val,
        padded1_rand: p1_rand,
        fixed_magic: read_u32_be(&pt[33..37]),
        padded52_val: p52_val,
        padded52_rand: p52_rand,
        nonce31: read_u32_be(&pt[41..45]),
        payload48,
        trailer16,
        padding19,
        plaintext128: pt,
    };
    pt.zeroize();
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tests: exact vectors from ckc_test.go, kotone_test.go, sbsync_test.go and
// kbsync_test.go plus malformed/truncated negative cases.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    fn hx(s: &str) -> Vec<u8> {
        hex_decode(s).expect("valid test hex")
    }

    fn sha256_hex(data: &[u8]) -> String {
        use sha2::{Digest as _, Sha256};
        let digest = Sha256::digest(data);
        hex_encode(&digest[..])
    }

    fn counter_rand() -> impl FnMut(&mut [u8]) -> Result<(), FairPlayError> {
        let mut state = 0x11u8;
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                state = state.wrapping_mul(41).wrapping_add(7);
                *b = state;
            }
            Ok(())
        }
    }

    // ---- CKC helpers mirroring ckc_test.go:13-52 -------------------------

    #[test]
    fn aes_ecb_and_cbc_helpers_validate_inputs() {
        let key = [0x11u8; 16];
        let block = [0x22u8; 16];
        let ct = aes128_ecb_encrypt(&key, &block).expect("ecb encrypt");
        assert_eq!(ct.len(), 16);
        let pt = aes128_ecb_decrypt(&key, &ct).expect("ecb decrypt");
        assert_eq!(&pt[..], &block[..]);
        assert!(aes128_ecb_encrypt(&key, &[0u8; 15]).is_err());
        assert!(aes128_ecb_decrypt(&key, &[0u8; 15]).is_err());
        assert!(aes128_cbc_encrypt(&key, &[0u8; 15], &block).is_err());
        assert!(aes128_cbc_encrypt(&key, &[0u8; 16], &[]).is_err());
        assert!(aes128_cbc_decrypt(&key, &[0u8; 16], &[]).is_err());
        assert!(new_aes128(&key[..15]).is_err());
    }

    fn ckc_slab_bytes(tag: u64, val: &[u8]) -> Vec<u8> {
        let total = ((val.len() / 16) + 1) * 16;
        let mut out = vec![0u8; CKC_SLAB_HEADER_LEN + total];
        out[0..8].copy_from_slice(&tag.to_be_bytes());
        out[8..12].copy_from_slice(&(total as u32).to_be_bytes());
        out[12..16].copy_from_slice(&(val.len() as u32).to_be_bytes());
        out[16..16 + val.len()].copy_from_slice(val);
        out
    }

    fn wrap_ckc_payload_for_test(
        r1: &[u8],
        anti_replay_seed: &[u8],
        iv_seed: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let wrap_key = ckc_wrap_key(r1, anti_replay_seed).expect("wrap key");
        let ct = aes128_cbc_encrypt(&wrap_key, iv_seed, payload).expect("cbc encrypt");
        let mut out = vec![0u8; CKC_HEADER_LEN + ct.len()];
        out[0..4].copy_from_slice(&1u32.to_be_bytes());
        out[4..8].copy_from_slice(&0u32.to_be_bytes());
        out[8..24].copy_from_slice(iv_seed);
        out[24..28].copy_from_slice(&(ct.len() as u32).to_be_bytes());
        out[28..].copy_from_slice(&ct);
        out
    }

    fn build_ckc_for_test(
        r1: &[u8],
        anti_replay_seed: &[u8],
        sk: &[u8],
        content_key: &[u8],
        content_iv: &[u8],
        iv_seed: &[u8],
    ) -> Vec<u8> {
        let enc_parcel = aes128_ecb_encrypt(sk, content_key).expect("ecb encrypt");
        let mut enc_ck = Vec::with_capacity(32);
        enc_ck.extend_from_slice(content_iv);
        enc_ck.extend_from_slice(&enc_parcel);
        let mut payload = ckc_slab_bytes(CKC_TAG_R1, r1);
        payload.extend_from_slice(&ckc_slab_bytes(CKC_TAG_ENCRYPTED_CK, &enc_ck));
        wrap_ckc_payload_for_test(r1, anti_replay_seed, iv_seed, &payload)
    }

    #[test]
    fn ckc_parity_vector_and_content_key() {
        let r1: Vec<u8> = (0..44u8).collect();
        let ar: Vec<u8> = (16..32u8).collect();
        let sk: Vec<u8> = (32..48u8).collect();
        let ck: Vec<u8> = (48..64u8).collect();
        let civ: Vec<u8> = (64..80u8).collect();
        let iv_seed = b"0123456789abcdef";

        // ckcWrapKey = AES-128-ECB(key=SHA1(R1)[:16], block=antiReplaySeed).
        let wrap_key = ckc_wrap_key(&r1, &ar).expect("wrap key");
        let mut digest = sha1_digest(&r1);
        let mut sha1_key = [0u8; 16];
        sha1_key.copy_from_slice(&digest[..16]);
        digest.zeroize();
        let cipher = new_aes128(&sha1_key).expect("aes");
        let mut ar_block = [0u8; 16];
        ar_block.copy_from_slice(&ar);
        let recovered = aes128_block_decrypt(&cipher, &wrap_key);
        assert_eq!(&recovered[..], &ar_block[..]);
        sha1_key.zeroize();

        let blob = build_ckc_for_test(&r1, &ar, &sk, &ck, &civ, iv_seed);
        let want_blob = "00000001000000003031323334353637383961626364656600000080edba85abac85ee8bb191d9a0e9eb0538f218430324e19fcae041884ba806e9b15e568cbda0e4e754fc1ca87236751b774dcb793766f7a7159cb7b9bc01d16e71109ea784e296a6074e32cf869c88504f5f1511ee6b5fad73eb65456d6b3b22a8ed2713871cd2a623b34dd1f916c5d2fe94bb680574a399f300bacb32f18ea664";
        assert_eq!(hex_encode(&blob), want_blob);

        let msg = parse_ckc(&blob).expect("parse ckc");
        assert_eq!(msg.version, CKC_VERSION_V1);
        assert_eq!(msg.reserved, 0);
        assert_eq!(&msg.iv[..], iv_seed);
        assert_eq!(msg.payload.len(), 128);

        let key = unwrap_ckc(&blob, &r1, &ar, &sk).expect("unwrap ckc");
        assert_eq!(&key.key[..], &ck[..]);
        assert_eq!(&key.iv[..], &civ[..]);

        // Conversion to the existing fmp4 FairPlayKey does not duplicate or
        // alter key/IV material.
        let fp = key.to_fairplay_key();
        assert_eq!(fp.key_bytes(), &key.key);
        assert_eq!(fp.iv_bytes(), &key.iv);
        let fp2: crate::am_native::fmp4::FairPlayKey = (&key).into();
        assert_eq!(fp2.key_bytes(), &key.key);
        assert_eq!(fp2.iv_bytes(), &key.iv);
    }

    #[test]
    fn ckc_extended_metadata_and_v1_rejection() {
        let r1 = vec![0x11u8; 44];
        let ar = vec![0x22u8; 16];
        let iv_seed = vec![0x33u8; 16];
        let content_iv = vec![0x44u8; 16];
        let wrapped_key = vec![0x55u8; 16];
        let header_extra = vec![0x66u8; 24];
        let ext_blob = vec![0x77u8; 448];

        let mut ext_val = Vec::with_capacity(72 + ext_blob.len());
        ext_val.extend_from_slice(&CKC_EXTENDED_PRIMARY_LEN.to_be_bytes());
        ext_val.extend_from_slice(&(ext_blob.len() as u32).to_be_bytes());
        ext_val.extend_from_slice(&content_iv);
        ext_val.extend_from_slice(&wrapped_key);
        ext_val.extend_from_slice(&2u32.to_be_bytes());
        ext_val.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        ext_val.extend_from_slice(&header_extra);
        ext_val.extend_from_slice(&ext_blob);

        let mut sk_ver = [0u8; 16];
        sk_ver[0..4].copy_from_slice(&1u32.to_be_bytes());
        sk_ver[8..16].copy_from_slice(&CKC_SESSION_KEY_VIDEO.to_be_bytes());
        let mut hdcp = [0u8; 16];
        hdcp[0..8].copy_from_slice(&CKC_HDCP_TYPE_1.to_be_bytes());
        let mut sec_req = [0u8; 16];
        sec_req[8..16].copy_from_slice(&CKC_SECURITY_LEVEL_MAIN.to_be_bytes());

        let mut payload = ckc_slab_bytes(CKC_TAG_R1, &r1);
        payload.extend_from_slice(&ckc_slab_bytes(CKC_TAG_EXTENDED_CK, &ext_val));
        payload.extend_from_slice(&ckc_slab_bytes(CKC_TAG_SESSION_KEY_VERSION_USED, &sk_ver));
        payload.extend_from_slice(&ckc_slab_bytes(CKC_TAG_HDCP, &hdcp));
        payload.extend_from_slice(&ckc_slab_bytes(CKC_TAG_SECURITY_LEVEL_REQUIRED, &sec_req));
        let raw = wrap_ckc_payload_for_test(&r1, &ar, &iv_seed, &payload);

        let msg = parse_ckc(&raw).expect("parse extended ckc");
        let slabs = decrypt_ckc_slabs(&msg, &r1, &ar).expect("decrypt slabs");
        assert_eq!(slabs.len(), 5);
        assert_eq!(slabs[1].name(), "ExtendedCK");
        assert_eq!(slabs[2].name(), "SessionKeyVersionUsed");

        let meta = inspect_ckc_slabs(&slabs).expect("metadata");
        let ext = meta.extended_ck.as_ref().expect("extended payload");
        assert_eq!(&ext.content_iv[..], &content_iv[..]);
        assert_eq!(&ext.wrapped_key[..], &wrapped_key[..]);
        assert_eq!(&ext.extended_blob[..], &ext_blob[..]);
        assert_eq!(ext.header_version, 2);
        assert_eq!(ext.header_magic, 0xCAFE_BABE);
        assert_eq!(meta.key_format_tag, CKC_TAG_EXTENDED_CK);
        assert_eq!(meta.hdcp_level, "type-1");
        assert_eq!(meta.security_level_required, "main");
        let skv = meta
            .session_key_version
            .as_ref()
            .expect("session key version");
        assert_eq!(skv.kind(), "video");

        // UnwrapCKC must reject ExtendedCK with the descriptive message that
        // names the session-key kind (Go ckc_test.go:125-129).
        let err = unwrap_ckc(&raw, &r1, &ar, &[0x99u8; 16]).expect_err("extended ckc rejected");
        let text = err.to_string();
        assert!(text.contains("extended video key format"), "{text}");
        assert!(text.contains("sessionKey=video"), "{text}");
    }

    #[test]
    fn ckc_rejects_malformed_and_truncated_inputs() {
        let r1 = vec![0x01u8; 44];
        let ar = vec![0x02u8; 16];
        let sk = vec![0x03u8; 16];
        let ck = vec![0x04u8; 16];
        let civ = vec![0x06u8; 16];
        let iv_seed = vec![0x07u8; 16];

        // Header/length validation (ckc.go:216-237).
        assert!(parse_ckc(&[0u8; 27]).is_err());
        let mut unaligned = vec![0u8; CKC_HEADER_LEN + 16];
        unaligned[0..4].copy_from_slice(&1u32.to_be_bytes());
        unaligned[24..28].copy_from_slice(&15u32.to_be_bytes());
        assert!(parse_ckc(&unaligned).is_err());
        let mut mismatch = vec![0u8; CKC_HEADER_LEN + 16];
        mismatch[0..4].copy_from_slice(&1u32.to_be_bytes());
        mismatch[24..28].copy_from_slice(&32u32.to_be_bytes());
        assert!(parse_ckc(&mismatch).is_err());

        // Header-only message parses (payloadLen 0 is aligned) but cannot be
        // CBC-decrypted because the ciphertext is empty.
        let mut empty_payload = vec![0u8; CKC_HEADER_LEN];
        empty_payload[0..4].copy_from_slice(&1u32.to_be_bytes());
        let empty_msg = parse_ckc(&empty_payload).expect("header-only parse");
        assert!(empty_msg.payload.is_empty());
        assert!(decrypt_ckc_slabs(&empty_msg, &r1, &ar).is_err());

        // ParseCKC mirrors Go by not rejecting other versions; unwrap_ckc
        // enforces v1 before decryption.
        let valid = build_ckc_for_test(&r1, &ar, &sk, &ck, &civ, &iv_seed);
        let mut v2 = valid.clone();
        v2[0..4].copy_from_slice(&2u32.to_be_bytes());
        let v2_msg = parse_ckc(&v2).expect("version preserved");
        assert_eq!(v2_msg.version, 2);
        assert!(v2_msg.require_v1().is_err());
        assert!(matches!(
            unwrap_ckc(&v2, &r1, &ar, &sk),
            Err(FairPlayError::Unsupported(_))
        ));

        // Slab parser validation (ckc.go:239-268).
        assert!(parse_ckc_slabs(&[0u8; 15]).is_err());
        assert_eq!(parse_ckc_slabs(&[]).expect("empty slabs").len(), 0);
        let mut bad_total = vec![0u8; 32];
        bad_total[0..8].copy_from_slice(&1u64.to_be_bytes());
        bad_total[8..12].copy_from_slice(&10u32.to_be_bytes());
        bad_total[12..16].copy_from_slice(&4u32.to_be_bytes());
        assert!(parse_ckc_slabs(&bad_total).is_err());
        let mut bad_vlen = vec![0u8; 32];
        bad_vlen[8..12].copy_from_slice(&16u32.to_be_bytes());
        bad_vlen[12..16].copy_from_slice(&17u32.to_be_bytes());
        assert!(parse_ckc_slabs(&bad_vlen).is_err());
        let mut overrun = vec![0u8; 32];
        overrun[8..12].copy_from_slice(&32u32.to_be_bytes());
        overrun[12..16].copy_from_slice(&4u32.to_be_bytes());
        assert!(parse_ckc_slabs(&overrun).is_err());

        // R1 echo mismatch: wrap with the real R1 key, but place a different
        // R1 value inside the TLV.
        let r1_inside = vec![0xA2u8; 44];
        let payload = ckc_slab_bytes(CKC_TAG_R1, &r1_inside);
        let raw = wrap_ckc_payload_for_test(&r1, &ar, &iv_seed, &payload);
        let msg = parse_ckc(&raw).expect("parse r1 mismatch");
        assert!(matches!(
            decrypt_ckc_slabs(&msg, &r1, &ar),
            Err(FairPlayError::Verify(_))
        ));

        // Missing EncryptedCK slab.
        let payload = ckc_slab_bytes(CKC_TAG_R1, &r1);
        let raw = wrap_ckc_payload_for_test(&r1, &ar, &iv_seed, &payload);
        assert!(matches!(
            unwrap_ckc(&raw, &r1, &ar, &sk),
            Err(FairPlayError::Invalid(_))
        ));

        // EncryptedCK slab must be exactly 32 bytes.
        let enc_short = vec![0u8; 31];
        let mut payload = ckc_slab_bytes(CKC_TAG_R1, &r1);
        payload.extend_from_slice(&ckc_slab_bytes(CKC_TAG_ENCRYPTED_CK, &enc_short));
        let raw = wrap_ckc_payload_for_test(&r1, &ar, &iv_seed, &payload);
        assert!(matches!(
            unwrap_ckc(&raw, &r1, &ar, &sk),
            Err(FairPlayError::Invalid(_))
        ));

        // Session key length and wrap-key inputs.
        assert!(matches!(
            unwrap_ckc(&valid, &r1, &ar, &sk[..15]),
            Err(FairPlayError::Invalid(_))
        ));
        assert!(ckc_wrap_key(&r1, &ar[..15]).is_err());
        assert!(ckc_wrap_key(&[], &ar).is_err());
        assert!(ckc_wrap_key(&r1, &ar).is_ok());

        // ExtendedCK parser rejects truncated blocks, and unknown slab names
        // format as lowercase hex without a 0x prefix padding.
        assert!(parse_extended_ck(&[0u8; 71]).is_err());
        let unknown = CkcSlab {
            tag: 0x0102_0304_0506_0708,
            value: Vec::new(),
            total: 16,
        };
        assert_eq!(unknown.name(), "0x102030405060708");
    }

    // ---- SBSync tests mirroring sbsync_test.go ---------------------------

    #[test]
    fn sbsync_parity_vector() {
        let dsid: u64 = 0x3E843A243;
        let mid18 = hx("3b28f739c3319708347dde1836c1ab6eb66a");
        let in60 = hx("dd61854cd4fb516f8730127ea7349bc41117d0ff5ef0b1619a99642e3444fddb9605dad7b298b01a632298e58850b4ea8769dfd0df0e68a010d2cfa3");
        let ctx: Vec<u8> = (1..=12u8).collect();
        let n4 = hx("11223344");
        let mut t8 = Vec::with_capacity(48);
        for i in 0..48u8 {
            t8.push(i.wrapping_mul(7).wrapping_add(3));
        }
        let t9 = hx("0000000000000000000000006b14b636");
        let t10 = hx("0000000432d0d3a3d82c81e42e3a3b6ceef70ceae324099486c37d74dcf3e3c8f612628bf43f4dcd472cd2db2c8ddc4b97a709b5a0dd1d86668d6f41861e33f8676812a8118f612a533f4c9bb9605a7c4173c7b6cce775d14dde661b3fefa97304e35a66290f46");
        let t11 = hx("000000006b3c4334");

        let mut pads_owned: Vec<Vec<u8>> = Vec::new();
        for (i, spec) in SBSYNC_TLV_SPECS.iter().enumerate() {
            let len = spec.padded_len - spec.default_vlen;
            pads_owned.push(vec![(i + 1) as u8; len]);
        }

        let input = SbsSyncInput {
            dsid,
            sync_type: SBSYNC_SYNC_TYPE_TRACK,
            profile_data: &in60,
            machine_id18: &mid18,
            context: Some(&ctx),
            timestamp: Some(1_700_000_000),
            nonce4: Some(&n4),
            tlv8: Some(&t8),
            tlv9: Some(&t9),
            tlv10: Some(&t10),
            tlv11: Some(&t11),
            tlv12: None,
            tlv13: None,
            tlv_pads: Some(&pads_owned),
            bootstrap: false,
        };
        let mut rand = |_: &mut [u8]| -> Result<(), FairPlayError> {
            Err(FairPlayError::Random(
                "unexpected entropy draw in fixed-vector test".to_string(),
            ))
        };

        let keys = derive_sbsync_keys(&ctx, dsid, &mid18).expect("derive keys");
        assert_eq!(
            hex_encode(&keys.h20),
            "d3d60b98551d0048581e800bd982d39aec6ae5f6"
        );
        assert_eq!(
            hex_encode(&keys.mac_key),
            "fa5d8a63a73c8cb5acc47d44d01bdd3f2a10c337"
        );
        assert_eq!(
            hex_encode(&keys.raw_k16),
            "f49adb7bfe8a0577f8d7b7e9c3a06aa5"
        );

        let pkt = build_sbsync(&input, &mut rand).expect("build sbsync");
        assert_eq!(pkt.len(), SBSYNC_PACKET_LEN);
        assert_eq!(
            sha256_hex(&pkt),
            "5b19aceff57ced4eb1b2eb487dd9ba2de150868d6540875451666b39cfe94eb2"
        );

        let dec = decrypt_sbsync(&pkt, dsid, &mid18).expect("decrypt sbsync");
        assert!(dec.header_ok && dec.mac_ok && !dec.bootstrap);
        assert_eq!(dec.tlvs.len(), 14);
        for tv in &dec.tlvs {
            assert!(tv.tag_ok, "TLV #{} tag mismatch", tv.index);
        }
    }

    #[test]
    fn sbsync_dynamic_roundtrip() {
        let dsid: u64 = 1_234_567_890;
        let mid18 = machine_id18_from_guid(
            "2c3362d531abd4c8b7ad8024e64f1d0a63ca.00000000000000.00000000000000.56630dc1f5028e.00000000000000.00000000000000",
        )
        .expect("machine id");
        assert_eq!(hex_encode(&mid18), "2c3362d531abd4c8b7ad8024e64f1d0a63ca");
        let in60: Vec<u8> = (1..=60u8).collect();
        let input = SbsSyncInput::new(dsid, SBSYNC_SYNC_TYPE_TRACK, &in60, &mid18);
        let mut rand = counter_rand();
        let pkt = build_sbsync(&input, &mut rand).expect("build");
        assert_eq!(pkt.len(), SBSYNC_PACKET_LEN);
        let dec = decrypt_sbsync(&pkt, dsid, &mid18).expect("decrypt");
        assert!(dec.header_ok && dec.mac_ok && !dec.bootstrap);
        assert_eq!(dec.tlvs.len(), 14);
        for tv in &dec.tlvs {
            assert!(
                tv.tag_ok && tv.plen_ok && tv.vlen_default_ok,
                "TLV #{}",
                tv.index
            );
        }
        let ts = read_u64_be(&dec.tlvs[5].value);
        let expiry = read_u64_be(&dec.tlvs[11].value);
        assert_eq!(expiry, ts.wrapping_add(SBSYNC_FSI_EXPIRY_WINDOW_SECONDS));
    }

    #[test]
    fn sbsync_bootstrap_golden() {
        let pad_hex = [
            "b3bf17e2880a79be5513853b",
            "a072da805346696b",
            "79d1ad4abfd05877765c00b3",
            "ac38cbe524a8aef45d0a4716",
            "b33d90f52daa9600a6e52596",
            "ef4b2fcb99483f56",
            "ed228f00",
            "fc7debe09d3fa05ab048d8bf",
            "bb41cb9704d2edac23b9d8f074716749",
            "3e5a5a42d57609b6205a7215008cc0aa",
            "c084f81812df68fac97ad4a75695e2",
            "b8f5e39a204a5431",
            "095b32d56bbf7003cd0d43e7ec0ffb34",
            "7dec91f7a5370abd22bb41a3",
        ];
        let pads_owned: Vec<Vec<u8>> = pad_hex.iter().map(|s| hx(s)).collect();
        let dsid: u64 = 8_535_518_152_350_292_711;
        let in60 = hx("688bd5d7ee9faa0f75d861dacc597a7475b952619ef6f1ef1b92392a9f034bdc73191eecaaf565a956c4c7adbe0ddadf87b9abc7141c4b7a053be5e5");
        let mid18 = hx("5a775c7a14b088ec4f84110593938b5df8bc");
        let ctx = hx("3e1428d58de50ce7a4a7c7f1");
        let n4 = hx("ce9e9d8b");
        let t8 = hx("803dd2dc064e1d78ea53abb120e895ec171f29741819b7230695c547f457dd3401973f022c284adeb5b9a71248dabd71");

        let input = SbsSyncInput {
            dsid,
            sync_type: SBSYNC_SYNC_TYPE_TRACK,
            profile_data: &in60,
            machine_id18: &mid18,
            context: Some(&ctx),
            timestamp: Some(218_632_771),
            nonce4: Some(&n4),
            tlv8: Some(&t8),
            tlv9: None,
            tlv10: None,
            tlv11: None,
            tlv12: None,
            tlv13: None,
            tlv_pads: Some(&pads_owned),
            bootstrap: true,
        };
        let mut rand = |_: &mut [u8]| -> Result<(), FairPlayError> {
            Err(FairPlayError::Random(
                "unexpected entropy draw in fixed-vector test".to_string(),
            ))
        };
        let pkt = build_sbsync(&input, &mut rand).expect("build bootstrap");
        assert_eq!(pkt.len(), SBSYNC_BOOTSTRAP_PACKET_LEN);
        assert_eq!(
            sha256_hex(&pkt),
            "f2bdff841779a81162678a19e669fa2802a531f353c45d267bbb0cce591743e3"
        );
        let dec = decrypt_sbsync(&pkt, dsid, &mid18).expect("decrypt bootstrap");
        assert!(dec.header_ok && dec.mac_ok && dec.bootstrap);
        assert_eq!(dec.plaintext.len(), SBSYNC_BOOTSTRAP_PLAINTEXT_LEN);
        assert_eq!(dec.tlvs.len(), 14);
        assert_eq!(
            sha256_hex(&dec.plaintext),
            "31082aed46e629e67605bb90cb30d091a7f4b3c5b52789f08ee50ac03860699f"
        );
        for tv in &dec.tlvs {
            assert!(
                tv.tag_ok && tv.plen_ok && tv.vlen_default_ok,
                "TLV {} flags tag={} plen={} vlen={}",
                tv.index,
                tv.tag_ok,
                tv.plen_ok,
                tv.vlen_default_ok
            );
        }
        let mut bad = pkt.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let tampered = decrypt_sbsync(&bad, dsid, &mid18)
            .expect("tampered MAC still returns Ok with mac_ok=false");
        assert!(!tampered.mac_ok);
    }

    #[test]
    fn sbsync_rejects_malformed_inputs() {
        let in60 = vec![0u8; 60];
        let mid18 = vec![0u8; 18];
        let base = SbsSyncInput::new(1, SBSYNC_SYNC_TYPE_TRACK, &in60, &mid18);
        let mut rand = counter_rand();

        let short_in60 = vec![0u8; 59];
        let mut bad = base;
        bad.profile_data = &short_in60;
        assert!(build_sbsync(&bad, &mut rand).is_err());

        let short_mid = vec![0u8; 17];
        let mut bad = base;
        bad.machine_id18 = &short_mid;
        assert!(build_sbsync(&bad, &mut rand).is_err());

        let short_ctx = vec![0u8; 11];
        let mut bad = base;
        bad.context = Some(&short_ctx);
        assert!(build_sbsync(&bad, &mut rand).is_err());

        let short_n4 = vec![0u8; 3];
        let mut bad = base;
        bad.nonce4 = Some(&short_n4);
        assert!(build_sbsync(&bad, &mut rand).is_err());

        let short_t8 = vec![0u8; 47];
        let mut bad = base;
        bad.tlv8 = Some(&short_t8);
        assert!(build_sbsync(&bad, &mut rand).is_err());

        let huge_t10 = vec![0u8; 113];
        let mut bad = base;
        bad.tlv10 = Some(&huge_t10);
        assert!(build_sbsync(&bad, &mut rand).is_err());

        let long_t13 = vec![0u8; 17];
        let mut bad = base;
        bad.tlv13 = Some(&long_t13);
        assert!(build_sbsync(&bad, &mut rand).is_err());

        let pads13 = vec![Vec::new(); 13];
        let mut bad = base;
        bad.tlv_pads = Some(&pads13);
        assert!(build_sbsync(&bad, &mut rand).is_err());

        let mut pads_wrong = vec![Vec::new(); 14];
        pads_wrong[0] = vec![0u8; 1]; // TLV0 pad should be 12 bytes
        let mut bad = base;
        bad.tlv_pads = Some(&pads_wrong);
        assert!(build_sbsync(&bad, &mut rand).is_err());

        // Decrypt and plaintext parser malformed cases.
        assert!(decrypt_sbsync(&vec![0u8; 707], 1, &mid18).is_err());
        assert!(parse_sbsync_plaintext(&vec![0u8; 10], false).is_err());
        assert!(parse_sbsync_plaintext(&vec![0u8; 672], false).is_err());

        // GUID extraction errors (sbsync.go:82-100).
        assert!(machine_id18_from_guid("").is_err());
        assert!(machine_id18_from_guid("   ").is_err());
        assert!(machine_id18_from_guid("abcd").is_err());
        let bad_hex = "z".repeat(36);
        assert!(machine_id18_from_guid(&bad_hex).is_err());
        let short_guid = "2c3362d531abd4c8b7ad8024e64f1d0a63c"; // 35 chars
        assert!(machine_id18_from_guid(short_guid).is_err());
    }

    // ---- KBSync tests mirroring kbsync_test.go ----------------------------

    struct KbCase {
        dsid: u64,
        tx: u32,
        hw: &'static str,
        ctx: &'static str,
        p48: &'static str,
        t16: &'static str,
        r1: u32,
        r52: u32,
        n31: u32,
        ik: &'static str,
        mk: &'static str,
        pkt: &'static str,
    }

    const KB_CASES: [KbCase; 4] = [
        KbCase {
            dsid: 4112186219150287748,
            tx: 1,
            hw: "bc8aac14e4c7933d3a27aa3500ad9388366b",
            ctx: "508121d1d0d36b97ce095a9d",
            p48: "03714238a9916317612ed0f47bbf118a65e390ef524f31fd19fe2d208ed6960902fa7997e244a645d4032cb31fcee8a5",
            t16: "806320a8aa80d2686d67725897aea4a1",
            r1: 2131068740,
            r52: 2355028102,
            n31: 721772554,
            ik: "9449bbfe503a377373832ef3146968a7",
            mk: "9688fb5dce958a69029eea546a540cfa",
            pkt: "00040004508121d1d0d36b97ce095a9def6ea17387b869faae913103a87aadc14da5fa539cba74d50020baa64b27b93498eafc2c82858e3ba7f2bebd8eeaf2956c64c1ea1af8d19d71a0853567dd9eb4acc224da482ccc781b446b91c4614f964f85e178b72ff6b5afc9f05d9d79258335a44857def93275538bb0be890d24f2b43edbf2822b6ea779e245a8512e42638e270c263ff859b669471c91cbcf53c740650481",
        },
        KbCase {
            dsid: 3289587124486192800,
            tx: 1,
            hw: "1a1bbf92de4d93faca068ffab7f45146a6299188",
            ctx: "4e6e29e78f9872922b1777ff",
            p48: "a5df1c9b4c77aa916f8bafbeca610b0334ea5a25e22b6e80bf5dc946aecc10d4fca86b7941115510a448b0e08508219e",
            t16: "de12cb18ee952ea991e9ee7e50324980",
            r1: 1457005007,
            r52: 3199928792,
            n31: 560351226,
            ik: "8837538d2579436b1ed1fd337b268658",
            mk: "8af6132ebbd6fe716fcc3994051be205",
            pkt: "000400044e6e29e78f9872922b1777ff05a02911042a2840b994ad5e1bb690051a1fc5e5fe3da4b57edbcb6f1af82b0343823ec6235002b6914750b2971bde96bb3eba274e8bd03378064b76bd60aee7f649509dd5ea223f5dfe1dce97f2f21d913947f7e5efb1ec9b437b083da748948f00fb7cf067a0d90800e8dbfd9bcc60bc500bfcc620a07aa33b2754c7d26c43e5c19b1222e47cc40a7822c88c09c546bf124b97",
        },
        KbCase {
            dsid: 8207858570795945532,
            tx: 7,
            hw: "a768e97fc56e128bc380f3c695db6e480b067c52",
            ctx: "7c68816612727b5a03c04534",
            p48: "75c30c84a029a4ed464abeb6f065575ac7d6542a2dcc11d05493d95a60222f6d735fdbe1c5cafa9cd2491fffcefd7ffc",
            t16: "109be4867c2454f3b5c3acc874d07aa2",
            r1: 1772349861,
            r52: 3577315725,
            n31: 1792898238,
            ik: "9f4ac6217827ca9852745cf7a66fc75f",
            mk: "9d8b8682e688778223699850d852a302",
            pkt: "000400047c68816612727b5a03c04534fb57b4d13095347e94523b6442a2b9c0857d954a8baeb8c0df78505709883a2c8b05bcc232ac5ba86ce09de2d9fd10e91a574cff56c6346c204fcd035a0d004fe681286c9676d7f8160d62f109a0c6764cbcea9d7883fbfae4ff6b05da12cde4cc42d0933bdb06e5087ddbb851cefad942b6c1180691f2526041b9610a3cfafc5db9117ef16ce5ed8722dc041d30f2af5af404c5",
        },
        KbCase {
            dsid: 3448740474006299877,
            tx: 7,
            hw: "ec0548fd4875",
            ctx: "3e12b9d294507e8faa51c6a2",
            p48: "aa92f7010576736c6ca2a409d850e079f82e1ed7a2ab2f4e7d612e4dadfd0a67e59aaa7125b5ca9ec42d26b727029104",
            t16: "6dda7fdc89deb017972fab2de86476a1",
            r1: 324744276,
            r52: 866960146,
            n31: 1633420467,
            ik: "86dcfbe5d9740dad5401483cddf7a8bb",
            mk: "841dbb4647dbb0b7251c8c9ba3cacce6",
            pkt: "000400043e12b9d294507e8faa51c6a2b2d2b796f1e19f448fb809e51fcbbaa9376c5227a65f2e71c43e9344166f979081412b2539f085b3eb5b98e5834203f95f042e92ccaf3ecb02bdbc430ac81f6fa5dab3a53c0b70312e4acb77db16162f1c0af4a0ca33a066565d7ed0395292b20b6c4df6bd5af36572ba2efdcdcc7ee2b9ce639f7c02aeb85a0e93567402abc2575477e9d1335ee7ee3404e25d73e8104463dfbd",
        },
    ];

    #[test]
    fn kbsync_vector_parity() {
        for (idx, tc) in KB_CASES.iter().enumerate() {
            let hw = hx(tc.hw);
            let ctx = hx(tc.ctx);
            let p48 = hx(tc.p48);
            let t16 = hx(tc.t16);

            let keys = derive_kbsync_keys(tc.dsid, &hw, &ctx).expect("derive kbsync keys");
            assert_eq!(hex_encode(&keys.inner_key), tc.ik, "case {idx} inner key");
            assert_eq!(hex_encode(&keys.mac_key), tc.mk, "case {idx} mac key");

            let mut input = KbSyncInput::new(tc.dsid, &hw);
            input.context = Some(&ctx);
            input.tx_type = tc.tx;
            input.rand1 = Some(tc.r1);
            input.rand52 = Some(tc.r52);
            input.nonce31 = Some(tc.n31);
            input.payload48 = Some(&p48);
            input.trailer16 = Some(&t16);
            let mut rand = |_: &mut [u8]| -> Result<(), FairPlayError> {
                Err(FairPlayError::Random(
                    "unexpected entropy draw in fixed-vector test".to_string(),
                ))
            };
            let pkt = build_kbsync(&input, &mut rand).expect("build kbsync");
            assert_eq!(hex_encode(&pkt), tc.pkt, "case {idx} packet");
            assert!(verify_kbsync(&pkt, tc.dsid, &hw), "case {idx} verify");
            let dec = decrypt_kbsync(&pkt, tc.dsid, &hw).expect("decrypt kbsync");
            assert_eq!(dec.tx_type, tc.tx);
            assert_eq!(&dec.payload48[..], &p48[..]);
            assert_eq!(&dec.trailer16[..], &t16[..]);
            assert_eq!(dec.padded1_val, 1);
            assert_eq!(dec.padded52_val, 52);
            assert_eq!(dec.padded1_rand, tc.r1 & 0x03FF_FFFF);
            assert_eq!(dec.padded52_rand, tc.r52 & 0x001F_FFFF);
            assert_eq!(dec.nonce31, tc.n31 & 0x7FFF_FFFF);
            assert_eq!(dec.fixed_magic, KBSYNC_FIXED_MAGIC);
            assert_eq!(&dec.context[..], &ctx[..]);
            assert_eq!(&dec.header[..], &KBSYNC_HEADER[..]);
            assert_eq!(dec.record_length, 0x69);
            assert_eq!(dec.magic_hi, 0x0149);
            assert_eq!(dec.zero8, [0u8; 8]);
            assert_eq!(dec.field42, 0x0042);
            assert_eq!(dec.tlv_tag, 0x0006);
            assert_eq!(dec.tlv_len, 0x0004);
            assert_eq!(dec.sub_len, 0x0000_0041);
            assert_eq!(dec.sub_version, 0x01);
            assert_eq!(dec.padding19, [0u8; 19]);
        }
    }

    #[test]
    fn kbsync_prepare_body_matches_golden() {
        let hw = hx("bc8aac14e4c7933d3a27aa3500ad9388366b");
        let ctx = hx("508121d1d0d36b97ce095a9d");
        let body = prepare_kbsync_key_body(&hw, &ctx).expect("prepare body");
        let want = "bd62746e024b9379bd2a6421c132124fb8b66a6234c68d0be41ecd6f4935918673bf9fbd38a9868cba425b4cf23ec9e96075f8057dbcbaff40344b4832e11189adad5d152e4d46bee04eed5d2f0af5c5cf03725909cc7cd7535b2848f2ca282add0054334157a9db24bddef35ae154e426f4b6665ccf287611729cc5e5e0339ce5be6067ecea4c0dd64a87bc0a94d36aa995d3b80c4629c789059274ec227fce20187dc5d0ea920c55d4f1c40afb3fcc836acee0a7b97be6b3df727c2c39c22597dbb490e165a89076d7e22d451d711d925c4697ec24f22f6da9448ac44c0b9433def61859cb6b15e0f846f43cd77185795d434c744ef8bf82c9c71bfa8f81";
        assert_eq!(hex_encode(&body), want);
    }

    #[test]
    fn kbsync_padded_integer_roundtrip() {
        assert_eq!(padded_integer(0, 0).expect("pad0"), 0x0800_0000);
        assert_eq!(padded_integer(52, 0).expect("pad52"), 0x3000_0034);
        assert_eq!(
            padded_integer(52, 0xFFFF_FFFF).expect("pad52 masked"),
            0x37FF_FFF4
        );
        for &(val, rnd) in &[
            (0u32, 0u32),
            (1, 0xFFFF_FFFF),
            (52, 0),
            (52, 0xFFFF_FFFF),
            (127, 0x1234_5678),
            ((1 << 27) - 1, 0xFFFF_FFFF),
        ] {
            let word = padded_integer(val, rnd).expect("encode");
            let (decoded_val, decoded_rand) = decode_padded_integer(word).expect("decode");
            assert_eq!(decoded_val, val);
            let width = if val == 0 {
                1u32
            } else {
                32 - val.leading_zeros()
            };
            let expected_rand = (rnd.wrapping_shl(width) & 0x07FF_FFFF) >> width;
            assert_eq!(decoded_rand, expected_rand);
        }
        assert!(padded_integer(1 << 27, 0).is_err());
        assert!(decode_padded_integer(0).is_err());
        assert!(decode_padded_integer(0xF800_0000).is_err());
    }

    #[test]
    fn kbsync_guid_and_default_random_path() {
        let g18 = hardware_from_guid("2c3362d531abd4c8b7ad8024e64f1d0a63ca.00000000000000")
            .expect("guid");
        assert_eq!(hex_encode(&g18), "2c3362d531abd4c8b7ad8024e64f1d0a63ca");
        assert_eq!(hardware_from_guid("ec0548fd4875").expect("6B").len(), 6);
        assert_eq!(hardware_from_guid(&"ab".repeat(20)).expect("20B").len(), 20);
        assert!(hardware_from_guid("").is_err());
        assert!(hardware_from_guid("abcd").is_err());
        assert!(hardware_from_guid(&"zz".repeat(18)).is_err());

        // Deterministic entropy that includes zero bytes, exercising nonzero
        // rejection sampling for context/payload/trailer.
        let mut state: u8 = 0;
        let mut rand = move |buf: &mut [u8]| -> Result<(), FairPlayError> {
            for b in buf.iter_mut() {
                *b = state;
                state = state.wrapping_add(1);
            }
            Ok(())
        };
        let hw = hx("bc8aac14e4c7933d3a27aa3500ad9388366b");
        let input = KbSyncInput::new(42, &hw);
        let pkt = build_kbsync(&input, &mut rand).expect("build random kbsync");
        assert!(verify_kbsync(&pkt, 42, &hw));
        let dec = decrypt_kbsync(&pkt, 42, &hw).expect("decrypt");
        assert_eq!(dec.tx_type, 1);
        assert_eq!(dec.padded1_val, 1);
        assert_eq!(dec.padded52_val, 52);
        assert!(dec.payload48.iter().all(|&b| b != 0));
        assert!(dec.trailer16.iter().all(|&b| b != 0));
        assert!(dec.context.iter().all(|&b| b != 0));
        assert!(dec.nonce31 <= 0x7FFF_FFFF);
    }

    #[test]
    fn kbsync_rejects_malformed_and_tampered_packets() {
        let tc = &KB_CASES[0];
        let hw = hx(tc.hw);
        let pkt = hx(tc.pkt);
        assert!(verify_kbsync(&pkt, tc.dsid, &hw));
        assert!(!verify_kbsync(&pkt, tc.dsid.wrapping_add(1), &hw));
        assert!(!verify_kbsync(&pkt, tc.dsid, &hw[..5]));

        let mut bad_header = pkt.clone();
        bad_header[0] ^= 1;
        assert!(!verify_kbsync(&bad_header, tc.dsid, &hw));
        assert!(decrypt_kbsync(&bad_header, tc.dsid, &hw).is_err());

        let mut bad_mac = pkt.clone();
        bad_mac[163] ^= 1;
        assert!(!verify_kbsync(&bad_mac, tc.dsid, &hw));
        assert!(matches!(
            decrypt_kbsync(&bad_mac, tc.dsid, &hw),
            Err(FairPlayError::Verify(_))
        ));
        assert!(decrypt_kbsync(&pkt[..163], tc.dsid, &hw).is_err());

        // Validation failures on build_kbsync with all entropy fixed so the
        // closure must not be called.
        let ctx = hx(tc.ctx);
        let p48 = hx(tc.p48);
        let t16 = hx(tc.t16);
        let mut input = KbSyncInput::new(tc.dsid, &hw);
        input.context = Some(&ctx);
        input.rand1 = Some(tc.r1);
        input.rand52 = Some(tc.r52);
        input.nonce31 = Some(tc.n31);
        input.payload48 = Some(&p48);
        input.trailer16 = Some(&t16);
        let mut rand = |_: &mut [u8]| -> Result<(), FairPlayError> {
            Err(FairPlayError::Random(
                "unexpected entropy draw in negative test".to_string(),
            ))
        };

        let mut bad = input;
        bad.dsid = 0;
        assert!(build_kbsync(&bad, &mut rand).is_err());

        let short_hw = vec![0u8; 5];
        let mut bad = input;
        bad.hardware = &short_hw;
        assert!(build_kbsync(&bad, &mut rand).is_err());

        let short_ctx = vec![0u8; 11];
        let mut bad = input;
        bad.context = Some(&short_ctx);
        assert!(build_kbsync(&bad, &mut rand).is_err());

        let short_p48 = vec![0u8; 47];
        let mut bad = input;
        bad.payload48 = Some(&short_p48);
        assert!(build_kbsync(&bad, &mut rand).is_err());

        let short_t16 = vec![0u8; 15];
        let mut bad = input;
        bad.trailer16 = Some(&short_t16);
        assert!(build_kbsync(&bad, &mut rand).is_err());
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(
            hex_encode(&md5_digest(b"")),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            hex_encode(&md5_digest(b"a")),
            "0cc175b9c0f1b6a831c399e269772661"
        );
        assert_eq!(
            hex_encode(&md5_digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hex_encode(&md5_digest(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            hex_encode(&md5_digest(b"The quick brown fox jumps over the lazy dog")),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }
}
