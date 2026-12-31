//! Pure-Rust FairPlay Streaming SPC v2 request builder.
//!
//! Ported from the Go reference in `fairplay/{spc.go,tllv.go,container.go,fields.go,
//! session_key.go,movieid.go}`. It builds the complete SPC v2 message consumed by
//! Apple Music's `/music/fps` endpoint and returns the session materials needed to
//! unwrap the matching CKC reply (`R1`, `AntiReplaySeed`, `SK`).
//!
//! Scope and parity notes:
//! * All multi-byte protocol integers are big-endian, matching Go `binary.BigEndian`.
//! * The SPC v2 header is 304 bytes: version, reserved, 16-byte data IV, 256-byte
//!   RSA-OAEP-SHA256 wrapped SPCK, SHA-1 of the selected leaf DER certificate, and the
//!   AES-128-CBC payload length followed by the 16-byte-aligned plaintext TLLV stream.
//! * The 19 semantic TLLV tags, decoy/padding layout, `ExtDeviceAuthBlock` (80-byte
//!   encrypted body in an 88-byte value with header `[0,0,0,2,0,0,0,0x50]`), 112-byte
//!   `SessionKeyR1`, 16-byte integrity, 21-byte `R2`, security level report, client
//!   capabilities and device info mirror `sampleDefaultLayout`/`buildTLLVStream`.
//! * `dFunc` uses the exact 27-byte tail, 47-round stage-3 S-box state machine, `K3`,
//!   and SHA-1; `derive_hu_from_config` keeps the Go default branch (`SHA1("0123456789ABCDEF")`)
//!   for the no-config path.
//! * RSA OAEP-SHA256 (empty label, MGF1-SHA256) and raw RSA public operation are
//!   implemented locally with `num-bigint`; no `rsa` or `x509` crate is used.
//! * Entropy is injected through `&mut dyn FnMut(&mut [u8]) -> Result<(), String>` so
//!   tests never depend on OS randomness. [`build_spc`] supplies `getrandom`.
//! * Secret session material (`SpcMaterials`) and the SPC buffer (`SpcArtifact::data`)
//!   are zeroized on drop and redacted from `Debug` output.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use num_bigint::BigUint;
use num_traits::Zero;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// SPC v2 container constants (container.go:15-24)
// ---------------------------------------------------------------------------

const SPC_V2_VERSION: u32 = 2;
const SPC_V2_RESERVED: u32 = 0;
const SPC_V2_HEADER_LEN: usize = 304;

const LEN_DATA_IV: usize = 16;
const LEN_SPCK: usize = 16;
const LEN_WRAPPED_KEY: usize = 256;
const LEN_CERT_HASH: usize = 20;

const RSA_MODULUS_LEN: usize = 256;
const RSA_EXPONENT: u32 = 65537;

// ---------------------------------------------------------------------------
// TLLV tags and fixed field constants (tllv.go:10-156)
// ---------------------------------------------------------------------------

const TAG_SECURITY_LEVEL_REPORT: u64 = 0xB18E_E16E_A50F_6C02;
const TAG_ANTI_REPLAY_SEED: u64 = 0x89C9_0F12_2041_06B2;
const TAG_ASSET_ID: u64 = 0x1BF7_F53F_5D5D_5A1F;
const TAG_TRANSACTION_ID: u64 = 0x47AA_7AD3_4405_77DE;
const TAG_PROTOCOL_VERSION_USED: u64 = 0x5D81_BCBC_C7F6_1703;
const TAG_PROTOCOL_VERSIONS_SUPPORTED: u64 = 0x67B8_FB79_ECCE_1A13;
const TAG_EXT_CLIENT_VERSION: u64 = 0x90AC_153D_ACFF_0416;
const TAG_EXT_DEVICE_AUTH_BLOCK: u64 = 0x82C2_A59E_989C_D817;
const TAG_RETURN_REQUEST: u64 = 0x19F9_D4E5_AB76_09CB;
const TAG_STREAMING_INDICATOR: u64 = 0xABB0_256A_3184_3974;
const TAG_EXT_BUILD_CAPABILITY: u64 = 0xA8F4_7E43_AF7E_84E8;
const TAG_MEDIA_PLAYBACK_STATE: u64 = 0xEB8E_FDF2_B25A_B3A0;
const TAG_EXT_SESSION_NONCE: u64 = 0xC392_EC58_91EF_A7D0;
const TAG_OFFLINE_SYNC: u64 = 0x7796_6DE1_DC10_83AD;
const TAG_CLIENT_CAPABILITIES: u64 = 0x9C02_AF32_53C0_7FB2;
const TAG_DEVICE_INFO: u64 = 0xD43F_C6AB_C596_AAE7;
const TAG_SESSION_KEY_R1_INTEGRITY: u64 = 0xB349_D480_9E91_0687;
const TAG_SESSION_KEY_R1: u64 = 0x3D1A_10B8_BFFA_C2EC;
const TAG_R2: u64 = 0x71B5_595A_C152_1133;

const ALL_SEMANTIC_TAGS: [u64; 19] = [
    TAG_SECURITY_LEVEL_REPORT,
    TAG_ANTI_REPLAY_SEED,
    TAG_ASSET_ID,
    TAG_TRANSACTION_ID,
    TAG_PROTOCOL_VERSION_USED,
    TAG_PROTOCOL_VERSIONS_SUPPORTED,
    TAG_EXT_CLIENT_VERSION,
    TAG_EXT_DEVICE_AUTH_BLOCK,
    TAG_RETURN_REQUEST,
    TAG_STREAMING_INDICATOR,
    TAG_EXT_BUILD_CAPABILITY,
    TAG_MEDIA_PLAYBACK_STATE,
    TAG_EXT_SESSION_NONCE,
    TAG_OFFLINE_SYNC,
    TAG_CLIENT_CAPABILITIES,
    TAG_DEVICE_INFO,
    TAG_SESSION_KEY_R1_INTEGRITY,
    TAG_SESSION_KEY_R1,
    TAG_R2,
];

const PLAYBACK_STATE_READY_TO_START: u32 = 0xF4DE_E5A2;

const CONST_SECURITY_LEVEL_REPORT: [u8; 20] = [
    0x00, 0x00, 0x00, 0x01, // version u32 = 1
    0x00, 0x00, 0x00, 0x00, // reserved u32 = 0
    0x32, 0xF0, 0x00, 0x49, 0x66, 0xA5, 0xC4, 0xF8,
    0x00, 0x00, 0x00, 0x00,
];
const CONST_PROTOCOL_VERSION_USED: [u8; 4] = [0, 0, 0, 1];
const CONST_PROTOCOL_VERSIONS_SUPPORTED: [u8; 4] = [0, 0, 0, 1];
const CONST_EXT_CLIENT_VERSION: [u8; 16] = [
    0, 0, 0, 0, 0, 0, 0, 1, // u64 = 1
    0, 0, 0, 0, 0, 0, 0, 10, // u64 = 10
];
const CONST_EXT_DEVICE_AUTH_HEADER: [u8; 8] = [0, 0, 0, 2, 0, 0, 0, 0x50];
const CONST_EXT_BUILD_CAPABILITY: [u8; 8] = [0x00, 0x00, 0x00, 0x01, 0x8A, 0x44, 0x7B, 0x20];
const CONST_OFFLINE_SYNC_VERSION: [u8; 4] = [0, 0, 0, 0];
const CONST_CLIENT_CAPABILITIES: [u8; 16] = [
    0, 0, 0, 0, 0, 0, 0, 0, // u64 = 0
    0, 0, 0, 0, 0, 0, 0, 0x5F, // u64 = 0x5F
];
const CONST_DEVICE_INFO: [u8; 16] = [
    0x61, 0xF5, 0x68, 0xA4, 0x79, 0x9C, 0xEF, 0x9B,
    0, 0, 0, 0, 0, 0, 0, 1,
];

// fields.go:11-18
const EXT_AUTH_KEY: [u8; 16] = [
    0xF7, 0x15, 0xC8, 0xFE, 0xBB, 0x21, 0x24, 0x3C,
    0x64, 0xC4, 0x56, 0x13, 0xCF, 0x92, 0x42, 0xD5,
];
const EXT_AUTH_IV: [u8; 16] = [
    0x3A, 0x27, 0xB2, 0x0F, 0xCB, 0x62, 0x67, 0x5A,
    0xF4, 0x9A, 0x43, 0xA8, 0x79, 0x17, 0x8F, 0x67,
];
const EXT_AUTH_CONST8: [u8; 8] = [0x0A, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06];

// session_key.go:16-43
const DFUNC_TAIL27: [u8; 27] = [
    0x80, 0xD3, 0x5C, 0xE9, 0x7A, 0x0F, 0xA8, 0x45, 0xE6, 0x8B, 0x34, 0xE1, 0x92, 0x47,
    0x00, 0xBD, 0x7E, 0x43, 0x0C, 0xD9, 0xAA, 0x7F, 0x58, 0x35, 0x16, 0xFB, 0xE4,
];
const DFUNC_STAGE3_INIT: [u8; 16] = [
    0x05, 0x06, 0x89, 0x9E, 0xDF, 0xBE, 0x48, 0x1C,
    0x97, 0x4F, 0x0A, 0xDD, 0x1B, 0x18, 0x72, 0xA5,
];
const DFUNC_K3: [u8; 16] = [
    0x2C, 0x27, 0x2C, 0xAB, 0x2D, 0x8C, 0x32, 0xFC,
    0xAC, 0xB3, 0xA4, 0xAA, 0x37, 0x53, 0x45, 0x63,
];
const DFUNC_STAGE3_SBOX: [u8; 256] = [
    0xFD, 0x64, 0x21, 0x0E, 0xBA, 0x8C, 0xBF, 0xD7, 0xEE, 0x79, 0x86, 0x63, 0x16, 0x2B, 0xCD, 0x7A,
    0xF5, 0x25, 0xC0, 0x14, 0xA5, 0x80, 0x52, 0x0B, 0xDC, 0xD8, 0xB7, 0x13, 0x7E, 0xC1, 0x2F, 0x2A,
    0x56, 0x04, 0x1B, 0x4C, 0xF8, 0x54, 0x2E, 0xCE, 0x3B, 0xA8, 0xE8, 0xF1, 0x03, 0x6B, 0xED, 0xFE,
    0x58, 0x37, 0x87, 0xDA, 0x93, 0xB6, 0xC9, 0x50, 0x0F, 0xA1, 0x35, 0x60, 0x66, 0x72, 0x6A, 0xDF,
    0x32, 0x94, 0x42, 0xE3, 0x78, 0xE5, 0x5F, 0xB0, 0x19, 0xD9, 0xF0, 0x15, 0x17, 0xB1, 0xEA, 0xA9,
    0x71, 0x73, 0x0D, 0x77, 0x31, 0x92, 0xCC, 0x44, 0xE2, 0xF9, 0x7C, 0x05, 0x9E, 0x97, 0x9D, 0xC8,
    0xC3, 0x06, 0x5D, 0x43, 0x5C, 0x85, 0x6F, 0xBC, 0x3D, 0xF3, 0xD2, 0xAB, 0x09, 0x00, 0x5B, 0x51,
    0x1C, 0xB8, 0x5A, 0xE4, 0x83, 0x38, 0xC2, 0xD3, 0xA7, 0x26, 0x8E, 0x70, 0xC7, 0x18, 0xCB, 0xBD,
    0x74, 0x2D, 0xBE, 0x7F, 0xEF, 0x57, 0xD1, 0x99, 0xE6, 0x6D, 0xE9, 0xD0, 0x9B, 0x40, 0xA3, 0xDD,
    0xCF, 0x90, 0x69, 0xCA, 0x48, 0xD4, 0xA6, 0xB9, 0x11, 0x8F, 0xB4, 0xAC, 0x7B, 0xD5, 0x59, 0xB2,
    0x84, 0x55, 0x67, 0x65, 0x91, 0x1E, 0x3F, 0x82, 0x1F, 0x1D, 0x07, 0x9F, 0x45, 0x8D, 0x34, 0xEB,
    0xE7, 0xC6, 0x88, 0x68, 0x36, 0x75, 0x53, 0x46, 0xAE, 0x89, 0xF7, 0x02, 0xF4, 0x41, 0x33, 0x98,
    0xC5, 0x12, 0xA4, 0xA2, 0xAD, 0x0A, 0x4D, 0x10, 0xB5, 0xFB, 0x08, 0xE0, 0x01, 0x95, 0x22, 0x3C,
    0xAF, 0x3E, 0x96, 0x29, 0x23, 0xFF, 0x49, 0xF6, 0xBB, 0xFA, 0xEC, 0x24, 0x9A, 0x0C, 0xE1, 0x20,
    0x6C, 0x61, 0x28, 0x9C, 0x2C, 0x76, 0xFC, 0xD6, 0x4E, 0xC4, 0x8B, 0xF2, 0x4F, 0x47, 0xDB, 0x4B,
    0x27, 0x4A, 0xDE, 0x30, 0x8A, 0xAA, 0x6E, 0xB3, 0x5E, 0x3A, 0xA0, 0x81, 0x39, 0x62, 0x7D, 0x1A,
];

// DER tags and RSA key OID.
const DER_TAG_INTEGER: u8 = 0x02;
const DER_TAG_BIT_STRING: u8 = 0x03;
const DER_TAG_NULL: u8 = 0x05;
const DER_TAG_OID: u8 = 0x06;
const DER_TAG_SEQUENCE: u8 = 0x30;
const DER_TAG_CONTEXT_0_CONSTRUCTED: u8 = 0xA0;
const RSA_ENCRYPTION_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors returned by the SPC v2 builder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpcError {
    /// Malformed or unexpected input (empty key URI/certificate, bad DER, ...).
    Invalid(String),
    /// Cryptographic primitive/self-check failure.
    Crypto(String),
    /// Entropy source failure.
    Random(String),
}

impl fmt::Display for SpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg) => write!(f, "invalid FairPlay SPC input: {msg}"),
            Self::Crypto(msg) => write!(f, "FairPlay SPC crypto failure: {msg}"),
            Self::Random(msg) => write!(f, "FairPlay SPC entropy failure: {msg}"),
        }
    }
}

impl std::error::Error for SpcError {}

fn invalid(msg: impl Into<String>) -> SpcError {
    SpcError::Invalid(msg.into())
}

fn crypto(msg: impl Into<String>) -> SpcError {
    SpcError::Crypto(msg.into())
}

fn random_error(msg: impl Into<String>) -> SpcError {
    SpcError::Random(msg.into())
}

// ---------------------------------------------------------------------------
// Public result types
// ---------------------------------------------------------------------------

/// Session materials extracted from the SPC's encrypted `SessionKeyR1` and TLLV.
///
/// `R1`, `AntiReplaySeed` and `SK` are exactly the inputs required by the FairPlay
/// CKC unwrap path for the corresponding server reply. Secret bytes are zeroized
/// on drop and redacted from `Debug` output.
#[derive(Clone)]
pub struct SpcMaterials {
    /// 44-byte `R1` from the decrypted `SessionKeyR1` (SPC's `R1` plaintext bytes).
    pub r1: [u8; 44],
    /// 16-byte TLLV `AntiReplaySeed`.
    pub anti_replay_seed: [u8; 16],
    /// 16-byte session key `SK`.
    pub sk: [u8; 16],
}

impl fmt::Debug for SpcMaterials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpcMaterials")
            .field("r1", &"<redacted>")
            .field("anti_replay_seed", &"<redacted>")
            .field("sk", &"<redacted>")
            .finish()
    }
}

impl Zeroize for SpcMaterials {
    fn zeroize(&mut self) {
        self.r1.zeroize();
        self.anti_replay_seed.zeroize();
        self.sk.zeroize();
    }
}

impl Drop for SpcMaterials {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Finished SPC v2 message and the session materials needed to unwrap its CKC reply.
pub struct SpcArtifact {
    pub data: Vec<u8>,
    pub materials: SpcMaterials,
}

impl fmt::Debug for SpcArtifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpcArtifact")
            .field("data_len", &self.data.len())
            .field("materials", &self.materials)
            .finish()
    }
}

impl Drop for SpcArtifact {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

// ---------------------------------------------------------------------------
// Byte/digest/AES helpers
// ---------------------------------------------------------------------------

fn read_u32_be(bytes: &[u8]) -> Result<u32, SpcError> {
    let array: [u8; 4] = bytes
        .try_into()
        .map_err(|_| invalid("truncated u32 field"))?;
    Ok(u32::from_be_bytes(array))
}

fn new_aes128(key: &[u8]) -> Result<Aes128, SpcError> {
    Aes128::new_from_slice(key).map_err(|_| {
        crypto(format!(
            "AES-128 key must be 16 bytes, got {}",
            key.len()
        ))
    })
}

fn aes_ecb_encrypt_block(key: &[u8], input: &[u8; 16]) -> Result<[u8; 16], SpcError> {
    let cipher = new_aes128(key)?;
    let mut block = GenericArray::clone_from_slice(input);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block[..]);
    Ok(out)
}

fn aes_cbc_encrypt(key: &[u8], iv: &[u8], plain: &[u8]) -> Result<Vec<u8>, SpcError> {
    if iv.len() != 16 {
        return Err(invalid(format!("CBC IV must be 16 bytes, got {}", iv.len())));
    }
    if plain.is_empty() || plain.len() % 16 != 0 {
        return Err(invalid(format!(
            "CBC plaintext length {} must be positive multiple of 16",
            plain.len()
        )));
    }
    let cipher = new_aes128(key)?;
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    let mut out = Vec::with_capacity(plain.len());
    for chunk in plain.chunks_exact(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        let mut ga = GenericArray::clone_from_slice(&block);
        cipher.encrypt_block(&mut ga);
        let mut ct = [0u8; 16];
        ct.copy_from_slice(&ga[..]);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    Ok(out)
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, SpcError> {
    if iv.len() != 16 {
        return Err(invalid(format!("CBC IV must be 16 bytes, got {}", iv.len())));
    }
    if ct.is_empty() || ct.len() % 16 != 0 {
        return Err(invalid(format!(
            "CBC ciphertext length {} must be positive multiple of 16",
            ct.len()
        )));
    }
    let cipher = new_aes128(key)?;
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks_exact(16) {
        let mut ga = GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut ga);
        let mut plain = [0u8; 16];
        for i in 0..16 {
            plain[i] = ga[i] ^ prev[i];
        }
        out.extend_from_slice(&plain);
        prev.copy_from_slice(chunk);
    }
    Ok(out)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let digest = Sha1::digest(data);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..]);
    out
}

fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..]);
    out
}

// ---------------------------------------------------------------------------
// Injectible entropy helpers
// ---------------------------------------------------------------------------

fn rng_error(err: String) -> SpcError {
    random_error(format!("entropy source failed: {err}"))
}

fn fill_random(
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
    len: usize,
) -> Result<Vec<u8>, SpcError> {
    let mut buf = vec![0u8; len];
    if let Err(err) = rng(&mut buf) {
        buf.zeroize();
        return Err(rng_error(err));
    }
    Ok(buf)
}

fn fill_random_array<const N: usize>(
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<[u8; N], SpcError> {
    let mut buf = [0u8; N];
    if let Err(err) = rng(&mut buf) {
        buf.zeroize();
        return Err(rng_error(err));
    }
    Ok(buf)
}

fn rand_u32(rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>) -> Result<u32, SpcError> {
    let bytes: [u8; 4] = fill_random_array(rng)?;
    Ok(u32::from_be_bytes(bytes))
}

fn rand_u64(rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>) -> Result<u64, SpcError> {
    let bytes: [u8; 8] = fill_random_array(rng)?;
    Ok(u64::from_be_bytes(bytes))
}

fn rand_byte(rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>) -> Result<u8, SpcError> {
    let bytes: [u8; 1] = fill_random_array(rng)?;
    Ok(bytes[0])
}

fn rand_int_range(
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
    lo: usize,
    hi: usize,
) -> Result<usize, SpcError> {
    let span = hi
        .checked_sub(lo)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| invalid("invalid random range"))?;
    if span <= 1 {
        return Ok(lo);
    }
    let span_u32 =
        u32::try_from(span).map_err(|_| invalid("random range exceeds u32 span"))?;
    let value = rand_u32(rng)?;
    Ok(lo + (value % span_u32) as usize)
}

// ---------------------------------------------------------------------------
// SHA-256 MGF1 and RSA-OAEP-SHA256 (container.go:130-136)
// ---------------------------------------------------------------------------

const SHA256_DIGEST_LEN: usize = 32;

fn mgf1_sha256(seed: &[u8], length: usize) -> Result<Vec<u8>, SpcError> {
    let capacity = length
        .checked_add(SHA256_DIGEST_LEN)
        .ok_or_else(|| invalid("MGF1 output length overflow"))?;
    let mut out = Vec::with_capacity(capacity);
    let mut counter: u32 = 0;
    while out.len() < length {
        let mut hasher = Sha256::new();
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        let digest = hasher.finalize();
        out.extend_from_slice(&digest);
        counter = counter
            .checked_add(1)
            .ok_or_else(|| crypto("MGF1 counter overflow"))?;
    }
    out.truncate(length);
    Ok(out)
}

fn oaep_encode_sha256(
    message: &[u8],
    seed: &[u8; SHA256_DIGEST_LEN],
    modulus_len: usize,
) -> Result<Vec<u8>, SpcError> {
    let h_len = SHA256_DIGEST_LEN;
    let min_len = 2 * h_len + 2;
    if modulus_len < min_len {
        return Err(invalid("RSA modulus too small for OAEP-SHA256"));
    }
    let max_message = modulus_len - min_len;
    if message.len() > max_message {
        return Err(invalid(format!(
            "OAEP-SHA256 message too long ({} > {})",
            message.len(),
            max_message
        )));
    }
    let db_len = modulus_len - h_len - 1;
    let l_hash = sha256_digest(b"");
    let mut db = vec![0u8; db_len];
    db[0..h_len].copy_from_slice(&l_hash);
    let msg_start = db_len - message.len();
    db[msg_start - 1] = 0x01;
    db[msg_start..].copy_from_slice(message);

    let mut db_mask = mgf1_sha256(seed, db_len)?;
    for (byte, mask) in db.iter_mut().zip(db_mask.iter()) {
        *byte ^= *mask;
    }
    let mut seed_mask = mgf1_sha256(&db, h_len)?;
    let mut em = vec![0u8; modulus_len];
    for i in 0..h_len {
        em[1 + i] = seed[i] ^ seed_mask[i];
    }
    em[1 + h_len..].copy_from_slice(&db);

    db.zeroize();
    db_mask.zeroize();
    seed_mask.zeroize();
    Ok(em)
}

fn rsa_public_raw(modulus: &[u8], exponent: u32, block: &[u8]) -> Result<Vec<u8>, SpcError> {
    if modulus.is_empty() {
        return Err(invalid("RSA modulus is empty"));
    }
    let n = BigUint::from_bytes_be(modulus);
    if n.is_zero() {
        return Err(invalid("RSA modulus is zero"));
    }
    let m = BigUint::from_bytes_be(block);
    if m >= n {
        return Err(invalid("RSA input >= modulus"));
    }
    let e = BigUint::from(exponent);
    let c = m.modpow(&e, &n);
    let bytes = c.to_bytes_be();
    if bytes.len() > modulus.len() {
        return Err(crypto("RSA output exceeds modulus length"));
    }
    let mut out = vec![0u8; modulus.len()];
    let start = modulus.len() - bytes.len();
    out[start..].copy_from_slice(&bytes);
    Ok(out)
}

fn rsa_oaep_sha256_encrypt(
    modulus: &[u8; RSA_MODULUS_LEN],
    message: &[u8; LEN_SPCK],
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<[u8; RSA_MODULUS_LEN], SpcError> {
    let mut seed: [u8; SHA256_DIGEST_LEN] = fill_random_array(rng)?;
    let encoded = oaep_encode_sha256(&message[..], &seed, RSA_MODULUS_LEN);
    seed.zeroize();
    let mut em = encoded?;
    let encrypted = rsa_public_raw(modulus, RSA_EXPONENT, &em);
    em.zeroize();
    let mut encrypted = encrypted?;
    if encrypted.len() != RSA_MODULUS_LEN {
        encrypted.zeroize();
        return Err(crypto(format!(
            "unexpected wrappedKey length {}",
            encrypted.len()
        )));
    }
    let mut out = [0u8; RSA_MODULUS_LEN];
    out.copy_from_slice(&encrypted);
    encrypted.zeroize();
    Ok(out)
}

// ---------------------------------------------------------------------------
// Minimal DER certificate parsing (container.go:36-103)
// ---------------------------------------------------------------------------

struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), SpcError> {
        let tag = *self
            .data
            .get(self.pos)
            .ok_or_else(|| invalid("truncated certificate DER"))?;
        self.pos += 1;
        let first = *self
            .data
            .get(self.pos)
            .ok_or_else(|| invalid("truncated certificate DER length"))?;
        self.pos += 1;
        let length = if first & 0x80 == 0 {
            first as usize
        } else {
            let count = (first & 0x7F) as usize;
            if count == 0 || count > 4 {
                return Err(invalid("malformed certificate DER length"));
            }
            let mut value = 0usize;
            for _ in 0..count {
                let byte = *self
                    .data
                    .get(self.pos)
                    .ok_or_else(|| invalid("truncated certificate DER length"))?;
                self.pos += 1;
                value = value
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(byte as usize))
                    .ok_or_else(|| invalid("malformed certificate DER length"))?;
            }
            value
        };
        let end = self
            .pos
            .checked_add(length)
            .ok_or_else(|| invalid("malformed certificate DER length"))?;
        if end > self.data.len() {
            return Err(invalid("truncated certificate DER"));
        }
        let contents = &self.data[self.pos..end];
        self.pos = end;
        Ok((tag, contents))
    }

    fn read_tag(&mut self, expected: u8) -> Result<&'a [u8], SpcError> {
        let (tag, contents) = self.read_tlv()?;
        if tag != expected {
            return Err(invalid(format!(
                "malformed certificate DER tag 0x{tag:02x}, expected 0x{expected:02x}"
            )));
        }
        Ok(contents)
    }
}

fn parse_der_positive_integer(bytes: &[u8]) -> Result<&[u8], SpcError> {
    let first = *bytes
        .first()
        .ok_or_else(|| invalid("malformed certificate integer"))?;
    if first & 0x80 != 0 {
        return Err(invalid("negative certificate integer"));
    }
    let mut start = 0usize;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    Ok(&bytes[start..])
}

enum ParsedCertKey {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    NonRsa,
}

fn parse_rsa_spki(spki_body: &[u8]) -> Result<ParsedCertKey, SpcError> {
    let mut spki = DerReader::new(spki_body);
    let alg_body = spki.read_tag(DER_TAG_SEQUENCE)?;
    let bit_string = spki.read_tag(DER_TAG_BIT_STRING)?;
    if !spki.is_empty() {
        return Err(invalid("trailing data in certificate public key info"));
    }

    let mut alg = DerReader::new(alg_body);
    let oid = alg.read_tag(DER_TAG_OID)?;
    if oid != RSA_ENCRYPTION_OID {
        return Ok(ParsedCertKey::NonRsa);
    }
    if !alg.is_empty() {
        let (tag, params) = alg.read_tlv()?;
        if tag != DER_TAG_NULL || !params.is_empty() {
            return Err(invalid("malformed certificate RSA parameters"));
        }
        if !alg.is_empty() {
            return Err(invalid("malformed certificate algorithm identifier"));
        }
    }

    let unused = *bit_string
        .first()
        .ok_or_else(|| invalid("malformed certificate public key bit string"))?;
    if unused != 0 {
        return Err(invalid("unsupported certificate public key bit string"));
    }
    let mut key_reader = DerReader::new(&bit_string[1..]);
    let rsa_body = key_reader.read_tag(DER_TAG_SEQUENCE)?;
    if !key_reader.is_empty() {
        return Err(invalid("trailing data in certificate RSA public key"));
    }
    let mut rsa = DerReader::new(rsa_body);
    let modulus_int = rsa.read_tag(DER_TAG_INTEGER)?;
    let exponent_int = rsa.read_tag(DER_TAG_INTEGER)?;
    if !rsa.is_empty() {
        return Err(invalid("trailing data in certificate RSA public key"));
    }
    let modulus = parse_der_positive_integer(modulus_int)?.to_vec();
    let exponent = parse_der_positive_integer(exponent_int)?.to_vec();
    Ok(ParsedCertKey::Rsa { modulus, exponent })
}

fn parse_cert_public_key(der: &[u8]) -> Result<ParsedCertKey, SpcError> {
    let mut top = DerReader::new(der);
    let cert_body = top.read_tag(DER_TAG_SEQUENCE)?;
    if !top.is_empty() {
        return Err(invalid("trailing data after certificate"));
    }

    let mut cert = DerReader::new(cert_body);
    let tbs_body = cert.read_tag(DER_TAG_SEQUENCE)?;
    let _signature_algorithm = cert.read_tag(DER_TAG_SEQUENCE)?;
    let _signature_value = cert.read_tag(DER_TAG_BIT_STRING)?;
    if !cert.is_empty() {
        return Err(invalid("trailing data in certificate"));
    }

    let mut tbs = DerReader::new(tbs_body);
    if tbs.peek_tag() == Some(DER_TAG_CONTEXT_0_CONSTRUCTED) {
        let version_body = tbs.read_tag(DER_TAG_CONTEXT_0_CONSTRUCTED)?;
        let mut version = DerReader::new(version_body);
        let _ = version.read_tag(DER_TAG_INTEGER)?;
        if !version.is_empty() {
            return Err(invalid("malformed certificate version"));
        }
    }
    let _serial = tbs.read_tag(DER_TAG_INTEGER)?;
    let _signature = tbs.read_tag(DER_TAG_SEQUENCE)?;
    let _issuer = tbs.read_tag(DER_TAG_SEQUENCE)?;
    let _validity = tbs.read_tag(DER_TAG_SEQUENCE)?;
    let _subject = tbs.read_tag(DER_TAG_SEQUENCE)?;
    let spki_body = tbs.read_tag(DER_TAG_SEQUENCE)?;
    parse_rsa_spki(spki_body)
}

fn split_der_certs<'a>(bundle: &'a [u8]) -> Result<Vec<(usize, &'a [u8])>, SpcError> {
    if bundle.is_empty() {
        return Err(invalid("empty certificate buffer"));
    }
    let mut certs = Vec::new();
    let mut offset = 0usize;
    let total = bundle.len();
    while offset < total {
        if offset + 2 > total || bundle[offset] != DER_TAG_SEQUENCE {
            return Err(invalid(format!(
                "expected ASN.1 SEQUENCE (0x30) at offset {offset}"
            )));
        }
        let len_byte = bundle[offset + 1];
        let elem_len = if len_byte & 0x80 != 0 {
            let num_octets = (len_byte & 0x7F) as usize;
            if num_octets == 0 || num_octets > 4 || offset + 2 + num_octets > total {
                return Err(invalid(format!("invalid DER length at offset {offset}")));
            }
            let mut body_len = 0usize;
            for i in 0..num_octets {
                body_len = body_len
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(bundle[offset + 2 + i] as usize))
                    .ok_or_else(|| invalid(format!("invalid DER length at offset {offset}")))?;
            }
            2usize
                .checked_add(num_octets)
                .and_then(|v| v.checked_add(body_len))
                .ok_or_else(|| invalid(format!("invalid DER length at offset {offset}")))?
        } else {
            2 + len_byte as usize
        };
        let end = offset
            .checked_add(elem_len)
            .ok_or_else(|| invalid(format!("DER certificate at offset {offset} extends beyond buffer")))?;
        if elem_len <= 2 || end > total {
            return Err(invalid(format!(
                "DER certificate at offset {offset} extends beyond buffer"
            )));
        }
        certs.push((offset, &bundle[offset..end]));
        offset = end;
    }
    Ok(certs)
}

struct LeafCertInfo {
    sha1: [u8; LEN_CERT_HASH],
    modulus: [u8; RSA_MODULUS_LEN],
}

fn select_leaf_cert(bundle: &[u8]) -> Result<LeafCertInfo, SpcError> {
    let certs = split_der_certs(bundle)?;
    let mut chosen: Option<LeafCertInfo> = None;
    for (index, &(offset, raw)) in certs.iter().enumerate() {
        let key = parse_cert_public_key(raw).map_err(|err| match err {
            SpcError::Invalid(msg) => {
                invalid(format!("parse X.509 cert[{index}] at offset {offset}: {msg}"))
            }
            other => other,
        })?;
        let (modulus_mag, exponent_mag) = match key {
            ParsedCertKey::NonRsa => continue,
            ParsedCertKey::Rsa { modulus, exponent } => (modulus, exponent),
        };
        if modulus_mag.len() != RSA_MODULUS_LEN || modulus_mag[0] & 0x80 == 0 {
            continue;
        }
        if exponent_mag.len() != 3 || exponent_mag[0] != 0x01 || exponent_mag[1] != 0x00 || exponent_mag[2] != 0x01 {
            return Err(invalid(
                "RSA certificate public exponent must be 65537",
            ));
        }
        let mut modulus = [0u8; RSA_MODULUS_LEN];
        modulus.copy_from_slice(&modulus_mag);
        chosen = Some(LeafCertInfo {
            sha1: sha1_digest(raw),
            modulus,
        });
    }
    chosen.ok_or_else(|| invalid("no RSA-2048 leaf certificate found in bundle"))
}

// ---------------------------------------------------------------------------
// TLLV layout sampling (fields.go:87-216)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PaddingBlockSpec {
    total: usize,
    vlen: usize,
    tag: u64,
}

struct StreamLayout {
    semantic_totals: HashMap<u64, usize>,
    gaps_before: Vec<Vec<PaddingBlockSpec>>,
    tail_gap: Vec<PaddingBlockSpec>,
    return_request_decoy_count: usize,
}

fn sample_semantic_pad_len(
    vlen: usize,
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<usize, SpcError> {
    let b = rand_byte(rng)?;
    let extra_blocks = (b % 12) as usize;
    let base_pad = 16 - (vlen % 16);
    Ok(base_pad + 16 * extra_blocks)
}

fn sample_gap_decoys(
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<Vec<PaddingBlockSpec>, SpcError> {
    let b = rand_byte(rng)?;
    let budget_blocks = (b % 25) as usize;
    if budget_blocks < 2 {
        return Ok(Vec::new());
    }
    let rem_byte = rand_byte(rng)?;
    let rem = (rem_byte % 16) as usize;
    let mut rem_blocks = budget_blocks;
    let mut out = Vec::new();
    while rem_blocks >= 2 {
        let max_body = rem_blocks - 1;
        let total_blocks = if rem_blocks <= 3 {
            max_body
        } else {
            let rb = rand_byte(rng)?;
            let mut k = 1 + (rb as usize % max_body);
            if rem_blocks - (1 + k) == 1 {
                k = max_body;
            }
            k
        };
        let vb = rand_byte(rng)?;
        let vlen_blocks = (vb as usize) % total_blocks;
        out.push(PaddingBlockSpec {
            total: total_blocks * 16,
            vlen: vlen_blocks * 16 + rem,
            tag: 0,
        });
        rem_blocks -= 1 + total_blocks;
    }
    Ok(out)
}

fn sample_default_layout(
    key_uri_len: usize,
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<StreamLayout, SpcError> {
    let sem_vlens: [usize; 19] = [
        20,          // 00 SecurityLevelReport
        16,          // 01 AntiReplaySeed
        key_uri_len, // 02 AssetID
        8,           // 03 TransactionID
        4,           // 04 ProtocolVersionUsed
        4,           // 05 ProtocolVersionsSupported
        16,          // 06 ExtClientVersion
        88,          // 07 ExtDeviceAuthBlock
        64,          // 08 ReturnRequest (3 fixed + 5 decoys)
        8,           // 09 StreamingIndicator
        8,           // 10 ExtBuildCapability
        16,          // 11 MediaPlaybackState
        8,           // 12 ExtSessionNonce
        40,          // 13 OfflineSync
        16,          // 14 ClientCapabilities
        16,          // 15 DeviceInfo
        16,          // 16 SessionKeyR1Integrity
        112,         // 17 SessionKeyR1
        21,          // 18 R2
    ];
    let mut semantic_totals: HashMap<u64, usize> = HashMap::with_capacity(19);
    let mut gaps_before: Vec<Vec<PaddingBlockSpec>> =
        (0..ALL_SEMANTIC_TAGS.len()).map(|_| Vec::new()).collect();
    let mut tail_gap: Vec<PaddingBlockSpec> = Vec::new();
    let mut pads_before_rr = 0usize;

    for (idx, tag) in ALL_SEMANTIC_TAGS.iter().enumerate() {
        let vlen = sem_vlens[idx];
        let pad_len = sample_semantic_pad_len(vlen, rng)?;
        let total = vlen
            .checked_add(pad_len)
            .ok_or_else(|| invalid("TLLV semantic total overflow"))?;
        semantic_totals.insert(*tag, total);
        let mut gap_pads = sample_gap_decoys(rng)?;
        if idx == 7 {
            while pads_before_rr + gap_pads.len() < 5 {
                let mut more = sample_gap_decoys(rng)?;
                if more.is_empty() {
                    let rb = rand_byte(rng)?;
                    more.push(PaddingBlockSpec {
                        total: 32,
                        vlen: (rb % 16) as usize,
                        tag: 0,
                    });
                }
                gap_pads.extend(more);
            }
        }
        let gap_len = gap_pads.len();
        if idx < 18 {
            gaps_before[idx + 1] = gap_pads;
        } else {
            tail_gap = gap_pads;
        }
        if idx < 8 {
            pads_before_rr += gap_len;
        }
    }

    Ok(StreamLayout {
        semantic_totals,
        gaps_before,
        tail_gap,
        return_request_decoy_count: 5,
    })
}

// ---------------------------------------------------------------------------
// TLLV stream building and parsing (tllv.go:186-570)
// ---------------------------------------------------------------------------

fn is_semantic_tag(tag: u64) -> bool {
    ALL_SEMANTIC_TAGS.contains(&tag)
}

fn align16_min(vlen: usize) -> Result<usize, SpcError> {
    if vlen == 0 {
        return Ok(16);
    }
    vlen
        .checked_add(15)
        .map(|v| v & !15usize)
        .ok_or_else(|| invalid("TLLV value length overflow"))
}

fn rand_decoy_tag(
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
    used: &mut HashSet<u64>,
) -> Result<u64, SpcError> {
    for attempt in 0..16u64 {
        let mut t = rand_u64(rng)?;
        if attempt > 0 {
            t ^= attempt.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
        if t == 0 || is_semantic_tag(t) || used.contains(&t) {
            continue;
        }
        used.insert(t);
        return Ok(t);
    }
    let mut t = 0x5A5A_5A5A_5A5A_5A5A_u64 ^ (used.len() as u64);
    loop {
        if t != 0 && !is_semantic_tag(t) && !used.contains(&t) {
            used.insert(t);
            return Ok(t);
        }
        t = t.wrapping_add(1);
    }
}

fn pack_tllv(
    tag: u64,
    val: &[u8],
    total: usize,
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<Vec<u8>, SpcError> {
    if total % 16 != 0 {
        return Err(invalid(format!(
            "TLLV 0x{tag:016x} total={total} not multiple of 16"
        )));
    }
    if total < val.len() {
        return Err(invalid(format!(
            "TLLV 0x{tag:016x} total={total} < vlen={}",
            val.len()
        )));
    }
    let total_u32 = u32::try_from(total)
        .map_err(|_| invalid(format!("TLLV 0x{tag:016x} total too large")))?;
    let vlen_u32 = u32::try_from(val.len())
        .map_err(|_| invalid(format!("TLLV 0x{tag:016x} value too large")))?;
    let out_len = 16usize
        .checked_add(total)
        .ok_or_else(|| invalid("TLLV block size overflow"))?;
    let mut out = vec![0u8; out_len];
    out[0..8].copy_from_slice(&tag.to_be_bytes());
    out[8..12].copy_from_slice(&total_u32.to_be_bytes());
    out[12..16].copy_from_slice(&vlen_u32.to_be_bytes());
    out[16..16 + val.len()].copy_from_slice(val);
    if total > val.len() {
        let pad = &mut out[16 + val.len()..16 + total];
        if let Err(err) = rng(pad) {
            out.zeroize();
            return Err(rng_error(err));
        }
    }
    Ok(out)
}

struct TllvStreamParams<'a> {
    key_uri: &'a str,
    movie_id: u64,
    now: u32,
    playback_state: u32,
    layout: &'a StreamLayout,
    ext_device_auth_body: &'a [u8; 80],
    session_key_r1_integrity: &'a [u8; 16],
    session_key_r1: &'a [u8; 112],
    r2: &'a [u8; 21],
}

fn build_tllv_stream(
    params: &TllvStreamParams<'_>,
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<Vec<u8>, SpcError> {
    let rr_decoy_count = if params.layout.return_request_decoy_count == 0 {
        5
    } else {
        params.layout.return_request_decoy_count
    };
    let playback_state = if params.playback_state == 0 {
        PLAYBACK_STATE_READY_TO_START
    } else {
        params.playback_state
    };

    let mut used_tags: HashSet<u64> = ALL_SEMANTIC_TAGS.iter().copied().collect();
    const RR_POS: usize = 8;
    let num_tags = ALL_SEMANTIC_TAGS.len();
    let mut rendered_gaps: Vec<Vec<u8>> = vec![Vec::new(); num_tags];
    let mut decoy_tags_before_rr: Vec<u64> = Vec::new();

    for i in 0..num_tags {
        let gap_specs = match params.layout.gaps_before.get(i) {
            Some(specs) => specs,
            None => continue,
        };
        let mut buf = Vec::new();
        for spec in gap_specs {
            let dtag = if spec.tag == 0 {
                rand_decoy_tag(rng, &mut used_tags)?
            } else {
                used_tags.insert(spec.tag);
                spec.tag
            };
            if i <= RR_POS {
                decoy_tags_before_rr.push(dtag);
            }
            let dval = if spec.vlen > 0 {
                fill_random(rng, spec.vlen)?
            } else {
                Vec::new()
            };
            let block = pack_tllv(dtag, &dval, spec.total, rng)?;
            buf.extend_from_slice(&block);
        }
        rendered_gaps[i] = buf;
    }

    let mut rr_decoys: Vec<u64> = Vec::new();
    let mut pool = decoy_tags_before_rr;
    while rr_decoys.len() < rr_decoy_count && !pool.is_empty() {
        let pick = rand_int_range(rng, 0, pool.len() - 1)?;
        rr_decoys.push(pool[pick]);
        pool.remove(pick);
    }
    while rr_decoys.len() < rr_decoy_count {
        let dtag = rand_decoy_tag(rng, &mut used_tags)?;
        rr_decoys.push(dtag);
    }

    let ext80 = params.ext_device_auth_body;
    if ext80.len() != 80 {
        return Err(invalid(format!(
            "ext_device_auth_body must be 80 bytes, got {}",
            ext80.len()
        )));
    }
    let r1_integrity = params.session_key_r1_integrity;
    if r1_integrity.len() != 16 {
        return Err(invalid(format!(
            "session_key_r1_integrity must be 16 bytes, got {}",
            r1_integrity.len()
        )));
    }
    let r1_val = params.session_key_r1;
    if r1_val.len() != 112 {
        return Err(invalid(format!(
            "session_key_r1 must be 112 bytes, got {}",
            r1_val.len()
        )));
    }
    let r2_val = params.r2;
    if r2_val.len() != 21 {
        return Err(invalid(format!(
            "r2 must be 21 bytes, got {}",
            r2_val.len()
        )));
    }

    let anti_replay = fill_random(rng, 16)?;
    let tx_id = fill_random(rng, 8)?;
    let stream_ind = fill_random(rng, 8)?;
    let ext_nonce = fill_random(rng, 8)?;
    let offline_rand = fill_random(rng, 36)?;

    let mut ext_auth_block = vec![0u8; 88];
    ext_auth_block[0..8].copy_from_slice(&CONST_EXT_DEVICE_AUTH_HEADER);
    ext_auth_block[8..88].copy_from_slice(ext80);

    let rr_len = rr_decoys
        .len()
        .checked_mul(8)
        .and_then(|v| v.checked_add(24))
        .ok_or_else(|| invalid("ReturnRequest value length overflow"))?;
    let mut rr_val = vec![0u8; rr_len];
    rr_val[0..8].copy_from_slice(&TAG_ASSET_ID.to_be_bytes());
    rr_val[8..16].copy_from_slice(&TAG_TRANSACTION_ID.to_be_bytes());
    rr_val[16..24].copy_from_slice(&TAG_EXT_SESSION_NONCE.to_be_bytes());
    for (i, tag) in rr_decoys.iter().enumerate() {
        let start = 24 + i * 8;
        rr_val[start..start + 8].copy_from_slice(&tag.to_be_bytes());
    }

    let mut media_playback = [0u8; 16];
    media_playback[0..4].copy_from_slice(&params.now.to_be_bytes());
    media_playback[4..8].copy_from_slice(&playback_state.to_be_bytes());
    media_playback[8..16].copy_from_slice(&params.movie_id.to_be_bytes());

    let mut offline_sync = [0u8; 40];
    offline_sync[0..4].copy_from_slice(&CONST_OFFLINE_SYNC_VERSION);
    offline_sync[4..40].copy_from_slice(&offline_rand);

    let sem_values: [&[u8]; 19] = [
        &CONST_SECURITY_LEVEL_REPORT[..],
        &anti_replay[..],
        params.key_uri.as_bytes(),
        &tx_id[..],
        &CONST_PROTOCOL_VERSION_USED[..],
        &CONST_PROTOCOL_VERSIONS_SUPPORTED[..],
        &CONST_EXT_CLIENT_VERSION[..],
        &ext_auth_block[..],
        &rr_val[..],
        &stream_ind[..],
        &CONST_EXT_BUILD_CAPABILITY[..],
        &media_playback[..],
        &ext_nonce[..],
        &offline_sync[..],
        &CONST_CLIENT_CAPABILITIES[..],
        &CONST_DEVICE_INFO[..],
        &r1_integrity[..],
        &r1_val[..],
        &r2_val[..],
    ];

    let mut out = Vec::new();
    for i in 0..num_tags {
        out.extend_from_slice(&rendered_gaps[i]);
        let tag = ALL_SEMANTIC_TAGS[i];
        let val = sem_values[i];
        let total = match params.layout.semantic_totals.get(&tag) {
            Some(&total) => total,
            None => {
                let extra = rand_int_range(rng, 0, 10)?;
                let base = align16_min(val.len())?;
                let extra_bytes = extra
                    .checked_mul(16)
                    .and_then(|v| base.checked_add(v))
                    .ok_or_else(|| invalid("TLLV semantic total overflow"))?;
                extra_bytes
            }
        };
        let block = pack_tllv(tag, val, total, rng)?;
        out.extend_from_slice(&block);
    }

    for spec in &params.layout.tail_gap {
        let dtag = if spec.tag == 0 {
            rand_decoy_tag(rng, &mut used_tags)?
        } else {
            used_tags.insert(spec.tag);
            spec.tag
        };
        let dval = if spec.vlen > 0 {
            fill_random(rng, spec.vlen)?
        } else {
            Vec::new()
        };
        let block = pack_tllv(dtag, &dval, spec.total, rng)?;
        out.extend_from_slice(&block);
    }

    Ok(out)
}

#[allow(dead_code)]
struct TllvBlock<'a> {
    tag: u64,
    total: usize,
    vlen: usize,
    value: &'a [u8],
    is_semantic: bool,
}

fn parse_tllv_stream<'a>(data: &'a [u8]) -> Result<Vec<TllvBlock<'a>>, SpcError> {
    let mut blocks = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let header_end = offset
            .checked_add(16)
            .ok_or_else(|| invalid("TLLV header offset overflow"))?;
        if header_end > data.len() {
            return Err(invalid(format!("truncated TLLV header at offset {offset}")));
        }
        let tag = u64::from_be_bytes(
            data[offset..offset + 8]
                .try_into()
                .map_err(|_| invalid("truncated TLLV tag"))?,
        );
        let total = u32::from_be_bytes(
            data[offset + 8..offset + 12]
                .try_into()
                .map_err(|_| invalid("truncated TLLV total"))?,
        ) as usize;
        let vlen = u32::from_be_bytes(
            data[offset + 12..offset + 16]
                .try_into()
                .map_err(|_| invalid("truncated TLLV vlen"))?,
        ) as usize;
        if total % 16 != 0 || total < vlen {
            return Err(invalid(format!(
                "invalid TLLV at offset {offset}: tag=0x{tag:016x} total={total} vlen={vlen} len={}",
                data.len()
            )));
        }
        let block_end = header_end
            .checked_add(total)
            .ok_or_else(|| invalid("TLLV block offset overflow"))?;
        if block_end > data.len() {
            return Err(invalid(format!(
                "invalid TLLV at offset {offset}: tag=0x{tag:016x} total={total} vlen={vlen} len={}",
                data.len()
            )));
        }
        let value = &data[header_end..header_end + vlen];
        blocks.push(TllvBlock {
            tag,
            total,
            vlen,
            value,
            is_semantic: is_semantic_tag(tag),
        });
        offset = block_end;
    }
    Ok(blocks)
}

// ---------------------------------------------------------------------------
// ExtDeviceAuthBlock (fields.go:20-77)
// ---------------------------------------------------------------------------

fn build_ext_device_auth_body(
    leaf_sha1: &[u8; LEN_CERT_HASH],
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<[u8; 80], SpcError> {
    let nonce16: [u8; 16] = fill_random_array(rng)?;
    let tail32: [u8; 32] = fill_random_array(rng)?;
    let mut pt80 = [0u8; 80];
    pt80[0..16].copy_from_slice(&nonce16);
    pt80[16..24].copy_from_slice(&EXT_AUTH_CONST8);
    pt80[24..44].copy_from_slice(leaf_sha1);
    pt80[44..48].copy_from_slice(&32u32.to_be_bytes());
    pt80[48..80].copy_from_slice(&tail32);
    let ct = aes_cbc_encrypt(&EXT_AUTH_KEY, &EXT_AUTH_IV, &pt80)?;
    pt80.zeroize();
    if ct.len() != 80 {
        return Err(crypto(format!(
            "unexpected ExtDeviceAuthBlock ciphertext length {}",
            ct.len()
        )));
    }
    let mut out = [0u8; 80];
    out.copy_from_slice(&ct);
    Ok(out)
}

fn verify_ext_device_auth_body(
    body80: &[u8; 80],
    leaf_sha1: &[u8; LEN_CERT_HASH],
) -> Result<(), SpcError> {
    let mut pt80 = aes_cbc_decrypt(&EXT_AUTH_KEY, &EXT_AUTH_IV, body80)?;
    if pt80.len() != 80 {
        pt80.zeroize();
        return Err(crypto("unexpected ExtDeviceAuthBlock plaintext length"));
    }
    let result = if pt80[16..24] != EXT_AUTH_CONST8 {
        Err(invalid("ExtDeviceAuthBlock const8 mismatch"))
    } else if read_u32_be(&pt80[44..48])? != 32 {
        Err(invalid("ExtDeviceAuthBlock tail_len != 32"))
    } else if pt80[24..44] != leaf_sha1[..] {
        Err(invalid("ExtDeviceAuthBlock certHash mismatch"))
    } else {
        Ok(())
    };
    pt80.zeroize();
    result
}

// ---------------------------------------------------------------------------
// SessionKeyR1 and dFunc (session_key.go:46-271)
// ---------------------------------------------------------------------------

fn d_func(r2: &[u8]) -> Result<[u8; 16], SpcError> {
    if r2.len() != 21 {
        return Err(invalid(format!("R2 must be 21 bytes, got {}", r2.len())));
    }
    let mut buf48 = [0u8; 48];
    buf48[..21].copy_from_slice(r2);
    buf48[21..].copy_from_slice(&DFUNC_TAIL27);

    let digest = Sha1::digest(&buf48[..]);
    let mut h16 = [0u8; 16];
    h16.copy_from_slice(&digest[..16]);

    let mut st = DFUNC_STAGE3_INIT;
    for i in 0..47 {
        let c = buf48[i];
        for j in 0..16 {
            st[j] = DFUNC_STAGE3_SBOX[(st[j] ^ c) as usize];
        }
    }
    let last = buf48[47];
    for j in 0..16 {
        st[j] ^= last;
    }

    let mut y = aes_ecb_encrypt_block(&DFUNC_K3, &h16)?;
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = y[i] ^ st[i];
    }
    buf48.zeroize();
    h16.zeroize();
    st.zeroize();
    y.zeroize();
    Ok(out)
}

fn derive_hu_from_config(config_hex: &str) -> [u8; 20] {
    if !config_hex.is_empty() {
        let trimmed = config_hex.trim();
        let lowered = trimmed.to_lowercase();
        let cleaned = lowered.strip_prefix("0x").unwrap_or(lowered.as_str());
        let upper = cleaned.to_uppercase();
        return sha1_digest(upper.as_bytes());
    }
    sha1_digest(b"0123456789ABCDEF")
}

fn build_session_key_r1(
    r2: &[u8; 21],
    sk: &[u8; 16],
    hu: &[u8; 20],
    r1: &[u8; 44],
    iv: &[u8; 16],
    integrity: &[u8; 16],
) -> Result<[u8; 112], SpcError> {
    let mut dask = d_func(r2)?;
    let mut pt96 = [0u8; 96];
    pt96[0..16].copy_from_slice(sk);
    pt96[16..36].copy_from_slice(hu);
    pt96[36..80].copy_from_slice(r1);
    pt96[80..96].copy_from_slice(integrity);
    let enc_result = aes_cbc_encrypt(&dask, iv, &pt96);
    dask.zeroize();
    pt96.zeroize();
    let mut ct96 = enc_result?;
    if ct96.len() != 96 {
        ct96.zeroize();
        return Err(crypto("unexpected SessionKeyR1 ciphertext length"));
    }
    let mut out = [0u8; 112];
    out[0..16].copy_from_slice(iv);
    out[16..112].copy_from_slice(&ct96);
    ct96.zeroize();
    Ok(out)
}

struct VerifiedSessionKeyR1 {
    valid: bool,
    r1: [u8; 44],
    sk: [u8; 16],
}

impl Drop for VerifiedSessionKeyR1 {
    fn drop(&mut self) {
        self.r1.zeroize();
        self.sk.zeroize();
    }
}

fn verify_session_key_r1(
    r2: &[u8],
    skr1: &[u8],
    integrity: &[u8],
) -> Result<VerifiedSessionKeyR1, SpcError> {
    if skr1.len() != 112 {
        return Err(invalid(format!(
            "SessionKeyR1 must be 112 bytes, got {}",
            skr1.len()
        )));
    }
    if integrity.len() != 16 {
        return Err(invalid(format!(
            "SessionKeyR1Integrity must be 16 bytes, got {}",
            integrity.len()
        )));
    }
    let mut dask = d_func(r2)?;
    let iv = &skr1[0..16];
    let ct = &skr1[16..112];
    let dec_result = aes_cbc_decrypt(&dask, iv, ct);
    dask.zeroize();
    let mut pt96 = dec_result?;
    if pt96.len() != 96 {
        pt96.zeroize();
        return Err(crypto("unexpected SessionKeyR1 plaintext length"));
    }
    let valid = pt96[80..96] == integrity[..];
    let mut r1 = [0u8; 44];
    r1.copy_from_slice(&pt96[36..80]);
    let mut sk = [0u8; 16];
    sk.copy_from_slice(&pt96[0..16]);
    pt96.zeroize();
    Ok(VerifiedSessionKeyR1 { valid, r1, sk })
}

// ---------------------------------------------------------------------------
// MovieID MT19937 generator (movieid.go)
// ---------------------------------------------------------------------------

const MT_N: usize = 624;
const MT_M: usize = 397;
const MT_MATRIX_A: u32 = 0x9908_B0DF;
const MT_UPPER_MASK: u32 = 0x8000_0000;
const MT_LOWER_MASK: u32 = 0x7FFF_FFFF;
const MT_INIT_MULT: u32 = 0x6C07_8965;
const MOVIE_ID_XOR: u8 = 0x47;

fn mt_init_state(seed: u32) -> [u32; MT_N] {
    let mut mt = [0u32; MT_N];
    mt[0] = seed;
    for i in 1..MT_N {
        let prev = mt[i - 1];
        mt[i] = MT_INIT_MULT
            .wrapping_mul(prev ^ (prev >> 30))
            .wrapping_add(i as u32);
    }
    mt
}

fn mt_twist(mt: &mut [u32; MT_N]) {
    for kk in 0..(MT_N - MT_M) {
        let y = (mt[kk] & MT_UPPER_MASK) | (mt[kk + 1] & MT_LOWER_MASK);
        let mag = if y & 1 != 0 { MT_MATRIX_A } else { 0 };
        mt[kk] = mt[kk + MT_M] ^ (y >> 1) ^ mag;
    }
    for kk in (MT_N - MT_M)..(MT_N - 1) {
        let y = (mt[kk] & MT_UPPER_MASK) | (mt[kk + 1] & MT_LOWER_MASK);
        let mag = if y & 1 != 0 { MT_MATRIX_A } else { 0 };
        mt[kk] = mt[kk - (MT_N - MT_M)] ^ (y >> 1) ^ mag;
    }
    let y = (mt[MT_N - 1] & MT_UPPER_MASK) | (mt[0] & MT_LOWER_MASK);
    let mag = if y & 1 != 0 { MT_MATRIX_A } else { 0 };
    mt[MT_N - 1] = mt[MT_M - 1] ^ (y >> 1) ^ mag;
}

fn mt_temper(mut y: u32) -> u32 {
    y ^= y >> 11;
    y ^= (y << 7) & 0x9D2C_5680;
    y ^= (y << 15) & 0xEFC6_0000;
    y ^= y >> 18;
    y
}

fn mix_entropy_seed(arc4: [u32; 3], gtod: [[u64; 2]; 2]) -> u32 {
    let mut acc = 0x811C_9DC5u32;
    let words = [
        arc4[0],
        arc4[1],
        arc4[2],
        gtod[0][0] as u32,
        (gtod[0][0] >> 32) as u32,
        gtod[0][1] as u32,
        gtod[1][0] as u32,
        (gtod[1][0] >> 32) as u32,
        gtod[1][1] as u32,
    ];
    for (idx, word) in words.iter().enumerate() {
        acc ^= word.wrapping_add((idx as u32).wrapping_mul(0x9E37_79B9));
        acc = acc.wrapping_mul(MT_INIT_MULT).wrapping_add(1);
    }
    acc
}

struct MovieIdGenerator {
    mt: [u32; MT_N],
    mti: usize,
}

fn new_movie_id_generator_seeded(seed: u32) -> MovieIdGenerator {
    MovieIdGenerator {
        mt: mt_init_state(seed),
        mti: 0,
    }
}

impl MovieIdGenerator {
    fn next_movie_id(&mut self) -> u64 {
        let mut out = [0u8; 8];
        let mut pos: isize = 7;
        while pos >= 0 {
            mt_twist(&mut self.mt);
            if self.mti >= MT_N {
                self.mti = 0;
            }
            let w = mt_temper(self.mt[self.mti]);
            self.mti += 1;
            for shift in (0..32usize).step_by(8) {
                let b = ((w >> shift) as u8) ^ MOVIE_ID_XOR;
                if b == 0 {
                    continue;
                }
                out[pos as usize] = b;
                pos -= 1;
                if pos < 0 {
                    break;
                }
            }
        }
        u64::from_be_bytes(out)
    }
}

#[cfg(test)]
fn generate_movie_id_seeded(seed: u32) -> u64 {
    new_movie_id_generator_seeded(seed).next_movie_id()
}

fn generate_movie_id_with_rng(
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<u64, SpcError> {
    let raw: [u8; 12] = fill_random_array(rng)?;
    let arc4 = [
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
    ];
    let time_words: [u8; 32] = fill_random_array(rng)?;
    let mut gtod = [[0u64; 2]; 2];
    for pair in 0..2 {
        for half in 0..2 {
            let start = pair * 16 + half * 8;
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&time_words[start..start + 8]);
            gtod[pair][half] = u64::from_le_bytes(bytes);
        }
    }
    let seed = mix_entropy_seed(arc4, gtod);
    Ok(new_movie_id_generator_seeded(seed).next_movie_id())
}

// ---------------------------------------------------------------------------
// SPC container build/parse (container.go:105-239)
// ---------------------------------------------------------------------------

fn build_spc_container(
    tllv_bytes: &[u8],
    leaf: &LeafCertInfo,
    spck: &[u8; LEN_SPCK],
    data_iv: &[u8; LEN_DATA_IV],
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<Vec<u8>, SpcError> {
    if tllv_bytes.is_empty() || tllv_bytes.len() % 16 != 0 {
        return Err(invalid(format!(
            "tllv length {} must be positive multiple of 16",
            tllv_bytes.len()
        )));
    }
    let wrapped_key = rsa_oaep_sha256_encrypt(&leaf.modulus, spck, rng)?;
    if wrapped_key.len() != LEN_WRAPPED_KEY {
        return Err(crypto(format!(
            "unexpected wrappedKey length {}",
            wrapped_key.len()
        )));
    }
    let payload = aes_cbc_encrypt(spck, data_iv, tllv_bytes)?;
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| invalid("SPC payload too large"))?;
    let total_len = SPC_V2_HEADER_LEN
        .checked_add(payload.len())
        .ok_or_else(|| invalid("SPC container size overflow"))?;
    let mut out = vec![0u8; total_len];
    out[0..4].copy_from_slice(&SPC_V2_VERSION.to_be_bytes());
    out[4..8].copy_from_slice(&SPC_V2_RESERVED.to_be_bytes());
    out[8..24].copy_from_slice(data_iv);
    out[24..280].copy_from_slice(&wrapped_key);
    out[280..300].copy_from_slice(&leaf.sha1);
    out[300..304].copy_from_slice(&payload_len.to_be_bytes());
    out[304..].copy_from_slice(&payload);
    Ok(out)
}

#[allow(dead_code)]
struct ParsedSpcContainer<'a> {
    version: u32,
    reserved: u32,
    data_iv: &'a [u8],
    wrapped_key: &'a [u8],
    cert_hash: &'a [u8],
    payload_len: u32,
    payload: &'a [u8],
    plaintext_tllv: Vec<u8>,
}

fn parse_spc_container<'a>(
    data: &'a [u8],
    expected_cert_sha1: Option<&[u8; LEN_CERT_HASH]>,
    spck: Option<&[u8; LEN_SPCK]>,
) -> Result<ParsedSpcContainer<'a>, SpcError> {
    if data.len() < SPC_V2_HEADER_LEN {
        return Err(invalid(format!(
            "SPC buffer too short ({} < {})",
            data.len(),
            SPC_V2_HEADER_LEN
        )));
    }
    let version = read_u32_be(&data[0..4])?;
    let reserved = read_u32_be(&data[4..8])?;
    let data_iv = &data[8..24];
    let wrapped_key = &data[24..280];
    let cert_hash = &data[280..300];
    let payload_len = read_u32_be(&data[300..304])?;
    let payload = &data[SPC_V2_HEADER_LEN..];

    if version != SPC_V2_VERSION {
        return Err(invalid(format!("unsupported SPC version {version}")));
    }
    if reserved != SPC_V2_RESERVED {
        return Err(invalid(format!("non-zero SPC reserved field {reserved}")));
    }
    if payload_len == 0 || payload_len % 16 != 0 {
        return Err(invalid(format!("invalid SPC payload length {payload_len}")));
    }
    let payload_len_usize = usize::try_from(payload_len)
        .map_err(|_| invalid("SPC payload length does not fit usize"))?;
    if payload_len_usize != payload.len() {
        return Err(invalid(format!(
            "SPC payload length mismatch ({} != {})",
            payload_len,
            payload.len()
        )));
    }
    if let Some(expected) = expected_cert_sha1 {
        if cert_hash != &expected[..] {
            return Err(invalid("SPC certHash does not match leaf certificate"));
        }
    }

    let mut plaintext_tllv = Vec::new();
    if let Some(key) = spck {
        plaintext_tllv = aes_cbc_decrypt(key, data_iv, payload)?;
    }

    Ok(ParsedSpcContainer {
        version,
        reserved,
        data_iv,
        wrapped_key,
        cert_hash,
        payload_len,
        payload,
        plaintext_tllv,
    })
}

fn parse_spc_materials(spc_bytes: &[u8], spck: &[u8; LEN_SPCK]) -> Result<SpcMaterials, SpcError> {
    let parsed = parse_spc_container(spc_bytes, None, Some(spck))?;
    if parsed.plaintext_tllv.is_empty() {
        return Err(invalid("SPC plaintext TLLV is empty"));
    }
    let blocks = parse_tllv_stream(&parsed.plaintext_tllv)?;
    let mut sem: HashMap<u64, &[u8]> = HashMap::new();
    for block in &blocks {
        if block.is_semantic {
            sem.insert(block.tag, block.value);
        }
    }
    let anti_replay = *sem
        .get(&TAG_ANTI_REPLAY_SEED)
        .ok_or_else(|| invalid("SPC missing AntiReplaySeed TLLV"))?;
    let skr1 = *sem
        .get(&TAG_SESSION_KEY_R1)
        .ok_or_else(|| invalid("SPC missing SessionKeyR1 TLLV"))?;
    let r2 = *sem
        .get(&TAG_R2)
        .ok_or_else(|| invalid("SPC missing R2 TLLV"))?;
    let r1_integrity = *sem
        .get(&TAG_SESSION_KEY_R1_INTEGRITY)
        .ok_or_else(|| invalid("SPC missing SessionKeyR1Integrity TLLV"))?;
    if anti_replay.len() != 16 || skr1.len() != 112 || r2.len() != 21 || r1_integrity.len() != 16 {
        return Err(invalid("SPC missing required session TLLVs"));
    }
    let decoded = verify_session_key_r1(r2, skr1, r1_integrity)?;
    if !decoded.valid {
        return Err(crypto("SessionKeyR1 integrity mismatch"));
    }
    let mut out = SpcMaterials {
        r1: [0u8; 44],
        anti_replay_seed: [0u8; 16],
        sk: [0u8; 16],
    };
    out.r1.copy_from_slice(&decoded.r1);
    out.anti_replay_seed.copy_from_slice(anti_replay);
    out.sk.copy_from_slice(&decoded.sk);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Public build API
// ---------------------------------------------------------------------------

fn current_unix_u32() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as u32)
        .unwrap_or(0)
}

struct BuildSecrets {
    r2: [u8; 21],
    sk: [u8; 16],
    hu: [u8; 20],
    r1: [u8; 44],
    r1_iv: [u8; 16],
    r1_integrity: [u8; 16],
    spck: [u8; 16],
    data_iv: [u8; 16],
}

impl BuildSecrets {
    fn new() -> Self {
        Self {
            r2: [0u8; 21],
            sk: [0u8; 16],
            hu: [0u8; 20],
            r1: [0u8; 44],
            r1_iv: [0u8; 16],
            r1_integrity: [0u8; 16],
            spck: [0u8; 16],
            data_iv: [0u8; 16],
        }
    }
}

impl Drop for BuildSecrets {
    fn drop(&mut self) {
        self.r2.zeroize();
        self.sk.zeroize();
        self.hu.zeroize();
        self.r1.zeroize();
        self.r1_iv.zeroize();
        self.r1_integrity.zeroize();
        self.spck.zeroize();
        self.data_iv.zeroize();
    }
}

fn build_spc_inner(
    cert_bundle: &[u8],
    key_uri: &str,
    adam_id: u64,
    now_ts: u32,
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<SpcArtifact, SpcError> {
    if key_uri.is_empty() {
        return Err(invalid("key_uri must not be empty"));
    }
    if cert_bundle.is_empty() {
        return Err(invalid("cert_der must not be empty"));
    }
    // Go `tllvStreamParams` carries `AdamID` for SPC v3/client profiles, but the
    // SPC v2 TLLV stream emits the `skd://` key URI as `AssetID` and does not
    // otherwise encode the numeric adam id.
    let _ = adam_id;

    let leaf = select_leaf_cert(cert_bundle)?;
    let mut secrets = BuildSecrets::new();
    secrets.r2 = fill_random_array::<21>(rng)?;
    secrets.sk = fill_random_array::<16>(rng)?;
    secrets.hu = derive_hu_from_config("");
    secrets.r1 = fill_random_array::<44>(rng)?;
    secrets.r1_iv = fill_random_array::<16>(rng)?;
    secrets.r1_integrity = fill_random_array::<16>(rng)?;

    let skr1 = build_session_key_r1(
        &secrets.r2,
        &secrets.sk,
        &secrets.hu,
        &secrets.r1,
        &secrets.r1_iv,
        &secrets.r1_integrity,
    )?;
    let r1_check = verify_session_key_r1(&secrets.r2, &skr1, &secrets.r1_integrity)?;
    if !r1_check.valid {
        return Err(invalid("SessionKeyR1 self-check failed"));
    }
    drop(r1_check);

    secrets.spck = fill_random_array::<16>(rng)?;
    secrets.data_iv = fill_random_array::<16>(rng)?;

    let movie_id = generate_movie_id_with_rng(rng)?;
    let ext80 = build_ext_device_auth_body(&leaf.sha1, rng)?;
    verify_ext_device_auth_body(&ext80, &leaf.sha1)?;
    let layout = sample_default_layout(key_uri.len(), rng)?;
    let mut tllv = build_tllv_stream(
        &TllvStreamParams {
            key_uri,
            movie_id,
            now: now_ts,
            playback_state: 0,
            layout: &layout,
            ext_device_auth_body: &ext80,
            session_key_r1_integrity: &secrets.r1_integrity,
            session_key_r1: &skr1,
            r2: &secrets.r2,
        },
        rng,
    )?;
    let spc_bytes = build_spc_container(
        &tllv,
        &leaf,
        &secrets.spck,
        &secrets.data_iv,
        rng,
    )?;

    let mut parsed = parse_spc_container(&spc_bytes, Some(&leaf.sha1), Some(&secrets.spck))?;
    if parsed.plaintext_tllv != tllv {
        parsed.plaintext_tllv.zeroize();
        return Err(crypto("SPC AES-128-CBC round-trip mismatch"));
    }
    parsed.plaintext_tllv.zeroize();
    drop(parsed);

    let materials = parse_spc_materials(&spc_bytes, &secrets.spck)?;
    tllv.zeroize();

    Ok(SpcArtifact {
        data: spc_bytes,
        materials,
    })
}

/// Build an SPC v2 request using caller-supplied entropy.
///
/// The callback must fill the entire provided buffer or return an error; it is used
/// for all random protocol material (including layout padding and decoys), making
/// this entry point suitable for deterministic tests.
#[allow(dead_code)]
pub(crate) fn build_spc_with_rng(
    cert_bundle: &[u8],
    key_uri: &str,
    adam_id: u64,
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), String>,
) -> Result<SpcArtifact, SpcError> {
    build_spc_inner(cert_bundle, key_uri, adam_id, current_unix_u32(), rng)
}

/// Build a complete, self-verified SPC v2 request using OS entropy.
///
/// `cert_bundle` is one or more concatenated DER X.509 certificates (for example the
/// Apple FPS cert bundle); the last RSA-2048 certificate with exponent 65537 is used
/// as the leaf. `key_uri` is the `skd://` asset key URI. Returns the SPC bytes plus
/// the session materials (`R1`, `AntiReplaySeed`, `SK`) needed to unwrap the CKC reply.
pub fn build_spc(
    cert_bundle: &[u8],
    key_uri: &str,
    adam_id: u64,
) -> Result<SpcArtifact, SpcError> {
    build_spc_at(cert_bundle, key_uri, adam_id, current_unix_u32())
}

/// Builds an SPC v2 request using OS entropy and a caller-supplied timestamp
/// (the runtime passes the server-synced Store clock).
pub(crate) fn build_spc_at(
    cert_bundle: &[u8],
    key_uri: &str,
    adam_id: u64,
    now_ts: u32,
) -> Result<SpcArtifact, SpcError> {
    build_spc_inner(
        cert_bundle,
        key_uri,
        adam_id,
        now_ts,
        &mut |buf: &mut [u8]| -> Result<(), String> {
            getrandom::getrandom(buf).map_err(|err| format!("getrandom failed: {err}"))
        },
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn decode_hex(input: &str) -> Vec<u8> {
        let bytes = input.as_bytes();
        assert!(bytes.len() % 2 == 0, "odd hex length");
        let nibble = |byte: u8| -> u8 {
            match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                other => panic!("invalid hex byte {other}"),
            }
        };
        bytes
            .chunks_exact(2)
            .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
            .collect()
    }

    fn encode_hex(data: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(data.len() * 2);
        for &byte in data {
            out.push(DIGITS[(byte >> 4) as usize] as char);
            out.push(DIGITS[(byte & 0x0F) as usize] as char);
        }
        out
    }

    fn deterministic_rng(seed: u64) -> impl FnMut(&mut [u8]) -> Result<(), String> {
        let mut state = seed | 1;
        move |buf: &mut [u8]| {
            for byte in buf.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = (state >> 24) as u8;
            }
            Ok(())
        }
    }

    fn der_tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(tag);
        if contents.len() < 128 {
            out.push(contents.len() as u8);
        } else {
            let bytes = (contents.len() as u64).to_be_bytes();
            let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
            let len_bytes = &bytes[start..];
            out.push(0x80 | len_bytes.len() as u8);
            out.extend_from_slice(len_bytes);
        }
        out.extend_from_slice(contents);
        out
    }

    fn der_uint(magnitude: &[u8]) -> Vec<u8> {
        let mut contents = Vec::new();
        if magnitude.is_empty() || magnitude[0] & 0x80 != 0 {
            contents.push(0);
        }
        contents.extend_from_slice(magnitude);
        der_tlv(DER_TAG_INTEGER, &contents)
    }

    fn test_rsa_modulus() -> Vec<u8> {
        let mut modulus = vec![0u8; 256];
        for (i, byte) in modulus.iter_mut().enumerate() {
            *byte = ((i * 7 + 3) & 0xFF) as u8;
        }
        modulus[0] = 0x80; // 2048-bit modulus (top bit set)
        modulus
    }

    fn test_cert_der(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
        let rsa_pub = der_tlv(
            DER_TAG_SEQUENCE,
            &[der_uint(modulus), der_uint(exponent)].concat(),
        );
        let algorithm = der_tlv(
            DER_TAG_SEQUENCE,
            &[
                der_tlv(DER_TAG_OID, RSA_ENCRYPTION_OID),
                der_tlv(DER_TAG_NULL, &[]),
            ]
            .concat(),
        );
        let mut bit_string_contents = vec![0u8];
        bit_string_contents.extend_from_slice(&rsa_pub);
        let spki = der_tlv(
            DER_TAG_SEQUENCE,
            &[
                algorithm,
                der_tlv(DER_TAG_BIT_STRING, &bit_string_contents),
            ]
            .concat(),
        );
        let version = der_tlv(
            DER_TAG_CONTEXT_0_CONSTRUCTED,
            &der_tlv(DER_TAG_INTEGER, &[2]),
        );
        let empty_seq = der_tlv(DER_TAG_SEQUENCE, &[]);
        let mut tbs_contents = Vec::new();
        tbs_contents.extend_from_slice(&version);
        tbs_contents.extend_from_slice(&der_uint(&[1]));
        for _ in 0..4 {
            tbs_contents.extend_from_slice(&empty_seq);
        }
        tbs_contents.extend_from_slice(&spki);
        // Include optional extensions [3] after the SPKI to exercise the minimal
        // parser's handling of trailing TBS fields present in real leaf certs.
        tbs_contents.extend_from_slice(&der_tlv(0xA3, &der_tlv(DER_TAG_SEQUENCE, &[])));
        let tbs = der_tlv(DER_TAG_SEQUENCE, &tbs_contents);
        let cert = der_tlv(
            DER_TAG_SEQUENCE,
            &[
                tbs,
                empty_seq,
                der_tlv(DER_TAG_BIT_STRING, &[0, 0]),
            ]
            .concat(),
        );
        cert
    }

    fn test_leaf() -> (Vec<u8>, LeafCertInfo) {
        let cert = test_cert_der(&test_rsa_modulus(), &[0x01, 0x00, 0x01]);
        let leaf = select_leaf_cert(&cert).expect("test leaf certificate");
        (cert, leaf)
    }

    struct TestStream {
        tllv: Vec<u8>,
        r2: [u8; 21],
        r1: [u8; 44],
        sk: [u8; 16],
        integrity: [u8; 16],
        anti_replay: [u8; 16],
        ext80: [u8; 80],
        key_uri: String,
        movie_id: u64,
        now: u32,
    }

    fn build_test_stream(leaf: &LeafCertInfo) -> TestStream {
        let mut rng = deterministic_rng(0x1020_3040_5060_7080);
        let r2: [u8; 21] = fill_random_array(&mut rng).expect("r2");
        let sk: [u8; 16] = fill_random_array(&mut rng).expect("sk");
        let hu = derive_hu_from_config("");
        let r1: [u8; 44] = fill_random_array(&mut rng).expect("r1");
        let r1_iv: [u8; 16] = fill_random_array(&mut rng).expect("r1 iv");
        let integrity: [u8; 16] = fill_random_array(&mut rng).expect("integrity");
        let skr1 = build_session_key_r1(&r2, &sk, &hu, &r1, &r1_iv, &integrity)
            .expect("session key r1");
        let check = verify_session_key_r1(&r2, &skr1, &integrity).expect("verify");
        assert!(check.valid);
        assert_eq!(&check.r1[..], &r1[..]);
        assert_eq!(&check.sk[..], &sk[..]);
        drop(check);

        let ext80 = build_ext_device_auth_body(&leaf.sha1, &mut rng).expect("ext body");
        verify_ext_device_auth_body(&ext80, &leaf.sha1).expect("verify ext body");

        let key_uri = "skd://itunes.apple.com/P000000000/s1/e1".to_string();
        let layout = sample_default_layout(key_uri.len(), &mut rng).expect("layout");
        let now = 1_700_000_000u32;
        let movie_id = generate_movie_id_with_rng(&mut rng).expect("movie id");
        let tllv = build_tllv_stream(
            &TllvStreamParams {
                key_uri: &key_uri,
                movie_id,
                now,
                playback_state: 0,
                layout: &layout,
                ext_device_auth_body: &ext80,
                session_key_r1_integrity: &integrity,
                session_key_r1: &skr1,
                r2: &r2,
            },
            &mut rng,
        )
        .expect("tllv");
        let blocks = parse_tllv_stream(&tllv).expect("parse tllv");
        let anti_replay = blocks
            .iter()
            .find(|block| block.is_semantic && block.tag == TAG_ANTI_REPLAY_SEED)
            .map(|block| {
                let mut value = [0u8; 16];
                value.copy_from_slice(block.value);
                value
            })
            .expect("anti replay seed");
        TestStream {
            tllv,
            r2,
            r1,
            sk,
            integrity,
            anti_replay,
            ext80,
            key_uri,
            movie_id,
            now,
        }
    }

    #[test]
    fn d_func_matches_go_vectors() {
        let vectors = [
            (
                "000d1a2734414e5b6875828f9ca9b6c3d0ddeaf704",
                "386fc032f786ca10c0a0f99215ad92e5",
            ),
            (
                "25323f4c596673808d9aa7b4c1cedbe8f5020f1c29",
                "9923b852c37791b65603d1ec5e86480f",
            ),
            (
                "4a5764717e8b98a5b2bfccd9e6f3000d1a2734414e",
                "acc57fe3971a3a119907773cd4293de7",
            ),
        ];
        for (r2_hex, want_hex) in vectors {
            let r2 = decode_hex(r2_hex);
            let got = d_func(&r2).expect("dFunc");
            assert_eq!(encode_hex(&got), want_hex);
        }
        assert!(d_func(&[0u8; 20]).is_err());
        assert!(d_func(&[0u8; 22]).is_err());
        assert!(d_func(&[]).is_err());
    }

    #[test]
    fn derive_hu_matches_go_default_and_normalization() {
        assert_eq!(
            derive_hu_from_config(""),
            sha1_digest(b"0123456789ABCDEF")
        );
        assert_eq!(
            derive_hu_from_config(" 0xabcdef "),
            sha1_digest(b"ABCDEF")
        );
        assert_eq!(
            derive_hu_from_config("0Xbadc0de"),
            sha1_digest(b"BADC0DE")
        );
        assert_eq!(
            derive_hu_from_config("   "),
            sha1_digest(b"")
        );
    }

    #[test]
    fn movie_id_matches_go_vectors() {
        let vectors = [
            (0u32, 0x076f_88c6_cb38_4debu64),
            (1, 0x70bc_dd09_2d86_b362),
            (7, 0x5cbd_e29b_54cf_b7e8),
            (42, 0x6877_3a9e_18a6_9b21),
            (305_419_896, 0x9e4f_05e3_81d0_d404),
        ];
        for (seed, want) in vectors {
            let got = generate_movie_id_seeded(seed);
            assert_eq!(got, want, "seed {seed}");
            assert!(got.to_be_bytes().iter().all(|&byte| byte != 0));
        }
    }

    #[test]
    fn oaep_sha256_encoding_and_small_rsa_vectors() {
        let seed = [0x42u8; 32];
        let message = *b"0123456789abcdef";
        let em = oaep_encode_sha256(&message, &seed, RSA_MODULUS_LEN).expect("oaep encode");
        assert_eq!(em.len(), RSA_MODULUS_LEN);
        assert_eq!(em[0], 0);

        let masked_seed = &em[1..33];
        let masked_db = &em[33..256];
        let seed_mask = mgf1_sha256(masked_db, 32).expect("seed mask");
        let recovered_seed: Vec<u8> = masked_seed
            .iter()
            .zip(seed_mask.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(&recovered_seed[..], &seed[..]);

        let db_mask = mgf1_sha256(&recovered_seed, 223).expect("db mask");
        let db: Vec<u8> = masked_db
            .iter()
            .zip(db_mask.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(&db[0..32], &sha256_digest(b"")[..]);
        assert!(db[32..206].iter().all(|&byte| byte == 0));
        assert_eq!(db[206], 0x01);
        assert_eq!(&db[207..223], &message[..]);

        assert!(oaep_encode_sha256(&[0u8; 191], &seed, RSA_MODULUS_LEN).is_err());
        assert!(oaep_encode_sha256(&[], &seed, 64).is_err());

        // Textbook RSA example: p=61, q=53, n=3233, e=17, m=65 -> c=2790.
        let n: [u8; 2] = [0x0C, 0xA1];
        let c = rsa_public_raw(&n, 17, &[65]).expect("small rsa");
        assert_eq!(c, vec![0x0Au8, 0xE6]);

        let mgf = mgf1_sha256(b"seed", 40).expect("mgf1");
        let mut expected = sha256_digest(b"seed\x00\x00\x00\x00").to_vec();
        expected.extend_from_slice(&sha256_digest(b"seed\x00\x00\x00\x01"));
        assert_eq!(&mgf[..], &expected[..40]);
    }

    #[test]
    fn select_leaf_cert_skips_non_2048_and_uses_last_rsa_2048() {
        let small_modulus = vec![0x80u8; 128];
        let non_2048 = test_cert_der(&small_modulus, &[0x01, 0x00, 0x01]);
        let (leaf_der, _) = test_leaf();
        let mut bundle = Vec::new();
        bundle.extend_from_slice(&non_2048);
        bundle.extend_from_slice(&leaf_der);
        let leaf = select_leaf_cert(&bundle).expect("select leaf from bundle");
        assert_eq!(leaf.sha1, sha1_digest(&leaf_der));

        let zero_top = {
            let mut modulus = test_rsa_modulus();
            modulus[0] = 0x7F; // 2047 bits after leading zero is stripped
            test_cert_der(&modulus, &[0x01, 0x00, 0x01])
        };
        assert!(select_leaf_cert(&zero_top).is_err());

        let wrong_exponent = test_cert_der(&test_rsa_modulus(), &[0x03]);
        assert!(select_leaf_cert(&wrong_exponent).is_err());

        let short_modulus = {
            let mut modulus = test_rsa_modulus();
            modulus.remove(0);
            modulus[0] = 0x80;
            test_cert_der(&modulus, &[0x01, 0x00, 0x01])
        };
        assert!(select_leaf_cert(&short_modulus).is_err());

        // splitDERCerts mirrors the Go sequence-walker length checks.
        assert!(split_der_certs(&[]).is_err());
        assert!(split_der_certs(&[0x30]).is_err());
        assert!(split_der_certs(&[0x30, 0x82, 0x01]).is_err());
        assert!(split_der_certs(&[0x30, 0x00]).is_err());
        assert!(split_der_certs(&[0x31, 0x00]).is_err());
        let mut truncated = leaf_der.clone();
        truncated.pop();
        assert!(select_leaf_cert(&truncated).is_err());
    }

    #[test]
    fn tllv_layout_contains_required_semantic_tags() {
        let (_cert, leaf) = test_leaf();
        let stream = build_test_stream(&leaf);
        assert!(stream.tllv.len() % 16 == 0);
        assert!(!stream.tllv.is_empty());

        let blocks = parse_tllv_stream(&stream.tllv).expect("parse tllv");
        let mut sem: HashMap<u64, &[u8]> = HashMap::new();
        let mut semantic_count = 0usize;
        for block in &blocks {
            assert_eq!(block.total % 16, 0);
            assert!(block.total >= block.vlen);
            assert_eq!(block.vlen, block.value.len());
            if block.is_semantic {
                semantic_count += 1;
                sem.insert(block.tag, block.value);
            }
        }
        assert_eq!(semantic_count, ALL_SEMANTIC_TAGS.len());

        let expected_lengths = [
            (TAG_SECURITY_LEVEL_REPORT, 20usize),
            (TAG_ANTI_REPLAY_SEED, 16),
            (TAG_ASSET_ID, stream.key_uri.len()),
            (TAG_TRANSACTION_ID, 8),
            (TAG_PROTOCOL_VERSION_USED, 4),
            (TAG_PROTOCOL_VERSIONS_SUPPORTED, 4),
            (TAG_EXT_CLIENT_VERSION, 16),
            (TAG_EXT_DEVICE_AUTH_BLOCK, 88),
            (TAG_RETURN_REQUEST, 64),
            (TAG_STREAMING_INDICATOR, 8),
            (TAG_EXT_BUILD_CAPABILITY, 8),
            (TAG_MEDIA_PLAYBACK_STATE, 16),
            (TAG_EXT_SESSION_NONCE, 8),
            (TAG_OFFLINE_SYNC, 40),
            (TAG_CLIENT_CAPABILITIES, 16),
            (TAG_DEVICE_INFO, 16),
            (TAG_SESSION_KEY_R1_INTEGRITY, 16),
            (TAG_SESSION_KEY_R1, 112),
            (TAG_R2, 21),
        ];
        for (tag, length) in expected_lengths {
            let value = sem.get(&tag).expect("required semantic tag");
            assert_eq!(value.len(), length, "tag 0x{tag:016x}");
        }

        assert_eq!(
            sem[&TAG_SECURITY_LEVEL_REPORT],
            &CONST_SECURITY_LEVEL_REPORT[..]
        );
        assert_eq!(sem[&TAG_ASSET_ID], stream.key_uri.as_bytes());
        assert_eq!(sem[&TAG_PROTOCOL_VERSION_USED], &[0u8, 0, 0, 1]);
        assert_eq!(sem[&TAG_PROTOCOL_VERSIONS_SUPPORTED], &[0u8, 0, 0, 1]);
        assert_eq!(
            sem[&TAG_EXT_CLIENT_VERSION],
            &CONST_EXT_CLIENT_VERSION[..]
        );
        assert_eq!(sem[&TAG_EXT_BUILD_CAPABILITY], &CONST_EXT_BUILD_CAPABILITY[..]);
        assert_eq!(sem[&TAG_CLIENT_CAPABILITIES], &CONST_CLIENT_CAPABILITIES[..]);
        assert_eq!(sem[&TAG_DEVICE_INFO], &CONST_DEVICE_INFO[..]);

        let ext_block = sem[&TAG_EXT_DEVICE_AUTH_BLOCK];
        assert_eq!(&ext_block[0..8], &CONST_EXT_DEVICE_AUTH_HEADER[..]);
        assert_eq!(&ext_block[8..88], &stream.ext80[..]);

        let rr = sem[&TAG_RETURN_REQUEST];
        assert_eq!(rr.len(), 64);
        assert_eq!(&rr[0..8], &TAG_ASSET_ID.to_be_bytes());
        assert_eq!(&rr[8..16], &TAG_TRANSACTION_ID.to_be_bytes());
        assert_eq!(&rr[16..24], &TAG_EXT_SESSION_NONCE.to_be_bytes());
        for chunk in rr[24..64].chunks_exact(8) {
            let decoy_tag = u64::from_be_bytes(chunk.try_into().unwrap());
            assert!(!is_semantic_tag(decoy_tag));
            assert_ne!(decoy_tag, 0);
        }

        let playback = sem[&TAG_MEDIA_PLAYBACK_STATE];
        assert_eq!(&playback[0..4], &stream.now.to_be_bytes());
        assert_eq!(&playback[4..8], &PLAYBACK_STATE_READY_TO_START.to_be_bytes());
        assert_eq!(&playback[8..16], &stream.movie_id.to_be_bytes());

        let offline = sem[&TAG_OFFLINE_SYNC];
        assert_eq!(&offline[0..4], &[0u8, 0, 0, 0]);

        assert_eq!(sem[&TAG_ANTI_REPLAY_SEED], &stream.anti_replay[..]);
        assert_eq!(sem[&TAG_SESSION_KEY_R1_INTEGRITY], &stream.integrity[..]);
        assert_eq!(sem[&TAG_R2], &stream.r2[..]);
        let skr1 = sem[&TAG_SESSION_KEY_R1];
        assert_eq!(skr1.len(), 112);
        let check = verify_session_key_r1(&stream.r2, skr1, &stream.integrity).expect("verify");
        assert!(check.valid);
        assert_eq!(&check.r1[..], &stream.r1[..]);
        assert_eq!(&check.sk[..], &stream.sk[..]);
    }

    #[test]
    fn container_roundtrip_and_materials_parse() {
        let (_cert, leaf) = test_leaf();
        let stream = build_test_stream(&leaf);
        let spck = [0x11u8; 16];
        let data_iv = [0x22u8; 16];
        let mut rng = deterministic_rng(0xABCD_1234);
        let spc = build_spc_container(&stream.tllv, &leaf, &spck, &data_iv, &mut rng)
            .expect("build container");

        let parsed = parse_spc_container(&spc, Some(&leaf.sha1), Some(&spck))
            .expect("parse container");
        assert_eq!(parsed.version, SPC_V2_VERSION);
        assert_eq!(parsed.reserved, SPC_V2_RESERVED);
        assert_eq!(parsed.data_iv, &data_iv[..]);
        assert_eq!(parsed.wrapped_key.len(), LEN_WRAPPED_KEY);
        assert_eq!(parsed.cert_hash, &leaf.sha1[..]);
        assert_eq!(parsed.payload_len as usize, parsed.payload.len());
        assert_eq!(parsed.payload_len % 16, 0);
        assert_eq!(parsed.plaintext_tllv, stream.tllv);
        assert!(spc.len() >= SPC_V2_HEADER_LEN);
        assert_eq!(spc.len(), SPC_V2_HEADER_LEN + parsed.payload.len());
        assert_eq!(spc.len() % 16, 0);

        let materials = parse_spc_materials(&spc, &spck).expect("parse materials");
        assert_eq!(&materials.r1[..], &stream.r1[..]);
        assert_eq!(&materials.sk[..], &stream.sk[..]);
        assert_eq!(&materials.anti_replay_seed[..], &stream.anti_replay[..]);

        assert!(parse_spc_container(&spc[..SPC_V2_HEADER_LEN - 1], Some(&leaf.sha1), Some(&spck)).is_err());
        assert!(parse_spc_container(&spc, Some(&[0u8; 20]), Some(&spck)).is_err());
        let mut bad_version = spc.clone();
        bad_version[3] = 3;
        assert!(parse_spc_container(&bad_version, Some(&leaf.sha1), Some(&spck)).is_err());
        let mut bad_reserved = spc.clone();
        bad_reserved[7] = 1;
        assert!(parse_spc_container(&bad_reserved, Some(&leaf.sha1), Some(&spck)).is_err());
        let mut bad_len = spc.clone();
        bad_len[300] = 0xFF;
        assert!(parse_spc_container(&bad_len, Some(&leaf.sha1), Some(&spck)).is_err());
    }

    #[test]
    fn full_build_spc_with_rng_emits_expected_container_shape() {
        let (cert, leaf) = test_leaf();
        let key_uri = "skd://itunes.apple.com/P000000000/s1/e1";
        let mut rng = deterministic_rng(0xDEAD_BEEF_CAFE_F00D);
        let artifact = build_spc_with_rng(&cert, key_uri, 1_479_599_888, &mut rng)
            .expect("build spc");

        assert!(artifact.data.len() >= SPC_V2_HEADER_LEN);
        assert_eq!(&artifact.data[0..4], &[0u8, 0, 0, 2]);
        assert_eq!(&artifact.data[4..8], &[0u8, 0, 0, 0]);
        assert_eq!(&artifact.data[280..300], &sha1_digest(&cert)[..]);
        let payload_len = read_u32_be(&artifact.data[300..304]).expect("payload len");
        assert_eq!(payload_len as usize, artifact.data.len() - SPC_V2_HEADER_LEN);
        assert!(payload_len > 0);
        assert_eq!(payload_len % 16, 0);
        assert_eq!(artifact.data.len() % 16, 0);
        assert_eq!(artifact.data[24..280].len(), LEN_WRAPPED_KEY);
        assert!(artifact.data[24..280].iter().any(|&byte| byte != 0));

        assert_ne!(artifact.materials.r1, [0u8; 44]);
        assert_ne!(artifact.materials.sk, [0u8; 16]);
        assert_ne!(artifact.materials.anti_replay_seed, [0u8; 16]);
        assert_eq!(artifact.materials.r1.len(), 44);
        assert_eq!(artifact.materials.sk.len(), 16);
        assert_eq!(artifact.materials.anti_replay_seed.len(), 16);

        // The OS-entropy convenience wrapper should also produce a well-formed header.
        let os_artifact = build_spc(&cert, key_uri, 1_479_599_888).expect("build spc os");
        assert_eq!(&os_artifact.data[0..4], &[0u8, 0, 0, 2]);
        assert_eq!(&os_artifact.data[4..8], &[0u8, 0, 0, 0]);
        assert_eq!(&os_artifact.data[280..300], &leaf.sha1[..]);
        assert!(os_artifact.data.len() >= SPC_V2_HEADER_LEN);
    }

    #[test]
    fn malformed_inputs_return_errors_without_panicking() {
        let (cert, _leaf) = test_leaf();
        let key_uri = "skd://itunes.apple.com/P000000000/s1/e1";

        let mut rng = deterministic_rng(1);
        let empty_key = build_spc_with_rng(&cert, "", 1, &mut rng);
        assert!(matches!(empty_key, Err(SpcError::Invalid(_))));

        let mut rng = deterministic_rng(2);
        let empty_cert = build_spc_with_rng(&[], key_uri, 1, &mut rng);
        assert!(matches!(empty_cert, Err(SpcError::Invalid(_))));

        let malformed_certs: Vec<Vec<u8>> = vec![
            vec![],
            vec![0x30],
            vec![0x30, 0x82, 0x01],
            vec![0x30, 0x00],
            vec![0x00; 16],
            test_cert_der(&test_rsa_modulus(), &[0x03]),
            test_cert_der(&vec![0x80u8; 255], &[0x01, 0x00, 0x01]),
        ];
        for cert_bundle in malformed_certs {
            let mut rng = deterministic_rng(3);
            let result = build_spc_with_rng(&cert_bundle, key_uri, 1, &mut rng);
            assert!(matches!(result, Err(SpcError::Invalid(_))));
        }

        let mut failing_rng =
            |_: &mut [u8]| -> Result<(), String> { Err("injected entropy failure".to_string()) };
        let error = build_spc_with_rng(&cert, key_uri, 1, &mut failing_rng)
            .expect_err("rng failure must propagate");
        assert!(matches!(error, SpcError::Random(_)));

        // Malformed TLLV parsing returns an error instead of panicking.
        assert!(parse_tllv_stream(&[0u8; 8]).is_err());
        let mut bad_total = vec![0u8; 32];
        bad_total[8..12].copy_from_slice(&1u32.to_be_bytes());
        assert!(parse_tllv_stream(&bad_total).is_err());
        let mut bad_tllv = vec![0u8; 32];
        bad_tllv[8..12].copy_from_slice(&16u32.to_be_bytes());
        bad_tllv[12..16].copy_from_slice(&17u32.to_be_bytes());
        assert!(parse_tllv_stream(&bad_tllv).is_err());
    }
}
