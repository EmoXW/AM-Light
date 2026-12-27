//! Pure-Rust FairPlay SAP handshake and `X-Apple-ActionSignature` signing.
//!
//! Ported from the reference Go implementation in `account/sap.go` (lines
//! 1-796), with the SAP static tables from `account/tables_gen.go` and the
//! AES-128 / GF(2^8) helpers from `account/aes_util.go`. Every cryptographic
//! operation is performed locally; this module performs no I/O of its own.
//!
//! Notable details preserved from the reference:
//! * The 354-byte initial SAP packet embeds RSA-2048 OAEP-SHA1 material and a
//!   48-byte AES-128-CBC-like payload, authenticated by HMAC-SHA1.
//! * The 1428-byte setup reply contains a 1248-byte encoded key material
//!   block which is unmasked, stream-decoded, AES-decrypted, and parsed into
//!   fields; the recovered MAC key is derived from the second 576-byte field
//!   through a fixed control program and AES-128 key-schedule inversion.
//! * All multi-byte protocol integers are big-endian, matching the reference
//!   `binary.BigEndian` calls.
//! * Malformed/truncated inputs return [`SapError`] instead of panicking.
//!   Secret session material is zeroized on drop and where practical in
//!   temporary locals.

use std::fmt;
use std::sync::OnceLock;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_traits::Zero;
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

const SAP_INITIAL_PACKET_LEN: usize = 354;
const SAP_REPLY_LEN: usize = 1428;
const SAP_MATERIAL_LEN: usize = 1248;
const SAP_TICKET_OFFSET: usize = 1269;
const SAP_PROFILE_CERT_LEN: usize = 256;
const SAP_MIN_BLOB: usize = 448;
const SAP_MAX_BLOB: usize = 464;
const SAP_DECODER_CONSTANTS_LEN: usize = 2900;

const DER_TAG_INTEGER: u8 = 0x02;
const DER_TAG_BIT_STRING: u8 = 0x03;
const DER_TAG_NULL: u8 = 0x05;
const DER_TAG_OID: u8 = 0x06;
const DER_TAG_SEQUENCE: u8 = 0x30;
const DER_TAG_CONTEXT_0_CONSTRUCTED: u8 = 0xA0;

const RSA_ENCRYPTION_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors returned by the SAP handshake/signing implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SapError {
    /// Malformed or unexpected input (bad length, framing, certificate, ...).
    Invalid(String),
    /// Entropy source failure.
    Random(String),
    /// Internal cryptographic primitive failure (unreachable after validation
    /// of fixed-size keys/blocks).
    Crypto(String),
}

impl fmt::Display for SapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(msg) => write!(f, "invalid SAP input: {msg}"),
            Self::Random(msg) => write!(f, "SAP entropy failure: {msg}"),
            Self::Crypto(msg) => write!(f, "SAP crypto failure: {msg}"),
        }
    }
}

impl std::error::Error for SapError {}

fn invalid(msg: impl Into<String>) -> SapError {
    SapError::Invalid(msg.into())
}

fn crypto(msg: impl Into<String>) -> SapError {
    SapError::Crypto(msg.into())
}

fn random_error(err: getrandom::Error) -> SapError {
    SapError::Random(format!("auth: SAP random source failed: {err}"))
}

// ---------------------------------------------------------------------------
// Entropy
// ---------------------------------------------------------------------------

/// Random material for establishing a SAP session (mirrors Go `sapEntropy`).
///
/// The certificate bytes are generated non-zero, matching
/// `randomSAPEntropy`; the handshake itself uses `initial` and `profile`.
pub struct SapEntropy {
    pub initial: [u8; 104],
    pub profile: [u8; 33],
    pub certificate: [u8; 16],
}

impl SapEntropy {
    /// Generate fresh cryptographic entropy using the OS RNG.
    pub fn random() -> Result<Self, SapError> {
        let mut entropy = Self {
            initial: [0u8; 104],
            profile: [0u8; 33],
            certificate: [0u8; 16],
        };
        getrandom::getrandom(&mut entropy.initial).map_err(random_error)?;
        getrandom::getrandom(&mut entropy.profile).map_err(random_error)?;
        for byte in entropy.certificate.iter_mut() {
            loop {
                getrandom::getrandom(std::slice::from_mut(byte)).map_err(random_error)?;
                if *byte != 0 {
                    break;
                }
            }
        }
        Ok(entropy)
    }
}

impl Drop for SapEntropy {
    fn drop(&mut self) {
        self.initial.zeroize();
        self.profile.zeroize();
        self.certificate.zeroize();
    }
}

// ---------------------------------------------------------------------------
// SAP static tables (from account/tables_gen.go)
// ---------------------------------------------------------------------------

const SAP_INITIAL_KEY_STREAM: [u32; 4] = [0xb3a7f261, 0x4a0bdf99, 0xf5063979, 0x30c0f293];

const SAP_KEY_STREAM_COEFFS: [u32; 4] = [0x12f511df, 0xc2fecfcb, 0x75f61b05, 0x76542129];

const SAP_MAC_OFFSETS: [usize; 8] = [256, 48, 160, 128, 80, 0, 192, 448];

const SAP_MAC_RAW_SOURCES: [usize; 36] = [
    544, 260, 296, 156, 548, 264, 300, 400, 552, 268, 32, 404, 556, 128, 36, 408, 272, 132, 40,
    412, 276, 136, 44, 560, 280, 140, 144, 564, 284, 288, 148, 568, 256, 292, 152, 572,
];

const SAP_PAIR_SOURCES: [usize; 9] = [160, 512, 96, 0, 448, 304, 480, 368, 336];

const SAP_PAIR_OUTPUTS: [usize; 9] = [512, 448, 192, 0, 80, 128, 160, 48, 256];

const SAP_KEY_MATERIAL_MASK: [u8; 16] = [
    0xcf, 0x98, 0x3b, 0x55, 0xb7, 0xbe, 0x6f, 0x56, 0x36, 0x09, 0x52, 0xd4, 0x5a, 0x9c, 0x35, 0xa5,
];

const SAP_AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const SAP_HEADER_REPEAT: [u8; 16] = [
    0x0c, 0xcf, 0x73, 0xdd, 0x25, 0x64, 0xd2, 0xe4, 0x2b, 0x2e, 0xac, 0x98, 0x9e, 0x83, 0x1b, 0xff,
];

const SAP_WORD_BIAS: [u8; 4] = [0xdb, 0x15, 0x0d, 0x4d];

const SAP_LINEAR_COLUMN: [u8; 8] = [0x86, 0xfa, 0xe7, 0x6d, 0x0b, 0x9e, 0xd2, 0xaf];

const SAP_ROUND_CONSTANTS: [[u8; 4]; 8] = [
    [0x32, 0xd2, 0x24, 0x18],
    [0x3b, 0x68, 0x50, 0x9a],
    [0x05, 0xa4, 0x58, 0xa3],
    [0xc6, 0xd5, 0xe4, 0xfc],
    [0x57, 0x29, 0xce, 0xcb],
    [0xa3, 0x18, 0x38, 0xce],
    [0xa7, 0x46, 0xb9, 0xec],
    [0x16, 0x94, 0x56, 0x3b],
];

const SAP_PAIR_MASK_BASE: [u8; 16] = [
    0x58, 0x19, 0xdc, 0x7c, 0x7f, 0x4c, 0xc6, 0x8f, 0xa6, 0x37, 0xcb, 0x82, 0x60, 0x36, 0x98, 0xa3,
];

const SAP_PAIR_MASK_ROW_XORS: [u8; 144] = [
    0x00, 0x2b, 0x6b, 0x3e, 0xf7, 0x10, 0x3b, 0x4d, 0x59, 0x3d, 0x4a, 0x34, 0xaa, 0x64, 0xaf, 0x5c,
    0xaf, 0xc7, 0x8b, 0x11, 0x16, 0x99, 0xfe, 0x12, 0x01, 0xea, 0xfa, 0x68, 0xe5, 0xc0, 0x1b, 0x7a,
    0x31, 0x0e, 0xa3, 0x29, 0x69, 0xd9, 0x13, 0x75, 0x26, 0x7d, 0xa7, 0x53, 0x8d, 0xf3, 0xf2, 0x67,
    0xaa, 0xdc, 0x52, 0xdf, 0x8d, 0x4b, 0x0f, 0xe4, 0xe5, 0x78, 0xe6, 0xf9, 0x26, 0xc5, 0x5a, 0xd0,
    0x7b, 0xee, 0x41, 0x69, 0xb8, 0xeb, 0x00, 0xc3, 0x13, 0xdd, 0xa8, 0x74, 0x7b, 0x56, 0xbc, 0xea,
    0x9a, 0x92, 0x36, 0x30, 0x6c, 0x37, 0x78, 0xbd, 0x31, 0xa4, 0x9e, 0x87, 0x04, 0xbc, 0x6c, 0x23,
    0x05, 0x83, 0xff, 0x1f, 0x27, 0xfa, 0xc9, 0xec, 0x58, 0x10, 0x19, 0x25, 0x12, 0xe2, 0x3b, 0x48,
    0x1a, 0xf1, 0xa7, 0x07, 0x73, 0x45, 0x20, 0xa5, 0x65, 0x1b, 0x77, 0xce, 0x39, 0xb7, 0x02, 0xc8,
    0x64, 0x21, 0xa4, 0xab, 0x59, 0x2a, 0xca, 0x40, 0x72, 0x7f, 0xf3, 0xc0, 0x05, 0x86, 0xbf, 0x46,
];

const SAP_PAYLOAD_PADDING: [u8; 11] = [
    0x72, 0xc4, 0x30, 0x0a, 0x3e, 0xe8, 0x1c, 0xae, 0x1a, 0x8c, 0xf8,
];

const SAP_PROFILE_PATTERN: [u8; 3] = [0xab, 0xcd, 0xef];

const SAP_MAC_PAIRS: [u8; 4] = [0x04, 0x00, 0x0b, 0x0e];

const SAP_MAC_ROWS: [u8; 4] = [0x01, 0x00, 0x02, 0x03];

const SAP_MAC_RCON: [u8; 11] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

const SAP_MAC_DIVISORS: [u8; 12] = [
    0x07, 0x1b, 0x2f, 0x4d, 0x09, 0x1d, 0x31, 0x4f, 0x05, 0x19, 0x2d, 0x4b,
];

const SAP_MAC_WIDTHS: [u8; 4] = [0x03, 0x03, 0x05, 0x01];

const SAP_PAIR_PERMUTATION: [u8; 16] = [
    0x01, 0x06, 0x03, 0x08, 0x00, 0x04, 0x0b, 0x0e, 0x02, 0x0d, 0x09, 0x05, 0x0a, 0x0f, 0x0c, 0x07,
];

static SAP_DECODER_CONSTANTS: OnceLock<[u8; SAP_DECODER_CONSTANTS_LEN]> = OnceLock::new();
static SAP_AES_INV_SBOX: OnceLock<[u8; 256]> = OnceLock::new();

fn sap_decoder_constants() -> &'static [u8; SAP_DECODER_CONSTANTS_LEN] {
    SAP_DECODER_CONSTANTS.get_or_init(build_sap_decoder_constants)
}

fn sap_aes_inv_sbox() -> &'static [u8; 256] {
    SAP_AES_INV_SBOX.get_or_init(|| {
        let mut inverse = [0u8; 256];
        for (i, &value) in SAP_AES_SBOX.iter().enumerate() {
            inverse[value as usize] = i as u8;
        }
        inverse
    })
}

fn build_sap_decoder_constants() -> [u8; SAP_DECODER_CONSTANTS_LEN] {
    let mut buf = Vec::with_capacity(SAP_DECODER_CONSTANTS_LEN);
    buf.extend_from_slice(&SAP_KEY_MATERIAL_MASK);
    buf.extend_from_slice(&SAP_HEADER_REPEAT);
    buf.extend_from_slice(&SAP_HEADER_REPEAT);
    buf.extend_from_slice(&SAP_WORD_BIAS);
    for round in &SAP_ROUND_CONSTANTS {
        for _ in 0..8 {
            buf.extend_from_slice(&SAP_LINEAR_COLUMN);
        }
        buf.extend_from_slice(round);
    }
    for &row_xor in &SAP_PAIR_MASK_ROW_XORS {
        for &base in &SAP_PAIR_MASK_BASE {
            buf.push(base ^ row_xor);
        }
    }
    debug_assert_eq!(buf.len(), SAP_DECODER_CONSTANTS_LEN);
    let mut out = [0u8; SAP_DECODER_CONSTANTS_LEN];
    for (dst, src) in out.iter_mut().zip(buf.iter()) {
        *dst = *src;
    }
    out
}

// ---------------------------------------------------------------------------
// Cryptographic primitives
// ---------------------------------------------------------------------------

fn sha1_parts(parts: &[&[u8]]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..]);
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Result<[u8; 20], SapError> {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key)
        .map_err(|_| crypto("auth: HMAC-SHA1 rejected SAP key"))?;
    mac.update(data);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&tag[..]);
    Ok(out)
}

fn aes_encrypt_block(key: &[u8], block: &[u8]) -> Result<[u8; 16], SapError> {
    if key.len() != 16 || block.len() != 16 {
        return Err(crypto("auth: AES-128 block/key size mismatch"));
    }
    let cipher =
        Aes128::new_from_slice(key).map_err(|_| crypto("auth: AES-128 rejected SAP key"))?;
    let mut buf = GenericArray::clone_from_slice(block);
    cipher.encrypt_block(&mut buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&buf[..]);
    Ok(out)
}

fn aes_decrypt_block(key: &[u8], block: &[u8]) -> Result<[u8; 16], SapError> {
    if key.len() != 16 || block.len() != 16 {
        return Err(crypto("auth: AES-128 block/key size mismatch"));
    }
    let cipher =
        Aes128::new_from_slice(key).map_err(|_| crypto("auth: AES-128 rejected SAP key"))?;
    let mut buf = GenericArray::clone_from_slice(block);
    cipher.decrypt_block(&mut buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&buf[..]);
    Ok(out)
}

/// Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (AES polynomial).
fn aes_multiply(left: u8, right: u8) -> u8 {
    let mut result = 0u8;
    let mut left = left;
    let mut right = right;
    while right != 0 {
        if right & 1 != 0 {
            result ^= left;
        }
        let high = left & 0x80;
        left = left.wrapping_shl(1);
        if high != 0 {
            left ^= 0x1b;
        }
        right >>= 1;
    }
    result
}

fn expand_aes128_key(key: &[u8]) -> Result<[[u8; 16]; 11], SapError> {
    if key.len() != 16 {
        return Err(invalid(format!(
            "auth: AES-128 key must be 16 bytes, got {}",
            key.len()
        )));
    }
    let mut schedule = [[0u8; 16]; 11];
    schedule[0].copy_from_slice(key);
    let mut rcon = 1u8;
    for round in 1..11 {
        let prev = schedule[round - 1];
        let trans = [
            SAP_AES_SBOX[prev[13] as usize] ^ rcon,
            SAP_AES_SBOX[prev[14] as usize],
            SAP_AES_SBOX[prev[15] as usize],
            SAP_AES_SBOX[prev[12] as usize],
        ];
        for i in 0..16 {
            if i < 4 {
                schedule[round][i] = prev[i] ^ trans[i];
            } else {
                schedule[round][i] = prev[i] ^ schedule[round][i - 4];
            }
        }
        rcon = aes_multiply(rcon, 2);
    }
    Ok(schedule)
}

fn apply_linear(basis: &[u8; 8], value: u8) -> u8 {
    let mut result = 0u8;
    for bit in 0..8 {
        if (value >> bit) & 1 != 0 {
            result ^= basis[bit];
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Initial SAP request construction
// ---------------------------------------------------------------------------

struct SapCertificateParams {
    modulus: [u8; SAP_PROFILE_CERT_LEN],
    identifier: [u8; 8],
}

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

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), SapError> {
        let tag = *self
            .data
            .get(self.pos)
            .ok_or_else(|| invalid("auth: malformed SAP certificate DER"))?;
        self.pos += 1;
        let first = *self
            .data
            .get(self.pos)
            .ok_or_else(|| invalid("auth: truncated SAP certificate DER"))?;
        self.pos += 1;
        let length = if first & 0x80 == 0 {
            first as usize
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 4 {
                return Err(invalid("auth: malformed SAP certificate DER length"));
            }
            let mut value = 0usize;
            for _ in 0..count {
                let byte = *self
                    .data
                    .get(self.pos)
                    .ok_or_else(|| invalid("auth: truncated SAP certificate DER"))?;
                self.pos += 1;
                value = value
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(byte as usize))
                    .ok_or_else(|| invalid("auth: malformed SAP certificate DER length"))?;
            }
            value
        };
        let end = self
            .pos
            .checked_add(length)
            .ok_or_else(|| invalid("auth: malformed SAP certificate DER length"))?;
        if end > self.data.len() {
            return Err(invalid("auth: truncated SAP certificate DER"));
        }
        let contents = &self.data[self.pos..end];
        self.pos = end;
        Ok((tag, contents))
    }

    fn read_tag(&mut self, expected: u8) -> Result<&'a [u8], SapError> {
        let (tag, contents) = self.read_tlv()?;
        if tag != expected {
            return Err(invalid("auth: malformed SAP certificate DER tag"));
        }
        Ok(contents)
    }
}

fn parse_der_positive_integer(bytes: &[u8]) -> Result<&[u8], SapError> {
    let first = *bytes
        .first()
        .ok_or_else(|| invalid("auth: malformed SAP certificate integer"))?;
    if first & 0x80 != 0 {
        return Err(invalid("auth: negative SAP certificate integer"));
    }
    let mut start = 0usize;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    Ok(&bytes[start..])
}

fn parse_rsa_spki<'a>(spki_body: &'a [u8]) -> Result<(&'a [u8], &'a [u8]), SapError> {
    let mut spki = DerReader::new(spki_body);
    let alg_body = spki.read_tag(DER_TAG_SEQUENCE)?;
    let mut alg = DerReader::new(alg_body);
    let oid = alg.read_tag(DER_TAG_OID)?;
    if oid != RSA_ENCRYPTION_OID {
        return Err(invalid("auth: SAP certificate public key is not RSA"));
    }
    if !alg.is_empty() {
        let (tag, params) = alg.read_tlv()?;
        if tag != DER_TAG_NULL || !params.is_empty() {
            return Err(invalid("auth: malformed SAP certificate RSA parameters"));
        }
        if !alg.is_empty() {
            return Err(invalid(
                "auth: malformed SAP certificate algorithm identifier",
            ));
        }
    }
    let bit_string = spki.read_tag(DER_TAG_BIT_STRING)?;
    if !spki.is_empty() {
        return Err(invalid("auth: malformed SAP certificate public key info"));
    }
    let unused = *bit_string
        .first()
        .ok_or_else(|| invalid("auth: malformed SAP certificate public key bit string"))?;
    if unused != 0 {
        return Err(invalid(
            "auth: unsupported SAP certificate public key bit string",
        ));
    }
    let mut key_reader = DerReader::new(&bit_string[1..]);
    let rsa_body = key_reader.read_tag(DER_TAG_SEQUENCE)?;
    if !key_reader.is_empty() {
        return Err(invalid(
            "auth: trailing data in SAP certificate RSA public key",
        ));
    }
    let mut rsa = DerReader::new(rsa_body);
    let modulus = rsa.read_tag(DER_TAG_INTEGER)?;
    let exponent = rsa.read_tag(DER_TAG_INTEGER)?;
    if !rsa.is_empty() {
        return Err(invalid(
            "auth: trailing data in SAP certificate RSA public key",
        ));
    }
    Ok((modulus, exponent))
}

fn parse_sap_certificate_leaf(leaf_der: &[u8]) -> Result<SapCertificateParams, SapError> {
    let mut top = DerReader::new(leaf_der);
    let cert_body = top.read_tag(DER_TAG_SEQUENCE)?;
    if !top.is_empty() {
        return Err(invalid("auth: trailing data in SAP certificate DER"));
    }
    let mut cert = DerReader::new(cert_body);
    let tbs_body = cert.read_tag(DER_TAG_SEQUENCE)?;
    let _signature_algorithm = cert.read_tag(DER_TAG_SEQUENCE)?;
    let _signature_value = cert.read_tag(DER_TAG_BIT_STRING)?;
    if !cert.is_empty() {
        return Err(invalid("auth: trailing data in SAP certificate"));
    }

    let mut tbs = DerReader::new(tbs_body);
    if tbs.peek_tag() == Some(DER_TAG_CONTEXT_0_CONSTRUCTED) {
        let version_body = tbs.read_tag(DER_TAG_CONTEXT_0_CONSTRUCTED)?;
        let mut version = DerReader::new(version_body);
        let _ = version.read_tag(DER_TAG_INTEGER)?;
        if !version.is_empty() {
            return Err(invalid("auth: malformed SAP certificate version"));
        }
    }
    let serial_der = tbs.read_tag(DER_TAG_INTEGER)?;
    for _ in 0..4 {
        let _ = tbs.read_tag(DER_TAG_SEQUENCE)?;
    }
    let spki_body = tbs.read_tag(DER_TAG_SEQUENCE)?;

    let (modulus_int, exponent_int) = parse_rsa_spki(spki_body)?;
    let modulus_mag = parse_der_positive_integer(modulus_int)?;
    let exponent_mag = parse_der_positive_integer(exponent_int)?;
    let exponent_is_65537 = exponent_mag.len() == 3
        && exponent_mag[0] == 0x01
        && exponent_mag[1] == 0x00
        && exponent_mag[2] == 0x01;
    if !exponent_is_65537 || modulus_mag.len() != 256 || modulus_mag[0] & 0x80 == 0 {
        return Err(invalid(
            "auth: SAP certificate must be RSA-2048 with e=65537",
        ));
    }
    let mut modulus = [0u8; SAP_PROFILE_CERT_LEN];
    modulus.copy_from_slice(modulus_mag);

    let serial_mag = parse_der_positive_integer(serial_der)?;
    let serial_mag = if serial_mag.len() == 1 && serial_mag[0] == 0 {
        &[][..]
    } else {
        serial_mag
    };
    let mut identifier = [0u8; 8];
    if serial_mag.len() >= 8 {
        identifier.copy_from_slice(&serial_mag[..8]);
    } else {
        identifier[8 - serial_mag.len()..].copy_from_slice(serial_mag);
    }

    Ok(SapCertificateParams {
        modulus,
        identifier,
    })
}

/// Extract the RSA-2048 modulus and 8-byte serial identifier from Apple's
/// `sign-sap-setup-cert` container (mirrors Go `parseSAPCertificate`).
fn parse_sap_certificate(data: &[u8]) -> Result<SapCertificateParams, SapError> {
    if data.len() < 6 || data[0] != 1 {
        return Err(invalid("auth: unsupported SAP certificate container"));
    }
    let count = data[1] as usize;
    if count == 0 || count > 8 {
        return Err(invalid("auth: unsupported SAP certificate count"));
    }
    let data_len = data.len();
    let mut off = 2usize;
    let mut leaf_der: Option<&[u8]> = None;
    for _ in 0..count {
        if data_len - off < 4 {
            return Err(invalid("auth: truncated SAP certificate length"));
        }
        let n =
            u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        off += 4;
        if n == 0 || n > data_len - off {
            return Err(invalid("auth: truncated SAP certificate data"));
        }
        leaf_der = Some(&data[off..off + n]);
        off += n;
    }
    let leaf_der = leaf_der.ok_or_else(|| invalid("auth: truncated SAP certificate data"))?;
    parse_sap_certificate_leaf(leaf_der)
}

fn mgf1_sha1(seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + 20);
    let mut counter = 0u32;
    while out.len() < length {
        let counter_bytes = counter.to_be_bytes();
        let digest = sha1_parts(&[seed, &counter_bytes[..]]);
        out.extend_from_slice(&digest);
        counter = counter.wrapping_add(1);
    }
    out.truncate(length);
    out
}

fn encode_initial_oaep(msg: &[u8], seed: &[u8]) -> Result<[u8; 256], SapError> {
    if msg.len() > 214 || seed.len() != 20 {
        return Err(invalid("auth: OAEP expects msg<=214B and seed=20B"));
    }
    let label_hash = sha1_parts(&[]);
    let mut db = [0u8; 235];
    let msg_start = db.len() - msg.len();
    db[..20].copy_from_slice(&label_hash);
    db[msg_start - 1] = 1;
    db[msg_start..].copy_from_slice(msg);

    let mut db_mask = mgf1_sha1(seed, db.len());
    for (byte, mask) in db.iter_mut().zip(db_mask.iter()) {
        *byte ^= *mask;
    }
    let mut seed_mask = mgf1_sha1(&db, 20);
    let mut out = [0u8; 256];
    for i in 0..20 {
        out[1 + i] = seed[i] ^ seed_mask[i];
    }
    out[21..].copy_from_slice(&db);

    db.zeroize();
    db_mask.zeroize();
    seed_mask.zeroize();
    Ok(out)
}

fn rsa_public_raw(block: &[u8], modulus: &[u8]) -> Result<Vec<u8>, SapError> {
    if modulus.is_empty() {
        return Err(invalid("auth: RSA modulus is empty"));
    }
    let m = BigUint::from_bytes_be(block);
    let n = BigUint::from_bytes_be(modulus);
    if n.is_zero() {
        return Err(invalid("auth: RSA modulus is zero"));
    }
    if m >= n {
        return Err(invalid("auth: RSA input >= modulus"));
    }
    let e = BigUint::from(65537u32);
    let c = m.modpow(&e, &n);
    let bytes = c.to_bytes_be();
    if bytes.len() > modulus.len() {
        return Err(crypto("auth: RSA output exceeds modulus length"));
    }
    let mut out = vec![0u8; modulus.len()];
    out[modulus.len() - bytes.len()..].copy_from_slice(&bytes);
    Ok(out)
}

fn encrypt_initial_payload(
    loader_key: &[u8],
    payload_nonce: &[u8],
    padding: &[u8],
    transport_key: &[u8],
    iv: &[u8],
    device_type: u32,
) -> Result<[u8; 48], SapError> {
    if loader_key.len() != 16
        || payload_nonce.len() != 16
        || padding.len() != 11
        || transport_key.len() != 16
        || iv.len() != 16
    {
        return Err(invalid("auth: invalid SAP initial payload inputs"));
    }
    let mut pt = [0u8; 48];
    pt[0] = 2;
    pt[1..5].copy_from_slice(&device_type.to_be_bytes());
    pt[5..21].copy_from_slice(loader_key);
    pt[21..37].copy_from_slice(payload_nonce);
    pt[37..48].copy_from_slice(padding);

    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    let mut ct = [0u8; 48];
    for off in (0..48).step_by(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = pt[off + i] ^ prev[i];
        }
        let encrypted = match aes_encrypt_block(transport_key, &block) {
            Ok(value) => value,
            Err(err) => {
                block.zeroize();
                pt.zeroize();
                return Err(err);
            }
        };
        block.zeroize();
        prev = encrypted;
        ct[off..off + 16].copy_from_slice(&prev);
    }
    pt.zeroize();
    Ok(ct)
}

fn assemble_initial_request(
    key_id: &[u8],
    rsa_block: &[u8],
    iv: &[u8],
    encrypted: &[u8],
    auth_key: &[u8],
) -> Result<Vec<u8>, SapError> {
    if key_id.len() != 8
        || rsa_block.len() != 256
        || iv.len() != 16
        || encrypted.len() != 48
        || auth_key.len() != 20
    {
        return Err(invalid("auth: invalid SAP initial request inputs"));
    }
    let mut packet = vec![0u8; SAP_INITIAL_PACKET_LEN];
    packet[0] = 1;
    packet[1] = 8;
    packet[2..10].copy_from_slice(key_id);
    packet[10..266].copy_from_slice(rsa_block);
    packet[266..282].copy_from_slice(iv);
    packet[285] = 48;
    packet[286..334].copy_from_slice(encrypted);
    let mac = hmac_sha1(auth_key, encrypted)?;
    packet[334..354].copy_from_slice(&mac);
    Ok(packet)
}

// ---------------------------------------------------------------------------
// SAP reply decoding and MAC key recovery
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct KeyStreamState {
    first: u32,
    second: u32,
    third: u32,
    fourth: u32,
}

fn initial_key_stream_state() -> KeyStreamState {
    KeyStreamState {
        first: SAP_INITIAL_KEY_STREAM[0],
        second: SAP_INITIAL_KEY_STREAM[1],
        third: SAP_INITIAL_KEY_STREAM[2],
        fourth: SAP_INITIAL_KEY_STREAM[3],
    }
}

fn decode_key_stream_byte(st: KeyStreamState, val: u8) -> (u8, KeyStreamState) {
    let a = st.first;
    let b = st.second;
    let c = st.third;
    let d = st.fourth;
    let mixed = a
        .wrapping_add((val as u32).wrapping_mul(SAP_KEY_STREAM_COEFFS[0]))
        .wrapping_add(SAP_KEY_STREAM_COEFFS[1]);
    let reduced = mixed ^ (mixed % 257);
    let combined = reduced.wrapping_add(b).wrapping_sub(c);
    let fb = (combined ^ d).wrapping_add(SAP_KEY_STREAM_COEFFS[2]);
    let first = b.wrapping_add(fb).wrapping_add(c).wrapping_sub(d ^ fb) ^ SAP_KEY_STREAM_COEFFS[3];
    let out = val ^ (a as u8);
    let second = b.wrapping_add(fb) ^ first;
    let third = (c ^ fb).wrapping_sub(first);
    let fourth = (d ^ fb).wrapping_sub(first);
    (
        out,
        KeyStreamState {
            first,
            second,
            third,
            fourth,
        },
    )
}

fn decode_sap_key_material(
    data: &[u8],
    loader_key: &[u8],
    iv: &[u8],
    input_mask: &[u8],
    output_mask: &[u8],
) -> Result<Vec<u8>, SapError> {
    if data.len() != SAP_MATERIAL_LEN {
        return Err(invalid(format!(
            "auth: expected {SAP_MATERIAL_LEN}B SAP key material, got {}",
            data.len()
        )));
    }
    if loader_key.len() != 16 || iv.len() != 16 || input_mask.len() != 16 || output_mask.len() != 16
    {
        return Err(invalid("auth: invalid SAP key material inputs"));
    }
    let init_state = initial_key_stream_state();
    let mut st = init_state;
    let mut staged = vec![0u8; SAP_MATERIAL_LEN];
    for (i, &byte) in data.iter().enumerate() {
        let unmasked = byte ^ SAP_KEY_MATERIAL_MASK[i % SAP_KEY_MATERIAL_MASK.len()];
        let (out, next) = decode_key_stream_byte(st, unmasked);
        st = next;
        staged[i] = out;
    }

    st = init_state;
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    let mut out = vec![0u8; SAP_MATERIAL_LEN];
    for off in (0..SAP_MATERIAL_LEN).step_by(16) {
        let mut ct = [0u8; 16];
        for i in 0..16 {
            let dec = staged[off + i] ^ (st.first as u8);
            let (_, next) = decode_key_stream_byte(st, dec);
            st = next;
            ct[i] = dec ^ input_mask[i];
        }
        let pt = match aes_decrypt_block(loader_key, &ct) {
            Ok(value) => value,
            Err(err) => {
                staged.zeroize();
                return Err(err);
            }
        };
        for i in 0..16 {
            out[off + i] = pt[i] ^ prev[i] ^ output_mask[i];
        }
        prev = ct;
    }
    staged.zeroize();
    Ok(out)
}

struct SapMaterialFields {
    small: [[u8; 16]; 3],
    large: [[u8; 576]; 2],
    final_field: [u8; 16],
}

impl SapMaterialFields {
    fn zeroed() -> Self {
        Self {
            small: [[0u8; 16]; 3],
            large: [[0u8; 576]; 2],
            final_field: [0u8; 16],
        }
    }
}

impl Drop for SapMaterialFields {
    fn drop(&mut self) {
        for field in &mut self.small {
            field.zeroize();
        }
        for field in &mut self.large {
            field.zeroize();
        }
        self.final_field.zeroize();
    }
}

struct MaskedMaterialReader<'a> {
    material: &'a [u8],
    mask: &'a [u8],
    offset: usize,
}

impl<'a> MaskedMaterialReader<'a> {
    fn new(material: &'a [u8], mask: &'a [u8]) -> Result<Self, SapError> {
        if mask.len() != 16 {
            return Err(invalid("auth: invalid SAP material position mask"));
        }
        Ok(Self {
            material,
            mask,
            offset: 0,
        })
    }

    fn read_byte(&mut self) -> Result<u8, SapError> {
        let pos = self.offset;
        let byte = *self
            .material
            .get(pos)
            .ok_or_else(|| invalid("auth: truncated SAP material field"))?;
        let mask = self.mask[pos % self.mask.len()];
        self.offset = pos + 1;
        Ok(byte ^ mask)
    }

    fn read_field(&mut self, want: usize, out: &mut [u8]) -> Result<(), SapError> {
        if out.len() != want {
            return Err(invalid("auth: invalid SAP material field buffer"));
        }
        if self
            .offset
            .checked_add(4)
            .map_or(true, |end| end > self.material.len())
        {
            return Err(invalid("auth: truncated SAP material field"));
        }
        let mut n = 0u32;
        for _ in 0..4 {
            n = (n << 8) | u32::from(self.read_byte()?);
        }
        if n as usize != want {
            return Err(invalid(format!(
                "auth: unexpected SAP material field length {n} (want {want})"
            )));
        }
        if self
            .offset
            .checked_add(want)
            .map_or(true, |end| end > self.material.len())
        {
            return Err(invalid("auth: truncated SAP material field"));
        }
        for slot in out.iter_mut() {
            *slot = self.read_byte()?;
        }
        Ok(())
    }
}

fn parse_sap_material_fields(
    material: &[u8],
    pos_mask: &[u8],
) -> Result<SapMaterialFields, SapError> {
    let mut reader = MaskedMaterialReader::new(material, pos_mask)?;
    let mut fields = SapMaterialFields::zeroed();
    for i in 0..3 {
        reader.read_field(16, &mut fields.small[i])?;
    }
    for i in 0..2 {
        reader.read_field(576, &mut fields.large[i])?;
    }
    reader.read_field(16, &mut fields.final_field)?;
    while reader.offset < material.len() {
        if reader.read_byte()? != 0 {
            return Err(invalid("auth: SAP material tail is not zero padded"));
        }
    }
    Ok(fields)
}

fn sap_mix_columns16(block: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for base in (0..16).step_by(4) {
        for row in 0..4 {
            out[base + row] = aes_multiply(block[base + row], 2)
                ^ aes_multiply(block[base + (row + 1) % 4], 3)
                ^ block[base + (row + 2) % 4]
                ^ block[base + (row + 3) % 4];
        }
    }
    out
}

fn recover_sap_mac_key(field: &[u8]) -> Result<[u8; 16], SapError> {
    if field.len() != 576 {
        return Err(invalid("auth: expected 576B SAP MAC field"));
    }
    let mut prog = [[0usize; 11]; 16];
    for idx in 0..44 {
        let src = if idx >= 32 { 192 + idx - 32 } else { 224 + idx };
        let val = usize::from(field[src] ^ field[48 + idx % 16]);
        let div_base = (idx / 16) * 4;
        for digit in 0..4 {
            let div = usize::from(SAP_MAC_DIVISORS[div_base + digit]);
            prog[4 * (idx % 4) + digit][idx / 4] = usize::from(SAP_MAC_WIDTHS[(val % div) & 3]);
        }
    }
    let seed = usize::from((field[193] ^ field[49]) & 15);
    for col in 0..11 {
        let mut cost = 0usize;
        for row in 0..16 {
            cost += prog[row][col];
        }
        let mut row = seed;
        while cost > 32 {
            cost -= prog[row][col] - 1;
            prog[row][col] = 1;
            row = (row + 5) & 15;
        }
    }

    let constants = sap_decoder_constants();
    let pair_masks = &constants[596..596 + 2304];
    let mut pool = [0u8; 576];
    for stage in 0..9 {
        let mut cursor = 0usize;
        for row in 0..16 {
            let width = prog[row][stage + 1];
            let mut val = 0x66u8;
            for b in 0..width {
                val ^= field[SAP_PAIR_SOURCES[stage] + cursor + b];
                val ^= pair_masks[256 * stage + 16 * row + ((cursor + b) & 15)];
            }
            pool[SAP_PAIR_OUTPUTS[stage] + 2 * usize::from(SAP_PAIR_PERMUTATION[row]) + 1] = val;
            cursor += width;
        }
    }

    let word_bias = &constants[48..52];
    let mut words = [0u8; 144];
    for r in 0..9 {
        for w in 0..4 {
            let src_base = SAP_MAC_RAW_SOURCES[r * 4 + w];
            for b in 0..4 {
                words[16 * r + 4 * w + b] =
                    field[src_base + b] ^ field[208 + 4 * ((r + w) % 4) + b] ^ word_bias[b];
            }
        }
    }

    let mut observed = [[0u8; 4]; 8];
    let mut cursor = 52usize;
    for r in 0..8 {
        let mut word_cols = [[0u8; 8]; 4];
        for col in word_cols.iter_mut() {
            col.copy_from_slice(&constants[cursor..cursor + 8]);
            cursor += 8;
        }
        let mut pair_cols = [[0u8; 8]; 4];
        for col in pair_cols.iter_mut() {
            col.copy_from_slice(&constants[cursor..cursor + 8]);
            cursor += 8;
        }
        let constant = &constants[cursor..cursor + 4];
        cursor += 4;

        let mut trans = [0u8; 16];
        for b in 0..4 {
            trans[b] = apply_linear(&word_cols[b], words[16 * (8 - r) + 4 + b]);
        }
        let mixed = sap_mix_columns16(&trans);
        for b in 0..4 {
            observed[r][b] = mixed[b] ^ constant[b];
        }
        for j in 0..4 {
            let addr = SAP_MAC_OFFSETS[r] + 2 * usize::from(SAP_MAC_PAIRS[j]);
            let total = pool[addr].wrapping_add(pool[addr + 1]);
            observed[r][usize::from(SAP_MAC_ROWS[j])] ^= apply_linear(&pair_cols[j], total);
        }
    }

    let mut second = [[0u8; 4]; 10];
    for i in 0..8 {
        second[9 - i] = observed[i];
    }
    let mut first = [[0u8; 4]; 10];
    for r in 3..10 {
        for b in 0..4 {
            first[r][b] = second[r][b] ^ second[r - 1][b];
        }
    }
    let inverse_sbox = sap_aes_inv_sbox();
    let last_word = |r: usize| -> [u8; 4] {
        let mut diff = [0u8; 4];
        for b in 0..4 {
            diff[b] = first[r + 1][b] ^ first[r][b];
        }
        [
            inverse_sbox[diff[3] as usize],
            inverse_sbox[(diff[0] ^ SAP_MAC_RCON[r + 1]) as usize],
            inverse_sbox[diff[1] as usize],
            inverse_sbox[diff[2] as usize],
        ]
    };
    let last3 = last_word(3);
    let last4 = last_word(4);
    let mut cur = [0u8; 16];
    for b in 0..4 {
        cur[b] = first[4][b];
        cur[4 + b] = second[4][b];
        cur[8 + b] = last4[b] ^ last3[b];
        cur[12 + b] = last4[b];
    }
    for r in (1..=4).rev() {
        let mut prev = [0u8; 16];
        for b in 4..16 {
            prev[b] = cur[b] ^ cur[b - 4];
        }
        let trans = [
            SAP_AES_SBOX[prev[13] as usize] ^ SAP_MAC_RCON[r],
            SAP_AES_SBOX[prev[14] as usize],
            SAP_AES_SBOX[prev[15] as usize],
            SAP_AES_SBOX[prev[12] as usize],
        ];
        for b in 0..4 {
            prev[b] = cur[b] ^ trans[b];
        }
        cur = prev;
    }
    let mut schedule = match expand_aes128_key(&cur) {
        Ok(value) => value,
        Err(err) => {
            cur.zeroize();
            return Err(err);
        }
    };
    let mut matches = true;
    for i in 0..8 {
        for b in 0..4 {
            if observed[i][b] != schedule[9 - i][4 + b] {
                matches = false;
            }
        }
    }
    for row in schedule.iter_mut() {
        row.zeroize();
    }
    if !matches {
        cur.zeroize();
        return Err(invalid(
            "auth: SAP material does not form valid AES-128 key schedule",
        ));
    }
    Ok(cur)
}

fn put_blob_bytes(out: &mut [u8], cur: &mut usize, bytes: &[u8]) -> Result<(), SapError> {
    let end = cur
        .checked_add(bytes.len())
        .ok_or_else(|| invalid("auth: invalid SAP session blob size"))?;
    if end > out.len() {
        return Err(invalid("auth: invalid SAP session blob size"));
    }
    out[*cur..end].copy_from_slice(bytes);
    *cur = end;
    Ok(())
}

fn put_blob_u32(out: &mut [u8], cur: &mut usize, value: u32) -> Result<(), SapError> {
    put_blob_bytes(out, cur, &value.to_be_bytes())
}

fn make_sap_session_blob(
    cert256: &[u8],
    profile_info: &[u8],
    profile_key: &[u8],
    server_ticket: &[u8],
    device_type: u32,
) -> Result<Vec<u8>, SapError> {
    if cert256.len() != SAP_PROFILE_CERT_LEN
        || profile_info.len() < 16
        || profile_info.len() > 32
        || profile_key.len() != 16
        || server_ticket.len() != 159
    {
        return Err(invalid("auth: invalid SAP session blob inputs"));
    }
    let size = (432 + profile_info.len() + 15) & !15usize;
    let mut out = vec![0u8; size];
    let mut cur = 0usize;
    put_blob_bytes(&mut out, &mut cur, &[3])?;
    put_blob_u32(&mut out, &mut cur, device_type)?;
    put_blob_u32(&mut out, &mut cur, SAP_PROFILE_CERT_LEN as u32)?;
    put_blob_bytes(&mut out, &mut cur, cert256)?;
    put_blob_u32(&mut out, &mut cur, profile_info.len() as u32)?;
    let enc_head = aes_encrypt_block(profile_key, &profile_info[..16])?;
    put_blob_bytes(&mut out, &mut cur, &enc_head)?;
    put_blob_bytes(&mut out, &mut cur, &profile_info[16..])?;
    put_blob_u32(&mut out, &mut cur, server_ticket.len() as u32)?;
    put_blob_bytes(&mut out, &mut cur, server_ticket)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

fn sign_sap_request(
    session_key: &[u8],
    nonce: &[u8; 16],
    session_blob: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, SapError> {
    if session_key.len() != 16 {
        return Err(invalid("auth: SAP session key and nonce must be 16 bytes"));
    }
    if session_blob.len() != SAP_MIN_BLOB && session_blob.len() != SAP_MAX_BLOB {
        return Err(invalid("auth: unsupported SAP session blob length"));
    }
    if body.len() > 1 << 20 {
        return Err(invalid("auth: SAP request body too large"));
    }
    let digest = sha1_parts(&[session_blob, body]);
    let mut msg = [0u8; 32];
    msg[..20].copy_from_slice(&digest);
    let mut prev = *nonce;
    for off in (0..32).step_by(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = prev[i] ^ msg[off + i];
        }
        prev = aes_decrypt_block(session_key, &block)?;
        block.zeroize();
    }
    msg.zeroize();
    let mut out = Vec::with_capacity(1 + 16 + 16 + 4 + session_blob.len());
    out.push(2);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&prev);
    out.extend_from_slice(&(session_blob.len() as u32).to_be_bytes());
    out.extend_from_slice(session_blob);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// A FairPlay SAP session: builds the initial setup request, consumes the
/// server's setup reply, and generates `X-Apple-ActionSignature` values.
pub struct SapSession {
    device_type: u32,
    identifier: [u8; 8],
    loader: [u8; 16],
    setup_nonce: [u8; 16],
    profile: Vec<u8>,
    certificate: [u8; SAP_PROFILE_CERT_LEN],
    request: Vec<u8>,
    mac_key: Option<[u8; 16]>,
    blob: Vec<u8>,
}

impl SapSession {
    /// Initialize a SAP handshake from Apple's `sign-sap-setup-cert` container.
    ///
    /// `device_type == 0` defaults to 66 (Android), matching the reference.
    pub fn new(
        cert_container: &[u8],
        entropy: Option<&SapEntropy>,
        device_type: u32,
    ) -> Result<Self, SapError> {
        let device_type = if device_type == 0 { 66 } else { device_type };
        let generated;
        let entropy: &SapEntropy = match entropy {
            Some(value) => value,
            None => {
                generated = SapEntropy::random()?;
                &generated
            }
        };
        let params = parse_sap_certificate(cert_container)?;

        let mut loader = [0u8; 16];
        loader.copy_from_slice(&entropy.initial[56..72]);
        let mut setup_nonce = [0u8; 16];
        setup_nonce.copy_from_slice(&entropy.initial[72..88]);
        let profile_len = 16 + usize::from(entropy.profile[32] % 17);
        let profile = entropy.profile[..profile_len].to_vec();
        let mut certificate = [0u8; SAP_PROFILE_CERT_LEN];
        for (i, byte) in certificate.iter_mut().enumerate() {
            *byte = SAP_PROFILE_PATTERN[i % SAP_PROFILE_PATTERN.len()];
        }
        let mut session = Self {
            device_type,
            identifier: params.identifier,
            loader,
            setup_nonce,
            profile,
            certificate,
            request: Vec::new(),
            mac_key: None,
            blob: Vec::new(),
        };

        let oaep = encode_initial_oaep(&entropy.initial[..36], &entropy.initial[36..56])?;
        let rsa_block = rsa_public_raw(&oaep, &params.modulus)?;
        let encrypted = encrypt_initial_payload(
            &session.loader,
            &session.setup_nonce,
            &SAP_PAYLOAD_PADDING,
            &entropy.initial[..16],
            &entropy.initial[88..104],
            device_type,
        )?;
        session.request = assemble_initial_request(
            &params.identifier,
            &rsa_block,
            &entropy.initial[88..104],
            &encrypted,
            &entropy.initial[16..36],
        )?;
        Ok(session)
    }

    /// The 354-byte initial `sign-sap-setup-buffer` payload.
    pub fn request(&self) -> &[u8] {
        &self.request
    }

    /// The 8-byte certificate serial identifier used in the request.
    pub fn identifier(&self) -> &[u8; 8] {
        &self.identifier
    }

    /// Whether [`finish`](Self::finish) succeeded and signing is available.
    pub fn ready(&self) -> bool {
        !self.blob.is_empty()
    }

    /// Complete the handshake with the 1428-byte `sign-sap-setup-buffer` reply.
    pub fn finish(&mut self, reply: &[u8]) -> Result<(), SapError> {
        if self.ready() {
            return Err(invalid("auth: SAP session already established"));
        }
        if reply.len() != SAP_REPLY_LEN
            || reply[0] != 2
            || reply[17] != 0
            || reply[18] != 0
            || reply[19] != 4
            || reply[20] != 0xE0
        {
            return Err(invalid("auth: unsupported SAP setup reply framing"));
        }
        let constants = sap_decoder_constants();
        let mut logical = decode_sap_key_material(
            &reply[21..21 + SAP_MATERIAL_LEN],
            &self.loader,
            &reply[1..17],
            &constants[0..16],
            &constants[16..32],
        )?;
        let fields_result = parse_sap_material_fields(&logical, &constants[32..48]);
        logical.zeroize();
        let fields = fields_result?;
        if !constant_time_eq(&fields.final_field, &self.setup_nonce) {
            return Err(invalid("auth: SAP reply does not match setup nonce"));
        }
        let mut mac_key = recover_sap_mac_key(&fields.large[1])?;
        let blob = match make_sap_session_blob(
            &self.certificate,
            &self.profile,
            &fields.small[2],
            &reply[SAP_TICKET_OFFSET..],
            self.device_type,
        ) {
            Ok(value) => value,
            Err(err) => {
                mac_key.zeroize();
                return Err(err);
            }
        };
        self.mac_key = Some(mac_key);
        self.blob = blob;
        Ok(())
    }

    /// Compute the raw `X-Apple-ActionSignature` bytes using an OS nonce.
    pub fn sign(&self, body: &[u8]) -> Result<Vec<u8>, SapError> {
        let mut nonce = [0u8; 16];
        if let Err(err) = getrandom::getrandom(&mut nonce) {
            nonce.zeroize();
            return Err(random_error(err));
        }
        let result = self.sign_with_nonce(body, &nonce);
        nonce.zeroize();
        result
    }

    /// Compute the deterministic signature bytes for `body` and a 16-byte nonce.
    pub fn sign_with_nonce(&self, body: &[u8], nonce: &[u8; 16]) -> Result<Vec<u8>, SapError> {
        if !self.ready() {
            return Err(invalid("auth: SAP session not established"));
        }
        let key = self
            .mac_key
            .as_ref()
            .ok_or_else(|| invalid("auth: SAP session not established"))?;
        sign_sap_request(key, nonce, &self.blob, body)
    }

    /// Convenience helper returning standard base64 of [`sign`](Self::sign).
    pub fn base64_sign(&self, body: &[u8]) -> Result<String, SapError> {
        let signature = self.sign(body)?;
        Ok(STANDARD.encode(signature))
    }
}

impl Drop for SapSession {
    fn drop(&mut self) {
        self.loader.zeroize();
        self.setup_nonce.zeroize();
        self.profile.zeroize();
        self.request.zeroize();
        if let Some(key) = self.mac_key.as_mut() {
            key.zeroize();
        }
        self.blob.zeroize();
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    bool::from(left.ct_eq(right))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    const RSA_ENCRYPTION_OID_FOR_TEST: &[u8] =
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    fn hex_val(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => panic!("invalid hex digit"),
        }
    }

    fn hex_decode(text: &str) -> Vec<u8> {
        let raw = text.as_bytes();
        assert_eq!(raw.len() % 2, 0, "hex string must have even length");
        let mut out = Vec::with_capacity(raw.len() / 2);
        for pair in raw.chunks_exact(2) {
            out.push((hex_val(pair[0]) << 4) | hex_val(pair[1]));
        }
        out
    }

    fn sha256_hex(data: &[u8]) -> String {
        let digest = <sha2::Sha256 as sha2::Digest>::digest(data);
        hex_encode(&digest[..])
    }

    fn entropy_for_test() -> SapEntropy {
        let mut initial = [0u8; 104];
        for (i, byte) in initial.iter_mut().enumerate() {
            *byte = (i * 11 + 3) as u8;
        }
        let mut profile = [0u8; 33];
        for (i, byte) in profile.iter_mut().enumerate() {
            *byte = (i * 17 + 1) as u8;
        }
        profile[32] = 0;
        SapEntropy {
            initial,
            profile,
            certificate: [1u8; 16],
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
            *byte = (i * 7 + 3) as u8;
        }
        modulus[0] = 0x80;
        modulus
    }

    fn test_cert_der(
        modulus: &[u8],
        exponent: &[u8],
        serial_magnitude: &[u8],
        include_extension: bool,
    ) -> Vec<u8> {
        let rsa_pub = der_tlv(
            DER_TAG_SEQUENCE,
            &[der_uint(modulus), der_uint(exponent)].concat(),
        );
        let algorithm = der_tlv(
            DER_TAG_SEQUENCE,
            &[
                der_tlv(DER_TAG_OID, RSA_ENCRYPTION_OID_FOR_TEST),
                der_tlv(DER_TAG_NULL, &[]),
            ]
            .concat(),
        );
        let mut bit_string_contents = vec![0u8];
        bit_string_contents.extend_from_slice(&rsa_pub);
        let spki = der_tlv(
            DER_TAG_SEQUENCE,
            &[algorithm, der_tlv(DER_TAG_BIT_STRING, &bit_string_contents)].concat(),
        );
        let version = der_tlv(
            DER_TAG_CONTEXT_0_CONSTRUCTED,
            &der_tlv(DER_TAG_INTEGER, &[2]),
        );
        let empty_seq = der_tlv(DER_TAG_SEQUENCE, &[]);
        let mut tbs_contents = Vec::new();
        tbs_contents.extend_from_slice(&version);
        tbs_contents.extend_from_slice(&der_uint(serial_magnitude));
        for _ in 0..4 {
            tbs_contents.extend_from_slice(&empty_seq);
        }
        tbs_contents.extend_from_slice(&spki);
        if include_extension {
            tbs_contents.extend_from_slice(&der_tlv(0xA3, &der_tlv(DER_TAG_SEQUENCE, &[])));
        }
        let tbs = der_tlv(DER_TAG_SEQUENCE, &tbs_contents);
        let cert = der_tlv(
            DER_TAG_SEQUENCE,
            &[
                tbs,
                der_tlv(DER_TAG_SEQUENCE, &[]),
                der_tlv(DER_TAG_BIT_STRING, &[0, 0]),
            ]
            .concat(),
        );
        cert
    }

    fn test_cert_container(certs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![1, certs.len() as u8];
        for cert in certs {
            out.extend_from_slice(&(cert.len() as u32).to_be_bytes());
            out.extend_from_slice(cert);
        }
        out
    }

    fn append_masked(material: &mut Vec<u8>, mask: &[u8; 16], value: u8) {
        let index = material.len();
        material.push(value ^ mask[index % 16]);
    }

    fn append_masked_field(material: &mut Vec<u8>, mask: &[u8; 16], field: &[u8]) {
        for byte in (field.len() as u32).to_be_bytes() {
            append_masked(material, mask, byte);
        }
        for &byte in field {
            append_masked(material, mask, byte);
        }
    }

    fn build_masked_material(fields: &SapMaterialFields, mask: &[u8; 16]) -> Vec<u8> {
        let mut material = Vec::with_capacity(SAP_MATERIAL_LEN);
        for field in &fields.small {
            append_masked_field(&mut material, mask, field);
        }
        for field in &fields.large {
            append_masked_field(&mut material, mask, field);
        }
        append_masked_field(&mut material, mask, &fields.final_field);
        while material.len() < SAP_MATERIAL_LEN {
            append_masked(&mut material, mask, 0);
        }
        material
    }

    #[test]
    fn auth_test_sign_vector() {
        let mut key = [0u8; 16];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = (i + 1) as u8;
        }
        let mut nonce = [0u8; 16];
        for (i, byte) in nonce.iter_mut().enumerate() {
            *byte = (i + 17) as u8;
        }
        let mut blob = vec![0u8; 448];
        for (i, byte) in blob.iter_mut().enumerate() {
            *byte = ((i * 7) & 0xff) as u8;
        }
        let signature = sign_sap_request(&key, &nonce, &blob, b"<plist>hello</plist>").unwrap();
        assert_eq!(signature.len(), 1 + 16 + 16 + 4 + 448);
        assert_eq!(signature[0], 2);
        assert_eq!(
            sha256_hex(&signature),
            "9d6006a26b66d9ee19eede664414c66f8c1d0448bd9f1846ad6336cabd9a41a9"
        );

        assert!(sign_sap_request(&key[..15], &nonce, &blob, b"x").is_err());
        assert!(sign_sap_request(&key, &nonce, &blob[..447], b"x").is_err());
        let large_body = vec![0u8; (1 << 20) + 1];
        assert!(sign_sap_request(&key, &nonce, &blob, &large_body).is_err());
    }

    #[test]
    fn auth_test_oaep_vector() {
        let msg: Vec<u8> = (0..36).collect();
        let seed: Vec<u8> = (0..20).collect();
        let oaep = encode_initial_oaep(&msg, &seed).unwrap();
        assert_eq!(oaep.len(), 256);
        assert_eq!(oaep[0], 0);
        assert_eq!(
            sha256_hex(&oaep),
            "4400cab9404347548e920cf6ecaf094e525f4fc9e0be8ff60d4d73e9dcbf1f45"
        );
        assert!(encode_initial_oaep(&vec![0u8; 215], &seed).is_err());
        assert!(encode_initial_oaep(&vec![0u8; 214], &seed).is_ok());
        assert!(encode_initial_oaep(&msg, &seed[..19]).is_err());
    }

    #[test]
    fn auth_test_initial_payload_vector() {
        let input: Vec<u8> = (0..64).collect();
        let encrypted = encrypt_initial_payload(
            &input[0..16],
            &input[16..32],
            &input[0..11],
            &input[32..48],
            &input[48..64],
            66,
        )
        .unwrap();
        assert_eq!(
            hex_encode(&encrypted),
            "6968e23d9728cbbe0b54e1f5e1e77911d9a902ee38abb94e95b5754650020b1db53f46ce8889b6b7efdf3cab02bb4522"
        );
        assert!(encrypt_initial_payload(
            &input[0..15],
            &input[16..32],
            &input[0..11],
            &input[32..48],
            &input[48..64],
            66
        )
        .is_err());
    }

    #[test]
    fn initial_request_layout_and_hmac() {
        let key_id = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let rsa_block: Vec<u8> = (0..256).map(|i| (i * 5 + 1) as u8).collect();
        let iv: Vec<u8> = (0..16).map(|i| (0x40 + i) as u8).collect();
        let encrypted: Vec<u8> = (0..48).map(|i| (0x90 + i) as u8).collect();
        let auth_key: Vec<u8> = (0..20).map(|i| (0x10 + i) as u8).collect();
        let packet =
            assemble_initial_request(&key_id, &rsa_block, &iv, &encrypted, &auth_key).unwrap();
        assert_eq!(packet.len(), 354);
        assert_eq!(packet[0], 1);
        assert_eq!(packet[1], 8);
        assert_eq!(&packet[2..10], &key_id);
        assert_eq!(&packet[10..266], &rsa_block[..]);
        assert_eq!(&packet[266..282], &iv[..]);
        assert_eq!(&packet[282..285], &[0, 0, 0]);
        assert_eq!(packet[285], 48);
        assert_eq!(&packet[286..334], &encrypted[..]);
        let mac = hmac_sha1(&auth_key, &encrypted).unwrap();
        assert_eq!(&packet[334..354], &mac[..]);

        assert!(
            assemble_initial_request(&key_id[..7], &rsa_block, &iv, &encrypted, &auth_key).is_err()
        );
        assert!(
            assemble_initial_request(&key_id, &rsa_block[..255], &iv, &encrypted, &auth_key)
                .is_err()
        );
        assert!(
            assemble_initial_request(&key_id, &rsa_block, &iv[..15], &encrypted, &auth_key)
                .is_err()
        );
        assert!(
            assemble_initial_request(&key_id, &rsa_block, &iv, &encrypted[..47], &auth_key)
                .is_err()
        );
        assert!(
            assemble_initial_request(&key_id, &rsa_block, &iv, &encrypted, &auth_key[..19])
                .is_err()
        );
    }

    #[test]
    fn decode_key_material_reference_vector() {
        let data: Vec<u8> = (0..SAP_MATERIAL_LEN)
            .map(|i| ((i * 13 + 7) & 0xff) as u8)
            .collect();
        let loader: Vec<u8> = (0..16).map(|i| (0x10 + i) as u8).collect();
        let iv: Vec<u8> = (0..16).map(|i| (0x40 + i) as u8).collect();
        let constants = sap_decoder_constants();
        let logical =
            decode_sap_key_material(&data, &loader, &iv, &constants[0..16], &constants[16..32])
                .unwrap();
        assert_eq!(logical.len(), SAP_MATERIAL_LEN);
        assert_eq!(
            sha256_hex(&logical),
            "ebf20955cf7795f50a0eddc11e38a68f6307751dc07642bf22210f27223c02cf"
        );
        assert_eq!(
            hex_encode(&logical[..64]),
            "793b8f57d2d41382eb5c26418325bcc0a6319535b5f09381b3f7c649b49b926409b4e71799491a0bcc883c9016005bc512017cb627a27266aeff7b351268da29"
        );
        assert!(decode_sap_key_material(
            &data[..1247],
            &loader,
            &iv,
            &constants[0..16],
            &constants[16..32]
        )
        .is_err());
        assert!(decode_sap_key_material(
            &data,
            &loader[..15],
            &iv,
            &constants[0..16],
            &constants[16..32]
        )
        .is_err());
    }

    #[test]
    fn session_blob_reference_vectors() {
        let cert: Vec<u8> = (0..256).map(|i| ((i * 3 + 1) & 0xff) as u8).collect();
        let key: Vec<u8> = (0..16).map(|i| (0xa0 + i) as u8).collect();
        let ticket: Vec<u8> = (0..159).map(|i| ((i * 5 + 9) & 0xff) as u8).collect();
        let cases = [
            (
                16usize,
                448usize,
                "9adf2a288f279289c165d224b1137af25400a0ccd7c8b5a11158fd7b5b0e2a8a",
            ),
            (
                20usize,
                464usize,
                "980077521ff47aebc46a08283d3625fc65428fdef24d804cb78fb5dff3cf3389",
            ),
            (
                32usize,
                464usize,
                "e571325b3f0ecdbed0c4ea32b819c4a39ecc28c37c29711e0c7101e1250ce018",
            ),
        ];
        for (profile_len, blob_len, expected_sha) in cases {
            let profile: Vec<u8> = (0..profile_len)
                .map(|i| ((0x50 + i * 7) & 0xff) as u8)
                .collect();
            let blob = make_sap_session_blob(&cert, &profile, &key, &ticket, 66).unwrap();
            assert_eq!(blob.len(), blob_len);
            assert_eq!(sha256_hex(&blob), expected_sha);
        }

        let profile: Vec<u8> = (0..16).map(|i| (0x50 + i) as u8).collect();
        let blob = make_sap_session_blob(&cert, &profile, &key, &ticket, 66).unwrap();
        assert_eq!(&blob[0..1], &[3]);
        assert_eq!(&blob[1..5], &66u32.to_be_bytes());
        assert_eq!(&blob[5..9], &256u32.to_be_bytes());
        assert_eq!(&blob[9..265], &cert[..]);
        assert_eq!(&blob[265..269], &16u32.to_be_bytes());
        let encrypted_profile_head = aes_encrypt_block(&key, &profile[..16]).unwrap();
        assert_eq!(&blob[269..285], &encrypted_profile_head[..]);
        assert_eq!(&blob[285..289], &159u32.to_be_bytes());
        assert_eq!(&blob[289..448], &ticket[..]);

        assert!(make_sap_session_blob(&cert[..255], &profile, &key, &ticket, 66).is_err());
        assert!(make_sap_session_blob(&cert, &profile[..15], &key, &ticket, 66).is_err());
        assert!(make_sap_session_blob(&cert, &vec![0u8; 33], &key, &ticket, 66).is_err());
        assert!(make_sap_session_blob(&cert, &profile, &key[..15], &ticket, 66).is_err());
        assert!(make_sap_session_blob(&cert, &profile, &key, &ticket[..158], 66).is_err());
    }

    #[test]
    fn material_fields_parse_and_tail_checks() {
        let mut fields = SapMaterialFields::zeroed();
        for (i, field) in fields.small.iter_mut().enumerate() {
            for (j, byte) in field.iter_mut().enumerate() {
                *byte = (0x10 + i * 0x20 + j) as u8;
            }
        }
        for (i, field) in fields.large.iter_mut().enumerate() {
            for (j, byte) in field.iter_mut().enumerate() {
                *byte = ((j * 7 + i * 3 + 1) & 0xff) as u8;
            }
        }
        for (j, byte) in fields.final_field.iter_mut().enumerate() {
            *byte = (0x90 + j) as u8;
        }
        let mut mask = [0u8; 16];
        for (i, byte) in mask.iter_mut().enumerate() {
            *byte = (0x33 + i) as u8;
        }
        let material = build_masked_material(&fields, &mask);
        assert_eq!(material.len(), SAP_MATERIAL_LEN);
        let parsed = parse_sap_material_fields(&material, &mask).unwrap();
        assert_eq!(parsed.small, fields.small);
        assert_eq!(parsed.large, fields.large);
        assert_eq!(parsed.final_field, fields.final_field);

        let mut bad_prefix = material.clone();
        bad_prefix[0] ^= 0xff;
        assert!(parse_sap_material_fields(&bad_prefix, &mask).is_err());
        let mut bad_tail = material.clone();
        let last = bad_tail.len() - 1;
        bad_tail[last] ^= 0x01;
        assert!(parse_sap_material_fields(&bad_tail, &mask).is_err());
        assert!(parse_sap_material_fields(&material[..1239], &mask).is_err());
        assert!(parse_sap_material_fields(&material, &mask[..15]).is_err());
    }

    #[test]
    fn certificate_parser_accepts_synthetic_and_real_vectors() {
        let modulus = test_rsa_modulus();
        let serial = [0x12u8, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22];
        let cert = test_cert_der(&modulus, &[0x01, 0x00, 0x01], &serial, true);
        let container = test_cert_container(&[cert]);
        let params = parse_sap_certificate(&container).unwrap();
        assert_eq!(params.modulus.as_slice(), modulus.as_slice());
        assert_eq!(
            params.identifier,
            [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0]
        );

        let short_serial = [0xaa, 0xbb, 0xcc];
        let cert_short = test_cert_der(&modulus, &[0x01, 0x00, 0x01], &short_serial, false);
        let container_multi = test_cert_container(&[vec![0u8; 3], cert_short]);
        let params_short = parse_sap_certificate(&container_multi).unwrap();
        assert_eq!(params_short.identifier, [0, 0, 0, 0, 0, 0xaa, 0xbb, 0xcc]);

        let cert_zero_serial = test_cert_der(&modulus, &[0x01, 0x00, 0x01], &[], false);
        let params_zero = parse_sap_certificate(&test_cert_container(&[cert_zero_serial])).unwrap();
        assert_eq!(params_zero.identifier, [0u8; 8]);

        // Real Go-generated self-signed RSA-2048 certificate container (see
        // account/sap.go parseSAPCertificate): parser must accept full X.509
        // names/validity/extensions and extract the expected serial id.
        let real_container = hex_decode(REFERENCE_CERT_CONTAINER_HEX);
        let real_params = parse_sap_certificate(&real_container).unwrap();
        assert_eq!(
            real_params.identifier,
            [0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]
        );

        // Container framing rejections.
        assert!(parse_sap_certificate(&[]).is_err());
        assert!(parse_sap_certificate(&[1, 1, 0, 0, 0, 5, 0]).is_err());
        assert!(parse_sap_certificate(&[2, 1, 0, 0, 0, 1, 0]).is_err());
        assert!(parse_sap_certificate(&[1, 0]).is_err());
        let mut too_many = vec![1u8, 9];
        too_many.extend_from_slice(&[0u8; 8]);
        assert!(parse_sap_certificate(&too_many).is_err());
        let mut zero_len = vec![1u8, 1];
        zero_len.extend_from_slice(&0u32.to_be_bytes());
        assert!(parse_sap_certificate(&zero_len).is_err());
        let mut truncated_len = vec![1u8, 1, 0, 0];
        assert!(parse_sap_certificate(&truncated_len).is_err());
        truncated_len.extend_from_slice(&[0, 10, 1, 2, 3]);
        assert!(parse_sap_certificate(&truncated_len).is_err());

        // Certificate/SPKI rejections.
        let wrong_exp = test_cert_der(&modulus, &[3], &serial, false);
        assert!(parse_sap_certificate(&test_cert_container(&[wrong_exp])).is_err());
        let mut short_modulus = modulus.clone();
        short_modulus.pop();
        let short_cert = test_cert_der(&short_modulus, &[0x01, 0x00, 0x01], &serial, false);
        assert!(parse_sap_certificate(&test_cert_container(&[short_cert])).is_err());
        let mut weak_modulus = modulus.clone();
        weak_modulus[0] = 0x7f;
        let weak_cert = test_cert_der(&weak_modulus, &[0x01, 0x00, 0x01], &serial, false);
        assert!(parse_sap_certificate(&test_cert_container(&[weak_cert])).is_err());

        let good_cert = test_cert_der(&modulus, &[0x01, 0x00, 0x01], &serial, false);
        let mut trailing = good_cert.clone();
        trailing.push(0);
        assert!(parse_sap_certificate(&test_cert_container(&[trailing])).is_err());
        let mut truncated_cert = good_cert.clone();
        truncated_cert.pop();
        assert!(parse_sap_certificate(&test_cert_container(&[truncated_cert])).is_err());
        assert!(parse_sap_certificate(&[1, 1, 0, 0, 0, 3, 0x30, 0x80, 0x00]).is_err());

        // Negative DER integer rejection.
        assert!(parse_der_positive_integer(&[0x80]).is_err());
        assert!(parse_der_positive_integer(&[]).is_err());
        assert_eq!(parse_der_positive_integer(&[0x00, 0x80]).unwrap(), &[0x80]);
    }

    #[test]
    fn full_session_reference_vector() {
        let entropy = entropy_for_test();
        let container = hex_decode(REFERENCE_CERT_CONTAINER_HEX);
        let mut session = SapSession::new(&container, Some(&entropy), 66).unwrap();
        assert_eq!(
            session.identifier(),
            &[0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]
        );
        assert_eq!(session.request().len(), 354);
        assert_eq!(
            sha256_hex(session.request()),
            "c1bf9b746ed4d73115c8d70997ad5885e602988c854d1e04045dece6619eca4d"
        );
        assert!(!session.ready());
        assert!(session.sign(b"hello").is_err());
        let nonce = [0x55u8; 16];
        assert!(session.sign_with_nonce(b"hello", &nonce).is_err());

        // Header/length errors do not change session readiness.
        assert!(session.finish(&[]).is_err());
        assert!(session.finish(&vec![0u8; SAP_REPLY_LEN]).is_err());
        let mut bad_header = hex_decode(REFERENCE_REPLY_HEX);
        bad_header[20] = 0xE1;
        assert!(session.finish(&bad_header).is_err());
        assert!(!session.ready());

        let reply = hex_decode(REFERENCE_REPLY_HEX);
        assert_eq!(reply.len(), SAP_REPLY_LEN);
        session.finish(&reply).unwrap();
        assert!(session.ready());
        assert_eq!(
            session.mac_key.unwrap(),
            [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f
            ]
        );
        assert_eq!(session.blob.len(), 448);
        assert_eq!(
            sha256_hex(&session.blob),
            "107a98517151118172958a06c5298949920b1c3d9a3852629a689f6fcdecf34f"
        );
        assert!(session.finish(&reply).is_err());

        let body = b"<plist>hello</plist>";
        let fixed_nonce: [u8; 16] = std::array::from_fn(|i| (0x80 + i) as u8);
        let signature = session.sign_with_nonce(body, &fixed_nonce).unwrap();
        assert_eq!(signature.len(), 485);
        assert_eq!(
            sha256_hex(&signature),
            "6bf877db80f3c28518d886142b04f46999201cb46a4ec95add29c31973d0aa8a"
        );
        assert_eq!(
            hex_encode(&signature[..37]),
            "02808182838485868788898a8b8c8d8e8fca96ba017a0781c1fdac723a650bc16d000001c0"
        );
        assert_eq!(
            STANDARD.encode(&signature),
            "AoCBgoOEhYaHiImKi4yNjo/KlroBegeBwf2scjplC8FtAAABwAMAAABCAAABAKvN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76vN76sAAAAQmaO4yNjKuOJNKz+ZLGeOhwAAAJ9VWFteYWRnam1wc3Z5fH+ChYiLjpGUl5qdoKOmqayvsrW4u77BxMfKzdDT1tnc3+Ll6Ovu8fT3+v0AAwYJDA8SFRgbHiEkJyotMDM2OTw/QkVIS05RVFdaXWBjZmlsb3J1eHt+gYSHio2Qk5aZnJ+ipairrrG0t7q9wMPGyczP0tXY297h5Ofq7fDz9vn8/wIFCAsOERQXGh0gIyYpLC8="
        );

        let base64_random = session.base64_sign(body).unwrap();
        let decoded = STANDARD.decode(base64_random.as_bytes()).unwrap();
        assert_eq!(decoded.len(), 485);
        assert_eq!(decoded[0], 2);
        assert_eq!(&decoded[33..37], &448u32.to_be_bytes());
        assert_eq!(&decoded[37..], &session.blob[..]);
    }

    #[test]
    fn entropy_and_session_defaults() {
        let entropy = SapEntropy::random().unwrap();
        assert!(entropy.certificate.iter().all(|&byte| byte != 0));

        let container = hex_decode(REFERENCE_CERT_CONTAINER_HEX);
        let session = SapSession::new(&container, None, 0).unwrap();
        assert_eq!(session.device_type, 66);
        assert_eq!(session.request().len(), 354);
        assert!(!session.ready());
        assert!(SapSession::new(&container[..5], None, 66).is_err());
        assert!(SapSession::new(b"", None, 66).is_err());
    }

    #[test]
    fn recover_mac_key_rejects_malformed_field() {
        assert!(recover_sap_mac_key(&[]).is_err());
        assert!(recover_sap_mac_key(&[0u8; 575]).is_err());
        assert!(recover_sap_mac_key(&[0u8; 576]).is_err());
        assert!(recover_sap_mac_key(&[0xffu8; 576]).is_err());
    }

    // The following constants are exact vectors from the reference Go
    // `account` package (generated with `account/sap.go`).
    const REFERENCE_CERT_CONTAINER_HEX: &str = "0101000002d1308202cd308201b5a003020102020b0080112233445566778899300d06092a864886f70d01010b0500301a311830160603550403130f53415020566563746f7220546573743020170d3730303130313030303030305a180f32313030303130313030303030305a301a311830160603550403130f53415020566563746f72205465737430820122300d06092a864886f70d01010105000382010f003082010a0282010100c137b195afdd3f2d4ef284642ec4814c3fdd112b4ca693531accbba656fef23dabfcd2ea7ccb3b88e754f83c9943e289413087b104545bafe0fd59ff69deb5bb2271b65ea69e7def2d1e3b11ca178b5a20b3aac428df367f7890b0c7f267d0dfeee9e78a5dc4c6e1ddc0484639039bee0e56aa8390812c84db0c0a580ca70a5a5b2471cb2249371db8efaf2231ad04835a6870c4ea8af459747bdc2dfa1a5f220a7204ec5c05858d655e224c46610708f3ee2af05508a6f69d1eefd3cf48f1235c8a0047d2d9aae0b6eb41de05d15de5da113c0fd4f4055c9ea548ef7010002497e2ec9a0b4772bb2ef2801641e7d3410481a81628ae0150fe7e451fbf7a81c10203010001a3123010300e0603551d0f0101ff040403020780300d06092a864886f70d01010b05000382010100bdd135f862ee6d360dee82f1b2c1524daad20fe6515c9dccc9f8ed8997304062eab7d68e8e10541a189d9246aeb1c27a2da2efb333ee86074b63d0f62ca68ec42819a245953d8bba69dd0eb2b8b470f50e51acddb4badda3bd10d6b59a241e560d7ca907c80dc05bb4a5075022e36b22c3404983b4a90216399cf6c58427b7b941a526ea2811a72a693abbb6240f4bbc05ed1fc652aaa15fb7a4d118cf93d2387344efd456b37d4ddb10697926cb6d465d59bc501859c3b9e941599e1357b0d148e4bb95aa977e03f3096f50c0bdbcf997744e2b98c65c8073636475fd55af04311288d0cd585163a1ae57eb5a53ea0f15c3ad799bb41de9c3ec97e935801c97";
    const REFERENCE_REPLY_HEX: &str = "02cbd6e1ecf7020d18232e39444f5a6570000004e017fcdb2c663a72b24d407607dae60107352fdb9081fc9eede6029b9cfaf7b313f435eec773274bd3fc3757fde770990d54285308ea13ae1ffe5ec2186587c50121ee043e3676b3f391c31e1680b7ab2cdf7d0bd56822bb982d461580fc91795eda25ab0161bf7bc5183d81f59531bd59ee6cca874d5e2061be002c6dbd7bbf1d89b75fcace0c93348a1853e0a8bfb96b94cce244a29345b954fde036ef53b96237092f0d8795580ca6adc7eb0dff7e7c7d03d28546379202ffc6638139d5aeeacdb852ee7eb886d0c7ef1d3ebe009211aff7c7a43b2ee38665ed628eb146a3c0bdc55f16d607fe04d38a00ca02648fc61ffc665074849fbe4058c976d7463e625d1c5ba2686a791b0023aa6639da6217fdb8f8ac5c3fe0ed7292d78aa1727b8897b51e312fa6ac94053d7d28c97335345c4277f0aae35b8e3780ca82c2b2690a20426ff8396359fc00a17dd6693543a6293bc90280ed92c56150707938065ceb7cdf0ec20db3251a4ad208617fbeeffb2bf972c7e9251debce62b063d64ad4ce1ee9216537a7fdbbdcfa8d8ef3179fdc688aad674c175d3d7f5aab73873a37590fb47d82813bf490e96c62e82fe0d21770655f59ce07f89b1b81cd2062444021f78267fbea4664a99e95198735f4ea95d13b056bfa90830b5c7f721a6cff0b1a7f3c938638ce515cca4a00da3f11871b4d94322b299139268f8334133a57d8e651aee75fcfcc430f5b4dc48a99634ab53a7a5a38364bb55f6702c01df58e20517b9c4a8d59a1cc00ccde85e2204c55712ea33482402deaa5ec87d3b0fe757208db3576f2e6cc980649a2db71e93ac52f9a7b314cbf8a898e9aba04e2bcc81ed9d32baafb729ae68c8c72ac707fe65f01316698e417205856ed057241aee983f21ebd85e3899df89796bd7919471245e1f7cde12e6eaea1c727b22deb2e9517837025d348fa6a0db1c1ffd18c7c523bf1c7bc2c5a0d1b4520b8ac06fe94f12b0cd1f3e2a9dea88364d4d9ba84356a83db1fc8c2219e380c86535415dbbaa49bd16b703edc8fd0db7cf29db7020074b1b7e05f3b6e4238bd1dce73fc6ebbd0edcc424c412aa916bcc8a2fe7b764756354e07488ec573ca5f5a3dd88bbcfb6b292811c6505eaf9da15501f496a1c680e1d91d2cf46da887437e642d95610999e4f9414f9f83e0e3affb35c747f4301cbf0bc1dc9d1eed138122fa748dd8bda402358eb5b3e2c4dd8092c044ffed91e7ab08bc7e0afb765ab067ccd47bcb55d56d39556f3c2200775cab2cd5badb1a127dab7e1cd3c5e8d035665877fc7652f2db9fa4c878d65644cc58410f543970da3fe96ea95f9e1a460aecb5abd19c08fd86dcaad8a0840a38a288647a9cd528949e91908aa0f3d2564ec9c17e90837257c22bf3bf39f7d3c971ddbe361cd238fc2370d74d02cfc31b8c3fc36bb170ba0a87f438b45da42accecb5d24b3abd436cf8f173a7d7d97675012348ba85d94495802d4a90ad1cc1637d094df4664657c9024c1f34298c19b038e9253276a2b20198acb23908ba7fd9200d9dedc5a55e42a60b7899d7f99c43385e00f987bd7a2c48bc160bebf60fa2df082731ece2333aa63536ee3abf60813e58857a2c76565f49f0984cf5384d1665b675f43371d1af94dc6a156549188c356a6798d3d05c64b99ca89bd3e90924af6335d2941659fdfdd822ea055023dd2b024577367bc43eb9bc86353c73df731bbb3ca34389a715a9a332c87644a0d0e4798b924b96a31bf02355585b5e6164676a6d707376797c7f8285888b8e9194979a9da0a3a6a9acafb2b5b8bbbec1c4c7cacdd0d3d6d9dcdfe2e5e8ebeef1f4f7fafd000306090c0f1215181b1e2124272a2d303336393c3f4245484b4e5154575a5d606366696c6f7275787b7e8184878a8d909396999c9fa2a5a8abaeb1b4b7babdc0c3c6c9cccfd2d5d8dbdee1e4e7eaedf0f3f6f9fcff0205080b0e1114171a1d202326292c2f";
}
