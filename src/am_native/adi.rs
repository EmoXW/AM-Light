//! Pure-Rust Apple Music Store ADI / OTP primitives.
//!
//! Ported from the Go reference implementation:
//! - `account/adi.go` (Store profile, arithmetic hash, OTP, headers)
//! - `account/parameters.go` (ADI parameter tables parsing)
//! - `account/aes_util.go` (AES-128 helpers and round-key recovery)
//! - ADI/store tables from `account/tables_gen.go`
//!
//! Only the Store profile (272-byte secondary, 60-byte profile_data, 32-byte
//! encrypted seed, 8-byte extra_data) is supported here. GrandSlam profiles
//! and provisioning helpers are intentionally out of scope for this module.

use std::fmt;
use std::sync::OnceLock;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;

/// Store ADI profile identifier (`0xFFFFFFFFFFFFFFFF`).
pub const ADI_PROFILE_STORE: u64 = u64::MAX;

const AES_BLOCK_LEN: usize = 16;
const STORE_SECONDARY_LEN: usize = 272;
const PROFILE_DATA_LEN: usize = 60;
const ENCRYPTED_SEED_LEN: usize = 32;
const EXTRA_DATA_LEN: usize = 8;

/// Errors produced by ADI parameter validation and crypto helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdiError {
    /// A field had an unexpected byte length.
    InvalidLength {
        field: &'static str,
        expected: usize,
        got: usize,
    },
    /// The profile is not supported by this Store-only module.
    UnsupportedProfile(u64),
    /// The OTP device key was not 16 bytes.
    InvalidDeviceKey,
    /// Timestamp falls outside the 32-bit 30-second OTP counter range.
    TimeOutOfRange,
    /// Static algorithm parameters were truncated or malformed.
    InvalidParameter(&'static str),
}

impl fmt::Display for AdiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdiError::InvalidLength {
                field,
                expected,
                got,
            } => write!(f, "auth: {field} must be {expected} bytes, got {got}"),
            AdiError::UnsupportedProfile(profile) => {
                write!(f, "auth: unsupported ADI profile 0x{profile:x}")
            }
            AdiError::InvalidDeviceKey => write!(f, "auth: device key must be 16 bytes"),
            AdiError::TimeOutOfRange => write!(f, "auth: time outside OTP counter range"),
            AdiError::InvalidParameter(message) => {
                write!(f, "auth: invalid algorithm parameters: {message}")
            }
        }
    }
}

impl std::error::Error for AdiError {}

/// ADI profile state persisted inside Hiro's `device.json`.
///
/// Kept independent from `session_store` types; callers map their own storage
/// representation into this struct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateBody {
    pub profile: u64,
    pub profile_data: Vec<u8>,
    pub secondary: Vec<u8>,
    pub encrypted_seed: Vec<u8>,
    pub extra_data: Vec<u8>,
    pub option: Option<i64>,
}

impl StateBody {
    /// Validates the invariants required by the Store profile.
    pub fn validate(&self) -> Result<(), AdiError> {
        if self.profile != ADI_PROFILE_STORE {
            return Err(AdiError::UnsupportedProfile(self.profile));
        }
        if self.secondary.len() != STORE_SECONDARY_LEN {
            return Err(AdiError::InvalidLength {
                field: "secondary",
                expected: STORE_SECONDARY_LEN,
                got: self.secondary.len(),
            });
        }
        if self.profile_data.len() != PROFILE_DATA_LEN {
            return Err(AdiError::InvalidLength {
                field: "profile_data",
                expected: PROFILE_DATA_LEN,
                got: self.profile_data.len(),
            });
        }
        if self.encrypted_seed.len() != ENCRYPTED_SEED_LEN {
            return Err(AdiError::InvalidLength {
                field: "encrypted_seed",
                expected: ENCRYPTED_SEED_LEN,
                got: self.encrypted_seed.len(),
            });
        }
        if self.extra_data.len() != EXTRA_DATA_LEN {
            return Err(AdiError::InvalidLength {
                field: "extra_data",
                expected: EXTRA_DATA_LEN,
                got: self.extra_data.len(),
            });
        }
        Ok(())
    }

    /// Decrypts the 32-byte ADI seed from `encrypted_seed`.
    pub fn seed(&self) -> Result<[u8; 32], AdiError> {
        let params = &cached_params().state.seed_cipher;
        decode_state_seed(&self.encrypted_seed, &params.key, &params.iv)
    }

    /// Returns the raw 60-byte profile data (machine ID input).
    pub fn profile_data(&self) -> &[u8] {
        &self.profile_data
    }

    /// Decodes the 272-byte secondary block and derives the 16-byte device key.
    pub fn store_device_key(&self) -> Result<[u8; 16], AdiError> {
        if self.profile != ADI_PROFILE_STORE {
            return Err(AdiError::UnsupportedProfile(self.profile));
        }
        let decoded = decode_store_secondary(&self.secondary)?;
        decode_store_device_key(&decoded)
    }
}

// ---------------------------------------------------------------------------
// Static tables (ported from account/tables_gen.go)
// ---------------------------------------------------------------------------

const ADI_ARITH_HASH_INITIAL: [u32; 8] = [
    0xa68565dc, 0xc7728228, 0x6f0d9521, 0xc9a5d106, 0xbca9309d, 0xdf9ba1ab, 0x52530915, 0x6e751411,
];

const ADI_ARITH_HASH_ROUND_CONSTS: [u32; 64] = [
    0x21dc111c, 0xb76c57c1, 0x30e73308, 0x862b5795, 0x77599cb4, 0xc03ae423, 0x56d5b89e, 0x2866da22,
    0x9d7c4bfe, 0x31a60565, 0x22d50858, 0x5806ac8e, 0xec8bbc0d, 0xb1914964, 0x7cecb88a, 0x8c083ab9,
    0xd005ff2f, 0x4418c05d, 0xb6016fd4, 0x155fd05b, 0x62cdeef6, 0xc7e6224c, 0xb32a3bbf, 0x7c394219,
    0x31d26da9, 0x6620ffc3, 0xecc8a7c5, 0x4155ccf8, 0xee9ad4d6, 0xde0aefa4, 0x7ad041aa, 0xff885909,
    0xb729525f, 0xa138aa75, 0x125e51ad, 0x89433297, 0xe0e7e5af, 0x50feb64a, 0xfe123e88, 0xd3f25b07,
    0x8f758b70, 0xb1360268, 0x2b18a51b, 0x7dde32ef, 0x7c5948d2, 0x1b97e53d, 0x1a107e97, 0x5b0b40c3,
    0x10fb7ee4, 0xbda3389f, 0x4f2d6cfe, 0xde3225ac, 0xa350f5bc, 0x58c946bb, 0xf4a9c1f4, 0x0a22df25,
    0xf99c3fbb, 0xb3de00e8, 0x0d7df081, 0x3b8b88c2, 0x6b0cd421, 0x4473345b, 0x0c8726e4, 0x4d6f79bc,
];

const ADI_ENCODED_KEY_OFFSETS: [u8; 16] = [
    0xb5, 0x9b, 0x72, 0xdc, 0x2c, 0xc4, 0x92, 0xe9, 0xd8, 0xbe, 0x00, 0x8d, 0xe4, 0x3d, 0x19, 0xc1,
];

const ADI_DECODED_KEY_OFFSETS: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const ADI_PARAM_STATE_DATA: [u8; 276] = [
    0x9e, 0x3f, 0x64, 0x05, 0x41, 0x41, 0x8e, 0xc4, 0x9b, 0x60, 0xc0, 0xce, 0xaf, 0x77, 0x9d, 0xfe,
    0x62, 0x20, 0x33, 0x65, 0x20, 0x38, 0x64, 0x0a, 0x30, 0x30, 0x36, 0x34, 0x63, 0x66, 0x30, 0x20,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x8a, 0x44, 0x3f, 0xbb, 0x09, 0x94, 0xa6, 0xe5, 0xb6, 0x81, 0xdb, 0xdf, 0xc0, 0xb1, 0x68,
    0x30, 0x39, 0x20, 0x33, 0x34, 0x20, 0x38, 0x37, 0x20, 0x35, 0x65, 0x20, 0x63, 0x33, 0x20, 0x35,
    0x32, 0x0a, 0x30, 0x30, 0x62, 0xbe, 0x39, 0x12, 0x8f, 0x72, 0xb0, 0x1c, 0xe3, 0xcb, 0x86, 0x96,
    0xdc, 0xd6, 0x92, 0x40, 0x31, 0x00, 0x91, 0xae, 0x69, 0xed, 0x2a, 0xc2, 0x5c, 0x02, 0x2d, 0x99,
    0x0d, 0xfa, 0xac, 0xbe, 0xa6, 0x94, 0xe4, 0x4d, 0x35, 0xc3, 0x31, 0x87, 0x7c, 0x30, 0xb7, 0x93,
    0x40, 0x83, 0x5f, 0xb9, 0xcb, 0x28, 0x28, 0x1a, 0xe5, 0xf2, 0x3d, 0xc4, 0x22, 0x42, 0x2d, 0x54,
    0xd3, 0xfd, 0xbf, 0x20, 0xe7, 0xc4, 0x7e, 0xc9, 0xff, 0xa9, 0x60, 0xd1, 0x05, 0x05, 0x05, 0x05,
    0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x05, 0x01, 0x02, 0x04, 0x08,
    0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08,
    0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x05, 0x0d, 0x7a, 0x38,
    0x6e, 0x7c, 0x03, 0x17, 0xce, 0xb4, 0x0c, 0x89, 0x64, 0xab, 0xcd, 0x20, 0x24, 0x3b, 0xa3, 0x27,
    0xa9, 0xc7, 0x28, 0x70, 0x9d, 0x6d, 0x84, 0x12, 0x88, 0xc8, 0xb0, 0x98, 0xa7, 0x01, 0x26, 0x67,
    0x1c, 0x0f, 0x10, 0x82, 0x39, 0xbf, 0xbc, 0x14, 0xaf, 0xa1, 0x45, 0x9c, 0x24, 0x35, 0xba, 0xd3,
    0xbf, 0xa7, 0xbb, 0xe3, 0xbb, 0xcd, 0x64, 0x98, 0xa6, 0xa0, 0x75, 0xcf, 0x4c, 0xa5, 0x82, 0x68,
    0x0d, 0x7e, 0xfa, 0x1a,
];

const ADI_PARAM_STORE_DATA: [u8; 80] = [
    0xb4, 0x35, 0x01, 0xb1, 0xd2, 0x26, 0xeb, 0x95, 0x62, 0x18, 0x97, 0xb0, 0x2e, 0xbd, 0x69, 0xcc,
    0xa3, 0x04, 0xb2, 0x26, 0x62, 0x11, 0x5c, 0xe0, 0xc8, 0x41, 0x2c, 0x44, 0x42, 0x30, 0x6c, 0x46,
    0x29, 0x62, 0xe3, 0x5e, 0x29, 0x62, 0xe3, 0x5e, 0x29, 0x62, 0xe3, 0x5e, 0x29, 0x62, 0xe3, 0x5e,
    0x85, 0x1f, 0x0b, 0x0d, 0xbe, 0xe0, 0xa6, 0x61, 0xf5, 0x2f, 0x24, 0x27, 0x14, 0x0f, 0xcc, 0x77,
    0x13, 0x5e, 0x22, 0x3a, 0x70, 0xdb, 0xd6, 0xc7, 0x5b, 0x01, 0x77, 0x14, 0x44, 0x0c, 0xa2, 0xce,
];

/// Provisioning request/end parameter blocks from `tables_gen.go` (kept for
/// table parity with the reference; Store ADI state/store parsing does not use them).
#[allow(dead_code)]
const ADI_PARAM_REQUEST_DATA: [u8; 1020] = [
    0xe3, 0xcb, 0x86, 0x96, 0xdc, 0xd6, 0x92, 0x40, 0x31, 0x00, 0x91, 0xae, 0x69, 0xed, 0x2a, 0xc2,
    0x5c, 0x02, 0x2d, 0x99, 0x0d, 0xfa, 0xac, 0xbe, 0xa6, 0x94, 0xe4, 0x4d, 0x35, 0xc3, 0x31, 0x87,
    0x24, 0x48, 0x63, 0x7c, 0x31, 0xd3, 0x8c, 0x49, 0x9b, 0x5b, 0x4d, 0xc7, 0xd3, 0xff, 0xa7, 0xe3,
    0x13, 0x9f, 0x71, 0xc0, 0x93, 0xe9, 0x0d, 0x9a, 0xf1, 0x93, 0x57, 0x1c, 0x29, 0x64, 0x8b, 0xf1,
    0x81, 0xe5, 0x14, 0xeb, 0x47, 0xe8, 0xa5, 0xdf, 0x35, 0x71, 0x3a, 0x00, 0x43, 0x41, 0x35, 0xd7,
    0x82, 0xb2, 0x4e, 0x40, 0x4a, 0xc8, 0xe8, 0x2e, 0xaa, 0x8f, 0xfb, 0x52, 0x86, 0xf4, 0xa7, 0xa9,
    0xb2, 0x81, 0x45, 0x51, 0x4f, 0x5d, 0x0b, 0x3a, 0x39, 0x80, 0xee, 0x04, 0xa3, 0x5a, 0x65, 0x75,
    0x3d, 0xa3, 0x56, 0x4b, 0x0a, 0x8a, 0xa9, 0x65, 0xdf, 0xbe, 0x5d, 0x69, 0x1d, 0xc4, 0xa2, 0x99,
    0x1f, 0x10, 0xa4, 0x28, 0x56, 0xb4, 0xd6, 0x69, 0xd8, 0x70, 0x20, 0x13, 0x38, 0x83, 0x50, 0xe2,
    0xa4, 0x6d, 0xea, 0x0e, 0x8d, 0x03, 0x04, 0x2d, 0x27, 0xd0, 0x8f, 0x05, 0x7e, 0x4b, 0xf2, 0x69,
    0x57, 0x1b, 0x9c, 0x5d, 0x82, 0x92, 0x90, 0x29, 0x3d, 0x71, 0x23, 0x60, 0xe8, 0x34, 0xbd, 0xfc,
    0x3a, 0x0b, 0xa5, 0x3e, 0x66, 0x0a, 0x51, 0x1c, 0xdf, 0xd4, 0xd0, 0x24, 0xb9, 0x3a, 0x38, 0xbc,
    0x92, 0x1c, 0x7d, 0xda, 0x19, 0xa7, 0x49, 0xa8, 0xfb, 0x83, 0xc7, 0x6e, 0xf8, 0x78, 0x85, 0x29,
    0xb3, 0x67, 0xd9, 0x98, 0xb9, 0xe8, 0x2a, 0x37, 0xf7, 0x2b, 0xe1, 0x2b, 0xa9, 0x34, 0xc4, 0x34,
    0x78, 0xae, 0x51, 0xf2, 0x83, 0xdd, 0x42, 0x50, 0xd0, 0x1b, 0x79, 0x29, 0x2d, 0xf3, 0xae, 0xb6,
    0xdd, 0x41, 0x46, 0xc4, 0xc3, 0x97, 0xd4, 0x03, 0x72, 0xab, 0x7f, 0xef, 0x32, 0xa5, 0x5b, 0x72,
    0x15, 0x39, 0x0c, 0x95, 0xfb, 0x56, 0xb5, 0x54, 0xe8, 0xf5, 0xcc, 0xa1, 0xd0, 0x9e, 0x82, 0xe9,
    0xa8, 0xa2, 0x2e, 0x00, 0x1a, 0xdb, 0xcc, 0xdb, 0xd3, 0x9c, 0x58, 0xa0, 0x5d, 0x4b, 0xf4, 0xb7,
    0x6d, 0x44, 0x95, 0xbd, 0x23, 0xaa, 0x1d, 0xe7, 0x46, 0x4a, 0x95, 0x62, 0x41, 0xa7, 0x16, 0x90,
    0x74, 0x38, 0x28, 0x0c, 0x19, 0x4f, 0x6b, 0x8f, 0x0b, 0xaa, 0xe3, 0x42, 0xda, 0x01, 0xd9, 0x7d,
    0x5b, 0x9c, 0x0d, 0x23, 0x43, 0xa4, 0xf2, 0xa1, 0xa1, 0x28, 0xe1, 0x0d, 0x95, 0xfa, 0xa9, 0x0a,
    0xdc, 0x8e, 0xb0, 0x99, 0xf5, 0xe5, 0x5f, 0x7c, 0x31, 0x7d, 0x1d, 0xbf, 0x37, 0xc7, 0x01, 0x6a,
    0x00, 0x43, 0xbd, 0x07, 0x01, 0x43, 0xfa, 0xfb, 0x65, 0x02, 0x08, 0xa8, 0xe5, 0x6a, 0xe9, 0x87,
    0x15, 0xba, 0x1b, 0x13, 0x02, 0xba, 0x1b, 0xa8, 0xe5, 0x6a, 0xe9, 0x87, 0x15, 0x19, 0x80, 0x87,
    0x15, 0xba, 0x1b, 0xa8, 0xe5, 0x6a, 0xe9, 0x1d, 0x20, 0x6a, 0xe9, 0x87, 0x15, 0xba, 0x1b, 0xa8,
    0xe5, 0x22, 0x40, 0xe9, 0x87, 0x15, 0xba, 0x1b, 0xa8, 0xe5, 0x6a, 0x24, 0x01, 0x15, 0xba, 0x1b,
    0xa8, 0xe5, 0x6a, 0xe9, 0x87, 0x2d, 0x04, 0x1b, 0xa8, 0xe5, 0x6a, 0xe9, 0x87, 0x15, 0xba, 0x34,
    0x10, 0xe5, 0x6a, 0xe9, 0x87, 0x15, 0xba, 0x1b, 0xa8, 0x00, 0xb5, 0xed, 0xd2, 0xcd, 0x7a, 0x75,
    0x93, 0xa5, 0x11, 0x08, 0xa9, 0xa8, 0x54, 0x0e, 0x77, 0x71, 0x1b, 0x5f, 0x18, 0x04, 0x5f, 0xa9,
    0xa8, 0x54, 0x0e, 0x77, 0x71, 0x1b, 0x1c, 0x20, 0x54, 0x0e, 0x77, 0x71, 0x1b, 0x5f, 0xa9, 0xa8,
    0x21, 0x10, 0xa8, 0x54, 0x0e, 0x77, 0x71, 0x1b, 0x5f, 0xa9, 0x23, 0x40, 0x0e, 0x77, 0x71, 0x1b,
    0x5f, 0xa9, 0xa8, 0x54, 0x29, 0x80, 0x77, 0x71, 0x1b, 0x5f, 0xa9, 0xa8, 0x54, 0x0e, 0x32, 0x02,
    0x1b, 0x5f, 0xa9, 0xa8, 0x54, 0x0e, 0x77, 0x71, 0x3c, 0x01, 0x71, 0x1b, 0x5f, 0xa9, 0xa8, 0x54,
    0x0e, 0x77, 0x00, 0x79, 0xfd, 0x38, 0xda, 0x80, 0x41, 0x58, 0x76, 0x04, 0x10, 0x52, 0xd4, 0xde,
    0x10, 0xeb, 0xc1, 0x3c, 0xf5, 0x07, 0x04, 0x3c, 0xf5, 0x52, 0xd4, 0xde, 0x10, 0xeb, 0xc1, 0x0f,
    0x08, 0xf5, 0x52, 0xd4, 0xde, 0x10, 0xeb, 0xc1, 0x3c, 0x14, 0x02, 0xc1, 0x3c, 0xf5, 0x52, 0xd4,
    0xde, 0x10, 0xeb, 0x1e, 0x01, 0xeb, 0xc1, 0x3c, 0xf5, 0x52, 0xd4, 0xde, 0x10, 0x25, 0x80, 0x10,
    0xeb, 0xc1, 0x3c, 0xf5, 0x52, 0xd4, 0xde, 0x26, 0x40, 0xde, 0x10, 0xeb, 0xc1, 0x3c, 0xf5, 0x52,
    0xd4, 0x2c, 0x20, 0xd4, 0xde, 0x10, 0xeb, 0xc1, 0x3c, 0xf5, 0x52, 0x00, 0x69, 0x01, 0xca, 0x42,
    0x77, 0xf7, 0x81, 0x2b, 0x05, 0x01, 0xdb, 0xa5, 0x87, 0x58, 0x2c, 0x88, 0xc6, 0xcf, 0x0b, 0x80,
    0xcf, 0xdb, 0xa5, 0x87, 0x58, 0x2c, 0x88, 0xc6, 0x0e, 0x08, 0x58, 0x2c, 0x88, 0xc6, 0xcf, 0xdb,
    0xa5, 0x87, 0x15, 0x02, 0xa5, 0x87, 0x58, 0x2c, 0x88, 0xc6, 0xcf, 0xdb, 0x1a, 0x40, 0xc6, 0xcf,
    0xdb, 0xa5, 0x87, 0x58, 0x2c, 0x88, 0x33, 0x20, 0x88, 0xc6, 0xcf, 0xdb, 0xa5, 0x87, 0x58, 0x2c,
    0x38, 0x10, 0x2c, 0x88, 0xc6, 0xcf, 0xdb, 0xa5, 0x87, 0x58, 0x3d, 0x04, 0x87, 0x58, 0x2c, 0x88,
    0xc6, 0xcf, 0xdb, 0xa5, 0x15, 0xba, 0x1b, 0xa8, 0xe5, 0x6a, 0xe9, 0x87, 0x71, 0x1b, 0x5f, 0xa9,
    0xa8, 0x54, 0x0e, 0x77, 0xeb, 0xc1, 0x3c, 0xf5, 0x52, 0xd4, 0xde, 0x10, 0xdb, 0xa5, 0x87, 0x58,
    0x2c, 0x88, 0xc6, 0xcf, 0x12, 0x7a, 0xd3, 0x6f, 0xe4, 0x1f, 0x7e, 0x8a, 0xb8, 0xb1, 0x98, 0xe3,
    0xe6, 0x84, 0x73, 0x49, 0x76, 0x0e, 0x12, 0x08, 0xf7, 0x79, 0xd9, 0xc9, 0x72, 0xe4, 0x28, 0x67,
    0x2a, 0x6c, 0x5f, 0xc3, 0x0f, 0x8b, 0x9f, 0xa4, 0xfb, 0xc4, 0x69, 0xdb, 0x67, 0x73, 0xa9, 0xf1,
    0x08, 0x13, 0xd7, 0xac, 0xeb, 0x95, 0xf4, 0xc6, 0x57, 0xf2, 0xfc, 0x44, 0xb6, 0x6c, 0x98, 0x2b,
    0x89, 0x95, 0xbe, 0xa0, 0x69, 0x10, 0xec, 0x56, 0x3e, 0xf5, 0xff, 0x07, 0x58, 0x98, 0xc2, 0xd5,
    0x15, 0x22, 0x7b, 0x4c, 0xe9, 0x82, 0x30, 0x28, 0x7b, 0x31, 0x3d, 0x37, 0x7e, 0xc8, 0x0d, 0x76,
    0x14, 0xf0, 0xa9, 0xc3, 0x51, 0x8a, 0x87, 0x00, 0x35, 0xbd, 0x7b, 0x34, 0x83, 0x82, 0xca, 0x0f,
    0xd7, 0x1c, 0x80, 0xab, 0x80, 0x12, 0xe4, 0x51, 0x98, 0x62, 0x15, 0xef, 0x02, 0xc0, 0x91, 0xb3,
    0x8d, 0x9c, 0xbe, 0x13, 0x37, 0x51, 0xeb, 0xf6, 0x26, 0x41, 0xb4, 0x4c, 0x0f, 0x93, 0x82, 0xb7,
    0xa0, 0xa8, 0xcb, 0x1c, 0x90, 0x7d, 0x28, 0x84, 0x2b, 0x9f, 0x96, 0x7c, 0x9a, 0x1d, 0x4f, 0x81,
    0xf5, 0x48, 0xea, 0xcf, 0x72, 0x21, 0xb8, 0x1d, 0x47, 0x11, 0xf4, 0x17, 0x08, 0xc8, 0xc1, 0xe3,
    0x35, 0x67, 0xcd, 0x00, 0xa8, 0x91, 0xa5, 0x27, 0xc9, 0x8c, 0x3a, 0x87, 0x0f, 0xfe, 0xc1, 0x32,
    0x00, 0x38, 0xb2, 0x05, 0xa9, 0xdf, 0x0e, 0x39, 0xf0, 0x9b, 0x4b, 0x08, 0xb2, 0xbc, 0x6a, 0x86,
    0xa2, 0xc0, 0xe1, 0x56, 0x37, 0x95, 0x02, 0x0c, 0x05, 0xf7, 0x70, 0x09, 0xcb, 0xfe, 0xaa, 0x78,
    0xa5, 0xbc, 0xb3, 0x17, 0x5b, 0xad, 0x60, 0xb9, 0xde, 0xaa, 0xaa, 0x8d, 0x15, 0xd6, 0x65, 0xc6,
    0x29, 0x35, 0x7e, 0xa0, 0xa1, 0x6e, 0x56, 0xfc, 0xb8, 0xc4, 0x52, 0x3b, 0x44, 0x30, 0x93, 0x8f,
    0x67, 0xd8, 0x44, 0x4c, 0xb5, 0x2c, 0xe2, 0x0a, 0x2b, 0xdd, 0xf2, 0x7e, 0x5e, 0x5b, 0x8b, 0xe3,
    0xa3, 0xa0, 0x0a, 0x91, 0x56, 0x32, 0xd1, 0xf3, 0xbf, 0xd3, 0x0f, 0xa5,
];

/// Provisioning end parameter block (`request[320:948]` + 32-byte tail).
#[allow(dead_code)]
const ADI_PARAM_END_DATA: [u8; 660] = [
    0x5b, 0x9c, 0x0d, 0x23, 0x43, 0xa4, 0xf2, 0xa1, 0xa1, 0x28, 0xe1, 0x0d, 0x95, 0xfa, 0xa9, 0x0a,
    0xdc, 0x8e, 0xb0, 0x99, 0xf5, 0xe5, 0x5f, 0x7c, 0x31, 0x7d, 0x1d, 0xbf, 0x37, 0xc7, 0x01, 0x6a,
    0x00, 0x43, 0xbd, 0x07, 0x01, 0x43, 0xfa, 0xfb, 0x65, 0x02, 0x08, 0xa8, 0xe5, 0x6a, 0xe9, 0x87,
    0x15, 0xba, 0x1b, 0x13, 0x02, 0xba, 0x1b, 0xa8, 0xe5, 0x6a, 0xe9, 0x87, 0x15, 0x19, 0x80, 0x87,
    0x15, 0xba, 0x1b, 0xa8, 0xe5, 0x6a, 0xe9, 0x1d, 0x20, 0x6a, 0xe9, 0x87, 0x15, 0xba, 0x1b, 0xa8,
    0xe5, 0x22, 0x40, 0xe9, 0x87, 0x15, 0xba, 0x1b, 0xa8, 0xe5, 0x6a, 0x24, 0x01, 0x15, 0xba, 0x1b,
    0xa8, 0xe5, 0x6a, 0xe9, 0x87, 0x2d, 0x04, 0x1b, 0xa8, 0xe5, 0x6a, 0xe9, 0x87, 0x15, 0xba, 0x34,
    0x10, 0xe5, 0x6a, 0xe9, 0x87, 0x15, 0xba, 0x1b, 0xa8, 0x00, 0xb5, 0xed, 0xd2, 0xcd, 0x7a, 0x75,
    0x93, 0xa5, 0x11, 0x08, 0xa9, 0xa8, 0x54, 0x0e, 0x77, 0x71, 0x1b, 0x5f, 0x18, 0x04, 0x5f, 0xa9,
    0xa8, 0x54, 0x0e, 0x77, 0x71, 0x1b, 0x1c, 0x20, 0x54, 0x0e, 0x77, 0x71, 0x1b, 0x5f, 0xa9, 0xa8,
    0x21, 0x10, 0xa8, 0x54, 0x0e, 0x77, 0x71, 0x1b, 0x5f, 0xa9, 0x23, 0x40, 0x0e, 0x77, 0x71, 0x1b,
    0x5f, 0xa9, 0xa8, 0x54, 0x29, 0x80, 0x77, 0x71, 0x1b, 0x5f, 0xa9, 0xa8, 0x54, 0x0e, 0x32, 0x02,
    0x1b, 0x5f, 0xa9, 0xa8, 0x54, 0x0e, 0x77, 0x71, 0x3c, 0x01, 0x71, 0x1b, 0x5f, 0xa9, 0xa8, 0x54,
    0x0e, 0x77, 0x00, 0x79, 0xfd, 0x38, 0xda, 0x80, 0x41, 0x58, 0x76, 0x04, 0x10, 0x52, 0xd4, 0xde,
    0x10, 0xeb, 0xc1, 0x3c, 0xf5, 0x07, 0x04, 0x3c, 0xf5, 0x52, 0xd4, 0xde, 0x10, 0xeb, 0xc1, 0x0f,
    0x08, 0xf5, 0x52, 0xd4, 0xde, 0x10, 0xeb, 0xc1, 0x3c, 0x14, 0x02, 0xc1, 0x3c, 0xf5, 0x52, 0xd4,
    0xde, 0x10, 0xeb, 0x1e, 0x01, 0xeb, 0xc1, 0x3c, 0xf5, 0x52, 0xd4, 0xde, 0x10, 0x25, 0x80, 0x10,
    0xeb, 0xc1, 0x3c, 0xf5, 0x52, 0xd4, 0xde, 0x26, 0x40, 0xde, 0x10, 0xeb, 0xc1, 0x3c, 0xf5, 0x52,
    0xd4, 0x2c, 0x20, 0xd4, 0xde, 0x10, 0xeb, 0xc1, 0x3c, 0xf5, 0x52, 0x00, 0x69, 0x01, 0xca, 0x42,
    0x77, 0xf7, 0x81, 0x2b, 0x05, 0x01, 0xdb, 0xa5, 0x87, 0x58, 0x2c, 0x88, 0xc6, 0xcf, 0x0b, 0x80,
    0xcf, 0xdb, 0xa5, 0x87, 0x58, 0x2c, 0x88, 0xc6, 0x0e, 0x08, 0x58, 0x2c, 0x88, 0xc6, 0xcf, 0xdb,
    0xa5, 0x87, 0x15, 0x02, 0xa5, 0x87, 0x58, 0x2c, 0x88, 0xc6, 0xcf, 0xdb, 0x1a, 0x40, 0xc6, 0xcf,
    0xdb, 0xa5, 0x87, 0x58, 0x2c, 0x88, 0x33, 0x20, 0x88, 0xc6, 0xcf, 0xdb, 0xa5, 0x87, 0x58, 0x2c,
    0x38, 0x10, 0x2c, 0x88, 0xc6, 0xcf, 0xdb, 0xa5, 0x87, 0x58, 0x3d, 0x04, 0x87, 0x58, 0x2c, 0x88,
    0xc6, 0xcf, 0xdb, 0xa5, 0x15, 0xba, 0x1b, 0xa8, 0xe5, 0x6a, 0xe9, 0x87, 0x71, 0x1b, 0x5f, 0xa9,
    0xa8, 0x54, 0x0e, 0x77, 0xeb, 0xc1, 0x3c, 0xf5, 0x52, 0xd4, 0xde, 0x10, 0xdb, 0xa5, 0x87, 0x58,
    0x2c, 0x88, 0xc6, 0xcf, 0x12, 0x7a, 0xd3, 0x6f, 0xe4, 0x1f, 0x7e, 0x8a, 0xb8, 0xb1, 0x98, 0xe3,
    0xe6, 0x84, 0x73, 0x49, 0x76, 0x0e, 0x12, 0x08, 0xf7, 0x79, 0xd9, 0xc9, 0x72, 0xe4, 0x28, 0x67,
    0x2a, 0x6c, 0x5f, 0xc3, 0x0f, 0x8b, 0x9f, 0xa4, 0xfb, 0xc4, 0x69, 0xdb, 0x67, 0x73, 0xa9, 0xf1,
    0x08, 0x13, 0xd7, 0xac, 0xeb, 0x95, 0xf4, 0xc6, 0x57, 0xf2, 0xfc, 0x44, 0xb6, 0x6c, 0x98, 0x2b,
    0x89, 0x95, 0xbe, 0xa0, 0x69, 0x10, 0xec, 0x56, 0x3e, 0xf5, 0xff, 0x07, 0x58, 0x98, 0xc2, 0xd5,
    0x15, 0x22, 0x7b, 0x4c, 0xe9, 0x82, 0x30, 0x28, 0x7b, 0x31, 0x3d, 0x37, 0x7e, 0xc8, 0x0d, 0x76,
    0x14, 0xf0, 0xa9, 0xc3, 0x51, 0x8a, 0x87, 0x00, 0x35, 0xbd, 0x7b, 0x34, 0x83, 0x82, 0xca, 0x0f,
    0xd7, 0x1c, 0x80, 0xab, 0x80, 0x12, 0xe4, 0x51, 0x98, 0x62, 0x15, 0xef, 0x02, 0xc0, 0x91, 0xb3,
    0x8d, 0x9c, 0xbe, 0x13, 0x37, 0x51, 0xeb, 0xf6, 0x26, 0x41, 0xb4, 0x4c, 0x0f, 0x93, 0x82, 0xb7,
    0xa0, 0xa8, 0xcb, 0x1c, 0x90, 0x7d, 0x28, 0x84, 0x2b, 0x9f, 0x96, 0x7c, 0x9a, 0x1d, 0x4f, 0x81,
    0xf5, 0x48, 0xea, 0xcf, 0x72, 0x21, 0xb8, 0x1d, 0x47, 0x11, 0xf4, 0x17, 0x08, 0xc8, 0xc1, 0xe3,
    0x35, 0x67, 0xcd, 0x00, 0xa8, 0x91, 0xa5, 0x27, 0xc9, 0x8c, 0x3a, 0x87, 0x0f, 0xfe, 0xc1, 0x32,
    0x00, 0x38, 0xb2, 0x05, 0xa9, 0xdf, 0x0e, 0x39, 0xf0, 0x9b, 0x4b, 0x08, 0xb2, 0xbc, 0x6a, 0x86,
    0xa2, 0xc0, 0xe1, 0x56, 0x87, 0xfd, 0x49, 0x51, 0x71, 0xc6, 0x5b, 0x9a, 0x87, 0x1e, 0xe1, 0x65,
    0x61, 0xd6, 0x8b, 0xb8, 0x32, 0xfd, 0x8f, 0xd5, 0x46, 0x81, 0xb8, 0xb0, 0xaf, 0x03, 0x43, 0x61,
    0x81, 0xda, 0xfc, 0x13,
];

const STORE_KEY_OUTPUT_MAPS: [u8; 32] = [
    0xf0, 0x03, 0x97, 0x0a, 0x95, 0x82, 0xe0, 0xad, 0xae, 0xa6, 0xc7, 0x3b, 0x82, 0x47, 0x28, 0x64,
    0xbf, 0xf7, 0x39, 0xba, 0x1f, 0x97, 0x9d, 0x68, 0xed, 0x4f, 0xca, 0x3a, 0x50, 0x84, 0x04, 0x42,
];

const AES_SBOX: [u8; 256] = [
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

#[derive(Clone, Copy)]
struct StoreMatrixColumn {
    source_byte: usize,
    row_mask: u8,
    column_map: [u8; 8],
}

#[derive(Clone, Copy)]
struct StoreMatrixCodec {
    #[allow(dead_code)]
    offset: u8,
    basis_offset: [u8; 8],
    columns: [StoreMatrixColumn; 8],
}

const STORE_MATRIX_CODECS: [StoreMatrixCodec; 8] = [
    StoreMatrixCodec {
        offset: 22,
        basis_offset: [0x7d, 0x19, 0x72, 0x6c, 0x8d, 0xd3, 0x49, 0xc4],
        columns: [
            StoreMatrixColumn {
                source_byte: 17,
                row_mask: 222,
                column_map: [0x3b, 0xe0, 0x56, 0x5d, 0x5b, 0xe2, 0xb1, 0x7c],
            },
            StoreMatrixColumn {
                source_byte: 19,
                row_mask: 94,
                column_map: [0x97, 0x6b, 0x68, 0xfd, 0xe9, 0xac, 0x1b, 0xbf],
            },
            StoreMatrixColumn {
                source_byte: 28,
                row_mask: 131,
                column_map: [0x04, 0xdd, 0xab, 0xeb, 0xbb, 0x4a, 0x8b, 0x17],
            },
            StoreMatrixColumn {
                source_byte: 54,
                row_mask: 42,
                column_map: [0xeb, 0x6a, 0xc4, 0x41, 0xc6, 0x44, 0xd7, 0x5a],
            },
            StoreMatrixColumn {
                source_byte: 58,
                row_mask: 126,
                column_map: [0x7d, 0x4d, 0x98, 0x28, 0xd8, 0x88, 0xfa, 0x4b],
            },
            StoreMatrixColumn {
                source_byte: 60,
                row_mask: 146,
                column_map: [0x10, 0x77, 0xae, 0xaf, 0xee, 0x29, 0x2e, 0x5c],
            },
            StoreMatrixColumn {
                source_byte: 61,
                row_mask: 28,
                column_map: [0x67, 0x1c, 0xca, 0xab, 0x6b, 0x5c, 0x36, 0x8f],
            },
            StoreMatrixColumn {
                source_byte: 63,
                row_mask: 252,
                column_map: [0x5e, 0xad, 0xa1, 0xf7, 0xa7, 0xb2, 0x6c, 0xfe],
            },
        ],
    },
    StoreMatrixCodec {
        offset: 59,
        basis_offset: [0x4d, 0xd8, 0x02, 0x48, 0x47, 0x2d, 0xc4, 0x97],
        columns: [
            StoreMatrixColumn {
                source_byte: 12,
                row_mask: 153,
                column_map: [0x20, 0xee, 0x5d, 0x5f, 0xdd, 0x52, 0x5c, 0xb8],
            },
            StoreMatrixColumn {
                source_byte: 13,
                row_mask: 227,
                column_map: [0x9d, 0x70, 0x2b, 0xae, 0xad, 0x71, 0xd8, 0x3e],
            },
            StoreMatrixColumn {
                source_byte: 32,
                row_mask: 53,
                column_map: [0x08, 0xbb, 0x57, 0xd7, 0x77, 0x94, 0x17, 0x2e],
            },
            StoreMatrixColumn {
                source_byte: 37,
                row_mask: 140,
                column_map: [0xb3, 0x0e, 0x65, 0xd5, 0xb5, 0x2e, 0x1b, 0xc7],
            },
            StoreMatrixColumn {
                source_byte: 39,
                row_mask: 98,
                column_map: [0x5e, 0xad, 0xa1, 0xf7, 0xa7, 0xb2, 0x6c, 0xfe],
            },
            StoreMatrixColumn {
                source_byte: 41,
                row_mask: 89,
                column_map: [0xec, 0x83, 0x59, 0x75, 0x6d, 0x8b, 0xc6, 0xf1],
            },
            StoreMatrixColumn {
                source_byte: 52,
                row_mask: 190,
                column_map: [0x01, 0x77, 0xea, 0xfa, 0xee, 0x92, 0xe2, 0xc5],
            },
            StoreMatrixColumn {
                source_byte: 62,
                row_mask: 221,
                column_map: [0xeb, 0x6a, 0xc4, 0x41, 0xc6, 0x44, 0xd7, 0x5a],
            },
        ],
    },
    StoreMatrixCodec {
        offset: 43,
        basis_offset: [0x44, 0x84, 0x89, 0x53, 0x2e, 0x7e, 0xf0, 0x56],
        columns: [
            StoreMatrixColumn {
                source_byte: 8,
                row_mask: 85,
                column_map: [0x08, 0xbb, 0x57, 0xd7, 0x77, 0x94, 0x17, 0x2e],
            },
            StoreMatrixColumn {
                source_byte: 10,
                row_mask: 255,
                column_map: [0xbe, 0xa6, 0x4c, 0x14, 0x6c, 0x44, 0x7d, 0xa5],
            },
            StoreMatrixColumn {
                source_byte: 15,
                row_mask: 192,
                column_map: [0x2f, 0xd6, 0xd0, 0xfb, 0xd3, 0x59, 0x36, 0x7f],
            },
            StoreMatrixColumn {
                source_byte: 18,
                row_mask: 73,
                column_map: [0xfa, 0x9a, 0x31, 0x50, 0xb1, 0x11, 0xf5, 0x96],
            },
            StoreMatrixColumn {
                source_byte: 22,
                row_mask: 211,
                column_map: [0xf5, 0x35, 0x62, 0xa0, 0x63, 0x22, 0xeb, 0x2d],
            },
            StoreMatrixColumn {
                source_byte: 33,
                row_mask: 116,
                column_map: [0xce, 0x38, 0x95, 0x57, 0xd6, 0xb8, 0x6c, 0x1f],
            },
            StoreMatrixColumn {
                source_byte: 34,
                row_mask: 131,
                column_map: [0xd7, 0xd4, 0x89, 0x82, 0x8d, 0x88, 0xaf, 0xb4],
            },
            StoreMatrixColumn {
                source_byte: 47,
                row_mask: 3,
                column_map: [0x5e, 0xad, 0xa1, 0xf7, 0xa7, 0xb2, 0x6c, 0xfe],
            },
        ],
    },
    StoreMatrixCodec {
        offset: 74,
        basis_offset: [0x9e, 0x68, 0xa6, 0x10, 0x15, 0xba, 0xad, 0xc3],
        columns: [
            StoreMatrixColumn {
                source_byte: 5,
                row_mask: 190,
                column_map: [0x3b, 0xe0, 0x56, 0x5d, 0x5b, 0xe2, 0xb1, 0x7c],
            },
            StoreMatrixColumn {
                source_byte: 24,
                row_mask: 195,
                column_map: [0x10, 0x77, 0xae, 0xaf, 0xee, 0x29, 0x2e, 0x5c],
            },
            StoreMatrixColumn {
                source_byte: 27,
                row_mask: 219,
                column_map: [0x79, 0xb6, 0x86, 0xdf, 0x9e, 0xca, 0xb1, 0xfb],
            },
            StoreMatrixColumn {
                source_byte: 30,
                row_mask: 169,
                column_map: [0xf5, 0x35, 0x62, 0xa0, 0x63, 0x22, 0xeb, 0x2d],
            },
            StoreMatrixColumn {
                source_byte: 31,
                row_mask: 254,
                column_map: [0xcb, 0xb5, 0x34, 0xfe, 0xf4, 0x56, 0x8d, 0xdf],
            },
            StoreMatrixColumn {
                source_byte: 36,
                row_mask: 185,
                column_map: [0x04, 0xdd, 0xab, 0xeb, 0xbb, 0x4a, 0x8b, 0x17],
            },
            StoreMatrixColumn {
                source_byte: 46,
                row_mask: 201,
                column_map: [0xd7, 0xd4, 0x89, 0x82, 0x8d, 0x88, 0xaf, 0xb4],
            },
            StoreMatrixColumn {
                source_byte: 55,
                row_mask: 30,
                column_map: [0x5e, 0xad, 0xa1, 0xf7, 0xa7, 0xb2, 0x6c, 0xfe],
            },
        ],
    },
    StoreMatrixCodec {
        offset: 0,
        basis_offset: [0x38, 0x08, 0x24, 0xd1, 0x2c, 0xb4, 0x16, 0x2a],
        columns: [
            StoreMatrixColumn {
                source_byte: 1,
                row_mask: 64,
                column_map: [0xb2, 0xea, 0x42, 0xa0, 0xfa, 0xb1, 0x3c, 0x2a],
            },
            StoreMatrixColumn {
                source_byte: 4,
                row_mask: 1,
                column_map: [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80],
            },
            StoreMatrixColumn {
                source_byte: 6,
                row_mask: 32,
                column_map: [0x2e, 0xbb, 0x1b, 0xf9, 0x1a, 0xd5, 0x05, 0xf3],
            },
            StoreMatrixColumn {
                source_byte: 26,
                row_mask: 2,
                column_map: [0xe4, 0xb4, 0xc1, 0x33, 0xcd, 0xd5, 0xd2, 0xee],
            },
            StoreMatrixColumn {
                source_byte: 40,
                row_mask: 16,
                column_map: [0x0c, 0x02, 0xde, 0xdf, 0x10, 0xe7, 0x85, 0x92],
            },
            StoreMatrixColumn {
                source_byte: 42,
                row_mask: 8,
                column_map: [0x31, 0x9f, 0x13, 0xe6, 0xdd, 0x1f, 0x08, 0xfc],
            },
            StoreMatrixColumn {
                source_byte: 43,
                row_mask: 4,
                column_map: [0xa5, 0xf0, 0xb8, 0x11, 0xe8, 0x79, 0xdd, 0x6a],
            },
            StoreMatrixColumn {
                source_byte: 53,
                row_mask: 128,
                column_map: [0x06, 0x60, 0x90, 0xde, 0xa8, 0x61, 0xdd, 0x89],
            },
        ],
    },
    StoreMatrixCodec {
        offset: 0,
        basis_offset: [0xf6, 0x42, 0x2f, 0x46, 0x18, 0x56, 0xee, 0x70],
        columns: [
            StoreMatrixColumn {
                source_byte: 0,
                row_mask: 64,
                column_map: [0x77, 0x91, 0x06, 0x21, 0x29, 0x1e, 0x22, 0x9b],
            },
            StoreMatrixColumn {
                source_byte: 9,
                row_mask: 1,
                column_map: [0xdc, 0x4e, 0x7b, 0x64, 0x67, 0x6a, 0x19, 0x87],
            },
            StoreMatrixColumn {
                source_byte: 16,
                row_mask: 8,
                column_map: [0x14, 0x29, 0x54, 0xa1, 0x98, 0xdd, 0x23, 0xdb],
            },
            StoreMatrixColumn {
                source_byte: 21,
                row_mask: 32,
                column_map: [0x97, 0x3c, 0xb2, 0x26, 0xa4, 0x4b, 0xc0, 0xcd],
            },
            StoreMatrixColumn {
                source_byte: 25,
                row_mask: 16,
                column_map: [0x3d, 0x17, 0xb3, 0x85, 0x3e, 0xdb, 0x10, 0xae],
            },
            StoreMatrixColumn {
                source_byte: 29,
                row_mask: 4,
                column_map: [0x7d, 0xfe, 0x43, 0xbc, 0xa7, 0xea, 0x81, 0x6e],
            },
            StoreMatrixColumn {
                source_byte: 35,
                row_mask: 128,
                column_map: [0xd6, 0xa4, 0xaf, 0x5d, 0x75, 0x0a, 0x10, 0x0e],
            },
            StoreMatrixColumn {
                source_byte: 59,
                row_mask: 2,
                column_map: [0x6f, 0x25, 0x16, 0x6d, 0x15, 0x12, 0x88, 0x56],
            },
        ],
    },
    StoreMatrixCodec {
        offset: 0,
        basis_offset: [0x71, 0x7d, 0xd3, 0xb1, 0x4a, 0x63, 0xe9, 0xd5],
        columns: [
            StoreMatrixColumn {
                source_byte: 2,
                row_mask: 2,
                column_map: [0x2a, 0x60, 0xce, 0x52, 0x15, 0xf4, 0x76, 0x2d],
            },
            StoreMatrixColumn {
                source_byte: 14,
                row_mask: 128,
                column_map: [0x49, 0x35, 0x3d, 0x31, 0x07, 0x63, 0xf3, 0x24],
            },
            StoreMatrixColumn {
                source_byte: 20,
                row_mask: 8,
                column_map: [0x70, 0x12, 0x5a, 0x49, 0x8c, 0xf2, 0x9d, 0xbe],
            },
            StoreMatrixColumn {
                source_byte: 23,
                row_mask: 32,
                column_map: [0x66, 0x5d, 0x89, 0xfc, 0x98, 0xda, 0xcc, 0x34],
            },
            StoreMatrixColumn {
                source_byte: 45,
                row_mask: 16,
                column_map: [0x62, 0x68, 0x75, 0x6b, 0x7a, 0xbe, 0xd7, 0x92],
            },
            StoreMatrixColumn {
                source_byte: 48,
                row_mask: 64,
                column_map: [0xc7, 0x1b, 0x4c, 0x76, 0x12, 0xff, 0x6e, 0x94],
            },
            StoreMatrixColumn {
                source_byte: 49,
                row_mask: 4,
                column_map: [0x48, 0x6f, 0x32, 0xae, 0x05, 0x1f, 0xcc, 0x87],
            },
            StoreMatrixColumn {
                source_byte: 56,
                row_mask: 1,
                column_map: [0x5e, 0x8c, 0x50, 0x8b, 0x6a, 0xea, 0x20, 0xb0],
            },
        ],
    },
    StoreMatrixCodec {
        offset: 0,
        basis_offset: [0xed, 0x68, 0xfa, 0x63, 0x7e, 0x14, 0x25, 0xa2],
        columns: [
            StoreMatrixColumn {
                source_byte: 3,
                row_mask: 16,
                column_map: [0xa9, 0x6b, 0xac, 0x64, 0xea, 0x77, 0xd3, 0xbb],
            },
            StoreMatrixColumn {
                source_byte: 7,
                row_mask: 4,
                column_map: [0x70, 0x2b, 0x75, 0xe5, 0xc6, 0xd5, 0xba, 0x0e],
            },
            StoreMatrixColumn {
                source_byte: 11,
                row_mask: 32,
                column_map: [0x50, 0xb1, 0x55, 0x80, 0x92, 0x0c, 0xe2, 0xe5],
            },
            StoreMatrixColumn {
                source_byte: 38,
                row_mask: 8,
                column_map: [0x8b, 0xcd, 0xdb, 0x18, 0xba, 0x3b, 0x17, 0xcb],
            },
            StoreMatrixColumn {
                source_byte: 44,
                row_mask: 2,
                column_map: [0x0b, 0xfa, 0x16, 0xb0, 0xa8, 0xb4, 0xf6, 0x2f],
            },
            StoreMatrixColumn {
                source_byte: 50,
                row_mask: 1,
                column_map: [0x84, 0x82, 0xf4, 0x12, 0x4a, 0xff, 0x26, 0x66],
            },
            StoreMatrixColumn {
                source_byte: 51,
                row_mask: 128,
                column_map: [0x7c, 0x6d, 0x79, 0x0e, 0xe3, 0x90, 0x4a, 0x64],
            },
            StoreMatrixColumn {
                source_byte: 57,
                row_mask: 64,
                column_map: [0x5c, 0xf8, 0x77, 0x98, 0x02, 0x7d, 0x74, 0x47],
            },
        ],
    },
];

// ---------------------------------------------------------------------------
// Parameter parsing (ported from account/parameters.go)
// ---------------------------------------------------------------------------

struct ParamReader<'a> {
    data: &'a [u8],
    cursor: usize,
}

impl<'a> ParamReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, cursor: 0 }
    }

    fn read(&mut self, count: usize) -> Result<&'a [u8], AdiError> {
        let end = self
            .cursor
            .checked_add(count)
            .ok_or(AdiError::InvalidParameter("truncated algorithm parameters"))?;
        if end > self.data.len() {
            return Err(AdiError::InvalidParameter("truncated algorithm parameters"));
        }
        let out = &self.data[self.cursor..end];
        self.cursor = end;
        Ok(out)
    }

    #[allow(dead_code)]
    fn read_byte(&mut self) -> Result<u8, AdiError> {
        Ok(self.read(1)?[0])
    }

    #[allow(dead_code)]
    fn read_word(&mut self) -> Result<u32, AdiError> {
        let bytes = self.read(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}

#[derive(Clone, Copy)]
struct SeedCipherParams {
    key: [u8; 16],
    iv: [u8; 16],
}

#[derive(Clone, Copy)]
struct SecondaryCipherParams {
    key: [u8; 16],
    iv: [u8; 16],
    whitening: [u8; 16],
    output_maps: [[u8; 8]; 4],
}

impl SecondaryCipherParams {
    fn apply(&self, index: usize, value: u8) -> u8 {
        apply_linear(&self.output_maps[index % 4], value)
    }
}

#[derive(Clone, Copy)]
#[allow(dead_code)]
struct MixedKeyParams {
    sources: [[u8; 3]; 16],
    offsets: [u8; 16],
    mapped_sources: [u8; 8],
}

#[derive(Clone, Copy)]
struct AdiStateParams {
    seed_cipher: SeedCipherParams,
    secondary_cipher: SecondaryCipherParams,
    #[allow(dead_code)]
    mixed_key: MixedKeyParams,
}

#[derive(Clone, Copy)]
struct AdiStoreParams {
    #[allow(dead_code)]
    seed_cipher: SeedCipherParams,
    secondary_cipher: SecondaryCipherParams,
}

struct AdiParams {
    state: AdiStateParams,
    store: AdiStoreParams,
}

fn read_secondary_cipher(reader: &mut ParamReader<'_>) -> Result<SecondaryCipherParams, AdiError> {
    let mut key = [0u8; 16];
    key.copy_from_slice(reader.read(16)?);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(reader.read(16)?);
    let mut whitening = [0u8; 16];
    whitening.copy_from_slice(reader.read(16)?);
    let mut output_maps = [[0u8; 8]; 4];
    for map in &mut output_maps {
        map.copy_from_slice(reader.read(8)?);
    }
    Ok(SecondaryCipherParams {
        key,
        iv,
        whitening,
        output_maps,
    })
}

fn parse_params() -> Result<AdiParams, AdiError> {
    let mut state_reader = ParamReader::new(&ADI_PARAM_STATE_DATA);
    // body_key (48) + schema (16 + 4 + 24 = 44) = 92 bytes
    state_reader.read(48 + 44)?;

    let mut seed_key = [0u8; 16];
    seed_key.copy_from_slice(state_reader.read(16)?);
    let mut seed_iv = [0u8; 16];
    seed_iv.copy_from_slice(state_reader.read(16)?);

    let state_secondary = read_secondary_cipher(&mut state_reader)?;

    let mut sources = [[0u8; 3]; 16];
    for source in &mut sources {
        let bytes = state_reader.read(3)?;
        source[0] = bytes[0];
        source[1] = bytes[1];
        source[2] = bytes[2];
    }
    let mut offsets = [0u8; 16];
    offsets.copy_from_slice(state_reader.read(16)?);
    let mut mapped_sources = [0u8; 8];
    mapped_sources.copy_from_slice(state_reader.read(8)?);

    let state = AdiStateParams {
        seed_cipher: SeedCipherParams {
            key: seed_key,
            iv: seed_iv,
        },
        secondary_cipher: state_secondary,
        mixed_key: MixedKeyParams {
            sources,
            offsets,
            mapped_sources,
        },
    };

    let mut store_reader = ParamReader::new(&ADI_PARAM_STORE_DATA);
    let store_secondary = read_secondary_cipher(&mut store_reader)?;
    let store = AdiStoreParams {
        seed_cipher: state.seed_cipher,
        secondary_cipher: store_secondary,
    };

    Ok(AdiParams { state, store })
}

fn cached_params() -> &'static AdiParams {
    static PARAMS: OnceLock<AdiParams> = OnceLock::new();
    PARAMS.get_or_init(|| parse_params().expect("static ADI parameter tables must be valid"))
}

// ---------------------------------------------------------------------------
// AES-128 helpers, linear maps and key-schedule recovery
// ---------------------------------------------------------------------------

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

fn new_aes128(key: &[u8]) -> Result<Aes128, AdiError> {
    Aes128::new_from_slice(key).map_err(|_| AdiError::InvalidLength {
        field: "AES-128 key",
        expected: AES_BLOCK_LEN,
        got: key.len(),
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

fn aes_multiply(left: u8, right: u8) -> u8 {
    let mut result = 0u8;
    let mut left = left;
    let mut right = right;
    while right != 0 {
        if right & 1 != 0 {
            result ^= left;
        }
        let high = left & 0x80;
        left <<= 1;
        if high != 0 {
            left ^= 0x1b;
        }
        right >>= 1;
    }
    result
}

#[allow(dead_code)]
fn expand_aes128_key(key: &[u8]) -> Result<[[u8; 16]; 11], AdiError> {
    if key.len() != AES_BLOCK_LEN {
        return Err(AdiError::InvalidLength {
            field: "AES-128 key",
            expected: AES_BLOCK_LEN,
            got: key.len(),
        });
    }
    let mut schedule = [[0u8; 16]; 11];
    schedule[0].copy_from_slice(key);
    let mut rcon = 1u8;
    for round in 1..11 {
        let prev = schedule[round - 1];
        let trans = [
            AES_SBOX[prev[13] as usize] ^ rcon,
            AES_SBOX[prev[14] as usize],
            AES_SBOX[prev[15] as usize],
            AES_SBOX[prev[12] as usize],
        ];
        for i in 0..16 {
            schedule[round][i] = if i < 4 {
                prev[i] ^ trans[i]
            } else {
                prev[i] ^ schedule[round][i - 4]
            };
        }
        rcon = aes_multiply(rcon, 2);
    }
    Ok(schedule)
}

fn recover_aes128_key(round10: &[u8]) -> Result<[u8; 16], AdiError> {
    if round10.len() != 16 {
        return Err(AdiError::InvalidLength {
            field: "round key",
            expected: 16,
            got: round10.len(),
        });
    }
    let mut cur = [0u8; 16];
    cur.copy_from_slice(round10);
    for &rcon in AES_RCON.iter().rev() {
        let mut prev = [0u8; 16];
        for i in 4..16 {
            prev[i] = cur[i] ^ cur[i - 4];
        }
        let trans = [
            AES_SBOX[prev[13] as usize] ^ rcon,
            AES_SBOX[prev[14] as usize],
            AES_SBOX[prev[15] as usize],
            AES_SBOX[prev[12] as usize],
        ];
        for i in 0..4 {
            prev[i] = cur[i] ^ trans[i];
        }
        cur = prev;
    }
    Ok(cur)
}

fn apply_linear(basis: &[u8], value: u8) -> u8 {
    let mut result = 0u8;
    for bit in 0..8usize {
        if (value >> bit) & 1 != 0 {
            result ^= basis[bit];
        }
    }
    result
}

const fn xorshift_decode32(values: [u32; 4], seed: u32) -> [u32; 4] {
    let mut state = seed;
    let mut out = [0u32; 4];
    let mut i = 0;
    while i < values.len() {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out[i] = values[i] ^ state;
        i += 1;
    }
    out
}

const fn xorshift_decode8(values: [u8; 4], seed: u32) -> [u8; 4] {
    let mut state = seed;
    let mut out = [0u8; 4];
    let mut i = 0;
    while i < values.len() {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out[i] = values[i] ^ (state as u8);
        i += 1;
    }
    out
}

const COUNTER_MODULI: [u32; 4] = xorshift_decode32(
    [0xBFD6_E222, 0xAB5D_4239, 0x854D_91DA, 0xBDB8_F5EE],
    0x3C0D_2741,
);

const STORE_WORD_MASK: [u8; 4] = xorshift_decode8([0x7E, 0x20, 0xB9, 0x8B], 0xC845_75C4);

// ---------------------------------------------------------------------------
// Store secondary / device key decoding
// ---------------------------------------------------------------------------

/// Decrypts the 272-byte Store secondary block.
pub fn decode_store_secondary(ciphertext: &[u8]) -> Result<[u8; 272], AdiError> {
    if ciphertext.len() != STORE_SECONDARY_LEN {
        return Err(AdiError::InvalidLength {
            field: "store secondary",
            expected: STORE_SECONDARY_LEN,
            got: ciphertext.len(),
        });
    }
    let params = &cached_params().store.secondary_cipher;
    let cipher = new_aes128(&params.key)?;
    let mut prev = params.iv;
    let mut out = [0u8; STORE_SECONDARY_LEN];
    for offset in (0..STORE_SECONDARY_LEN).step_by(AES_BLOCK_LEN) {
        let mut block = [0u8; AES_BLOCK_LEN];
        block.copy_from_slice(&ciphertext[offset..offset + AES_BLOCK_LEN]);
        let plain = aes128_block_decrypt(&cipher, &block);
        for i in 0..16 {
            let value = plain[i] ^ prev[i] ^ params.whitening[i];
            out[offset + (i ^ 3)] = params.apply(i, value);
        }
        prev = block;
    }
    Ok(out)
}

/// Derives the 16-byte AES device key from a decoded 272-byte Store secondary block.
pub fn decode_store_device_key(decoded_secondary: &[u8]) -> Result<[u8; 16], AdiError> {
    if decoded_secondary.len() != STORE_SECONDARY_LEN {
        return Err(AdiError::InvalidLength {
            field: "store secondary",
            expected: STORE_SECONDARY_LEN,
            got: decoded_secondary.len(),
        });
    }
    let params = &decoded_secondary[208..272];
    let mut bases = [[0u8; 8]; 8];
    for (index, codec) in STORE_MATRIX_CODECS.iter().enumerate() {
        let mut basis = codec.basis_offset;
        for column in &codec.columns {
            let image = apply_linear(&column.column_map, params[column.source_byte]);
            for bit in 0..8usize {
                if (column.row_mask >> bit) & 1 != 0 {
                    basis[bit] ^= image;
                }
            }
        }
        bases[index] = basis;
    }

    let mut final_round_key = [0u8; 16];
    for i in 0..16 {
        let pos = 160 + i;
        let encoded = decoded_secondary[pos]
            ^ decoded_secondary[176 + pos % 32]
            ^ STORE_WORD_MASK[i % 4]
            ^ ADI_ENCODED_KEY_OFFSETS[i];
        let intermediate = apply_linear(&bases[i % 4], encoded);
        let map_start = 8 * (i % 4);
        final_round_key[i ^ 3] = apply_linear(
            &STORE_KEY_OUTPUT_MAPS[map_start..map_start + 8],
            intermediate,
        ) ^ ADI_DECODED_KEY_OFFSETS[i];
    }
    recover_aes128_key(&final_round_key)
}

// ---------------------------------------------------------------------------
// Store arithmetic hash and OTP
// ---------------------------------------------------------------------------

fn arithmetic_hash_round(state: [u32; 8], msg: u32, constant: u32) -> [u32; 8] {
    let [a, b, c, d, e, f, g, h] = state;
    let first = h
        .wrapping_add(e.rotate_right(25))
        .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11))
        .wrapping_add(g.wrapping_mul(2))
        .wrapping_add(e)
        .wrapping_add(f ^ e)
        .wrapping_add(msg)
        .wrapping_add(constant);
    let second = c
        .wrapping_sub(a)
        .wrapping_sub(a ^ c)
        .wrapping_add(b.wrapping_mul(2))
        .wrapping_add(a.rotate_right(2))
        .wrapping_sub(a.rotate_right(13))
        .wrapping_sub(a.rotate_right(22));
    [
        first.wrapping_add(second),
        a,
        b,
        c,
        d.wrapping_add(first),
        e,
        f,
        g,
    ]
}

fn arithmetic_hash_compress(init_state: [u32; 8], block: &[u8]) -> [u32; 8] {
    let mut words = [0u32; 64];
    for i in 0..16 {
        words[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let fifteen = words[i - 15];
        let two = words[i - 2];
        let first = fifteen
            .rotate_right(7)
            .wrapping_add(fifteen.rotate_right(18))
            .wrapping_sub(fifteen >> 3);
        let second = two
            .rotate_right(17)
            .wrapping_sub(two.rotate_right(19))
            .wrapping_sub(two >> 10);
        words[i] = words[i - 7]
            .wrapping_sub(words[i - 16])
            .wrapping_add(first ^ second);
    }
    let mut state = init_state;
    for i in 0..64 {
        state = arithmetic_hash_round(state, words[i], ADI_ARITH_HASH_ROUND_CONSTS[i]);
    }
    [
        state[0].wrapping_sub(init_state[0]),
        state[1].wrapping_sub(init_state[1]),
        state[2].wrapping_sub(init_state[2]),
        state[3].wrapping_add(init_state[3]),
        state[4].wrapping_sub(init_state[4]),
        state[5].wrapping_add(init_state[5]),
        state[6] ^ init_state[6],
        state[7] ^ init_state[7],
    ]
}

/// Computes the 32-byte Store arithmetic hash digest.
pub fn arithmetic_hash(message: &[u8]) -> [u8; 32] {
    let mut state = ADI_ARITH_HASH_INITIAL;
    let complete = message.len() - message.len() % 64;
    let mut offset = 0;
    while offset < complete {
        state = arithmetic_hash_compress(state, &message[offset..offset + 64]);
        offset += 64;
    }

    let mut tail = [0u8; 128];
    let remainder = message.len() - complete;
    tail[..remainder].copy_from_slice(&message[complete..]);
    tail[remainder] = 0x80;
    let padded = if remainder >= 56 { 128 } else { 64 };
    let bit_len = (message.len() as u64).wrapping_mul(8);
    tail[padded - 8..padded].copy_from_slice(&bit_len.to_be_bytes());
    let mut offset = 0;
    while offset < padded {
        state = arithmetic_hash_compress(state, &tail[offset..offset + 64]);
        offset += 64;
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Expands a digest to 64 bytes using the Store ADI expansion schedule.
pub fn expand_arithmetic_digest(digest: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let len = digest.len();
    if len == 0 {
        return out;
    }
    for i in 0..64 {
        let left = (5 * i + 7) % len;
        let right = (5 * i * i + 9) % len;
        out[i] = digest[left] ^ digest[right].wrapping_add(42);
    }
    out
}

/// Builds the 55-byte Store counter message for a 32-bit counter.
pub fn store_counter_message(seed: &[u8], counter: u32) -> [u8; 55] {
    let mut message = [0u8; 55];
    for (i, &modulus) in COUNTER_MODULI.iter().enumerate() {
        let remainder = counter % modulus;
        message[i * 2] = (remainder >> 8) as u8;
        message[i * 2 + 1] = remainder as u8;
    }
    let mut rolling = 0x6B53_2D89u32;
    let iterations = seed.len() * 3;
    for i in 0..iterations {
        let dst = (i + 7) % 55;
        let mixed = ((rolling ^ 0x1A) as u8).wrapping_add(seed[(i * 2 + 1) % seed.len()]);
        message[dst] ^= mixed;
        rolling ^= (message[dst] as u32).wrapping_mul(0x5D80_9044);
    }
    message
}

fn compute_otp_mac(hashes: &[[u8; 32]; 3], device_key: &[u8]) -> Result<[u8; 16], AdiError> {
    if device_key.len() != 16 {
        return Err(AdiError::InvalidDeviceKey);
    }
    let cipher = new_aes128(device_key)?;
    let mut state = [0u8; 16];
    for digest in hashes {
        for offset in (0..32).step_by(16) {
            for i in 0..16 {
                state[i] ^= digest[offset + i];
            }
            state = aes128_block_encrypt(&cipher, &state);
        }
    }
    Ok(state)
}

/// Computes the 16-byte Store OTP payload.
pub fn generate_store_otp(
    seed: &[u8],
    counter: u32,
    device_key: &[u8],
) -> Result<[u8; 16], AdiError> {
    let seed_hash = arithmetic_hash(seed);
    let expanded = expand_arithmetic_digest(&seed_hash);
    let counter_message = store_counter_message(seed, counter);
    let hashes = [
        seed_hash,
        arithmetic_hash(&expanded),
        arithmetic_hash(&counter_message),
    ];
    compute_otp_mac(&hashes, device_key)
}

/// Returns the 30-second OTP counter for a Unix timestamp.
pub fn time_counter(unix_seconds: i64) -> Result<u32, AdiError> {
    if unix_seconds < 0 {
        return Err(AdiError::TimeOutOfRange);
    }
    let counter = (unix_seconds / 30) as u64;
    if counter > u32::MAX as u64 {
        return Err(AdiError::TimeOutOfRange);
    }
    Ok(counter as u32)
}

/// Wraps a Store OTP payload in the 24-byte base64 `X-Apple-AMD` envelope.
pub fn encode_store_otp_header(payload: &[u8]) -> String {
    let mut buffer = Vec::with_capacity(8 + payload.len());
    buffer.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 16]);
    buffer.extend_from_slice(payload);
    BASE64_STANDARD.encode(buffer)
}

/// Encodes 60-byte profile data as the base64 `X-Apple-AMD-M` header value.
pub fn machine_id_header(profile_data: &[u8]) -> String {
    BASE64_STANDARD.encode(profile_data)
}

/// Decrypts a 32-byte encrypted ADI seed with the supplied key and IV.
pub fn decode_state_seed(ciphertext: &[u8], key: &[u8], iv: &[u8]) -> Result<[u8; 32], AdiError> {
    if ciphertext.len() != ENCRYPTED_SEED_LEN {
        return Err(AdiError::InvalidLength {
            field: "encrypted seed",
            expected: ENCRYPTED_SEED_LEN,
            got: ciphertext.len(),
        });
    }
    if key.len() != AES_BLOCK_LEN {
        return Err(AdiError::InvalidLength {
            field: "seed key",
            expected: AES_BLOCK_LEN,
            got: key.len(),
        });
    }
    if iv.len() != AES_BLOCK_LEN {
        return Err(AdiError::InvalidLength {
            field: "seed iv",
            expected: AES_BLOCK_LEN,
            got: iv.len(),
        });
    }
    let cipher = new_aes128(key)?;
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    let mut out = [0u8; 32];
    for offset in (0..ENCRYPTED_SEED_LEN).step_by(AES_BLOCK_LEN) {
        let mut block = [0u8; AES_BLOCK_LEN];
        block.copy_from_slice(&ciphertext[offset..offset + AES_BLOCK_LEN]);
        let plain = aes128_block_decrypt(&cipher, &block);
        for i in 0..16 {
            out[offset + i] = plain[i] ^ prev[i];
        }
        prev = block;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    const SEED_HEX: &str = "101316191c1f2225282b2e3134373a3d404346494c4f5255585b5e6164676a6d";
    const DKEY_HEX: &str = "a0a5aaafb4b9bec3c8cdd2d7dce1e6eb";
    const STATE_PROFILE_DATA_HEX: &str = "c5200925a754ce4f7efd2ed1d20d1af0a020d9d8d0d5dadfe4e9eef3f8fd02070c11161b20252a2f34393e43484d52575c61666b70757a7f84898e93";
    const STATE_ENCRYPTED_SEED_HEX: &str =
        "f58bdb1dab9aecd327e9ada54111ca77323a3d8a2ce0254e891cf5e0c1a215d7";
    const STATE_SEED_HEX: &str = "d580bc475fa1bb8e8eca86945b22d5ef9607d1f17d64c9788bccc2612f38a72b";
    const STATE_DKEY_HEX: &str = "a1d9fe8fa1e80a73cc8a4069f30d0d15";
    const STATE_OTP_HEX: &str = "e6b7c8e949a6c07a7c311b21bfad32c4";
    const STATE_MACHINE_ID_HEADER: &str =
        "xSAJJadUzk9+/S7R0g0a8KAg2djQ1drf5Onu8/j9AgcMERYbICUqLzQ5PkNITVJXXGFma3B1en+EiY6T";
    const STATE_OTP_HEADER: &str = "AAAABAAAABDmt8jpSabAenwxGyG/rTLE";

    fn decode_hex(input: &str) -> Vec<u8> {
        assert_eq!(input.len() % 2, 0, "hex input must have even length");
        (0..input.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&input[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    fn encode_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    fn store_state_body() -> StateBody {
        StateBody {
            profile: ADI_PROFILE_STORE,
            profile_data: decode_hex(STATE_PROFILE_DATA_HEX),
            secondary: vec![0u8; 272],
            encrypted_seed: decode_hex(STATE_ENCRYPTED_SEED_HEX),
            extra_data: vec![0u8; 8],
            option: None,
        }
    }

    #[test]
    fn arithmetic_hash_matches_reference_vectors() {
        let seed = decode_hex(SEED_HEX);
        let mut msg56 = Vec::new();
        for i in 0..56 {
            msg56.push((1 + i * 7) as u8);
        }
        let mut msg64 = Vec::new();
        for i in 0..64 {
            msg64.push((2 + i * 0x0b) as u8);
        }

        let cases: [(Vec<u8>, &str); 4] = [
            (
                Vec::new(),
                "39c6d81acbf53b6ff64dc92d84ba3a89b7f1f3964ac65dda8d41998e71c05b1c",
            ),
            (
                seed.clone(),
                "2aa746edbee390a8543afe5a49f8e6919373c19abecaab83150c1e3ec5398fc6",
            ),
            (
                msg56,
                "b8f8e82aef4973994274e0db580c3e9a645d27b76a807e84982a50f65a00cce3",
            ),
            (
                msg64,
                "0195e5ed57a6acece41b6d241547d93453715237d3b373bdaecd67b6e6a20568",
            ),
        ];
        for (message, expected) in cases {
            assert_eq!(encode_hex(&arithmetic_hash(&message)), expected);
        }

        let sequential_seed: Vec<u8> = (0..32).map(|i| i as u8).collect();
        assert_eq!(
            encode_hex(&arithmetic_hash(&sequential_seed)),
            "d9a9fc1a9856ce095dc0bd918967db7ea5d2d8628a22b63d84f434db37c0ab69"
        );
    }

    #[test]
    fn expand_and_counter_message_match_reference_vectors() {
        let seed = decode_hex(SEED_HEX);
        let seed_hash = arithmetic_hash(&seed);
        let expanded = expand_arithmetic_digest(&seed_hash);
        assert_eq!(
            encode_hex(&expanded),
            concat!(
                "cc59107e08908047f5076f35db819bd1e7d5c4456c29a9a7a207595cacc05a56",
                "cc59107e08908047f5076f35db819bd1e7d5c4456c29a9a7a207595cacc05a56"
            )
        );

        let counter_message = store_counter_message(&seed, 58123456);
        assert_eq!(
            encode_hex(&counter_message),
            "42f40e58daec66f6ea56d2b65ab652564a1652f6da76d236ea56d2b65ab652564a1652f6da76d236ea56d2b65ab65256946a886e8c8200"
        );

        assert_eq!(
            COUNTER_MODULI,
            [0x3b9acf71, 0x9672bb99, 0x04251cd7, 0x345d3da7]
        );
        assert_eq!(STORE_WORD_MASK, [0x84, 0x87, 0xec, 0x68]);
    }

    #[test]
    fn generate_store_otp_matches_reference_vectors() {
        let seed = decode_hex(SEED_HEX);
        let dkey = decode_hex(DKEY_HEX);
        let otp = generate_store_otp(&seed, 58123456, &dkey).expect("valid device key");
        assert_eq!(encode_hex(&otp), "06d0ea6c539a983abae5fe6d490ff293");

        let sequential_seed: Vec<u8> = (0..32).map(|i| i as u8).collect();
        let sequential_dkey: Vec<u8> = (0..16).map(|i| (16 + i) as u8).collect();
        let otp2 = generate_store_otp(&sequential_seed, 56666666, &sequential_dkey)
            .expect("valid device key");
        assert_eq!(encode_hex(&otp2), "a5c371a19e8bacbf69fe0b7699fa8b41");

        assert_eq!(
            generate_store_otp(&seed, 1, &[0u8; 15]),
            Err(AdiError::InvalidDeviceKey)
        );
    }

    #[test]
    fn decode_store_secondary_and_device_key_matches_reference_vector() {
        let secondary: Vec<u8> = (0..272).map(|i| (i * 17 + 5) as u8).collect();
        let decoded = decode_store_secondary(&secondary).expect("272-byte secondary");
        assert_eq!(
            encode_hex(&decoded),
            concat!(
                "c7167ee125422d3ed59c1c62d9b2f16bc3ab666bfca1a2cd4fe8c8519ec5567d",
                "32bb7d2cc9be2e3f64b7a92eba0ed07eaa50f811cd547c08d2dd6fa5d493164a",
                "39312d186fb5090253285e2e345144de862d73ef454f47333bfaab9545cf6559",
                "c9de43037d7b3cde89a0dca33b8504499e57766a660d2f89fe7807316a83e2cf",
                "ba98a672afa0ec7bc5ebcef7ded31f74aaa7571a01cdf4ec65b47ce5bb079dfe",
                "ec4e30491254c9444e656f0828bfa2c4e9c4465bf7aacf07373ced226c89417f",
                "e7c407ebea933baa66778da1f71a592f856a35d54a5f1a0a541a3f53963751a7",
                "7ef3b79ae614c92a1f821c468d1b02fcfbe03db137d7b224f8ea569fff87ece5",
                "a53b51ed882d08b186bd7ed35e206a90"
            )
        );
        let device_key = decode_store_device_key(&decoded).expect("device key");
        assert_eq!(encode_hex(&device_key), "3cdab46dab6a5f837f851ea5ea2ef4c3");

        let mut state = store_state_body();
        state.secondary = secondary;
        assert_eq!(
            state.store_device_key().expect("state device key"),
            device_key
        );

        assert!(matches!(
            decode_store_secondary(&[0u8; 16]),
            Err(AdiError::InvalidLength {
                field: "store secondary",
                expected: 272,
                got: 16
            })
        ));
        assert!(matches!(
            decode_store_device_key(&decoded[..271]),
            Err(AdiError::InvalidLength {
                field: "store secondary",
                expected: 272,
                got: 271
            })
        ));
    }

    #[test]
    fn state_body_seed_otp_and_profile_headers_match_reference_vector() {
        let state = store_state_body();
        state.validate().expect("valid Store state");

        let seed = state.seed().expect("seed decrypt");
        assert_eq!(encode_hex(&seed), STATE_SEED_HEX);
        assert_eq!(
            state.profile_data(),
            decode_hex(STATE_PROFILE_DATA_HEX).as_slice()
        );
        assert_eq!(
            machine_id_header(state.profile_data()),
            STATE_MACHINE_ID_HEADER
        );

        let device_key = decode_hex(STATE_DKEY_HEX);
        let otp = generate_store_otp(&seed, 58123456, &device_key).expect("store OTP");
        assert_eq!(encode_hex(&otp), STATE_OTP_HEX);

        let header = encode_store_otp_header(&otp);
        assert_eq!(header, STATE_OTP_HEADER);
        let envelope = base64::engine::general_purpose::STANDARD
            .decode(&header)
            .expect("valid base64");
        assert_eq!(envelope.len(), 24);
        assert_eq!(&envelope[..8], [0u8, 0, 0, 4, 0, 0, 0, 16].as_slice());
        assert_eq!(&envelope[8..], &otp[..]);

        assert_eq!(time_counter(58123456 * 30), Ok(58123456));
    }

    #[test]
    fn state_body_validate_enforces_store_shape() {
        let valid = store_state_body();
        assert!(valid.validate().is_ok());

        let mut wrong_profile = valid.clone();
        wrong_profile.profile = ADI_PROFILE_STORE - 1;
        assert_eq!(
            wrong_profile.validate(),
            Err(AdiError::UnsupportedProfile(ADI_PROFILE_STORE - 1))
        );

        let mut short_secondary = valid.clone();
        short_secondary.secondary.pop();
        assert!(matches!(
            short_secondary.validate(),
            Err(AdiError::InvalidLength {
                field: "secondary",
                expected: 272,
                got: 271
            })
        ));

        let mut bad_profile_data = valid.clone();
        bad_profile_data.profile_data.pop();
        assert!(matches!(
            bad_profile_data.validate(),
            Err(AdiError::InvalidLength {
                field: "profile_data",
                expected: 60,
                got: 59
            })
        ));

        let mut bad_seed = valid.clone();
        bad_seed.encrypted_seed.pop();
        assert!(matches!(
            bad_seed.validate(),
            Err(AdiError::InvalidLength {
                field: "encrypted_seed",
                expected: 32,
                got: 31
            })
        ));

        let mut bad_extra = valid;
        bad_extra.extra_data.pop();
        assert!(matches!(
            bad_extra.validate(),
            Err(AdiError::InvalidLength {
                field: "extra_data",
                expected: 8,
                got: 7
            })
        ));
    }

    #[test]
    fn time_counter_handles_range_boundaries() {
        assert_eq!(time_counter(-1), Err(AdiError::TimeOutOfRange));
        assert_eq!(time_counter(0), Ok(0));
        assert_eq!(time_counter(29), Ok(0));
        assert_eq!(time_counter(30), Ok(1));

        let max_base = (u32::MAX as i64) * 30;
        assert_eq!(time_counter(max_base), Ok(u32::MAX));
        assert_eq!(time_counter(max_base + 29), Ok(u32::MAX));
        assert_eq!(time_counter(max_base + 30), Err(AdiError::TimeOutOfRange));
    }

    #[test]
    fn aes_key_schedule_recovery_round_trips() {
        let key = decode_hex("2b7e151628aed2a6abf7158809cf4f3c");
        let schedule = expand_aes128_key(&key).expect("AES-128 key");
        assert_eq!(
            encode_hex(&schedule[10]),
            "d014f9a8c9ee2589e13f0cc8b6630ca6"
        );
        let recovered = recover_aes128_key(&schedule[10]).expect("recover key");
        assert_eq!(encode_hex(&recovered), encode_hex(&key));
    }

    #[test]
    fn misc_helpers_and_error_paths() {
        assert_eq!(machine_id_header(b"abc"), "YWJj");
        assert_eq!(
            encode_store_otp_header(&[0u8; 16]),
            "AAAABAAAABAAAAAAAAAAAAAAAAAAAAAA"
        );
        assert!(matches!(
            decode_state_seed(&[0u8; 31], &[0u8; 16], &[0u8; 16]),
            Err(AdiError::InvalidLength {
                field: "encrypted seed",
                expected: 32,
                got: 31
            })
        ));
        assert!(matches!(
            decode_state_seed(&[0u8; 32], &[0u8; 15], &[0u8; 16]),
            Err(AdiError::InvalidLength {
                field: "seed key",
                expected: 16,
                got: 15
            })
        ));
        assert!(matches!(
            decode_state_seed(&[0u8; 32], &[0u8; 16], &[0u8; 15]),
            Err(AdiError::InvalidLength {
                field: "seed iv",
                expected: 16,
                got: 15
            })
        ));

        // `expand_arithmetic_digest` on an empty digest is defined as all zeros.
        assert_eq!(expand_arithmetic_digest(&[]), [0u8; 64]);
    }

    // UNKNOWN / not ported in this Store-ADI-only module (no reference vectors
    // exist in account/auth_test.go or account/gsa_adi_test.go for the helpers
    // below without pulling in provisioning.go / gsa_adi.go):
    // - makeProvisioningHardwareDigest (provisioning.go; only SHA-1 vector
    //   "449ecba50794c26b710a5a59f30e417159a2349e" appears in auth_test.go)
    // - adiProvSeedWorkingBase / adiProvMixerWorkingBase tables
    //   (provisioning-only; adiParamRequestData/adiParamEndData are kept as
    //   unused table-parity constants above)
    // - GrandSlam profiles, Android/Mac/Windows hashes, OTPs and secondary
    //   codecs (out of scope for ADI_PROFILE_STORE)
}
