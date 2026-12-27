//! Pure-Rust Apple Store / GrandSlam SPIM/PTM device provisioning.
//!
//! Ported from the reference Go implementation in `amcore-hiro-go/account`:
//! * `provisioning.go` (918 lines): challenge/PTM framing, SPIM material
//!   decoding, response-key recovery, hardware seed/digest mixers and the
//!   `StoreProvisioningSession` / `GrandSlamProvisioningSession` state machines.
//! * `provisioning_adjust_gen.go` (282 lines): generated `adjustHardwareSeed`
//!   and `adjustHardwareMixer` byte tables/mixers.
//! * `tables_gen.go`: `adiParamRequestData`, `adiParamEndData`,
//!   `adiParamStateData`, `adiParamStoreData`, arithmetic-hash constants,
//!   store matrix codecs and key maps.
//! * `adi.go` / `profile.go` provisioning glue: `StateBody` shape and the
//!   Store/GrandSlam seed, device-key and OTP header derivations used by the
//!   reference provisioning vectors.
//! * `gsa_adi.go` / `windows_adi.go` / `gsa_tables_gen.go`: Android, macOS and
//!   Windows GrandSlam secondary/key/OTP helpers needed by the reference
//!   provisioning vectors and the `StateBody::device_key` /
//!   `StateBody::otp_header` convenience methods.
//!
//! Scope notes:
//! * This module is intentionally self-contained (inline tables and helpers,
//!   no dependency on sibling `am_native` modules). Duplication with other ADI
//!   modules is expected until the parent module wires them together.
//! * All multi-byte protocol integers are big-endian, matching Go
//!   `encoding/binary.BigEndian`. Byte/uint32 arithmetic that wraps in Go is
//!   written with explicit `wrapping_*` operations so debug builds never panic
//!   on arbitrary inputs.
//! * Parsing validates every external length before indexing; malformed input
//!   produces a [`ProvError`] instead of a panic.
//! * Temporary key material is zeroized best-effort after use; [`BodyEntropy`]
//!   zeroizes its buffers on drop.

use std::fmt;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// ADI profile id for Store profiles (`ProfileStore`, `uint64` max).
pub const PROFILE_STORE: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// ADI profile id for GrandSlam profiles (`profileGrandSlam`, max - 1).
pub const PROFILE_GRANDSLAM: u64 = 0xFFFF_FFFF_FFFF_FFFE;

/// GrandSlam platform id for macOS.
pub const PLATFORM_MAC: u32 = 1;
/// GrandSlam platform id for Windows.
pub const PLATFORM_WINDOWS: u32 = 2;
/// GrandSlam platform id for Android.
pub const PLATFORM_ANDROID: u32 = 4;

const PROV_STATE_SIZE: usize = 384;
const PROV_STORE_PKT_LEN: usize = 260;
const PROV_GSA_PKT_LEN: usize = 276;
const PROV_CHALLENGE_MIN: usize = 324;
const PROV_PTM_MARKER: u32 = 0xED92_81D8;
const PROV_END_PACKET_LENGTHS: [usize; 4] = [311, 375, 487, 503];
const STORE_PTM_PAYLOAD_LEN: usize = 320;
const WINDOWS_SECONDARY_SIZE: usize = 208;
const PROV_START_PARAMS_LEN: usize = 988;

/// Errors returned by provisioning parsing, verification and key derivation.
/// No malformed input should panic; every failure is reported here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProvError {
    /// Malformed input, wrong length or unsupported field value.
    Invalid(String),
    /// Well-formed but unsupported payload/platform/profile.
    Unsupported(String),
    /// Authentication/echo/framing verification failed.
    Verify(String),
    /// OS entropy source failed.
    Random(String),
    /// AES/key-schedule primitive failure (unreachable for fixed 16-byte keys).
    Crypto(String),
}

impl fmt::Display for ProvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message)
            | Self::Unsupported(message)
            | Self::Verify(message)
            | Self::Random(message)
            | Self::Crypto(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ProvError {}

fn invalid(message: impl Into<String>) -> ProvError {
    ProvError::Invalid(message.into())
}

/// 84 random bytes embedded in a provisioning start body.
///
/// Mirrors Go `bodyEntropy` (`provisioning.go:25-31`) with fixed-size Rust
/// arrays. Buffers are zeroized best-effort on drop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyEntropy {
    /// 32-byte session random echoed by the server.
    pub session_random: [u8; 32],
    /// 20-byte first nonce.
    pub first_nonce: [u8; 20],
    /// 20-byte second nonce.
    pub second_nonce: [u8; 20],
    /// 12-byte padding.
    pub padding: [u8; 12],
}

impl BodyEntropy {
    /// Fills the 84 bytes from the OS CSPRNG (`getrandom`), in the same order
    /// as Go `startStoreProvisioningSession` (`profile.go:828-846`).
    pub fn random() -> Result<Self, ProvError> {
        let mut entropy = Self {
            session_random: [0u8; 32],
            first_nonce: [0u8; 20],
            second_nonce: [0u8; 20],
            padding: [0u8; 12],
        };
        getrandom_fill(&mut entropy.session_random)?;
        getrandom_fill(&mut entropy.first_nonce)?;
        getrandom_fill(&mut entropy.second_nonce)?;
        getrandom_fill(&mut entropy.padding)?;
        Ok(entropy)
    }
}

impl Drop for BodyEntropy {
    fn drop(&mut self) {
        self.session_random.zeroize();
        self.first_nonce.zeroize();
        self.second_nonce.zeroize();
        self.padding.zeroize();
    }
}

fn getrandom_fill(buffer: &mut [u8]) -> Result<(), ProvError> {
    getrandom::getrandom(buffer)
        .map_err(|error| ProvError::Random(format!("auth: random: {error}")))
}

#[derive(Clone, Copy)]
struct ProvMatrixColumn {
    source_byte: u8,
    row_mask: u8,
    column_map: [u8; 8],
}

impl ProvMatrixColumn {
    const fn zeroed() -> Self {
        Self {
            source_byte: 0,
            row_mask: 0,
            column_map: [0u8; 8],
        }
    }
}

#[derive(Clone, Copy)]
struct ProvMatrixCodec {
    #[allow(dead_code)]
    offset: u8,
    basis_offset: [u8; 8],
    columns: [ProvMatrixColumn; 8],
}

impl ProvMatrixCodec {
    const fn zeroed() -> Self {
        Self {
            offset: 0,
            basis_offset: [0u8; 8],
            columns: [ProvMatrixColumn::zeroed(); 8],
        }
    }
}

#[derive(Clone, Copy)]
struct ResponseKeyParams {
    input_matrix_codecs: [ProvMatrixCodec; 4],
    encoded_key_maps: [[u8; 8]; 4],
    decoded_key_maps: [[u8; 8]; 4],
    round_key_masks: [u8; 176],
}

#[derive(Clone, Copy)]
struct SpimParams {
    key: [u8; 16],
    iv: [u8; 16],
}

#[derive(Clone, Copy)]
struct SelectorParams {
    key: [u8; 16],
    iv: [u8; 16],
    input_mask: [u8; 16],
}

#[derive(Clone, Copy)]
struct ProvStartParams {
    selector: SelectorParams,
    hardware: [u8; 272],
    spim: SpimParams,
    response_key: ResponseKeyParams,
    hash_suffix: [u8; 24],
    digest_key: [u8; 16],
}

#[derive(Clone, Copy)]
struct ProvEndParams {
    spim: SpimParams,
    response_key: ResponseKeyParams,
    key_derivation_key: [u8; 16],
    auth_key: [u8; 16],
}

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

const ADI_ARITH_HASH_INITIAL: [u32; 8] = [
    2793760220, 3346170408, 1863161121, 3383087366, 3165204637, 3751518635, 1381173525, 1853166609,
];

const ADI_ARITH_HASH_ROUND_CONSTS: [u32; 64] = [
    568070428, 3077330881, 820458248, 2250987413, 2002361524, 3225084963, 1456847006, 677829154,
    2642168830, 832963941, 584386648, 1476832398, 3968580621, 2979088740, 2095888522, 2349349561,
    3490053935, 1142472797, 3053547476, 358600795, 1657663222, 3353748044, 3005889471, 2084127257,
    835874217, 1713438659, 3972573125, 1096142072, 4003124438, 3725258660, 2060468650, 4287125769,
    3072938591, 2704845429, 308171181, 2302882455, 3773293999, 1358870090, 4262608520, 3555875591,
    2406845296, 2973106792, 723035419, 2111714031, 2086226130, 462939453, 437288599, 1527464131,
    284917476, 3181590687, 1328377086, 3727828396, 2739991996, 1489585851, 4104765940, 170057509,
    4187766715, 3017670888, 226357377, 999000258, 1796002849, 1148400731, 210183908, 1299151292,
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

const ADI_PROV_SEED_WORKING_BASE: [u8; 64] = [
    0xd2, 0xd1, 0x7c, 0xdc, 0x80, 0x77, 0x00, 0xa8, 0x54, 0x56, 0x59, 0x3d, 0x31, 0x21, 0x9e, 0xe5,
    0x19, 0x9e, 0xd1, 0xbb, 0x1c, 0xa1, 0xe6, 0x15, 0xdc, 0x4c, 0x00, 0xd9, 0x88, 0x9c, 0xfc, 0x9d,
    0x1a, 0xba, 0xd5, 0x64, 0xc4, 0x39, 0xbb, 0xfa, 0x00, 0xa1, 0x33, 0xac, 0xf9, 0xfd, 0xc5, 0x21,
    0xa2, 0x80, 0x8d, 0x9a, 0xdc, 0xd6, 0x03, 0xe1, 0xc6, 0x6d, 0x8c, 0x02, 0xf2, 0xa7, 0xe5, 0xb6,
];

const ADI_PROV_MIXER_WORKING_BASE: [u8; 64] = [
    0xc9, 0xe8, 0x16, 0x95, 0x4d, 0x70, 0x2c, 0x67, 0xb8, 0x07, 0x28, 0x69, 0x5e, 0x1c, 0xec, 0xeb,
    0x62, 0x20, 0xe3, 0x16, 0x10, 0x94, 0xba, 0x04, 0xca, 0xb4, 0x00, 0x39, 0xad, 0xed, 0xbb, 0x2c,
    0xe8, 0x1a, 0xea, 0xfd, 0xe1, 0x57, 0x41, 0x68, 0x00, 0xed, 0x8d, 0x82, 0x6b, 0x84, 0x30, 0x69,
    0xde, 0x7d, 0x31, 0xfa, 0x4b, 0x13, 0x25, 0xc5, 0x4d, 0x17, 0x7a, 0xd2, 0x97, 0x5c, 0x81, 0xdc,
];

const STORE_KEY_OUTPUT_MAPS: [u8; 32] = [
    0xf0, 0x03, 0x97, 0x0a, 0x95, 0x82, 0xe0, 0xad, 0xae, 0xa6, 0xc7, 0x3b, 0x82, 0x47, 0x28, 0x64,
    0xbf, 0xf7, 0x39, 0xba, 0x1f, 0x97, 0x9d, 0x68, 0xed, 0x4f, 0xca, 0x3a, 0x50, 0x84, 0x04, 0x42,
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

const ANDROID_HASH_INITIAL: [u32; 8] = [
    360445028, 1444252462, 1891112774, 3689353522, 266368670, 1062737165, 3353354659, 3769382745,
];

const ANDROID_HASH_ROUND_CONSTS: [u32; 64] = [
    424397774, 4289868179, 14380661, 4077115926, 2185455588, 3173935042, 90235436, 3413406224,
    2632076922, 2346292253, 2717264844, 4242795601, 3622626866, 2836132509, 4012623488, 2427264275,
    104798411, 1111271399, 270781669, 3345832350, 4104379051, 1431754781, 455954233, 2512615558,
    2557807247, 1342344595, 2723107689, 2761059643, 1842579583, 198292964, 1686748341, 2489249776,
    1396426687, 405803775, 3256582561, 1476072949, 2928921636, 1459035401, 1224170473, 1378592178,
    3453640374, 3473796745, 3947048556, 4065603533, 4041175771, 800407544, 3967121111, 955005077,
    1248428544, 3891792948, 683590326, 743447077, 1290058279, 3462576445, 609743125, 2815401357,
    2607727217, 4242742426, 2768662777, 799115448, 1067770073, 1985506416, 2748860098, 1158978144,
];

const ANDROID_KEY_MAP: [u8; 8] = [0xad, 0x30, 0xbe, 0x84, 0x79, 0x4a, 0x85, 0x6e];

const ANDROID_KEY_OFFSETS: [u8; 16] = [
    0xbe, 0x4d, 0x4f, 0x51, 0x34, 0x31, 0x64, 0x1f, 0xae, 0xa4, 0x3b, 0x09, 0xda, 0x7e, 0x8d, 0xbd,
];

const ANDROID_KEY_SOURCES: [usize; 48] = [
    299, 154, 156, 157, 5, 338, 352, 70, 366, 115, 23, 208, 27, 105, 227, 315, 51, 284, 183, 3,
    145, 249, 65, 265, 188, 42, 163, 97, 52, 91, 350, 75, 247, 117, 55, 301, 343, 31, 76, 190, 325,
    340, 371, 255, 358, 212, 14, 292,
];

const ANDROID_MIXING_POSITIONS: [usize; 368] = [
    204, 111, 270, 159, 139, 95, 213, 331, 148, 215, 235, 216, 34, 40, 245, 296, 193, 295, 144,
    226, 72, 78, 207, 80, 123, 18, 285, 214, 82, 149, 298, 307, 125, 380, 67, 84, 143, 155, 60, 49,
    200, 1, 4, 282, 276, 168, 103, 256, 154, 338, 70, 208, 227, 284, 3, 65, 42, 52, 75, 55, 31,
    325, 255, 14, 299, 157, 352, 115, 27, 315, 183, 249, 188, 97, 350, 117, 343, 190, 371, 212,
    118, 257, 314, 199, 134, 242, 119, 300, 335, 238, 347, 26, 261, 192, 288, 206, 166, 69, 94,
    107, 73, 62, 66, 122, 243, 342, 291, 130, 308, 333, 12, 341, 277, 205, 43, 101, 179, 61, 45,
    357, 264, 187, 29, 6, 132, 221, 326, 37, 224, 222, 297, 324, 87, 231, 381, 359, 113, 104, 126,
    239, 367, 355, 263, 280, 275, 220, 116, 244, 203, 25, 9, 124, 374, 24, 120, 360, 175, 99, 370,
    361, 272, 294, 348, 356, 323, 146, 202, 44, 337, 21, 153, 19, 39, 177, 210, 310, 329, 228, 334,
    138, 46, 269, 30, 346, 88, 141, 68, 316, 373, 136, 368, 211, 318, 77, 363, 7, 172, 57, 173,
    266, 218, 167, 317, 197, 162, 229, 86, 345, 47, 278, 260, 161, 102, 53, 268, 241, 289, 165,
    127, 233, 240, 262, 217, 11, 96, 28, 16, 230, 109, 246, 369, 372, 253, 354, 184, 83, 362, 0,
    379, 170, 121, 164, 152, 328, 312, 169, 225, 2, 178, 271, 309, 219, 223, 349, 303, 320, 156, 5,
    366, 23, 105, 51, 145, 265, 163, 91, 247, 301, 76, 340, 358, 292, 41, 279, 330, 302, 142, 114,
    250, 232, 38, 58, 209, 110, 353, 128, 89, 186, 258, 196, 180, 274, 129, 147, 195, 8, 158, 59,
    191, 344, 251, 252, 133, 376, 267, 287, 81, 54, 50, 319, 248, 174, 151, 63, 273, 201, 313, 365,
    140, 36, 293, 176, 71, 150, 33, 290, 56, 351, 237, 306, 364, 10, 236, 327, 48, 112, 22, 283,
    382, 234, 92, 13, 305, 377, 339, 182, 321, 85, 281, 79, 98, 64, 108, 181, 383, 194, 304, 171,
    32, 35, 198, 15, 135, 17, 90, 185, 336, 375,
];

const ANDROID_SECONDARY_CIPHER: [u8; 80] = [
    0x2c, 0x0b, 0x42, 0x6f, 0x88, 0x4d, 0xb3, 0x37, 0x51, 0x11, 0x04, 0xb0, 0x35, 0xaf, 0x49, 0x00,
    0x13, 0xcd, 0x35, 0xf4, 0x51, 0x7b, 0xd2, 0xf6, 0xfd, 0x3d, 0x67, 0x35, 0x72, 0x90, 0x99, 0x4d,
    0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
];

const MAC_HASH_INITIAL: [u32; 8] = [
    861994721, 1784496826, 3175502963, 3915061460, 2709872006, 4238024163, 3119800346, 3060057225,
];

const MAC_HASH_ROUND_CONSTS: [u32; 64] = [
    752063600, 852378941, 4275592977, 3468937900, 2226369682, 1746290341, 2597192502, 2702071864,
    858150731, 3078670537, 3961415008, 3590004551, 1873751824, 1489637923, 3367825608, 3371191034,
    4105899578, 3852925050, 4177937195, 298399564, 303902756, 793258113, 3846291419, 2721745544,
    3023647852, 294250788, 788425931, 4284800696, 601417697, 2230482753, 260045844, 3775426717,
    1977917585, 3940970489, 1490438947, 3254899803, 3149034474, 427859539, 3506872590, 366152368,
    257061034, 155496242, 1552961021, 181986414, 3247338005, 2175061917, 1616856584, 1901536924,
    3969392752, 3641547679, 2161661430, 3569541671, 668831300, 257394541, 2001106433, 3024145958,
    1010287609, 751310179, 1391061070, 3712870225, 1000101794, 4246727205, 2974581330, 3870788277,
];

const MAC_KEY_MAP: [u8; 8] = [0x97, 0x57, 0x6d, 0x9f, 0xa8, 0x22, 0xb2, 0xd6];

const MAC_KEY_OFFSETS: [u8; 16] = [
    0x18, 0xc4, 0xb7, 0x0f, 0x91, 0x47, 0x1a, 0xa2, 0x90, 0xfe, 0x12, 0xc8, 0x86, 0x25, 0x46, 0x30,
];

const MAC_KEY_SOURCES: [usize; 64] = [
    71, 386, 251, 395, 142, 274, 3, 283, 180, 100, 205, 355, 364, 116, 72, 279, 61, 385, 123, 218,
    185, 277, 38, 178, 241, 187, 1, 269, 326, 114, 179, 249, 263, 0, 11, 198, 2, 339, 95, 216, 379,
    89, 334, 338, 228, 301, 141, 299, 370, 229, 117, 281, 104, 174, 24, 359, 305, 231, 146, 273,
    16, 165, 34, 224,
];

const MAC_MIXING_POSITIONS: [usize; 384] = [
    386, 274, 100, 116, 385, 277, 187, 114, 0, 339, 89, 301, 229, 174, 231, 165, 71, 142, 180, 364,
    61, 185, 241, 326, 263, 2, 379, 228, 370, 104, 305, 16, 345, 35, 144, 59, 66, 244, 131, 368,
    258, 352, 349, 79, 135, 317, 37, 127, 251, 283, 355, 72, 218, 178, 269, 179, 11, 95, 334, 299,
    117, 24, 146, 34, 377, 318, 315, 112, 203, 388, 197, 220, 215, 351, 4, 140, 192, 130, 154, 73,
    22, 5, 69, 341, 262, 139, 40, 311, 84, 75, 382, 219, 63, 115, 289, 320, 60, 194, 107, 213, 252,
    88, 307, 44, 313, 158, 10, 173, 208, 47, 170, 367, 133, 119, 211, 278, 312, 398, 163, 126, 17,
    265, 293, 204, 314, 286, 206, 62, 256, 105, 255, 282, 181, 287, 201, 300, 329, 288, 94, 264,
    156, 259, 361, 51, 190, 298, 49, 90, 193, 268, 362, 30, 372, 64, 186, 397, 9, 316, 147, 308,
    200, 337, 99, 246, 110, 97, 310, 222, 366, 240, 162, 275, 53, 188, 235, 358, 91, 276, 309, 122,
    393, 166, 106, 101, 68, 113, 42, 357, 164, 76, 102, 171, 381, 124, 227, 247, 383, 134, 297,
    177, 212, 207, 350, 306, 129, 195, 148, 250, 172, 392, 202, 245, 121, 199, 48, 233, 19, 331,
    28, 25, 184, 325, 57, 333, 395, 3, 205, 279, 123, 38, 1, 249, 198, 216, 338, 141, 281, 359,
    273, 224, 236, 387, 182, 125, 380, 369, 15, 143, 169, 346, 149, 26, 81, 226, 360, 223, 132,
    254, 332, 294, 209, 356, 176, 74, 21, 344, 291, 55, 371, 353, 217, 36, 138, 322, 304, 82, 214,
    167, 399, 237, 103, 270, 327, 155, 271, 284, 260, 8, 41, 56, 183, 39, 239, 145, 161, 234, 210,
    118, 335, 280, 221, 31, 266, 196, 373, 175, 374, 302, 43, 93, 160, 33, 18, 248, 136, 27, 159,
    109, 257, 365, 394, 390, 120, 295, 324, 80, 348, 92, 150, 168, 20, 391, 32, 191, 328, 243, 6,
    77, 321, 347, 225, 128, 46, 272, 261, 58, 137, 376, 96, 230, 157, 29, 343, 303, 7, 342, 153,
    98, 86, 285, 384, 12, 323, 70, 87, 152, 378, 242, 396, 232, 363, 296, 151, 52, 375, 83, 267,
    238, 13, 85, 111, 67, 50, 54,
];

const MAC_SECONDARY_CIPHER: [u8; 80] = [
    0x00, 0x08, 0x5c, 0xf1, 0x7b, 0x4a, 0x1e, 0x59, 0x6f, 0x79, 0xa1, 0xe8, 0x60, 0x8e, 0x74, 0x6e,
    0xbc, 0x3c, 0x96, 0x88, 0x4c, 0xa7, 0x84, 0x6c, 0x37, 0x84, 0xa3, 0xda, 0x59, 0xf6, 0xe3, 0xef,
    0x4d, 0x4d, 0x4d, 0x4d, 0x4d, 0x4d, 0x4d, 0x4d, 0x4d, 0x4d, 0x4d, 0x4d, 0x4d, 0x4d, 0x4d, 0x4d,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
];

const WINDOWS_GSA_MIX_POSITIONS: [usize; 192] = [
    159, 50, 19, 192, 58, 95, 24, 84, 99, 185, 34, 77, 173, 174, 154, 75, 172, 187, 165, 88, 125,
    11, 160, 92, 83, 54, 26, 143, 82, 55, 146, 149, 162, 76, 33, 194, 93, 196, 135, 190, 0, 89,
    141, 129, 87, 14, 102, 120, 126, 204, 111, 49, 72, 189, 97, 43, 79, 96, 30, 177, 153, 63, 73,
    107, 195, 104, 27, 35, 170, 148, 37, 113, 80, 116, 51, 62, 48, 181, 142, 21, 70, 98, 4, 41,
    144, 6, 186, 108, 2, 67, 25, 46, 65, 85, 115, 179, 47, 138, 94, 118, 64, 68, 106, 201, 182, 86,
    203, 140, 22, 158, 71, 91, 193, 105, 127, 74, 117, 133, 197, 42, 121, 52, 61, 119, 166, 151,
    17, 101, 13, 110, 23, 12, 205, 59, 169, 112, 109, 200, 152, 103, 16, 191, 175, 156, 5, 56, 3,
    180, 100, 32, 163, 199, 157, 18, 176, 1, 28, 130, 188, 161, 122, 124, 206, 137, 171, 36, 39,
    40, 132, 136, 167, 38, 15, 57, 20, 69, 198, 183, 155, 9, 178, 184, 66, 7, 10, 168, 90, 202, 53,
    150, 164, 44,
];

const WINDOWS_GSA_HASH_INITIAL: [u32; 8] = [
    3481272343, 3862591541, 2115189746, 1788536285, 3494272004, 2717007399, 2494983586, 3877164374,
];

const WINDOWS_GSA_HASH_ROUND_CONSTS: [u32; 64] = [
    2239154206, 1202861797, 609672876, 4002092304, 3276384831, 2225363295, 1873695851, 1290230411,
    1318321799, 435187848, 3772605670, 513012047, 359808331, 469477922, 783322323, 1440512286,
    1870578328, 1482873088, 2648675629, 204221773, 2424116381, 1943955722, 3871887849, 256904300,
    1139377672, 1085305857, 1162934361, 3022254776, 387910562, 2922002383, 958232290, 4084927945,
    1799217563, 567090877, 272824026, 1558655147, 2075973333, 2068725395, 365010466, 3163829114,
    3922629528, 2743807160, 3865223669, 4039135872, 1568601535, 3657809638, 2753852019, 961691207,
    1012611323, 775325757, 1327416987, 2850187304, 3497845678, 4259701451, 1163971385, 4171534492,
    1504161601, 1847534870, 401952675, 1120492996, 1860325140, 1586561675, 2500722008, 3214278570,
];

// ---------------------------------------------------------------------------
// Shared crypto / parsing helpers
// ---------------------------------------------------------------------------

fn aes_block_encrypt(key: &[u8], block: &[u8]) -> Result<[u8; 16], ProvError> {
    if block.len() != 16 {
        return Err(invalid("auth: AES block must be 16 bytes"));
    }
    let cipher = Aes128::new_from_slice(key).map_err(|_| {
        ProvError::Crypto(format!(
            "auth: AES-128 key must be 16 bytes, got {}",
            key.len()
        ))
    })?;
    let mut block = GenericArray::clone_from_slice(block);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block[..]);
    Ok(out)
}

fn aes_block_decrypt(key: &[u8], block: &[u8]) -> Result<[u8; 16], ProvError> {
    if block.len() != 16 {
        return Err(invalid("auth: AES block must be 16 bytes"));
    }
    let cipher = Aes128::new_from_slice(key).map_err(|_| {
        ProvError::Crypto(format!(
            "auth: AES-128 key must be 16 bytes, got {}",
            key.len()
        ))
    })?;
    let mut block = GenericArray::clone_from_slice(block);
    cipher.decrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block[..]);
    Ok(out)
}

fn sha1_digest20(data: &[u8]) -> [u8; 20] {
    let digest = Sha1::digest(data);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..]);
    out
}

fn fixed_array<const N: usize>(slice: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    out
}

fn read_be_u32(data: &[u8], offset: usize) -> Result<u32, ProvError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| invalid("auth: truncated integer"))?;
    if end > data.len() {
        return Err(invalid("auth: truncated integer"));
    }
    Ok(u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

fn apply_linear(basis: &[u8], value: u8) -> u8 {
    let mut result = 0u8;
    for bit in 0..8usize {
        if ((value >> bit) & 1) != 0 {
            result ^= basis[bit];
        }
    }
    result
}

fn aes_multiply(mut left: u8, mut right: u8) -> u8 {
    let mut result = 0u8;
    while right != 0 {
        if (right & 1) != 0 {
            result ^= left;
        }
        let high = left & 0x80;
        left <<= 1;
        if high != 0 {
            left ^= 0x1B;
        }
        right >>= 1;
    }
    result
}

fn expand_aes128_key(key: &[u8]) -> Result<[[u8; 16]; 11], ProvError> {
    if key.len() != 16 {
        return Err(invalid(format!(
            "auth: AES-128 key must be 16 bytes, got {}",
            key.len()
        )));
    }
    let mut schedule = [[0u8; 16]; 11];
    schedule[0].copy_from_slice(key);
    let mut rcon: u8 = 1;
    for round in 1..11usize {
        let previous = schedule[round - 1];
        let trans = [
            SAP_AES_SBOX[previous[13] as usize] ^ rcon,
            SAP_AES_SBOX[previous[14] as usize],
            SAP_AES_SBOX[previous[15] as usize],
            SAP_AES_SBOX[previous[12] as usize],
        ];
        for i in 0..16usize {
            if i < 4 {
                schedule[round][i] = previous[i] ^ trans[i];
            } else {
                schedule[round][i] = previous[i] ^ schedule[round][i - 4];
            }
        }
        rcon = aes_multiply(rcon, 2);
    }
    Ok(schedule)
}

fn recover_aes128_key(round10: &[u8]) -> Result<[u8; 16], ProvError> {
    if round10.len() != 16 {
        return Err(invalid(format!(
            "auth: round key must be 16 bytes, got {}",
            round10.len()
        )));
    }
    const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];
    let mut current = [0u8; 16];
    current.copy_from_slice(round10);
    for round in (1..=10usize).rev() {
        let mut previous = [0u8; 16];
        for i in 4..16usize {
            previous[i] = current[i] ^ current[i - 4];
        }
        let trans = [
            SAP_AES_SBOX[previous[13] as usize] ^ AES_RCON[round - 1],
            SAP_AES_SBOX[previous[14] as usize],
            SAP_AES_SBOX[previous[15] as usize],
            SAP_AES_SBOX[previous[12] as usize],
        ];
        for i in 0..4usize {
            previous[i] = current[i] ^ trans[i];
        }
        current = previous;
    }
    Ok(current)
}

struct ParamReader<'a> {
    data: &'a [u8],
    cursor: usize,
}

impl<'a> ParamReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, cursor: 0 }
    }

    fn read(&mut self, count: usize) -> Result<&'a [u8], ProvError> {
        let end = self
            .cursor
            .checked_add(count)
            .ok_or_else(|| invalid("auth: truncated algorithm parameters"))?;
        if end > self.data.len() {
            return Err(invalid("auth: truncated algorithm parameters"));
        }
        let out = &self.data[self.cursor..end];
        self.cursor = end;
        Ok(out)
    }

    fn read_byte(&mut self) -> Result<u8, ProvError> {
        let out = self.read(1)?;
        Ok(out[0])
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], ProvError> {
        let bytes = self.read(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }
}

fn read_prov_matrix_codec(reader: &mut ParamReader<'_>) -> Result<ProvMatrixCodec, ProvError> {
    let offset = reader.read_byte()?;
    let basis_offset = reader.read_array::<8>()?;
    let mut columns = [ProvMatrixColumn::zeroed(); 8];
    for column in &mut columns {
        let source_byte = reader.read_byte()?;
        let row_mask = reader.read_byte()?;
        let column_map = reader.read_array::<8>()?;
        *column = ProvMatrixColumn {
            source_byte,
            row_mask,
            column_map,
        };
    }
    Ok(ProvMatrixCodec {
        offset,
        basis_offset,
        columns,
    })
}

fn read_response_key_params(reader: &mut ParamReader<'_>) -> Result<ResponseKeyParams, ProvError> {
    let mut input_matrix_codecs = [ProvMatrixCodec::zeroed(); 4];
    for codec in &mut input_matrix_codecs {
        *codec = read_prov_matrix_codec(reader)?;
    }
    let mut encoded_key_maps = [[0u8; 8]; 4];
    for map in &mut encoded_key_maps {
        *map = reader.read_array::<8>()?;
    }
    let mut decoded_key_maps = [[0u8; 8]; 4];
    for map in &mut decoded_key_maps {
        *map = reader.read_array::<8>()?;
    }
    let round_key_masks = reader.read_array::<176>()?;
    Ok(ResponseKeyParams {
        input_matrix_codecs,
        encoded_key_maps,
        decoded_key_maps,
        round_key_masks,
    })
}

fn parse_prov_start_params() -> Result<ProvStartParams, ProvError> {
    let mut reader = ParamReader::new(&ADI_PARAM_REQUEST_DATA);
    let mut selector = SelectorParams {
        key: [0u8; 16],
        iv: [0u8; 16],
        input_mask: [0u8; 16],
    };
    selector.key = reader.read_array::<16>()?;
    selector.iv = reader.read_array::<16>()?;
    selector.input_mask = reader.read_array::<16>()?;
    let hardware = reader.read_array::<272>()?;
    let spim = SpimParams {
        key: reader.read_array::<16>()?,
        iv: reader.read_array::<16>()?,
    };
    let response_key = read_response_key_params(&mut reader)?;
    let hash_suffix = reader.read_array::<24>()?;
    let digest_key = reader.read_array::<16>()?;
    if reader.cursor != PROV_START_PARAMS_LEN {
        return Err(invalid(format!(
            "auth: request params cursor {} != {}",
            reader.cursor, PROV_START_PARAMS_LEN
        )));
    }
    Ok(ProvStartParams {
        selector,
        hardware,
        spim,
        response_key,
        hash_suffix,
        digest_key,
    })
}

fn parse_prov_end_params() -> Result<ProvEndParams, ProvError> {
    let mut reader = ParamReader::new(&ADI_PARAM_END_DATA);
    let spim = SpimParams {
        key: reader.read_array::<16>()?,
        iv: reader.read_array::<16>()?,
    };
    let response_key = read_response_key_params(&mut reader)?;
    let key_derivation_key = reader.read_array::<16>()?;
    let auth_key = reader.read_array::<16>()?;
    if reader.cursor != reader.data.len() {
        return Err(invalid("auth: unread bytes in end parameters"));
    }
    Ok(ProvEndParams {
        spim,
        response_key,
        key_derivation_key,
        auth_key,
    })
}

fn read_secondary_cipher(reader: &mut ParamReader<'_>) -> Result<SecondaryCipherParams, ProvError> {
    let key = reader.read_array::<16>()?;
    let iv = reader.read_array::<16>()?;
    let whitening = reader.read_array::<16>()?;
    let mut output_maps = [[0u8; 8]; 4];
    for map in &mut output_maps {
        *map = reader.read_array::<8>()?;
    }
    Ok(SecondaryCipherParams {
        key,
        iv,
        whitening,
        output_maps,
    })
}

fn secondary_params_from_bytes(data: &[u8]) -> Result<SecondaryCipherParams, ProvError> {
    if data.len() != 80 {
        return Err(invalid(format!(
            "auth: expected 80-byte secondary cipher block, got {}",
            data.len()
        )));
    }
    let mut reader = ParamReader::new(data);
    read_secondary_cipher(&mut reader)
}

fn invert_byte_map(basis: &[u8; 8]) -> Result<[u8; 8], ProvError> {
    let mut rows = [0u16; 8];
    for row in 0..8usize {
        let mut value: u16 = 1u16 << (8 + row);
        for col in 0..8usize {
            if (basis[col] & (1u8 << row)) != 0 {
                value |= 1u16 << col;
            }
        }
        rows[row] = value;
    }
    for col in 0..8usize {
        let mut pivot = col;
        while pivot < 8 && (rows[pivot] & (1u16 << col)) == 0 {
            pivot += 1;
        }
        if pivot == 8 {
            return Err(invalid("auth: singular linear map"));
        }
        rows.swap(col, pivot);
        for row in 0..8usize {
            if row != col && (rows[row] & (1u16 << col)) != 0 {
                let pivot_row = rows[col];
                rows[row] ^= pivot_row;
            }
        }
    }
    let mut inverse = [0u8; 8];
    for col in 0..8usize {
        for row in 0..8usize {
            if (rows[row] & (1u16 << (8 + col))) != 0 {
                inverse[col] |= 1u8 << row;
            }
        }
    }
    Ok(inverse)
}

fn decode_response_key(material: &[u8], params: &ResponseKeyParams) -> Result<[u8; 16], ProvError> {
    if material.len() != 240 {
        return Err(invalid(format!(
            "auth: expected 240B SPIM material, got {}",
            material.len()
        )));
    }
    let enc_mat = &material[176..240];
    let mut inverses = [[0u8; 8]; 4];
    for (idx, codec) in params.input_matrix_codecs.iter().enumerate() {
        let mut basis = codec.basis_offset;
        for column in &codec.columns {
            let source = column.source_byte as usize;
            if source >= enc_mat.len() {
                return Err(invalid("auth: invalid SPIM matrix source byte"));
            }
            let image = apply_linear(&column.column_map, enc_mat[source]);
            for bit in 0..8usize {
                if ((column.row_mask >> bit) & 1) != 0 {
                    basis[bit] ^= image;
                }
            }
        }
        inverses[idx] = invert_byte_map(&basis)?;
    }
    let mut schedule = [[0u8; 16]; 11];
    for pos in 0..176usize {
        let row = pos % 4;
        let encoded = apply_linear(&params.encoded_key_maps[row], material[pos])
            ^ params.round_key_masks[pos];
        let decoded = apply_linear(&inverses[row], encoded);
        schedule[pos / 16][pos % 16] = apply_linear(&params.decoded_key_maps[row], decoded);
    }
    let expanded = expand_aes128_key(&schedule[0])?;
    if expanded != schedule {
        return Err(ProvError::Verify(
            "auth: SPIM response round keys do not form an AES-128 schedule".into(),
        ));
    }
    Ok(schedule[0])
}

fn decode_spim_material(ct: &[u8], params: &SpimParams) -> Result<[u8; 240], ProvError> {
    if ct.len() != 240 {
        return Err(invalid(format!(
            "auth: expected 240B SPIM ciphertext, got {}",
            ct.len()
        )));
    }
    let mut previous = params.iv;
    let mut out = [0u8; 240];
    for offset in (0..240usize).step_by(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&ct[offset..offset + 16]);
        let plain = aes_block_decrypt(&params.key, &block)?;
        for i in 0..16usize {
            out[offset + i] = plain[i] ^ previous[i];
        }
        previous = block;
    }
    Ok(out)
}

fn prov_rotl8(value: u32, count: u32) -> u32 {
    let value = value & 0xFF;
    let count = count & 7;
    ((value << count) | (value >> (8 - count))) & 0xFF
}

fn prov_shift_xor(value: u32, rotate: u32) -> u32 {
    let value = value & 0xFF;
    let rotate = rotate & 7;
    ((value << rotate) & 0xFF) ^ (value >> ((8 - rotate) & 7))
}

fn prov_shift_xor_inv(value: u32, rotate: u32) -> u32 {
    let value = value & 0xFF;
    let rotate = rotate & 7;
    ((value << ((8 - rotate) & 7)) & 0xFF) ^ (value >> rotate)
}

fn prov_cube(value: u32) -> u32 {
    let value = value & 0xFF;
    (value.wrapping_mul(value).wrapping_mul(value)) & 0xFF
}

fn prov_maj(a: u32, b: u32, c: u32) -> u32 {
    (a & b) | (c & (a | b))
}

fn prov_mux(s: u32, t: u32, f: u32) -> u32 {
    (s & t) | ((s ^ 0xFF) & f)
}

fn prov_mix_state(state: &mut [u8; PROV_STATE_SIZE], distance_forward: bool) {
    for i in 0..1536usize {
        let first: u8;
        let second: u8;
        let third: u8;
        if distance_forward {
            first = state[(i + PROV_STATE_SIZE - 13) % PROV_STATE_SIZE];
            second = state[(i + PROV_STATE_SIZE - 57) % PROV_STATE_SIZE];
            third = state[(i + PROV_STATE_SIZE - 155) % PROV_STATE_SIZE];
        } else {
            // Go computes `(uint32(i) - 13) % 384`; underflow wraps modulo
            // 2^32 before the remainder, so replicate with wrapping_sub.
            let index = i as u32;
            let size = PROV_STATE_SIZE as u32;
            first = state[(index.wrapping_sub(13) % size) as usize];
            second = state[(index.wrapping_sub(57) % size) as usize];
            third = state[(index.wrapping_sub(155) % size) as usize];
        }
        let slot = i % PROV_STATE_SIZE;
        let value = state[slot];
        let value = value ^ (prov_rotl8(first as u32, 3) as u8);
        let value = value.wrapping_add(prov_rotl8(second as u32, 5) as u8);
        let value = value.wrapping_sub(prov_rotl8(third as u32, 7) as u8);
        state[slot] = value;
    }
}

/// Computes the variable-length hardware seed from a 20-byte hardware hash and
/// 128 bytes of parameters (`provisioning.go:349-381`).
pub fn make_provisioning_hardware_seed(
    hw_hash: &[u8],
    params: &[u8],
) -> Result<Vec<u8>, ProvError> {
    if hw_hash.len() != 20 || params.len() != 128 {
        return Err(invalid("auth: expected 20B hardware hash and 128B params"));
    }
    let mut len_sum: usize = 43;
    for i in 0..146usize {
        len_sum = (len_sum + 14 * ((hw_hash[i % 20] as usize) % 177)) % 177;
    }
    let size = 80 + len_sum;
    let mut out = vec![0xE5u8; size];
    let mut state = [0u8; PROV_STATE_SIZE];
    for i in 0..PROV_STATE_SIZE {
        state[i] = hw_hash[i % 20];
    }
    prov_mix_state(&mut state, true);
    adjust_hardware_seed(&mut state, &mut out, params);
    for i in 0..PROV_STATE_SIZE {
        out[i % size] ^= state[i];
    }
    for i in 0..256usize {
        let first = out[(i + size - (7 % size)) % size];
        let second = out[(i + size - (37 % size)) % size];
        let third = out[(i + size - (177 % size)) % size];
        out[i % size] ^= (prov_rotl8(first as u32, 1) as u8)
            ^ (prov_rotl8(second as u32, 6) as u8)
            ^ (prov_rotl8(third as u32, 5) as u8);
    }
    for byte in &mut out {
        *byte = byte.wrapping_sub(0x92);
    }
    Ok(out)
}

/// Mixes an 80..256-byte hardware seed with 128 bytes of parameters into a
/// 20..60-byte mixer seed (`provisioning.go:383-415`).
pub fn mix_provisioning_hardware_seed(data: &[u8], params: &[u8]) -> Result<Vec<u8>, ProvError> {
    if data.len() < 80 || data.len() > 256 || params.len() != 128 {
        return Err(invalid("auth: expected 80..256B seed and 128B params"));
    }
    let n = data.len();
    let mut len_sum: usize = 11;
    for i in 0..(n + 172) {
        let decoded = data[i % n].wrapping_add(0x92);
        len_sum = (len_sum + 34 * ((decoded as usize) % 41)) % 41;
    }
    let size = 20 + len_sum;
    let mut out = vec![0x87u8; size];
    let mut state = [0u8; PROV_STATE_SIZE];
    for i in 0..PROV_STATE_SIZE {
        state[i] = data[i % n].wrapping_add(0x92);
    }
    prov_mix_state(&mut state, false);
    adjust_hardware_mixer(&mut state, &mut out, params);
    for i in 0..PROV_STATE_SIZE {
        out[i % size] ^= state[i];
    }
    for i in 0..256usize {
        // Go converts i to uint32 and computes `(u - 7) % uint32(size)`,
        // wrapping on underflow; replicate exactly.
        let index = i as u32;
        let size32 = size as u32;
        let first = out[(index.wrapping_sub(7) % size32) as usize];
        let second = out[(index.wrapping_sub(37) % size32) as usize];
        let third = out[(index.wrapping_sub(177) % size32) as usize];
        out[i % size] ^= (prov_rotl8(first as u32, 1) as u8)
            ^ (prov_rotl8(second as u32, 6) as u8)
            ^ (prov_rotl8(third as u32, 5) as u8);
    }
    Ok(out)
}

/// Computes the 20-byte hardware digest from a hardware hash and 256 bytes of
/// parameters (`provisioning.go:417-432`).
pub fn make_provisioning_hardware_digest(
    hw_hash: &[u8],
    params256: &[u8],
) -> Result<[u8; 20], ProvError> {
    if params256.len() != 256 {
        return Err(invalid("auth: expected 256B hardware params"));
    }
    let mut seed = make_provisioning_hardware_seed(hw_hash, &params256[..128])?;
    let mixed = mix_provisioning_hardware_seed(&seed, &params256[128..256]);
    seed.zeroize();
    let mut mixed = mixed?;
    let digest = sha1_digest20(&mixed);
    mixed.zeroize();
    Ok(digest)
}

fn encrypt_prov_input(
    data: &[u8],
    key: &[u8; 16],
    iv: &[u8; 16],
    input_mask: &[u8; 16],
) -> Result<[u8; 32], ProvError> {
    if data.len() != 32 {
        return Err(invalid("auth: expected 32B provisioning input"));
    }
    let mut previous = *iv;
    let mut out = [0u8; 32];
    for offset in (0..32usize).step_by(16) {
        let mut block = [0u8; 16];
        for i in 0..16usize {
            block[i] = data[offset + i] ^ input_mask[i] ^ previous[i];
        }
        let encrypted = aes_block_encrypt(key, &block)?;
        previous = encrypted;
        out[offset..offset + 16].copy_from_slice(&previous);
    }
    Ok(out)
}

fn take_selector_entropy(random_bytes: &[u8]) -> Result<[u8; 32], ProvError> {
    let mut out = [0u8; 32];
    let mut len = 0usize;
    for &byte in random_bytes {
        if byte != 0 {
            out[len] = byte;
            len += 1;
            if len == 32 {
                return Ok(out);
            }
        }
    }
    Err(invalid(
        "auth: provisioning selector needs 32 nonzero random bytes",
    ))
}

/// Returns whether `pkt` has a supported EndProvisioning (PTM) framing.
pub fn has_end_packet_format(pkt: &[u8]) -> bool {
    if !PROV_END_PACKET_LENGTHS.contains(&pkt.len()) {
        return false;
    }
    let version = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    let payload_size = u32::from_be_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]);
    let marker_offset = pkt.len() - 31;
    let marker = u32::from_be_bytes([
        pkt[marker_offset],
        pkt[marker_offset + 1],
        pkt[marker_offset + 2],
        pkt[marker_offset + 3],
    ]);
    version == 4 && payload_size == (pkt.len() - 55) as u32 && marker == PROV_PTM_MARKER
}

fn transform_end_digest(digest: &[u8; 20], key: &[u8]) -> Result<[u8; 20], ProvError> {
    let encrypted = aes_block_encrypt(key, &digest[..16])?;
    let mut out = [0u8; 20];
    out[..16].copy_from_slice(&encrypted);
    out[16..20].copy_from_slice(&digest[16..20]);
    Ok(out)
}

/// Verifies the PTM packet framing and the AES-transformed SHA-1 tag using
/// `auth_key` (`provisioning.go:491-501`).
pub fn verify_end_packet(pkt: &[u8], auth_key: &[u8]) -> bool {
    if auth_key.len() != 16 || !has_end_packet_format(pkt) {
        return false;
    }
    let sum = sha1_digest20(&pkt[4..pkt.len() - 27]);
    let expected = match transform_end_digest(&sum, auth_key) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let tag = &pkt[pkt.len() - 27..pkt.len() - 7];
    constant_time_eq(&expected, tag)
}

fn verify_challenge(spim: &[u8], auth_key: &[u8]) -> bool {
    if spim.len() != 347 {
        return false;
    }
    if u32::from_be_bytes([spim[0], spim[1], spim[2], spim[3]]) != 4
        || u32::from_be_bytes([spim[4], spim[5], spim[6], spim[7]]) != 240
        || u32::from_be_bytes([spim[264], spim[265], spim[266], spim[267]]) != 52
        || u32::from_be_bytes([spim[268], spim[269], spim[270], spim[271]]) != 4
        || u32::from_be_bytes([spim[320], spim[321], spim[322], spim[323]]) != PROV_PTM_MARKER
    {
        return false;
    }
    let sum = sha1_digest20(&spim[4..324]);
    let tag = match transform_end_digest(&sum, auth_key) {
        Ok(value) => value,
        Err(_) => return false,
    };
    constant_time_eq(&tag, &spim[324..344])
}

/// Returns the GrandSlam secondary size for a platform id, matching Go
/// `gsaSecondarySizeForPlatform` (`provisioning.go:694-705`).
pub fn gsa_secondary_size_for_platform(platform: u32) -> Option<usize> {
    match platform {
        PLATFORM_MAC => Some(400),
        PLATFORM_WINDOWS => Some(WINDOWS_SECONDARY_SIZE),
        PLATFORM_ANDROID => Some(384),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Store provisioning session (SPIM 260-byte clientData -> 272B StateBody)
// ---------------------------------------------------------------------------

/// Manages the Store StartProvisioning -> EndProvisioning handshake
/// (`provisioning.go:503-692`). Produces the 260-byte `clientData` packet and
/// turns the server's PTM reply (`settingInfo`) + `transportKey` into a
/// [`StateBody`] with the 272-byte Store secondary block.
pub struct StoreProvisioningSession {
    challenge: [u8; PROV_CHALLENGE_MIN],
    start_body: [u8; 160],
    packet: [u8; PROV_STORE_PKT_LEN],
}

impl StoreProvisioningSession {
    /// Creates a provisioning session and its 260-byte clientData request.
    ///
    /// `challenge` must be at least 324 bytes and have the Store SPIM layout.
    /// `selector_random` is scanned for the first 32 nonzero bytes.
    pub fn new(
        challenge: &[u8],
        selector_random: &[u8],
        hardware_hash: &[u8],
        entropy: BodyEntropy,
        nonce: &[u8; 16],
        unix_seconds: u32,
    ) -> Result<Self, ProvError> {
        if hardware_hash.len() != 20 {
            return Err(invalid("auth: nonce must be 16B and hardware_hash 20B"));
        }
        if challenge.len() < PROV_CHALLENGE_MIN {
            return Err(invalid("auth: provisioning challenge truncated"));
        }
        if read_be_u32(challenge, 0)? != 4
            || read_be_u32(challenge, 4)? != 240
            || read_be_u32(challenge, 264)? != 52
            || read_be_u32(challenge, 268)? != 4
        {
            return Err(invalid("auth: unsupported provisioning challenge layout"));
        }

        let start = parse_prov_start_params()?;
        let mut source_key = [0u8; 16];
        source_key.copy_from_slice(&ADI_PARAM_REQUEST_DATA[988..1004]);
        let mut source_iv = [0u8; 16];
        source_iv.copy_from_slice(&ADI_PARAM_REQUEST_DATA[1004..1020]);
        let mut selected = take_selector_entropy(selector_random)?;
        let zero_mask = [0u8; 16];
        let mut selected_input =
            encrypt_prov_input(&selected, &source_key, &source_iv, &zero_mask)?;
        for i in 0..selected_input.len() {
            selected_input[i] ^= start.selector.input_mask[i % 16];
        }
        let mut enc_mat = encrypt_prov_input(
            &selected_input,
            &start.selector.key,
            &start.selector.iv,
            &start.selector.input_mask,
        )?;
        let mut hw_digest =
            make_provisioning_hardware_digest(hardware_hash, &start.hardware[..256])?;
        let hw_enc = aes_block_encrypt(&start.hardware[256..272], &hw_digest[..16])?;
        let mut hw_tag = [0u8; 20];
        hw_tag[..16].copy_from_slice(&hw_enc);
        hw_tag[16..20].copy_from_slice(&hw_digest[16..20]);

        let mut start_body = [0u8; 160];
        start_body[0..4].copy_from_slice(&32u32.to_be_bytes());
        start_body[4..36].copy_from_slice(&enc_mat);
        start_body[36..40].copy_from_slice(&32u32.to_be_bytes());
        start_body[40..72].copy_from_slice(&entropy.session_random);
        start_body[72..92].copy_from_slice(&hw_tag);
        start_body[92..112].copy_from_slice(&entropy.first_nonce);
        start_body[112..132].copy_from_slice(&entropy.second_nonce);
        start_body[132..140].copy_from_slice(&0xFFFF_FFFF_FFFF_FFFFu64.to_be_bytes());
        start_body[140..144].copy_from_slice(&unix_seconds.to_be_bytes());
        start_body[144..148].copy_from_slice(&2u32.to_be_bytes());
        start_body[148..160].copy_from_slice(&entropy.padding);

        let mut material = decode_spim_material(&challenge[8..248], &start.spim)?;
        let mut resp_key = decode_response_key(&material, &start.response_key)?;
        let mut previous = *nonce;
        let mut ct = [0u8; 144];
        for offset in (0..144usize).step_by(16) {
            let mut block = [0u8; 16];
            for i in 0..16usize {
                block[i] = previous[i] ^ start_body[offset + i];
            }
            let encrypted = aes_block_encrypt(&resp_key, &block)?;
            previous = encrypted;
            ct[offset..offset + 16].copy_from_slice(&previous);
        }
        let mut dig_param = aes_block_decrypt(&start.digest_key, &challenge[248..264])?;
        let mut hasher = Sha256::new();
        hasher.update(&ct[..]);
        hasher.update(&dig_param[..]);
        hasher.update(&start.hash_suffix[..]);
        let tag = hasher.finalize();
        let mut tag_bytes = [0u8; 32];
        tag_bytes.copy_from_slice(&tag[..]);

        let mut packet = [0u8; PROV_STORE_PKT_LEN];
        packet[3] = 4;
        packet[4..20].copy_from_slice(nonce);
        packet[23] = 144;
        packet[24..168].copy_from_slice(&ct);
        packet[168..200].copy_from_slice(&tag_bytes);
        packet[200..260].copy_from_slice(&challenge[264..324]);

        let mut challenge_copy = [0u8; PROV_CHALLENGE_MIN];
        challenge_copy.copy_from_slice(&challenge[..PROV_CHALLENGE_MIN]);

        selected.zeroize();
        selected_input.zeroize();
        resp_key.zeroize();
        material.zeroize();
        dig_param.zeroize();
        previous.zeroize();
        hw_digest.zeroize();
        enc_mat.zeroize();

        Ok(Self {
            challenge: challenge_copy,
            start_body,
            packet,
        })
    }

    /// Creates a session using OS entropy (64-byte selector random, body
    /// entropy and 16-byte nonce), matching `startStoreProvisioningSession`
    /// (`profile.go:828-846`).
    pub fn new_random(
        challenge: &[u8],
        hardware_hash: &[u8],
        unix_seconds: u32,
    ) -> Result<Self, ProvError> {
        let mut selector_random = [0u8; 64];
        getrandom_fill(&mut selector_random)?;
        let entropy = BodyEntropy::random()?;
        let mut nonce = [0u8; 16];
        if let Err(error) = getrandom_fill(&mut nonce) {
            selector_random.zeroize();
            nonce.zeroize();
            return Err(error);
        }
        let session = Self::new(
            challenge,
            &selector_random,
            hardware_hash,
            entropy,
            &nonce,
            unix_seconds,
        );
        selector_random.zeroize();
        nonce.zeroize();
        session
    }

    /// Returns a copy of the 260-byte `clientData` packet (Go `Request()`).
    pub fn request(&self) -> Vec<u8> {
        self.packet.to_vec()
    }

    /// Returns the 260-byte `clientData` packet by reference.
    pub fn request_body(&self) -> &[u8] {
        &self.packet
    }

    /// Alias for [`Self::request_body`] matching the protocol field name.
    pub fn client_data(&self) -> &[u8] {
        &self.packet
    }

    /// Decrypts `settingInfo` (PTM) with `transportKey` (trust key) and
    /// returns the Store [`StateBody`] (`provisioning.go:629-692`).
    pub fn finish(&self, ptm: &[u8], trust_key: &[u8]) -> Result<StateBody, ProvError> {
        if trust_key.len() != 16 {
            return Err(invalid("auth: transport key must be 16 bytes"));
        }
        let end = parse_prov_end_params()?;
        if !verify_end_packet(ptm, &end.auth_key) {
            return Err(ProvError::Verify(
                "auth: PTM packet framing or authentication is invalid".into(),
            ));
        }
        let mut material = decode_spim_material(&self.challenge[8..248], &end.spim)?;
        let mut resp_key = decode_response_key(&material, &end.response_key)?;
        let mut inter = aes_block_encrypt(&resp_key, trust_key)?;
        let mut payload_key = aes_block_encrypt(&end.key_derivation_key, &inter)?;
        let size = ptm.len() - 55;
        let mut payload = vec![0u8; size];
        let mut previous = [0u8; 16];
        previous.copy_from_slice(&ptm[4..20]);
        for offset in (0..size).step_by(16) {
            let mut block = [0u8; 16];
            block.copy_from_slice(&ptm[24 + offset..24 + offset + 16]);
            let plain = aes_block_decrypt(&payload_key, &block)?;
            let n = std::cmp::min(16, size - offset);
            for i in 0..n {
                payload[offset + i] = plain[i] ^ previous[i];
            }
            previous = block;
        }
        if payload.len() != STORE_PTM_PAYLOAD_LEN {
            return Err(ProvError::Unsupported(format!(
                "auth: unsupported store provisioning payload length {}",
                payload.len()
            )));
        }
        if read_be_u32(&payload, 0)? != 272 || read_be_u32(&payload, 276)? != 32 {
            return Err(invalid(
                "auth: unsupported store provisioning payload fields",
            ));
        }
        if &self.start_body[40..72] != &payload[280..312] {
            return Err(ProvError::Verify(
                "auth: store response belongs to a different start session".into(),
            ));
        }
        let state = StateBody {
            profile: PROFILE_STORE,
            profile_data: fixed_array::<60>(&self.start_body[72..132]),
            secondary: payload[4..276].to_vec(),
            encrypted_seed: fixed_array::<32>(&self.start_body[4..36]),
            extra_data: [0u8; 8],
            option: None,
        };
        state.validate()?;
        material.zeroize();
        resp_key.zeroize();
        inter.zeroize();
        payload_key.zeroize();
        payload.zeroize();
        previous.zeroize();
        Ok(state)
    }
}

// ---------------------------------------------------------------------------
// GrandSlam provisioning session (SPIM 276-byte CPIM -> 208/384/400B StateBody)
// ---------------------------------------------------------------------------

/// Manages the GrandSlam StartProvisioning -> EndProvisioning handshake
/// (`provisioning.go:726-918`).
pub struct GrandSlamProvisioningSession {
    challenge: [u8; PROV_CHALLENGE_MIN],
    #[allow(dead_code)]
    platform: u32,
    start_body: [u8; 160],
    packet: [u8; PROV_GSA_PKT_LEN],
}

impl GrandSlamProvisioningSession {
    /// Creates a GrandSlam provisioning session. `platform` must be one of
    /// [`PLATFORM_MAC`], [`PLATFORM_WINDOWS`] or [`PLATFORM_ANDROID`].
    pub fn new(
        challenge: &[u8],
        selector_random: &[u8],
        hardware_hash: &[u8],
        entropy: BodyEntropy,
        nonce: &[u8; 16],
        unix_seconds: u32,
        platform: u32,
    ) -> Result<Self, ProvError> {
        if gsa_secondary_size_for_platform(platform).is_none() {
            return Err(ProvError::Unsupported(format!(
                "auth: unsupported GrandSlam provisioning platform {platform}"
            )));
        }
        if hardware_hash.len() != 20 {
            return Err(invalid("auth: nonce must be 16B and hardware_hash 20B"));
        }
        let end = parse_prov_end_params()?;
        if !verify_challenge(challenge, &end.auth_key) {
            return Err(invalid(
                "auth: SPIM challenge framing or authentication is invalid",
            ));
        }

        let start = parse_prov_start_params()?;
        let mut source_key = [0u8; 16];
        source_key.copy_from_slice(&ADI_PARAM_REQUEST_DATA[988..1004]);
        let mut source_iv = [0u8; 16];
        source_iv.copy_from_slice(&ADI_PARAM_REQUEST_DATA[1004..1020]);
        let mut selected = take_selector_entropy(selector_random)?;
        let zero_mask = [0u8; 16];
        let mut selected_input =
            encrypt_prov_input(&selected, &source_key, &source_iv, &zero_mask)?;
        for i in 0..selected_input.len() {
            selected_input[i] ^= start.selector.input_mask[i % 16];
        }
        let mut enc_mat = encrypt_prov_input(
            &selected_input,
            &start.selector.key,
            &start.selector.iv,
            &start.selector.input_mask,
        )?;
        let mut hw_digest =
            make_provisioning_hardware_digest(hardware_hash, &start.hardware[..256])?;
        let hw_enc = aes_block_encrypt(&start.hardware[256..272], &hw_digest[..16])?;
        let mut hw_tag = [0u8; 20];
        hw_tag[..16].copy_from_slice(&hw_enc);
        hw_tag[16..20].copy_from_slice(&hw_digest[16..20]);

        let mut start_body = [0u8; 160];
        start_body[0..4].copy_from_slice(&32u32.to_be_bytes());
        start_body[4..36].copy_from_slice(&enc_mat);
        start_body[36..40].copy_from_slice(&32u32.to_be_bytes());
        start_body[40..72].copy_from_slice(&entropy.session_random);
        start_body[72..92].copy_from_slice(&hw_tag);
        start_body[92..112].copy_from_slice(&entropy.first_nonce);
        start_body[112..132].copy_from_slice(&entropy.second_nonce);
        start_body[132..140].copy_from_slice(&0xFFFF_FFFF_FFFF_FFFEu64.to_be_bytes());
        start_body[140..144].copy_from_slice(&unix_seconds.to_be_bytes());
        start_body[144..148].copy_from_slice(&platform.to_be_bytes());
        start_body[148..160].copy_from_slice(&entropy.padding);

        let mut material = decode_spim_material(&challenge[8..248], &start.spim)?;
        let mut resp_key = decode_response_key(&material, &start.response_key)?;
        let mut previous = *nonce;
        let mut ct = [0u8; 160];
        for offset in (0..160usize).step_by(16) {
            let mut block = [0u8; 16];
            for i in 0..16usize {
                block[i] = previous[i] ^ start_body[offset + i];
            }
            let encrypted = aes_block_encrypt(&resp_key, &block)?;
            previous = encrypted;
            ct[offset..offset + 16].copy_from_slice(&previous);
        }
        let mut dig_param = aes_block_decrypt(&start.digest_key, &challenge[248..264])?;
        let mut hasher = Sha256::new();
        hasher.update(&ct[..]);
        hasher.update(&dig_param[..]);
        hasher.update(&start.hash_suffix[..]);
        let tag = hasher.finalize();
        let mut tag_bytes = [0u8; 32];
        tag_bytes.copy_from_slice(&tag[..]);

        let mut packet = [0u8; PROV_GSA_PKT_LEN];
        packet[3] = 5;
        packet[4..20].copy_from_slice(nonce);
        packet[23] = 160;
        packet[24..184].copy_from_slice(&ct);
        packet[184..216].copy_from_slice(&tag_bytes);
        packet[216..276].copy_from_slice(&challenge[264..324]);

        let mut challenge_copy = [0u8; PROV_CHALLENGE_MIN];
        challenge_copy.copy_from_slice(&challenge[..PROV_CHALLENGE_MIN]);

        selected.zeroize();
        selected_input.zeroize();
        resp_key.zeroize();
        material.zeroize();
        dig_param.zeroize();
        previous.zeroize();
        hw_digest.zeroize();
        enc_mat.zeroize();

        Ok(Self {
            challenge: challenge_copy,
            platform,
            start_body,
            packet,
        })
    }

    /// Returns a copy of the 276-byte CPIM packet (Go `Request()`).
    pub fn request(&self) -> Vec<u8> {
        self.packet.to_vec()
    }

    /// Returns the 276-byte CPIM packet by reference.
    pub fn request_body(&self) -> &[u8] {
        &self.packet
    }

    /// Alias for [`Self::request_body`].
    pub fn client_data(&self) -> &[u8] {
        &self.packet
    }

    /// Decrypts `settingInfo` (PTM) with `transportKey` and returns the
    /// GrandSlam [`StateBody`] (`provisioning.go:853-918`).
    pub fn finish(&self, ptm: &[u8], trust_key: &[u8]) -> Result<StateBody, ProvError> {
        if trust_key.len() != 16 {
            return Err(invalid("auth: trust key must be 16 bytes"));
        }
        let end = parse_prov_end_params()?;
        if !verify_end_packet(ptm, &end.auth_key) {
            return Err(ProvError::Verify(
                "auth: PTM packet framing or authentication is invalid".into(),
            ));
        }
        let mut material = decode_spim_material(&self.challenge[8..248], &end.spim)?;
        let mut resp_key = decode_response_key(&material, &end.response_key)?;
        let mut inter = aes_block_encrypt(&resp_key, trust_key)?;
        let mut payload_key = aes_block_encrypt(&end.key_derivation_key, &inter)?;
        let size = ptm.len() - 55;
        let mut payload = vec![0u8; size];
        let mut previous = [0u8; 16];
        previous.copy_from_slice(&ptm[4..20]);
        for offset in (0..size).step_by(16) {
            let mut block = [0u8; 16];
            block.copy_from_slice(&ptm[24 + offset..24 + offset + 16]);
            let plain = aes_block_decrypt(&payload_key, &block)?;
            let n = std::cmp::min(16, size - offset);
            for i in 0..n {
                payload[offset + i] = plain[i] ^ previous[i];
            }
            previous = block;
        }
        let platform = read_be_u32(&self.start_body[144..148], 0)?;
        let secondary_size = match gsa_secondary_size_for_platform(platform) {
            Some(value) => value,
            None => {
                return Err(ProvError::Unsupported(format!(
                    "auth: unsupported GrandSlam provisioning payload length {}",
                    payload.len()
                )));
            }
        };
        if payload.len() != secondary_size + 48 {
            return Err(ProvError::Unsupported(format!(
                "auth: unsupported GrandSlam provisioning payload length {}",
                payload.len()
            )));
        }
        if read_be_u32(&payload, 0)? as usize != secondary_size
            || read_be_u32(&payload, secondary_size + 4)? != 32
        {
            return Err(invalid(
                "auth: unsupported GrandSlam provisioning payload fields",
            ));
        }
        let expected = &payload[secondary_size + 8..secondary_size + 40];
        if !constant_time_eq(&self.start_body[40..72], expected) {
            return Err(ProvError::Verify(
                "auth: GrandSlam response belongs to a different start session".into(),
            ));
        }
        let state = StateBody {
            profile: PROFILE_GRANDSLAM,
            profile_data: fixed_array::<60>(&self.start_body[72..132]),
            secondary: payload[4..4 + secondary_size].to_vec(),
            encrypted_seed: fixed_array::<32>(&self.start_body[4..36]),
            extra_data: [0u8; 8],
            option: None,
        };
        state.validate()?;
        material.zeroize();
        resp_key.zeroize();
        inter.zeroize();
        payload_key.zeroize();
        payload.zeroize();
        previous.zeroize();
        Ok(state)
    }
}

// ---------------------------------------------------------------------------
// Generated hardware seed/mixer adjustment (provisioning_adjust_gen.go)
// ---------------------------------------------------------------------------

fn adjust_hardware_seed(state: &mut [u8; PROV_STATE_SIZE], output: &mut [u8], parameters: &[u8]) {
    if parameters.len() != 128 || output.is_empty() {
        return;
    }
    let mut initial = [0u8; PROV_STATE_SIZE];
    initial.copy_from_slice(state);
    let mut working = ADI_PROV_SEED_WORKING_BASE;
    let mut local = [0u8; 64];
    let mut fixed = [0u8; 64];
    for index in 0..64usize {
        local[index] = parameters[64 + index] ^ 0x78;
        fixed[index] = parameters[index].wrapping_add(0xE9);
    }
    let u = |value: u8| value as u32;

    let table26 = u(fixed[(initial[90] & 0x3F) as usize]);
    working[26] = (((u(initial[75]).wrapping_mul(table26)) >> 1) & 0xFF) as u8;
    state[197] = initial[69].wrapping_add(initial[197]);
    working[40] = initial[231] ^ 0xF3;
    state[239] = initial[239].wrapping_add(0xE1);
    let state_bits = (initial[153] & 0x1A) | (initial[194] & 0xE4);
    local[23] = state_bits >> 1;
    local[6] = 0x28;
    let table5 = u(working[(initial[153] & 0x3F) as usize]);
    working[5] = ((0x55u32.wrapping_sub(table5 & 0x18)) & 0xFF) as u8;
    local[5] = (((u(fixed[(initial[17] & 0x3F) as usize]) / 5).wrapping_mul(2)) & 0xFF) as u8;
    let shifted_constant = prov_shift_xor(0x77, u(initial[230]));
    working[11] = (shifted_constant & 0x10) as u8;
    let table22_shift = u(working[(initial[112] & 0x3F) as usize]);
    state[64] = working[(initial[103] & 0x3F) as usize].wrapping_add(initial[64]);
    state[11] = initial[121] >> 1;
    working[32] = 0xE5;
    working[52] = 0xFE;
    let table45 = u(working[(initial[59] & 0x3F) as usize]);
    let shifted_left =
        ((u(local[(initial[51] & 0x3F) as usize]) & 0x90) | 0x2A) >> ((table22_shift & 2) | 1);
    let shifted_lookup = shifted_left ^ ((table22_shift << 5) & 0x40);
    local[22] = ((shifted_lookup.wrapping_add(0x62)) & 0xFF) as u8;
    working[45] = ((0x9Bu32.wrapping_sub((table45 >> 1) & 0x1C)) & 0xFF) as u8;
    working[53] = 0x5E;
    local[12] = 0x84;
    let output8 = u(local[(initial[75] & 0x3F) as usize]);
    let table2_left = u(fixed[(initial[198] & 0x3F) as usize]);
    let table2_right = u(fixed[(initial[163] & 0x3F) as usize]);
    let table2_value = ((((table2_left | table2_right) & 0xC8)
        | ((table2_left & table2_right) & 0x04)
        | (u(initial[65]) & 0x33))
        .wrapping_add(0x7C))
        & 0xFF;
    working[2] = table2_value as u8;
    state[81] = ((u(state[239]).wrapping_mul(2).wrapping_add(0xA4)) & 0xFF) as u8;
    let difference_right = u(working[(initial[83] & 0x3F) as usize]);
    working[41] =
        ((((u(state[64]) ^ 0xFF).wrapping_mul(u(initial[151] ^ 0x2D))) & 0xFF) ^ 0xA1) as u8;
    let state192_shift = u(working[(initial[158] & 0x3F) as usize]);
    state[192] = initial[192] ^ (prov_shift_xor(0x50, state192_shift) as u8);
    let combined_left = u(working[(initial[191] & 0x3F) as usize]);
    let combined_right = u(fixed[(initial[175] & 0x3F) as usize]);
    state[76] = 0x42;
    working[49] = 0xC3;
    let state131_term = ((u(fixed[(initial[160] & 0x3F) as usize]) / 3) & 0x76).wrapping_neg();
    state[131] = (u(initial[131]).wrapping_add(state131_term) & 0xFF) as u8;
    let state10 = u(local[(initial[210] & 0x3F) as usize]);
    state[10] = (u(initial[10]).wrapping_add((state10 & 0xCA).wrapping_add(6)) & 0xFF) as u8;
    let w22 = ((u(working[(initial[72] & 0x3F) as usize]) & u(initial[139])) & 0xA7)
        ^ (u(initial[139]) & 0x85);
    working[22] = ((0xE6u32.wrapping_sub(w22)) & 0xFF) as u8;
    let lookup_difference = ((u(local[(initial[130] & 0x3F) as usize])
        .wrapping_neg()
        .wrapping_add(difference_right))
        & 0xFF)
        | 8;
    let lookup_bias = (0xF3u32.wrapping_sub(lookup_difference)) & 0xFF;
    let l14_term =
        ((u(fixed[(lookup_bias & 0x3F) as usize]) ^ 0x94) & (u(working[11]) ^ 0xFF)) ^ 0x94;
    let l14 = 0xDAu32.wrapping_sub(l14_term);
    local[14] = (u(local[(initial[48] & 0x3F) as usize]).wrapping_add(l14) & 0xFF) as u8;
    let combined_lookups = ((combined_left ^ 0x7D) & (combined_right ^ 0x7D)) ^ 0x7D;
    let folded_bits = prov_rotl8(combined_lookups, 1);
    working[51] = (folded_bits ^ 0xC1) as u8;
    let output9_shift = u(local[(initial[146] & 0x3F) as usize]);
    let square_lookup = u(working[(initial[247] & 0x3F) as usize]);
    working[32] = (u(working[32]) ^ (((u(initial[203]) & 0xE1).wrapping_add(0xDA)) & 0xFF)) as u8;
    let output21 = u(local[(initial[211] & 0x3F) as usize]);
    let state77_left = u(fixed[(initial[180] & 0x3F) as usize]);
    let state77_right = u(fixed[(initial[194] & 0x3F) as usize]);
    let state77_bits = (u(initial[23]) | state77_left) & 0xB9;
    state[77] = prov_maj(
        (u(initial[23]) & state77_left) | state77_bits,
        state77_right.wrapping_mul(3) & 0xFF,
        0x75,
    ) as u8;
    working[57] = ((lookup_difference.wrapping_add(0xBA)) & 0xFF) as u8;
    local[53] = initial[238];
    local[41] = prov_cube(u(fixed[(lookup_bias & 0x3F) as usize]) & 0x63) as u8;
    working[29] = ((0x9Cu32.wrapping_sub(u(initial[207]))) & 0xFF) as u8;
    local[49] = (((u(initial[115]) & 0x75) ^ 0x9C)
        ^ (u(fixed[(initial[113] & 0x3F) as usize]) & 0x8A)) as u8;
    let table36_mask = u(local[(initial[242] & 0x3F) as usize]);
    let table36_index = (working[(initial[185] & 0x3F) as usize] & 0x3F) as usize;
    working[36] = ((u(fixed[table36_index]) ^ 0xC5) ^ (table36_mask & 0x7A)) as u8;
    local[46] = (((prov_shift_xor_inv(0xF6, u(initial[128])) & 0x1C) ^ 0x4B) & 0xFF) as u8;
    local[48] = 0xD4;
    let table10 = u(working[(initial[166] & 0x3F) as usize]);
    working[10] = ((table10 & 0xF6) ^ 0xD8) as u8;
    let square_input = (((u(local[6]) ^ 0xFF) & (square_lookup ^ 0x69)) ^ 0x69) & 0xFF;
    let squared_lookup = (square_input.wrapping_mul(square_input)) & 0xFF;
    let table34_mask = u(working[(initial[147] & 0x3F) as usize]);
    let table34_index = ((squared_lookup & 0x3F) ^ 0x0B) as usize;
    let table34_extra =
        (((u(initial[53]) ^ 0x33) & (table34_mask ^ 0x33)) ^ 0x33).wrapping_add(0xD5);
    working[34] = ((u(working[table34_index]).wrapping_add(table34_extra)) & 0xFF) as u8;
    let state163_right = u(local[(initial[56] & 0x3F) as usize]);
    let square_adjustment = squared_lookup ^ 0xCB;
    let state163_mask = (u(working[(initial[143] & 0x3F) as usize]).wrapping_mul(3)) & 0x26;
    let state163_mux = prov_mux(
        square_adjustment,
        u(local[(initial[116] & 0x3F) as usize]),
        state163_right,
    ) & 0xD9;
    state[163] = ((u(initial[163]).wrapping_sub(state163_mask | state163_mux)) & 0xFF) as u8;
    local[8] = 0x2F;
    let table7 = u(fixed[(state[76] & 0x3F) as usize]);
    working[7] = ((0xA8u32.wrapping_sub(prov_maj(u(working[51]), table7, 0x18))) & 0xFF) as u8;
    working[2] = (((lookup_bias | 0xC3) / 5) & 0xFF) as u8;
    working[23] = 0x1A;
    let output0 = u(fixed[(initial[130] & 0x3F) as usize]);
    let table11_left = u(local[(initial[32] & 0x3F) as usize]);
    let table11_right = u(fixed[(state[10] & 0x3F) as usize]);
    working[11] = initial[237] & (prov_maj(table11_left, table11_right, 0xDE) as u8);
    let state32_term = ((u(initial[111]) / 5) & (folded_bits ^ 0x3E)) | (u(working[51]) & 0x19);
    state[32] = ((u(initial[32]).wrapping_add(state32_term.wrapping_neg())) & 0xFF) as u8;
    let output_delta = (u(initial[180]) & 0xC3) | 0x10;
    let t0 = (output0 & 0x88) | 0x17;
    let adjustments: [u8; 32] = [
        ((0xE7u32.wrapping_sub(t0.wrapping_mul(t0))) & 0xFF) as u8,
        0x78,
        0xDD,
        0x6F,
        0x79,
        0xB2,
        ((0xB3u32.wrapping_sub(lookup_difference)) & 0xFF) as u8,
        0x88,
        (((shifted_constant & 0x92).wrapping_add(0x1Du32.wrapping_sub(prov_maj(
            output8.wrapping_add(0xCF) & 0xFF,
            output_delta,
            0x2D,
        )))) & 0xFF) as u8,
        prov_shift_xor(u(fixed[(initial[127] & 0x3F) as usize]), output9_shift + 6) as u8,
        0xA7,
        square_adjustment as u8,
        0x3F,
        0x41,
        0xB9,
        6,
        0xE0,
        0xBB,
        working[51],
        0xB1,
        0x63,
        ((u(fixed[(initial[187] & 0x3F) as usize])
            .wrapping_add((output21 & 0x61).wrapping_add(0xC8)))
            & 0xFF) as u8,
        0xC3,
        0x3B,
        0x7D,
        ((shifted_lookup.wrapping_add(0x62)) & 0xFF) as u8,
        0xC3,
        0xD3,
        0xA5,
        0x93,
        0x94,
        0xDE,
    ];
    let output_len = output.len();
    for (index, &adjustment) in adjustments.iter().enumerate() {
        let slot = index % output_len;
        output[slot] = output[slot].wrapping_add(adjustment);
    }
    for index in 0..64usize {
        let slot = index % output_len;
        output[slot] ^= working[index] ^ local[index];
    }
}

fn adjust_hardware_mixer(state: &mut [u8; PROV_STATE_SIZE], output: &mut [u8], parameters: &[u8]) {
    if parameters.len() != 128 || output.is_empty() {
        return;
    }
    let mut initial = [0u8; PROV_STATE_SIZE];
    initial.copy_from_slice(state);
    let mut working = ADI_PROV_MIXER_WORKING_BASE;
    let mut local = [0u8; 64];
    let mut fixed = [0u8; 64];
    for index in 0..64usize {
        local[index] = parameters[64 + index] ^ 0x7D;
        fixed[index] = parameters[index].wrapping_add(0xBA);
    }
    let u = |value: u8| value as u32;

    working[26] = initial[54] ^ 0x73;
    working[40] = 0xFA;
    local[25] = 0x4B;
    local[47] = ((((0x13u32.wrapping_sub(u(local[(initial[144] & 0x3F) as usize]) & 0xEE)) & 0xFF)
        ^ 0xCA)
        & 0xFF) as u8;
    local[58] = ((0xE8u32.wrapping_sub(u(initial[97]))) & 0xFF) as u8;
    state[227] = initial[63];
    local[26] = ((0xB1u32.wrapping_sub((u(initial[148]).wrapping_add(0x6B)) & 0xED)) & 0xFF) as u8;
    state[34] = ((u(working[(initial[28] & 0x3F) as usize])
        .wrapping_add(u(initial[34]).wrapping_add(0x4B)))
        & 0xFF) as u8;
    local[8] = (fixed[(initial[41] & 0x3F) as usize] & 0x12) ^ 0x12;
    let rotation_source = u(fixed[(initial[191] & 0x3F) as usize]);
    let table2_left = u(working[(initial[103] & 0x3F) as usize]);
    let table2_right = u(working[(initial[24] & 0x3F) as usize]);
    working[2] = prov_maj(
        (u(initial[80]).wrapping_mul(table2_left)) & 0xFF,
        (table2_right.wrapping_mul(0x9A)) & 0xFF,
        0x76,
    ) as u8;
    let state199 = u(initial[199])
        .wrapping_add((u(initial[178]) & 0xA5).wrapping_neg())
        .wrapping_add(((u(initial[114]).wrapping_mul(3)) & 0x5A).wrapping_neg());
    state[199] = (state199 & 0xFF) as u8;
    working[38] = ((u(fixed[(initial[29] & 0x3F) as usize]).wrapping_add(0x41)) & 0xFF) as u8;
    state[95] =
        ((u(initial[95]).wrapping_sub(u(local[(initial[5] & 0x3F) as usize]))) & 0xFF) as u8;
    working[15] = (((u(working[(initial[52] & 0x3F) as usize]).wrapping_mul(2))
        .wrapping_add(0xEBu32.wrapping_sub(prov_cube(u(initial[54])))))
        & 0xFF) as u8;
    working[10] = ((u(initial[148]).wrapping_add(0xCD)) & 0xFF) as u8;
    working[50] = 0x42;
    let table11_lookup = u(working[(initial[184] & 0x3F) as usize]);
    let table11_shift = u(working[(initial[65] & 0x3F) as usize]);
    let local58_shifted = u(local[58]) | 0x92;
    local[14] = (((local58_shifted.wrapping_mul(local58_shifted)).wrapping_add(0x26)) & 0xFF) as u8;
    let local28_term = u(initial[158]) & u(local[(initial[37] & 0x3F) as usize]);
    local[28] = ((u(initial[51]).wrapping_neg().wrapping_add(local28_term) & 0xFF) ^ 0xAD) as u8;
    let local11_left = ((table11_lookup & 0x81) << ((table11_shift & 4) ^ 5)) & 0xFF;
    let local11_right = (table11_lookup & 0x81) >> ((table11_shift & 4) | 3);
    local[11] = (local11_left ^ local11_right) as u8;
    let output2_shift = u(working[(initial[109] & 0x3F) as usize]);
    let majority_left = u(fixed[(initial[245] & 0x3F) as usize]);
    let majority_right = u(fixed[(initial[45] & 0x3F) as usize]);
    local[62] = (((u(initial[69]) & 0x10) ^ (((u(initial[112]) << 1) & 0x6C) ^ 0x6B)) & 0xFF) as u8;
    let rotated_bits = (((u(initial[162]) & prov_rotl8(rotation_source, 7))
        | ((u(initial[162]) | ((rotation_source >> 1) ^ 0x64)) & 0x18))
        ^ 0x63)
        & 0xFF;
    working[42] = 0x96;
    state[24] = ((((u(fixed[(rotated_bits & 0x3F) as usize]) & 0x32) ^ 0x6D)
        ^ (u(local[(initial[24] & 0x3F) as usize]) & 0x47))
        & 0xFF) as u8;
    let state95_bits = (((u(initial[95]) & 0x16) ^ 0x31).wrapping_add(0x63)) & 0xFF;
    working[3] = ((state95_bits & 0x8A) | 0x64) as u8;
    let combined_left = u(local[(initial[74] & 0x3F) as usize]);
    let cubed_bits = prov_cube((((u(initial[200]) ^ 0x7F) & (state95_bits ^ 0xFF)) ^ 0xFF) & 0xFF);
    let combined_right = u(local[((0x16u32.wrapping_sub(cubed_bits)) & 0x3F) as usize]);
    local[40] = ((prov_cube((u(initial[245]) & 0x18) | 0x63).wrapping_add(0xAE)) & 0xFF) as u8;
    let state174_term1 =
        u(fixed[(working[(initial[92] & 0x3F) as usize] & 0x3F) as usize]).wrapping_neg();
    let state174_term2 = u(fixed[(initial[6] & 0x3F) as usize])
        .wrapping_neg()
        .wrapping_add(u(initial[174]));
    state[174] = (state174_term1.wrapping_add(state174_term2) & 0xFF) as u8;
    let state103_lookup = u(working[(initial[59] & 0x3F) as usize]);
    let majority_bits = prov_maj(majority_left, majority_right, state95_bits);
    let table_bits = (((u(local[26]) ^ 0x99) & (majority_bits ^ 0x99)) ^ 0x27) & 0xFF;
    let selected_bits = (((state103_lookup ^ 0x2C) & (table_bits ^ 0x2C)) ^ 0x2C) & 0xFF;
    let shift_source = u(initial[21]) | u(fixed[(state[34] & 0x3F) as usize]);
    state[103] = initial[103] ^ (prov_shift_xor(selected_bits, shift_source) as u8);
    working[60] = 0x9B;
    let state23_bits =
        ((u(initial[45]) & 0xF4) ^ ((u(fixed[(initial[173] & 0x3F) as usize]) / 3) & 9)) & 0xFF;
    state[23] = ((state23_bits ^ 2) & 0xFF) as u8;
    let shifted_lookup = prov_shift_xor_inv(u(fixed[8]), u(initial[120]));
    let scaled_bits = ((((rotated_bits.wrapping_mul(3)) & 0x3D).wrapping_add(rotated_bits)) & 0xFF);
    state[235] = initial[235] ^ (prov_maj(scaled_bits, shifted_lookup, 0xDE) as u8);
    working[15] = ((u(working[15]).wrapping_add(0x32)) & 0xFF) as u8;
    let working53_a = (u(working[38]) & 0x1C) ^ 0x1C;
    let working53_b = (0u32.wrapping_sub(cubed_bits).wrapping_add(0x96)) & u(working[38]);
    working[53] = (((working53_a | working53_b) ^ 0x13) & 0xFF) as u8;
    state[126] = initial[126]
        ^ (((u(local[(initial[74] & 0x3F) as usize]).wrapping_mul(3)).wrapping_add(0xB1)) & 0xFF)
            as u8;
    state[224] = 0xEE;
    state[253] = initial[146];
    let table36_left = u(local[(state[235] & 0x3F) as usize]);
    state[10] = ((u(initial[10]).wrapping_add(0x7D)) & 0xFF) as u8;
    working[36] = ((((u(initial[99]).wrapping_mul(2)) & 0xFF)
        ^ (((table36_left & 0x0F) ^ 0xE1) ^ (u(working[(initial[111] & 0x3F) as usize]) & 0xF0)))
        & 0xFF) as u8;
    let output30_left = u(working[(initial[9] & 0x3F) as usize]);
    let output30_right = u(local[(initial[168] & 0x3F) as usize]);
    let combined_lookups = ((combined_left ^ 0x2D) & (combined_right ^ 0x2D)) ^ 0x2C;
    let lookup_index = ((combined_lookups >> 1) ^ 6) & 0xFF;
    working[13] = 0x0A;
    let table2_mask = u(local[(initial[53] & 0x3F) as usize]);
    let table2_bits = (u(fixed[(initial[105] & 0x3F) as usize]) | 0x48) & 0xFF;
    working[2] = ((((table2_bits ^ 0xE8) & (table2_mask ^ 0x17)) ^ 0xE8) & 0xFF) as u8;
    let product = (u(local[(initial[22] & 0x3F) as usize])
        .wrapping_mul(u(fixed[(initial[165] & 0x3F) as usize])))
        & 0xFF;
    working[55] = ((product.wrapping_mul(product)) & 0xFF) as u8;
    let output7_lookup = u(fixed[(working[(initial[62] & 0x3F) as usize] & 0x3F) as usize]);
    state[252] = initial[252] ^ 0x5C;
    let local58_sum = u(local[58]).wrapping_add(u(local[((output7_lookup / 5) ^ 0x34) as usize]));
    working[51] = ((u(initial[210]) | local58_sum).wrapping_add(0xFA) & 0xFF) as u8;
    let state33_term =
        (u(working[(initial[249] & 0x3F) as usize]).wrapping_mul(0xA1) >> 1).wrapping_neg();
    state[33] = ((u(initial[33]).wrapping_add(state33_term)) & 0xFF) as u8;
    local[27] = (((u(initial[217]).wrapping_mul(u(initial[217]))).wrapping_add(0xDC)) & 0xFF) as u8;
    state[172] = (initial[172] ^ 0xD5) ^ (initial[40] & 0x51);
    working[56] = (((((u(initial[106]) & lookup_index) ^ 0x83)
        ^ ((u(initial[22]) & lookup_index) & 0x24))
        ^ (u(initial[106]) & 0x18))
        ^ (u(initial[22]) & 0x24)
        ^ (lookup_index & 0x8B)) as u8;
    let table32_lookup = u(fixed[(initial[181] & 0x3F) as usize]);
    let working32_part = ((u(local[(initial[130] & 0x3F) as usize]) & 0x32)
        | (u(fixed[(initial[213] & 0x3F) as usize]) & 0xCD));
    let working32_mask = ((u(local[8]) ^ 0xBA) & (table32_lookup ^ 0xBA)) ^ 0xBA;
    working[32] = (((working32_part & working32_mask).wrapping_add(0xE8)) & 0xFF) as u8;
    local[1] = local[(initial[35] & 0x3F) as usize] ^ 0x3C;
    let fixed254 = u(fixed[(initial[254] & 0x3F) as usize]).wrapping_mul(3) & 0xFF;
    let adjustment2 = prov_shift_xor(fixed254, output2_shift) as u8;
    let working18 = ((u(working[(initial[165] & 0x3F) as usize]) << 1) & 0xA0)
        ^ (u(local[(initial[85] & 0x3F) as usize]) & 0x5E);
    let output30_bits =
        ((output30_left & output30_right) & 0x80) | ((output30_left | output30_right) & 0x56);
    let adjustments: [u8; 32] = [
        ((lookup_index ^ 0xE7) & 0xFF) as u8,
        0x46,
        adjustment2,
        0xFA,
        0x0F,
        0x2C,
        0x0C,
        (((output7_lookup / 5) ^ 0x74) & 0xFF) as u8,
        0x26,
        ((u(fixed[(initial[136] & 0x3F) as usize]).wrapping_add(0x25)) & 0xFF) as u8,
        0xBC,
        0x6B,
        0x48,
        state95_bits as u8,
        0x48,
        0xA1,
        0xD0,
        scaled_bits as u8,
        (working18 & 0xFF) as u8,
        0x3A,
        table_bits as u8,
        0x7B,
        0x6B,
        ((0x96u32.wrapping_sub(cubed_bits)) & 0xFF) as u8,
        0xEE,
        0x42,
        0x77,
        initial[105],
        0xFA,
        2,
        (output30_bits & 0xFF) as u8,
        0x67,
    ];
    let output_len = output.len();
    for (index, &adjustment) in adjustments.iter().enumerate() {
        let slot = index % output_len;
        output[slot] = output[slot].wrapping_add(adjustment);
    }
    for index in 0..64usize {
        let slot = index % output_len;
        output[slot] ^= working[index] ^ local[index];
    }
}

// ---------------------------------------------------------------------------
// ADI StateBody, Store OTP helpers, GrandSlam ADI helpers
// ---------------------------------------------------------------------------

/// ADI profile state persisted inside Hiro `device.json` (`adi.go:25-33`).
///
/// The fixed-size Rust fields encode the Go `Validate()` length invariants
/// for `profile_data` (60), `encrypted_seed` (32) and `extra_data` (8);
/// `secondary` stays variable because GrandSlam profiles use 208/384/400-byte
/// secondaries while Store profiles require exactly 272 bytes (checked by
/// [`StateBody::validate`]). `option` mirrors Go's `Option *int` (always `None`
/// for freshly provisioned states).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateBody {
    pub profile: u64,
    pub profile_data: [u8; 60],
    pub secondary: Vec<u8>,
    pub encrypted_seed: [u8; 32],
    pub extra_data: [u8; 8],
    pub option: Option<i32>,
}

impl StateBody {
    /// Verifies StateBody profile/secondary invariants (`adi.go:86-109`).
    pub fn validate(&self) -> Result<(), ProvError> {
        match self.profile {
            PROFILE_STORE => {
                if self.secondary.len() != 272 {
                    return Err(invalid(format!(
                        "auth: store profile requires 272-byte secondary, got {}",
                        self.secondary.len()
                    )));
                }
            }
            PROFILE_GRANDSLAM => {
                if !matches!(self.secondary.len(), 208 | 384 | 400) {
                    return Err(invalid(format!(
                        "auth: grandslam profile requires 208, 384, or 400-byte secondary, got {}",
                        self.secondary.len()
                    )));
                }
            }
            other => {
                return Err(invalid(format!(
                    "auth: unsupported ADI profile 0x{other:x}"
                )));
            }
        }
        Ok(())
    }

    /// Decrypts the 32-byte ADI seed from `encrypted_seed` (`adi.go:155-180`).
    pub fn seed(&self) -> Result<[u8; 32], ProvError> {
        let (mut key, mut iv) = state_seed_cipher();
        let result = decode_state_seed(&self.encrypted_seed, &key, &iv);
        key.zeroize();
        iv.zeroize();
        result
    }

    /// Extracts the 16-byte AES device key (`profile.go:155-175`).
    pub fn device_key(&self) -> Result<[u8; 16], ProvError> {
        if self.profile == PROFILE_STORE {
            let mut decoded = decode_store_secondary(&self.secondary)?;
            let result = decode_store_device_key(&decoded);
            decoded.zeroize();
            return result;
        }
        match self.secondary.len() {
            384 => decode_android_device_key(&self.secondary),
            400 => decode_mac_device_key(&self.secondary),
            208 => decode_windows_device_key(&self.secondary),
            other => Err(ProvError::Unsupported(format!(
                "auth: device key decoding is not implemented for a {other}-byte GSA profile"
            ))),
        }
    }

    /// Base64-encoded 60-byte `profile_data` for `X-Apple-AMD-M` /
    /// `X-Apple-I-MD-M` (`profile.go:177-180`).
    pub fn machine_id_header(&self) -> String {
        STANDARD.encode(&self.profile_data[..])
    }

    /// Computes the `X-Apple-AMD` (Store) or `X-Apple-I-MD` (GrandSlam) OTP
    /// header at `unix_seconds` (`profile.go:182-228`).
    pub fn otp_header(&self, unix_seconds: i64) -> Result<String, ProvError> {
        let mut seed = self.seed()?;
        let counter = time_counter(unix_seconds)?;
        let mut device_key = self.device_key()?;
        let result = (|| -> Result<String, ProvError> {
            if self.profile == PROFILE_STORE {
                let payload = generate_store_otp(&seed, counter, &device_key)?;
                return Ok(encode_otp_header(&payload, false, 1));
            }
            match self.secondary.len() {
                400 => {
                    let payload = generate_mac_otp(&seed, counter, &device_key)?;
                    Ok(encode_otp_header(&payload, true, 1))
                }
                208 => {
                    let payload = generate_windows_otp(&seed, counter, &device_key)?;
                    Ok(encode_otp_header(&payload, true, PLATFORM_WINDOWS as u8))
                }
                _ => {
                    let payload = generate_android_otp(&seed, counter, &device_key)?;
                    let grandslam = self.profile != PROFILE_STORE;
                    let platform: u8 = if self.secondary.len() == 384 {
                        PLATFORM_ANDROID as u8
                    } else {
                        1
                    };
                    Ok(encode_otp_header(&payload, grandslam, platform))
                }
            }
        })();
        seed.zeroize();
        device_key.zeroize();
        result
    }
}

fn state_seed_cipher() -> ([u8; 16], [u8; 16]) {
    (
        fixed_array::<16>(&ADI_PARAM_STATE_DATA[92..108]),
        fixed_array::<16>(&ADI_PARAM_STATE_DATA[108..124]),
    )
}

fn decode_state_seed(
    ciphertext: &[u8],
    key: &[u8; 16],
    iv: &[u8; 16],
) -> Result<[u8; 32], ProvError> {
    if ciphertext.len() != 32 {
        return Err(invalid(format!(
            "auth: encrypted seed must be 32 bytes, got {}",
            ciphertext.len()
        )));
    }
    let mut previous = *iv;
    let mut out = [0u8; 32];
    for offset in (0..32usize).step_by(16) {
        let block = &ciphertext[offset..offset + 16];
        let plain = aes_block_decrypt(key, block)?;
        for i in 0..16usize {
            out[offset + i] = plain[i] ^ previous[i];
        }
        previous = fixed_array::<16>(block);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// xorshift-decoded tables and arithmetic_hash / Store OTP
// ---------------------------------------------------------------------------

fn xorshift_decode32<const N: usize>(values: [u32; N], seed: u32) -> [u32; N] {
    let mut state = seed;
    let mut out = [0u32; N];
    for i in 0..N {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out[i] = values[i] ^ state;
    }
    out
}

fn xorshift_decode8<const N: usize>(values: [u8; N], seed: u32) -> [u8; N] {
    let mut state = seed;
    let mut out = [0u8; N];
    for i in 0..N {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out[i] = values[i] ^ (state as u8);
    }
    out
}

fn rotr32(value: u32, bits: u32) -> u32 {
    value.rotate_right(bits)
}

fn state_to_digest(state: [u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8usize {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_be_bytes());
    }
    out
}

fn hash_padded(
    message: &[u8],
    initial: [u32; 8],
    compress: fn([u32; 8], &[u8]) -> [u32; 8],
) -> [u32; 8] {
    let mut state = initial;
    let complete = message.len() - message.len() % 64;
    let mut offset = 0usize;
    while offset < complete {
        state = compress(state, &message[offset..offset + 64]);
        offset += 64;
    }
    let rem = message.len() - complete;
    let mut tail = [0u8; 128];
    tail[..rem].copy_from_slice(&message[complete..]);
    tail[rem] = 0x80;
    let padded = if rem >= 56 { 128 } else { 64 };
    let bit_len = (message.len() as u64).wrapping_mul(8);
    tail[padded - 8..padded].copy_from_slice(&bit_len.to_be_bytes());
    let mut offset = 0usize;
    while offset < padded {
        state = compress(state, &tail[offset..offset + 64]);
        offset += 64;
    }
    state
}

fn arithmetic_hash_round(state: [u32; 8], msg: u32, constant: u32) -> [u32; 8] {
    let [a, b, c, d, e, f, g, h] = state;
    let first = h
        .wrapping_add(rotr32(e, 25))
        .wrapping_add(rotr32(e, 6) ^ rotr32(e, 11))
        .wrapping_add(g.wrapping_mul(2))
        .wrapping_add(e)
        .wrapping_add(f ^ e)
        .wrapping_add(msg)
        .wrapping_add(constant);
    let second = c
        .wrapping_sub(a)
        .wrapping_sub(a ^ c)
        .wrapping_add(b.wrapping_mul(2))
        .wrapping_add(rotr32(a, 2))
        .wrapping_sub(rotr32(a, 13))
        .wrapping_sub(rotr32(a, 22));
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

fn arithmetic_hash_compress(initial: [u32; 8], block: &[u8]) -> [u32; 8] {
    let mut words = [0u32; 64];
    for i in 0..16usize {
        words[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64usize {
        let fifteen = words[i - 15];
        let two = words[i - 2];
        let first = rotr32(fifteen, 7)
            .wrapping_add(rotr32(fifteen, 18))
            .wrapping_sub(fifteen >> 3);
        let second = rotr32(two, 17)
            .wrapping_sub(rotr32(two, 19))
            .wrapping_sub(two >> 10);
        words[i] = words[i - 7]
            .wrapping_sub(words[i - 16])
            .wrapping_add(first ^ second);
    }
    let mut state = initial;
    for i in 0..64usize {
        state = arithmetic_hash_round(state, words[i], ADI_ARITH_HASH_ROUND_CONSTS[i]);
    }
    [
        state[0].wrapping_sub(initial[0]),
        state[1].wrapping_sub(initial[1]),
        state[2].wrapping_sub(initial[2]),
        state[3].wrapping_add(initial[3]),
        state[4].wrapping_sub(initial[4]),
        state[5].wrapping_add(initial[5]),
        state[6] ^ initial[6],
        state[7] ^ initial[7],
    ]
}

fn arithmetic_hash(message: &[u8]) -> [u8; 32] {
    let state = hash_padded(message, ADI_ARITH_HASH_INITIAL, arithmetic_hash_compress);
    state_to_digest(state)
}

fn expand_arithmetic_digest(digest: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let n = digest.len();
    for i in 0..64usize {
        let left = (5 * i + 7) % n;
        let right = (5 * i * i + 9) % n;
        out[i] = digest[left] ^ digest[right].wrapping_add(42);
    }
    out
}

fn store_counter_message(seed: &[u8], counter: u32) -> Result<[u8; 55], ProvError> {
    if seed.is_empty() {
        return Err(invalid("auth: seed must not be empty"));
    }
    let mut msg = [0u8; 55];
    let moduli = xorshift_decode32([0xBFD6E222, 0xAB5D4239, 0x854D91DA, 0xBDB8F5EE], 0x3C0D2741);
    for (i, &modulus) in moduli.iter().enumerate() {
        let remainder = counter % modulus;
        msg[i * 2] = (remainder >> 8) as u8;
        msg[i * 2 + 1] = remainder as u8;
    }
    let mut rolling: u32 = 0x6B532D89;
    let n = seed.len();
    for i in 0..n.wrapping_mul(3) {
        let dst = (i + 7) % 55;
        let mixed = (((rolling ^ 0x1A) & 0xFF) as u8).wrapping_add(seed[(i * 2 + 1) % n]);
        msg[dst] ^= mixed;
        rolling ^= (msg[dst] as u32).wrapping_mul(0x5D809044);
    }
    Ok(msg)
}

fn compute_otp_mac(hashes: &[[u8; 32]; 3], device_key: &[u8]) -> Result<[u8; 16], ProvError> {
    if device_key.len() != 16 {
        return Err(invalid("auth: device key must be 16 bytes"));
    }
    let mut state = [0u8; 16];
    for digest in hashes.iter() {
        for offset in (0..32usize).step_by(16) {
            for i in 0..16usize {
                state[i] ^= digest[offset + i];
            }
            state = aes_block_encrypt(device_key, &state)?;
        }
    }
    Ok(state)
}

/// Returns the 30-second OTP counter for `unix_seconds` (`adi.go:232-238`).
pub fn time_counter(unix_seconds: i64) -> Result<u32, ProvError> {
    if unix_seconds < 0 || (unix_seconds / 30) as u64 > u32::MAX as u64 {
        return Err(invalid("auth: time outside OTP counter range"));
    }
    Ok((unix_seconds / 30) as u32)
}

/// Wraps a 16-byte OTP payload into the Store (`X-Apple-AMD`) or GrandSlam
/// (`X-Apple-I-MD`) base64 header envelope (`adi.go:245-261`).
pub fn encode_otp_header(payload: &[u8], grandslam: bool, platform: u8) -> String {
    let version: u8 = if grandslam { 5 } else { 4 };
    let mut buffer = Vec::with_capacity(if grandslam { 28 } else { 24 });
    buffer.extend_from_slice(&[0, 0, 0, version, 0, 0, 0, 16]);
    buffer.extend_from_slice(payload);
    if grandslam {
        buffer.extend_from_slice(&[0, 0, 0, platform]);
    }
    STANDARD.encode(&buffer)
}

/// Computes the 16-byte Store OTP payload (`adi.go:386-397`).
pub fn generate_store_otp(
    seed: &[u8],
    counter: u32,
    device_key: &[u8],
) -> Result<[u8; 16], ProvError> {
    let seed_hash = arithmetic_hash(seed);
    let expanded = expand_arithmetic_digest(&seed_hash);
    let counter_message = store_counter_message(seed, counter)?;
    let hashes = [
        seed_hash,
        arithmetic_hash(&expanded),
        arithmetic_hash(&counter_message),
    ];
    compute_otp_mac(&hashes, device_key)
}

fn decode_store_secondary(ciphertext: &[u8]) -> Result<Vec<u8>, ProvError> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(invalid("auth: store secondary must be complete AES blocks"));
    }
    let params = secondary_params_from_bytes(&ADI_PARAM_STORE_DATA)?;
    let mut previous = params.iv;
    let mut out = vec![0u8; ciphertext.len()];
    for offset in (0..ciphertext.len()).step_by(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&ciphertext[offset..offset + 16]);
        let plain = aes_block_decrypt(&params.key, &block)?;
        for i in 0..16usize {
            let value = plain[i] ^ previous[i] ^ params.whitening[i];
            out[offset + (i ^ 3)] = params.apply(i, value);
        }
        previous = block;
    }
    Ok(out)
}

fn decode_store_device_key(decoded_secondary: &[u8]) -> Result<[u8; 16], ProvError> {
    if decoded_secondary.len() != 272 {
        return Err(invalid(format!(
            "auth: expected 272-byte store secondary, got {}",
            decoded_secondary.len()
        )));
    }
    let params = &decoded_secondary[208..272];
    let mut bases = [[0u8; 8]; 8];
    for (idx, codec) in STORE_MATRIX_CODECS.iter().enumerate() {
        let mut basis = codec.basis_offset;
        for column in &codec.columns {
            if column.source_byte >= params.len() {
                return Err(invalid("auth: invalid store matrix source byte"));
            }
            let image = apply_linear(&column.column_map, params[column.source_byte]);
            for bit in 0..8usize {
                if ((column.row_mask >> bit) & 1) != 0 {
                    basis[bit] ^= image;
                }
            }
        }
        bases[idx] = basis;
    }
    let word_mask = xorshift_decode8([0x7E, 0x20, 0xB9, 0x8B], 0xC84575C4);
    let mut final_round_key = [0u8; 16];
    for i in 0..16usize {
        let pos = 160 + i;
        let encoded = decoded_secondary[pos]
            ^ decoded_secondary[176 + (pos % 32)]
            ^ word_mask[i % 4]
            ^ ADI_ENCODED_KEY_OFFSETS[i];
        let intermediate = apply_linear(&bases[i % 4], encoded);
        let map_offset = 8 * (i % 4);
        final_round_key[i ^ 3] = apply_linear(
            &STORE_KEY_OUTPUT_MAPS[map_offset..map_offset + 8],
            intermediate,
        ) ^ ADI_DECODED_KEY_OFFSETS[i];
    }
    recover_aes128_key(&final_round_key)
}

// ---------------------------------------------------------------------------
// GrandSlam secondary/device-key/OTP helpers
// ---------------------------------------------------------------------------

fn decode_gsa_secondary(
    ciphertext: &[u8],
    params: &SecondaryCipherParams,
) -> Result<Vec<u8>, ProvError> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(invalid(
            "auth: secondary cipher input must be complete AES blocks",
        ));
    }
    let mut previous = params.iv;
    let mut out = vec![0u8; ciphertext.len()];
    for offset in (0..ciphertext.len()).step_by(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&ciphertext[offset..offset + 16]);
        let plain = aes_block_decrypt(&params.key, &block)?;
        for i in 0..16usize {
            let value = plain[i] ^ previous[i] ^ params.whitening[i];
            out[offset + i] = params.apply(i, value);
        }
        previous = block;
    }
    Ok(out)
}

fn mix_android_key_state(state: &[u8]) -> Result<Vec<u8>, ProvError> {
    if state.len() != 384 {
        return Err(invalid("auth: expected 384-byte android opaque state"));
    }
    let mut value = vec![0u8; 384];
    for i in 0..384usize {
        value[i] = state[i] ^ 0x46;
    }
    let mut feedback = value[378]
        .wrapping_add(value[286])
        .wrapping_add(value[106])
        .wrapping_add(value[93]);
    value[74] = value[74].wrapping_sub(feedback);
    for &dst in ANDROID_MIXING_POSITIONS.iter() {
        let mut current = value[dst];
        match feedback & 3 {
            0 => current = current.wrapping_add(feedback),
            1 => current = current.wrapping_sub(feedback),
            2 => current ^= feedback,
            _ => {}
        }
        value[dst] = current;
        feedback = (feedback ^ current).wrapping_add(0x1B);
    }
    for byte in &mut value {
        *byte ^= 0x46;
    }
    Ok(value)
}

fn decode_android_final_round_key(mixed_state: &[u8]) -> Result<[u8; 16], ProvError> {
    if mixed_state.len() != 384 {
        return Err(invalid("auth: expected 384-byte mixed android state"));
    }
    let mut key = ANDROID_KEY_OFFSETS;
    for i in 0..16usize {
        let base = i * 3;
        let s0 = ANDROID_KEY_SOURCES[base];
        let s1 = ANDROID_KEY_SOURCES[base + 1];
        let s2 = ANDROID_KEY_SOURCES[base + 2];
        key[i] ^=
            mixed_state[s0] ^ apply_linear(&ANDROID_KEY_MAP, mixed_state[s1] ^ mixed_state[s2]);
    }
    Ok(key)
}

fn decode_android_device_key(opaque_state: &[u8]) -> Result<[u8; 16], ProvError> {
    if opaque_state.len() != 384 {
        return Err(invalid(format!(
            "auth: expected 384-byte android opaque state, got {}",
            opaque_state.len()
        )));
    }
    let params = secondary_params_from_bytes(&ANDROID_SECONDARY_CIPHER)?;
    let decoded = decode_gsa_secondary(opaque_state, &params)?;
    let mixed = mix_android_key_state(&decoded)?;
    let round_key = decode_android_final_round_key(&mixed)?;
    recover_aes128_key(&round_key)
}

fn mix_mac_key_state(state: &[u8]) -> Result<Vec<u8>, ProvError> {
    if state.len() != 400 {
        return Err(invalid("auth: expected 400-byte mac opaque state"));
    }
    let mut value = vec![0u8; 400];
    for i in 0..400usize {
        value[i] = state[i] ^ 0x4D;
    }
    let mut feedback = value[14]
        .wrapping_add(value[292])
        .wrapping_add(value[290])
        .wrapping_add(value[319]);
    value[108] = value[108].wrapping_sub(feedback);
    for &dst in MAC_MIXING_POSITIONS.iter() {
        let mut current = value[dst];
        match feedback & 7 {
            0 => current = current.wrapping_sub(feedback),
            1 => current = current.wrapping_add(feedback),
            2 | 3 => current ^= feedback,
            _ => {}
        }
        value[dst] = current;
        feedback = (feedback ^ current).wrapping_add(0x12);
    }
    for byte in &mut value {
        *byte ^= 0x4D;
    }
    Ok(value)
}

fn decode_mac_final_round_key(mixed_state: &[u8]) -> Result<[u8; 16], ProvError> {
    if mixed_state.len() != 400 {
        return Err(invalid("auth: expected 400-byte mixed mac state"));
    }
    let mut key = MAC_KEY_OFFSETS;
    for i in 0..16usize {
        let base = i * 4;
        let s0 = MAC_KEY_SOURCES[base];
        let s1 = MAC_KEY_SOURCES[base + 1];
        let s2 = MAC_KEY_SOURCES[base + 2];
        let s3 = MAC_KEY_SOURCES[base + 3];
        let encoded = mixed_state[s1] ^ mixed_state[s2] ^ mixed_state[s3];
        key[i] ^= mixed_state[s0] ^ apply_linear(&MAC_KEY_MAP, encoded);
    }
    Ok(key)
}

fn decode_mac_device_key(opaque_state: &[u8]) -> Result<[u8; 16], ProvError> {
    if opaque_state.len() != 400 {
        return Err(invalid(format!(
            "auth: expected 400-byte mac opaque state, got {}",
            opaque_state.len()
        )));
    }
    let params = secondary_params_from_bytes(&MAC_SECONDARY_CIPHER)?;
    let decoded = decode_gsa_secondary(opaque_state, &params)?;
    let mixed = mix_mac_key_state(&decoded)?;
    let round_key = decode_mac_final_round_key(&mixed)?;
    recover_aes128_key(&round_key)
}

fn decode_windows_secondary(ciphertext: &[u8]) -> Result<Vec<u8>, ProvError> {
    if ciphertext.len() != WINDOWS_SECONDARY_SIZE {
        return Err(invalid(format!(
            "auth: expected {} windows secondary state, got {}",
            WINDOWS_SECONDARY_SIZE,
            ciphertext.len()
        )));
    }
    let params = secondary_params_from_bytes(&ADI_PARAM_STATE_DATA[124..204])?;
    let mut previous = params.iv;
    let mut out = vec![0u8; WINDOWS_SECONDARY_SIZE];
    for offset in (0..WINDOWS_SECONDARY_SIZE).step_by(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&ciphertext[offset..offset + 16]);
        let plain = aes_block_decrypt(&params.key, &block)?;
        for i in 0..16usize {
            let value = plain[i] ^ previous[i] ^ params.whitening[i];
            out[offset + i] = params.apply(i, value);
        }
        previous = block;
    }
    Ok(out)
}

fn mix_windows_key_state(state: &[u8]) -> Result<Vec<u8>, ProvError> {
    if state.len() != WINDOWS_SECONDARY_SIZE {
        return Err(invalid(format!(
            "auth: expected {} windows state, got {}",
            WINDOWS_SECONDARY_SIZE,
            state.len()
        )));
    }
    let mut value = vec![0u8; WINDOWS_SECONDARY_SIZE];
    for i in 0..WINDOWS_SECONDARY_SIZE {
        value[i] = state[i] ^ 5;
    }
    let mut feedback = value[207]
        .wrapping_add(value[147])
        .wrapping_add(value[8])
        .wrapping_add(value[123]);
    value[31] = value[31].wrapping_sub(feedback);
    for &dst in WINDOWS_GSA_MIX_POSITIONS.iter() {
        let mut current = value[dst];
        match feedback & 7 {
            3 => current = current.wrapping_sub(feedback),
            5 => current = current.wrapping_add(feedback),
            6 | 7 => current ^= feedback,
            _ => {}
        }
        value[dst] = current;
        feedback = (feedback ^ current).wrapping_add(0x6E);
    }
    for byte in &mut value {
        *byte ^= 5;
    }
    Ok(value)
}

fn decode_windows_final_round_key(mixed_state: &[u8]) -> Result<[u8; 16], ProvError> {
    if mixed_state.len() != WINDOWS_SECONDARY_SIZE {
        return Err(invalid(format!(
            "auth: expected {} mixed windows state, got {}",
            WINDOWS_SECONDARY_SIZE,
            mixed_state.len()
        )));
    }
    let mut sources = [[0u8; 3]; 16];
    for i in 0..16usize {
        sources[i] = fixed_array::<3>(&ADI_PARAM_STATE_DATA[204 + i * 3..204 + i * 3 + 3]);
    }
    let offsets = fixed_array::<16>(&ADI_PARAM_STATE_DATA[252..268]);
    let mapped_sources = fixed_array::<8>(&ADI_PARAM_STATE_DATA[268..276]);
    let mut round_key = [0u8; 16];
    for i in 0..16usize {
        let src = sources[i];
        if src[0] as usize >= WINDOWS_SECONDARY_SIZE
            || src[1] as usize >= WINDOWS_SECONDARY_SIZE
            || src[2] as usize >= WINDOWS_SECONDARY_SIZE
        {
            return Err(invalid("auth: windows key source exceeds 208-byte state"));
        }
        let mapped = mixed_state[src[1] as usize] ^ mixed_state[src[2] as usize];
        round_key[i] =
            offsets[i] ^ mixed_state[src[0] as usize] ^ apply_linear(&mapped_sources, mapped);
    }
    Ok(round_key)
}

fn decode_windows_device_key(opaque_state: &[u8]) -> Result<[u8; 16], ProvError> {
    let decoded = decode_windows_secondary(opaque_state)?;
    let mixed = mix_windows_key_state(&decoded)?;
    let round_key = decode_windows_final_round_key(&mixed)?;
    recover_aes128_key(&round_key)
}

fn android_hash_round(state: [u32; 8], msg: u32, constant: u32) -> [u32; 8] {
    let [a, b, c, d, e, f, g, h] = state;
    let sigma_e = rotr32(e, 25)
        .wrapping_sub(rotr32(e, 6))
        .wrapping_sub(rotr32(e, 11));
    let mixed_efg = e.wrapping_add(g) ^ e.wrapping_add(f) ^ g;
    let first = h
        .wrapping_add(sigma_e)
        .wrapping_add(mixed_efg)
        .wrapping_add(msg)
        .wrapping_add(constant);
    let sigma_a = rotr32(a, 2).wrapping_sub(rotr32(a, 13)) ^ rotr32(a, 22);
    let mixed_abc = (b ^ c).wrapping_add((a ^ b) ^ a.wrapping_add(c));
    let second = sigma_a ^ mixed_abc;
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

fn android_hash_schedule_word(oldest: u32, fifteen: u32, seven: u32, two: u32) -> u32 {
    let first = (rotr32(fifteen, 7) ^ rotr32(fifteen, 18)).wrapping_add(fifteen >> 3);
    let second = rotr32(two, 17).wrapping_sub(rotr32(two, 19)) ^ (two >> 10);
    ((first ^ seven) ^ second).wrapping_sub(oldest)
}

fn android_hash_compress(initial: [u32; 8], block: &[u8]) -> [u32; 8] {
    let mut words = [0u32; 64];
    for i in 0..16usize {
        words[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64usize {
        words[i] =
            android_hash_schedule_word(words[i - 16], words[i - 15], words[i - 7], words[i - 2]);
    }
    let mut state = initial;
    for i in 0..64usize {
        state = android_hash_round(state, words[i], ANDROID_HASH_ROUND_CONSTS[i]);
    }
    [
        state[0].wrapping_sub(initial[0]),
        state[1].wrapping_add(initial[1]),
        state[2].wrapping_add(initial[2]),
        state[3].wrapping_add(initial[3]),
        state[4] ^ initial[4],
        state[5].wrapping_sub(initial[5]),
        state[6].wrapping_add(initial[6]),
        state[7] ^ initial[7],
    ]
}

fn android_hash(message: &[u8]) -> [u8; 32] {
    let state = hash_padded(message, ANDROID_HASH_INITIAL, android_hash_compress);
    state_to_digest(state)
}

fn generate_android_otp(
    seed: &[u8],
    counter: u32,
    device_key: &[u8],
) -> Result<[u8; 16], ProvError> {
    let seed_hash = android_hash(seed);
    let expanded = expand_arithmetic_digest(&seed_hash);
    let counter_message = store_counter_message(seed, counter)?;
    let hashes = [
        seed_hash,
        android_hash(&expanded),
        android_hash(&counter_message),
    ];
    compute_otp_mac(&hashes, device_key)
}

fn mac_hash_round(state: [u32; 8], msg: u32, constant: u32) -> [u32; 8] {
    let [a, b, c, d, e, f, g, h] = state;
    let sigma_e = rotr32(e, 6)
        .wrapping_sub(rotr32(e, 11))
        .wrapping_add(rotr32(e, 25));
    let first = (sigma_e ^ h)
        .wrapping_add(g.wrapping_mul(2))
        .wrapping_sub(e)
        .wrapping_sub(f ^ e)
        .wrapping_add(constant)
        .wrapping_sub(msg);
    let mixed_abc = (a ^ b).wrapping_sub(a ^ c).wrapping_add(c).wrapping_sub(b);
    let second = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22) ^ mixed_abc;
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

fn mac_hash_schedule_word(oldest: u32, fifteen: u32, seven: u32, two: u32) -> u32 {
    let first = (rotr32(fifteen, 7) ^ rotr32(fifteen, 18)).wrapping_sub(fifteen >> 3);
    let second = (rotr32(two, 17) ^ rotr32(two, 19)) ^ (two >> 10);
    oldest.wrapping_add(first ^ seven ^ second)
}

fn mac_hash_compress(initial: [u32; 8], block: &[u8]) -> [u32; 8] {
    let mut words = [0u32; 64];
    for i in 0..16usize {
        words[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64usize {
        words[i] = mac_hash_schedule_word(words[i - 16], words[i - 15], words[i - 7], words[i - 2]);
    }
    let mut state = initial;
    for i in 0..64usize {
        state = mac_hash_round(state, words[i], MAC_HASH_ROUND_CONSTS[i]);
    }
    [
        state[0].wrapping_sub(initial[0]),
        state[1] ^ initial[1],
        state[2].wrapping_sub(initial[2]),
        state[3] ^ initial[3],
        state[4].wrapping_add(initial[4]),
        state[5] ^ initial[5],
        state[6].wrapping_sub(initial[6]),
        state[7].wrapping_sub(initial[7]),
    ]
}

fn mac_hash(message: &[u8]) -> [u8; 32] {
    let state = hash_padded(message, MAC_HASH_INITIAL, mac_hash_compress);
    state_to_digest(state)
}

fn generate_mac_otp(seed: &[u8], counter: u32, device_key: &[u8]) -> Result<[u8; 16], ProvError> {
    let seed_hash = mac_hash(seed);
    let expanded = expand_arithmetic_digest(&seed_hash);
    let counter_message = store_counter_message(seed, counter)?;
    let hashes = [seed_hash, mac_hash(&expanded), mac_hash(&counter_message)];
    compute_otp_mac(&hashes, device_key)
}

fn windows_gsa_hash_round(state: [u32; 8], msg: u32, constant: u32) -> [u32; 8] {
    let [a, b, c, d, e, f, g, h] = state;
    let sigma_a = rotr32(a, 2)
        .wrapping_add(rotr32(a, 13))
        .wrapping_sub(rotr32(a, 22));
    let mixed_abc = (a ^ b).wrapping_sub(a ^ c).wrapping_sub(b).wrapping_sub(c);
    let sigma_e = rotr32(e, 6).wrapping_sub(rotr32(e, 11)) ^ rotr32(e, 25);
    let mixed_efg = (f.wrapping_add(e) ^ e ^ g).wrapping_add(g);
    let first = h
        .wrapping_add(sigma_e)
        .wrapping_sub(mixed_efg)
        .wrapping_add(constant)
        ^ msg;
    let second = sigma_a ^ mixed_abc;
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

fn windows_gsa_hash_schedule_word(oldest: u32, prev15: u32, prev7: u32, prev2: u32) -> u32 {
    let first = rotr32(prev15, 7)
        .wrapping_sub(rotr32(prev15, 18))
        .wrapping_sub(prev15 >> 3);
    let second = (rotr32(prev2, 17) ^ rotr32(prev2, 19)).wrapping_add(prev2 >> 10);
    first.wrapping_sub(second).wrapping_sub(prev7) ^ oldest
}

fn windows_gsa_hash_compress(initial: [u32; 8], block: &[u8]) -> [u32; 8] {
    let mut words = [0u32; 64];
    for i in 0..16usize {
        words[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64usize {
        words[i] = windows_gsa_hash_schedule_word(
            words[i - 16],
            words[i - 15],
            words[i - 7],
            words[i - 2],
        );
    }
    let mut state = initial;
    for i in 0..64usize {
        state = windows_gsa_hash_round(state, words[i], WINDOWS_GSA_HASH_ROUND_CONSTS[i]);
    }
    [
        state[0].wrapping_sub(initial[0]),
        state[1].wrapping_add(initial[1]),
        state[2] ^ initial[2],
        state[3] ^ initial[3],
        state[4].wrapping_sub(initial[4]),
        state[5].wrapping_sub(initial[5]),
        state[6].wrapping_sub(initial[6]),
        state[7].wrapping_add(initial[7]),
    ]
}

fn windows_gsa_hash(message: &[u8]) -> [u8; 32] {
    let state = hash_padded(message, WINDOWS_GSA_HASH_INITIAL, windows_gsa_hash_compress);
    state_to_digest(state)
}

fn generate_windows_otp(
    seed: &[u8],
    counter: u32,
    device_key: &[u8],
) -> Result<[u8; 16], ProvError> {
    let seed_hash = windows_gsa_hash(seed);
    let expanded = expand_arithmetic_digest(&seed_hash);
    let counter_message = store_counter_message(seed, counter)?;
    let hashes = [
        seed_hash,
        windows_gsa_hash(&expanded),
        windows_gsa_hash(&counter_message),
    ];
    compute_otp_mac(&hashes, device_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use sha2::{Digest as _, Sha512};

    const REF_SPIMHEX: &str = "00000004000000f03ea2f4301b83567fe95f547db9efbfbe3469df821bcb33a10f792796f813c50e3ad0da465d682a191f8d81ad5a3ee4fdbcf97073bcf887e9bec4bfd976fa01d015b02b4e41be97b059acfbf69e1bf6146215c7259170758868c3178777d0053fbcec8cbbe9ffef573c1d7254126ba4a5eace963902fe1e314ce8c160c0a89aa3ed88603bc04ee00758bff7795d878fb2df56203bf0c9f8fa852a473726695953c4abc7f4b22062087823c5cc3c4cb360032ae54125b6330a2c932da1118a5ce8e2eddb51e60e0ab1851bbfda47c6d035a9597de9cf18e8534fa41e574037ba32af251e870365ca54f7b26af45bb0415c44494e53585d62676c71767b80858a8f00000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8896f603cf15dcb7461b423f2c6070ac5a9838a16aabbcc";
    const REF_STORE_CPIMHEX: &str = "00000004c0c3c6c9cccfd2d5d8dbdee1e4e7eaed00000090162556ff5d7674d8e1d9af045b4f86d7e39b37a9649bbd8508916f4f302781ce1de1c7fa08a3fbb74865dc8d2d7d564f2df374268f7e0c7d194d187d48028814c8d251b6cd677b1aa343e98a90ceff3f0bd689b4e0aa765006560bf33800ccc4c0dc2385007cd99652b43ecb751f561974a9212979e73bc7cdff9cbe7fd227d88f71c92d096c2aca191254e55c631f0d5a9a1d5fd14daed212464968a243857d24f2dc3cb4e493d194bf1d78f81c207600000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8";
    const REF_STORE_PTMHEX: &str = "00000004b1b6bbc0c5cacfd4d9dee3e8edf2f7fc000001400e447b6ed068030790ee636c7ce50a6784011c52726a6de417e022c4641259fb6fb844fd741c64e37817e5d259589e88ac7b0dd606da826f957e3d3a69329a639f1c7143504ed026d79525b30315498a893e228fb0ace2cba69f531ea2462f46b14d6a5b13e97aea77fe099ac2b51e160b51e62eb5ebcfb17f114589aa6df535f45e4a6fba1eaa580d4d530f08aa6a6ce2e1c110bdb6bed63ed24801b19090a7b576b91e1494459d781138ce233c50bf3d390bd8ff863995b715b1bd1ee4c8dfa89cfed6c4edbb093e36a316e250f00982f90eeff1e04f114a883c87c296d022521ac5deb7c8c318b97819b409a58c56fe95cd100cc5201ed622f13762405cfe4258a4dd3e3a88ebe9235379d37aae68c7b8a3673cccb73fa5a316ce38114a0da49864a2f37a282654229ce2682c845f3ae7e311976d792afda1263f291287afed9281d83ae7b4e259ef8b06e0265b542a2f7d2890a5743e50515253545556";
    const REF_ANDROID_CPIMHEX: &str = "00000005c0c3c6c9cccfd2d5d8dbdee1e4e7eaed000000a0162556ff5d7674d8e1d9af045b4f86d7e39b37a9649bbd8508916f4f302781ce1de1c7fa08a3fbb74865dc8d2d7d564f2df374268f7e0c7d194d187d48028814c8d251b6cd677b1aa343e98a90ceff3f0bd689b4e0aa765006560bf33800ccc4c0dc2385007cd99652b43ecb751f561974a9212979e73bc7cdff9cbe7fd227d850170e1f306977cc1c65810ef3e51ea7b02cda6e8ae54ab90b0d6193e8844e4b27a31c071866071e8b62e4e99487753214e65516f368e8173abf9869ffa7ddf400000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8";
    const REF_ANDROID_PTMHEX: &str = "00000004b1b6bbc0c5cacfd4d9dee3e8edf2f7fc000001b01f0bd2904191dddcb1de516ddd12aad53133f51996d3f2a6f7f909ea4a9f7c6733bf2fd072639a074bc4264cbfe869ee83b2498cf27c4e33f73180ecfd71e40900f67a4b034b085888dc6b9217ebfc47b38dd36ed79e4b4a97a2fbf5f64f5c9906dd68272831dd8b1743952ebc9ab77e4dbe45700b97ecda3baa014ccfd2be2a28ec68829971a12122068a620b64b71da0f13cdb03a57eb2d70b0f9c892da018ff29675bfc1ad284c0d4b3ae825ea774a4acf11aa08957aa40635cf365d3dc530434d50aab6d084e3cc2d10445b4cef03eb81d2f7fe47ce8fac0d06a56b1e228a08ee59d601aa5f6732153581f2922ccf3d9477941dbe684db4abaf03f2fdc19cc813ad1d74542b4c067ad9bc2d677dd3b6a0e0a86f7738ce2025966532cfc1fa0920e4f064e7b727cfefe7d09d6545a4bca4887b1c5b289c4b31539b2bc6d936323883b4421c58a79827769326c854efaf5c23c96a9ea58938142c9be524dd4618838729474eadceff33282be78daaf5a75acac9135792098ed44fe5788794de6129b4fe77ac270136ca1e8cbb26d2a53c826e1f10cbfac1ed26d8de6d87ad621722c01651dc87051ec7a3e40a93c0ded9281d823b1b750b7e2237a688d6d640c86004f4b28a45f50515253545556";
    const REF_MAC_CPIMHEX: &str = "00000005c0c3c6c9cccfd2d5d8dbdee1e4e7eaed000000a0162556ff5d7674d8e1d9af045b4f86d7e39b37a9649bbd8508916f4f302781ce1de1c7fa08a3fbb74865dc8d2d7d564f2df374268f7e0c7d194d187d48028814c8d251b6cd677b1aa343e98a90ceff3f0bd689b4e0aa765006560bf33800ccc4c0dc2385007cd99652b43ecb751f561974a9212979e73bc7cdff9cbe7fd227d850170e1f306977cc1c65810ef3e51ea7e2233e583711be9fc313bdac60e53e09f0f29a63ae6c46b929c674e4d742bf047894e2bf052b7141bc4cba5d0558108500000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8";
    const REF_MAC_PTMHEX: &str = "00000004b1b6bbc0c5cacfd4d9dee3e8edf2f7fc000001c09bb490c4122d99ec9980749aac79cc38d0cad62e8e49f7305a625ea9c40e871563a92e8ed37e01296f5ebe66c91ae1eddd23f060b911b10a388e5af47eab1a0b88dab96b98c8e8bcc967d6900d41a6101291e4df0f185bc87c82b34307cf053d2996dc42098bb6774882647c755c94c1835f36a847eed7365340e896e31c9d6ccf4bfb749e4172dfae1b58ec9ce1bf70851ceb44194b087e889b28a4778e00718487eaa86a93f6bcd199b148d0cbdd9804c6778a924d61c5e21a50bbbaa259f83277e9fdb85568d18de44d3b1061df12d9f03759bfabe2cd17474a42e9ec88ad2a25e89e577e8f26ff6d42a4341ee9e1f98ea0d6a8f39b46cdc46de01ad87863a1038a814ba3cd7c3f5aed87e6ff209304323b2224689ee7621456db715fa2a2c1ce098e4eeacd44d403f598ac4764c2850c03f8ef6f8d0b6715ca80915f53f44e2267a05c99be4cd4abaa1ec57f6575c280afecc3323cb43dd1823ac434680c68ba8ae81135d679aae55992c08e9167dbb69cc0887fa8a97f9a49046c7f9810e6cb32a81a8303ceb1c19b71b91a7e856bda621da10f19a5604ba0cb231804d6a84b27718b68f031c7a4f95333e7d17afeede62f10b3ab737657e0c11081f815ed9281d8772338c83d41681655b46ea707d080533617bc9150515253545556";
    const REF_WIN_CPIMHEX: &str = "00000005c0c3c6c9cccfd2d5d8dbdee1e4e7eaed000000a0162556ff5d7674d8e1d9af045b4f86d7e39b37a9649bbd8508916f4f302781ce1de1c7fa08a3fbb74865dc8d2d7d564f2df374268f7e0c7d194d187d48028814c8d251b6cd677b1aa343e98a90ceff3f0bd689b4e0aa765006560bf33800ccc4c0dc2385007cd99652b43ecb751f561974a9212979e73bc7cdff9cbe7fd227d850170e1f306977cc1c65810ef3e51ea774a68487ab401b290424eb8fa851d5f1126b891b26e5accd867aea687643e23eb3d599ebd44dd4305144485f74e4468200000034000000048f9295989b9ea1a4a7aaadb0b3b6b9bcbfc2c5c8cbced1d4d7dadde0e3e6e9eceff2f5f8fbfe0104070a0d101316191ced9281d8";
    const REF_WIN_PTMHEX: &str = "00000004b1b6bbc0c5cacfd4d9dee3e8edf2f7fc000001003fc38d99854e25f41ccb5f82522d1dc585300daa3e8e4df6b32986d7bdf870a173966e263e6d45eca775f900e3073bdedd51fc00698c150df6e057a89d1562a4bbfb53164ed90b83b141dc625fa8cf9fa8810dcc8f40d764c4bbc9d90fb21b8357578c0cf3375097598439fb90f7fc23da65f68a7057d0bfdf63f5bfe9d9c25da995cf6cca557286064b0925f139b415ba422a25ffd8e1afeeb2838fd4b8efb827a43a8af8f5f0f8df2b58ac8d21ac1212e49cfbeed863078fe0c504bbbffe5507bcfe826d6fb6961ad7bc5e7dd09f457ce1a9998d85e047b4b09afcc81e6a0a48a37f54dad07fbd0b9d0eac26fd48679525a4f11841ba16a0154412170af07fed9281d8a797a4076e9e635a04c892baee7ccd78f437aa0d50515253545556";
    const SEEDHEX: &str = "101316191c1f2225282b2e3134373a3d404346494c4f5255585b5e6164676a6d";
    const DKEYHEX: &str = "a0a5aaafb4b9bec3c8cdd2d7dce1e6eb";
    const HW_HASHHEX: &str = "61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6";
    const ENT_NONCEHEX: &str = "c0c3c6c9cccfd2d5d8dbdee1e4e7eaed";
    const ENT_SELECTORHEX: &str = "050c001a21282f363d4400525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7be";
    const TRUST_KEYHEX: &str = "e1e4e7eaedf0f3f6f9fcff0205080b0e";
    const ENT_BODY_RAWHEX: &str = "30353a3f44494e53585d62676c71767b80858a8f94999ea3a8adb2b7bcc1c6cbd0d5dadfe4e9eef3f8fd02070c11161b20252a2f34393e43484d52575c61666b70757a7f84898e93989da2a7acb1b6bbc0c5cacf";
    const AUTH_ARITH_HASH: &str =
        "d9a9fc1a9856ce095dc0bd918967db7ea5d2d8628a22b63d84f434db37c0ab69";
    const AUTH_STORE_OTP: &str = "a5c371a19e8bacbf69fe0b7699fa8b41";
    const AUTH_HW_DIGEST: &str = "449ecba50794c26b710a5a59f30e417159a2349e";
    const ARITH_HASH_CASE_0: &str =
        "39c6d81acbf53b6ff64dc92d84ba3a89b7f1f3964ac65dda8d41998e71c05b1c";
    const ARITH_HASH_CASE_1: &str =
        "2aa746edbee390a8543afe5a49f8e6919373c19abecaab83150c1e3ec5398fc6";
    const ARITH_HASH_CASE_2: &str =
        "b8f8e82aef4973994274e0db580c3e9a645d27b76a807e84982a50f65a00cce3";
    const ARITH_HASH_CASE_3: &str =
        "0195e5ed57a6acece41b6d241547d93453715237d3b373bdaecd67b6e6a20568";
    const ANDROID_OTP: &str = "03a391c4b08c8abfd959d057ef95e1c0";
    const MAC_OTP: &str = "a1dd793815ed3b413ba86acaffa28f8f";
    const STORE_OTP_2: &str = "06d0ea6c539a983abae5fe6d490ff293";
    const WANT_EXPANDED_DIGEST: &str = "cc59107e08908047f5076f35db819bd1e7d5c4456c29a9a7a207595cacc05a56cc59107e08908047f5076f35db819bd1e7d5c4456c29a9a7a207595cacc05a56";
    const WANT_COUNTER_MESSAGE: &str = "42f40e58daec66f6ea56d2b65ab652564a1652f6da76d236ea56d2b65ab652564a1652f6da76d236ea56d2b65ab65256946a886e8c8200";
    const REF_STORE_ENCRYPTED_SEED: &str =
        "f58bdb1dab9aecd327e9ada54111ca77323a3d8a2ce0254e891cf5e0c1a215d7";
    const REF_STORE_OTP: &str = "e6b7c8e949a6c07a7c311b21bfad32c4";
    const ANDROID_HASH_CASE_0: &str =
        "7f687a5423b2726f8c71a5ca6526a811dcf58b70a8f0c87b21ac983c51cddf13";
    const ANDROID_HASH_CASE_1: &str =
        "1cc71e58d36d2b5d1ce43700c5e7415c80cfbd386fc471718c71848a9ee36c5f";
    const ANDROID_HASH_CASE_2: &str =
        "386f3b76226b980e092e9ebfcad4193ea8ad94325ae41abd00beda09e63c43fd";
    const MAC_HASH_CASE_0: &str =
        "c3ffca58138e34d09f315a83223c1e3fd1de82be822dd28dc219eaf126ec2721";
    const MAC_HASH_CASE_1: &str =
        "7e071fe2157504f8e767597a1d69cfb0edc03bbe9e689b1113d97b544dd8d300";
    const MAC_HASH_CASE_2: &str =
        "4676ed8ef250fcbda9b3f4317bbe4fe0658ed450f58b6dacde3a9ff39e84ea9c";

    // Values below are redacted placeholders in the reference fixture; they are
    // resolved to the real expected values when this file is written.
    const AUTH_DEVICE_KEY: &str = "3cdab46dab6a5f837f851ea5ea2ef4c3";
    const REF_STORE_MACHINE_ID_HEADER: &str =
        "xSAJJadUzk9+/S7R0g0a8KAg2djQ1drf5Onu8/j9AgcMERYbICUqLzQ5PkNITVJXXGFma3B1en+EiY6T";
    const REF_STORE_DEVICE_KEY: &str = "a1d9fe8fa1e80a73cc8a4069f30d0d15";
    const REF_STORE_OTP_HEADER: &str = "AAAABAAAABDmt8jpSabAenwxGyG/rTLE";
    const ANDROID_DEVICE_KEY: &str = "e32031b11bebd23803c08d45ae7a6087";
    const MAC_DEVICE_KEY: &str = "edd791a11e609a65610751c52f8c42f2";

    fn hex_nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => panic!("invalid hex digit"),
        }
    }

    fn hex_decode(hex: &str) -> Vec<u8> {
        let bytes = hex.as_bytes();
        assert!(bytes.len() % 2 == 0, "odd hex length");
        let mut out = Vec::with_capacity(bytes.len() / 2);
        let mut index = 0usize;
        while index < bytes.len() {
            out.push((hex_nibble(bytes[index]) << 4) | hex_nibble(bytes[index + 1]));
            index += 2;
        }
        out
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            out.push(DIGITS[(byte >> 4) as usize] as char);
            out.push(DIGITS[(byte & 0x0F) as usize] as char);
        }
        out
    }

    fn make_entropy(raw: &[u8]) -> BodyEntropy {
        assert_eq!(raw.len(), 84);
        BodyEntropy {
            session_random: fixed_array::<32>(&raw[0..32]),
            first_nonce: fixed_array::<20>(&raw[32..52]),
            second_nonce: fixed_array::<20>(&raw[52..72]),
            padding: fixed_array::<12>(&raw[72..84]),
        }
    }

    fn nonce16(hex: &str) -> [u8; 16] {
        fixed_array::<16>(&hex_decode(hex))
    }

    #[derive(Clone, Copy)]
    enum AdjustFn {
        Seed,
        Mixer,
    }

    struct AdjustVector {
        function: AdjustFn,
        state: &'static str,
        output: &'static str,
        params: &'static str,
        want_state: &'static str,
        want_output: &'static str,
    }

    const ADJUST_VECTORS: [AdjustVector; 4] = [
    AdjustVector {
        function: AdjustFn::Seed,
        state: "d4430ec7c2a48c5efc0cf0504ff33d0d40485cac3e577977e41f8cac02a356acb6c9cea49d55b0f889e128f483555590f68e2b33c1dceef175fd7235e4d4d7717fba6ec32b9e1e6e33d8040cdb6881dbf96fd8b47d53d803c239f871eebf97384d0c0d5d19ee426a72a5bd48a13468ebea08928b7eb4315f4446244e27bf330de05f8bd1665761e2ce45f433387b86cc1e9dc7d95e814209fe15a9edcd544349a5dc7071b6fc35937a6f8d991c5ae42aebda47a3252f40377d734702a6fd0bd1cb4a861de3ed2d144ceb669d858968dfde9e047a8bdf3ef0e40bad07808a79bce0e51ba1f8befeae465a2d899ae60c0b8e27c13c5b8a41522e3e598b93022af7f535137870ef72e98fca9a2065357dea624eb76ebbad0285605ee2f658a8a0317307e52be63d05b1d8b30eeb70afb284d977e839419aeef7faa0dee827922a55f8d1821eb63745bbff77e18dd7fd3c32850f9fccd78b9fbaf567e2331aca022b13ff6fb27457d8227f1253b1d285a1288ff672d51d344bb0b18a883c12b85cb5",
        output: "d352ac0b33d37a6aea822af01e4f25fb5815d21bce3e08e5af883e805090d2abfbc811e8b90032350005178a3980703bd4eb587835e0c5aed80261be08977244",
        params: "aff6a97144159733350849888357e0e3951a48fc1a469cf18138bd5dafed098aeb98dff30abc35f01c390a5322b5a917371953235df3a72f70ac6aa3b5d1e437931710a09657879d1efecda2736fae92e9228bb7ebcbd9c8b58b210b3f7523c8321506f4004c0c4b026b9c9df805c3600ad09ddff28391a6fb7d007fbd15d1e8",
        want_state: "d4430ec7c2a48c5efc0cc0234ff33d0d40485cac3e577977e41f8cac02a356ac9dc9cea49d55b0f889e128f483555590f68e2b33c1dceef175fd7235e4d4d771b2ba6ec32b9e1e6e33d8040c42b581dbf97cd8b47d53d803c239f871eebf97384d0c0d5d19ee426a72a5bd48a13468ebea08928b7eb4315f4446244e27bf330de05f8b9b665761e2ce45f433387b86cc1e9dc7d95e814209fe15a9edcd544349a5dc70e7b6fc35937a6f8d991c5ae42aebda47a3252f40377d734702a6fd0bd1ce4a861de38b2d144ceb669d858968dfde9e047a8bdf3ef0e40bad07808a79bce0e51ba1f8befeae465a2d899ae60cec8e27c13c5b8a41522e3e598b93022af7f535137870ef72e98fca9a2065357dea624eb76ebbad0285605ee2f658a8a0317307e52be63d05b1d8b30eeb70afb284d977e839419aeef7faa0dee827922a55f8d1821eb63745bbff77e18dd7fd3c32850f9fccd78b9fbaf567e2331aca022b13ff6fb27457d8227f1253b1d285a1288ff672d51d344bb0b18a883c12b85cb5",
        want_output: "9074c67ec2dc2999fd54eaf0e8a6e70eb01432b8beea9f703d804ef93a93c1a40f1fd200a30dfdfc2770c0c3406efe02a2bf30e141b22f919de195bb3f5d3e62",
    },
    AdjustVector {
        function: AdjustFn::Mixer,
        state: "7b49f313f47e1f484ca66a26652da7929b7c71032a625c23fb27bb2d3bab09145ed0a12e271b9f0c2473ca3f0ad456ca9a8e42bd895694a9914ee071b0b5e1966dcec231ea21ebc4f0f643621d5d46441e075202ca53bff381783c6926d2f00f9ea550d274334c7da951a2627559c9167fb6acbc6daa02108b908cf19d7eacc72f73a884e4b4fff0fa19c40d35b2b84d81e0a63d5395a8444c4b5d023989d91081248286a6e32e29c9ea7ccaabcbbc0c1634b02727dc53f86233878026618ca9cabd805d0ac385153af4dc532114d8dc787cc3ddcef304263d4571c41cf9589af6f3467d970b485bdcc819c4ad7c3f1de7494fdeda720431d2b2332c830de45b9bf6732e2d4f9f3375451ce9649ae7c858c2f941fa9f63c3ddcd37088be2a0dd9d0685d0c559c471d15dd3f80e6a35389f63f02135e20969305b6d734f14af5db9f4d56bd3454a82ed304bea66f3fa4f0441daa25955443115a466972ea9b256c006027c78e4cbe1d6ad201231fd8af05535513d96f44a991211a15a2ddb1fcb",
        output: "61e47f4f6eaec9396e0fdc6fe4e7ede0cb46a4be04a728d166ae5e3a947eff539273b49b358765c639fc050da869b30347dbe30a2d9a677f5cfceb9bd886e55ba285ffb402d2524c6c0623bdb28ad077cd972e51fc4e7afda6eb3a4a623fa9b2",
        params: "87d9ef0c64e8bacaf8dc7bab48d2d9d60a6095be0987cd049d4976dfaac9b905b98ce2b50a1771c19c2a1b29a0bf1d8d6f1bf101dcc4fb902cbd2dc15ce20109973de71da89c90d15b4ff34744d85fedba7fb8e55dd91f78bcf9c543f76de97e59b6cbc50056bdf71f529ba975e4d86c865c356a6889b406a0e3a74219f35dc1",
        want_state: "7b49f313f47e1f484ca6e726652da7929b7c71032a625cd77a27bb2d3bab09145e0fbe2e271b9f0c2473ca3f0ad456ca9a8e42bd895694a9914ee071b0b5e1966dcec231ea21ebc4f0f643621d5d46441e075202ca53bff381783c6926d2f0ef9ea550d274334c94a951a2627559c9167fb6acbc6daa02108b908cf19d7e7dc72f73a884e4b4fff0fa19c40d35b2b84d81e0a63d5395a8444c4b5d023989d91081248286a6e32e29c9ea7cca7ecb390c1634b02727dc53f86233878026618ca9cabd805d0ac385753af4dc532114d8dc787cc3ddcef304263d4571c41cf9589aeef34696970b485bdcc81912ad7c3f1de7494fdeda720431d2b2332cdfa6e45b9bf6732e2d4f9f3375451ce9649ae7c858c2f941fa9f63c3ddcd37088be2a0dd9d0685d0c559c471d15dd3f80e6a35389f63f02135e20969305b6d734f14af5db9f4d56bd3454a82ed304bea66f3fa4f0441daa25955443115a466972ea9b256c006027c78e4cbe1d6ad201231fd8af05535513d96f44a991211a15a2ddb1fcb",
        want_output: "775b01c7e54b147d2c2e36b24b2ed6fa3eea7a760b124b3e5f0f37c7d57d3a955ea2e8deb8fb81245a3e755bcb7426736287e9d073418be00275d2762754633ba285ffb402d2524c6c0623bdb28ad077cd972e51fc4e7afda6eb3a4a623fa9b2",
    },
    AdjustVector {
        function: AdjustFn::Seed,
        state: "eda5ab54637f40b213181d4b834d1d40d68bc8a4f48ec2bd68e88116fb355908a14cb9c44c557ac4b9bf4a73b88f407b30fe8484bad1e35231823e265bca455a60a19995210d549177e3c2f7ee5816267ee3c91cac0991922f0650557046a8d0620ecfa68331018cf53fae25d058be7e92dc459d3e05e990148aa8a71983e2fa3a8ed05467d66595f8fa60410d8e4fc99d96e3011bedef87c8e1f2e2096779875fd4f29ab29a2453403371ff31db0988a17b43ae6ca2a0bbd51bab313886fbea9377fd81b89ff386dee2ab21e0e85c5e0334697b4ce84e9d321c7e5630729d17d329689d057443d29d4f5e18c0c1d715d2b5a67f024c1fa6ef3234a8a0fbf87f1112237c1a99641de01e3de6870211d8314a03a7c5ce22f302b9ef26037cc8fd5962cd6a3744b7e6186cbd38d8d718aeae0951a8740c914e43fce498614bc62a701e65d2f17c5e2bf98df76e81c40b1f81811d6df605bc09c53b24d1c2f658001af0b52db711d05c28a84c0cd842549ed03c872df6b59e417e9807451fa3e799",
        output: "53818cd9e384657df155762f1f0b8992d7dfa72d51500757a1f1a974345b21fb262ec92b82366387ab2645b28db0895080c964b2fa0c5fb01cecc6d98964ecc97556d4a93a4ce46f25d1f5decae76ed9b44398270fb5eddd432b7370ead7ae49ed190be23654a9777e6e5fbacdac9b6f48ec1b0b2b624d4f0eebfb9fd601769d",
        params: "6a7fed07b9b9686014a2843c0c1844ed8d718fb4da81763c305f8069686ee63af1e7f14d5d0ca028e82bc7f2d004c68abe28d5d2b4be17952c003569c01d3cd5942e7416cce829ce63608c53785e02633fc59b40f1dc13c4d0ac29f9886a91ccd32ade112a96f8b8c82f31a2c5fc7047d01725ac27b967a9581fd9aeab11f2f6",
        want_state: "eda5ab54637f40b213186545834d1d40d68bc8a4f48ec2bd68e88116fb355908884cb9c44c557ac4b9bf4a73b88f407b30fe8484bad1e35231823e265bca455a91a19995210d549177e3c2f7423116267e90c91cac0991922f0650557046a8d0620ecfa68331018cf53fae25d058be7e92dc459d3e05e990148aa8a71983e2fa3a8ed05267d66595f8fa60410d8e4fc99d96e3011bedef87c8e1f2e2096779875fd4f20fb29a2453403371ff31db0988a17b43ae6ca2a0bbd51bab313886fbea9977fd81b8acf386dee2ab21e0e85c5e0334697b4ce84e9d321c7e5630729d17d329689d057443d29d4f5e18c0c1d7f6d2b5a67f024c1fa6ef3234a8a0fbf87f1112237c1a99641de01e3de6870211d8314a03a7c5ce22f302b9ef26037cc8fd5962cd6a3744b7e6186cbd38d8d718aeae0951a8740c914e43fce498614bc62a701e65d2f17c5e2bf98df76e81c40b1f81811d6df605bc09c53b24d1c2f658001af0b52db711d05c28a84c0cd842549ed03c872df6b59e417e9807451fa3e799",
        want_output: "177e4afa6805e73dfb2ab56aeb4b0e66e9b9d05d216c93fa6a28d01fa1c2a0f093c618265de158bd3a8b3fc4c94b1b4ef683b45d5b854380fa88eb0da8aa83f17556d4a93a4ce46f25d1f5decae76ed9b44398270fb5eddd432b7370ead7ae49ed190be23654a9777e6e5fbacdac9b6f48ec1b0b2b624d4f0eebfb9fd601769d",
    },
    AdjustVector {
        function: AdjustFn::Mixer,
        state: "83f17e42afb0fdeba7155087e85903135e945a263444acc9068c48a58a5bc060bca8d1adda179ffa7dd82f3130328c1c461bb258ed85f8b4da788fd88f46c623ccf6fcf1815e43aacbc1ebd1185adec2696f169c499ccdf91d721525a7c81068fcf3453f01a5e49a01a485ddf9ce3c99a786be1ca397fdb4ec95da34156e93cc409d7675e10df2874c4d5085949ef749a196e01a25deba4c36d11b03c2c0dadad2e9e6a3b954da890821fe066053b4ae0a64a639930a81158ab47b022d0c0cd600fec0e30da080d923321aa6f24db12759393a200416b9e72d0043eef987098ad6ec6482d85a5e900addb6f1fef1eb9601595c1136d723c658584dd7f86b46dc77b99c3195dad0fd3c3fb1b683ae5c22bd6f1b1196dd54308a6d822528d0abf3edaf9fd16590497d52f7af032bed2a82c174ddeef8e67609808cc1dcc8dcb52ddfe1ca714c8fb5506909d9c47c032d670229f4515115345b7b8706c4a9c4e91b1a26e4427c869e7b6298f1e37d7b4e57849bf73243b28b7d670fa0feab092ba0",
        output: "b7a30081ecb4a13eb05d37fd75647a4111b8f55e4cc7d4e7485958e8b29261078d5238d9d3f799caca6b3c3eb8a42cad1c942079ec4678d2681d41c7304b2b16",
        params: "7e1ad3df6de6a65fbcd7bfb80484fb2f129b76c3df7829bf572bd595e55b8fd23d19d50373c2608c3d139c4ad9771535e7e0887fa130f62b7c5d266a6acca01e7bfc9138e4aabe4932eda5501a7313f4cc44b060b6e0d22a24a28a620eb19f1f7de2217c2d3137f9562fb8d3583c5858722d5b5d7c1e5ab2edffffc1cc486080",
        want_state: "83f17e42afb0fdeba715cd87e85903135e945a263444ac3b1e8c48a58a5bc060bc2344adda179ffa7dd82f3130328c1c461bb258ed85f8b4da788fd88f46c623ccf6fcf1815e43aacbc1ebd1185adec2696f169c499ccdf91d721525a7c81059fcf3453f01a5e4cd01a485ddf9ce3c99a786be1ca397fdb4ec95da34156e28cc409d7675e10df2874c4d5085949ef749a196e01a25deba4c36d11b03c2c0dadad2e9e6a3b954da890821fe06e45337ae0a64a639930a81158ab47b022d0c0cd600fec0e30da0801b23321aa6f24db12759393a200416b9e72d0043eef987098aeeec6423d85a5e900addb63ffef1eb9601595c1136d723c658584dd7a4e046dc77b99c3195dad0fd3c3fb1b683ae5c22bd6f1b1196dd54308a6d822528d0abf3edaf9fd16590497d52f7af032bed2a82c174ddeef8e67609808cc1dcc8dcb52ddfe1ca714c8fb5506909d9c47c032d670229f4515115345b7b8706c4a9c4e91b1a26e4427c869e7b6298f1e37d7b4e57849bf73243b28b7d670fa0feab092ba0",
        want_output: "627c86da2f4742f46cd7d90084fc594e329d4593204b2a45a564756956b52e2087d78e25a1ec4326a9d46f12f661398bcdb94420a63a7a545f88cea91a229d37",
    },
];

    #[test]
    fn test_provisioning_adjust_vector_parity() {
        for (index, case) in ADJUST_VECTORS.iter().enumerate() {
            let state_vec = hex_decode(case.state);
            assert_eq!(state_vec.len(), PROV_STATE_SIZE);
            let mut state = fixed_array::<PROV_STATE_SIZE>(&state_vec);
            let mut output = hex_decode(case.output);
            let params = hex_decode(case.params);
            match case.function {
                AdjustFn::Seed => adjust_hardware_seed(&mut state, &mut output, &params),
                AdjustFn::Mixer => adjust_hardware_mixer(&mut state, &mut output, &params),
            }
            assert_eq!(hex_encode(&state), case.want_state, "case {index} state");
            assert_eq!(hex_encode(&output), case.want_output, "case {index} output");
        }
    }

    #[test]
    fn test_provisioning_hardware_digest_parity() {
        let hw: Vec<u8> = (0..20).map(|i| i as u8).collect();
        let start = parse_prov_start_params().unwrap();
        let digest = make_provisioning_hardware_digest(&hw, &start.hardware[..256]).unwrap();
        assert_eq!(hex_encode(&digest), AUTH_HW_DIGEST);
    }

    #[test]
    fn test_adi_hashes_and_otps_parity() {
        let mut seed = [0u8; 32];
        for i in 0..32 {
            seed[i] = i as u8;
        }
        let mut dk = [0u8; 16];
        for i in 0..16 {
            dk[i] = (16 + i) as u8;
        }
        let counter = 56_666_666u32;
        assert_eq!(hex_encode(&arithmetic_hash(&seed)), AUTH_ARITH_HASH);
        let otp = generate_store_otp(&seed, counter, &dk).unwrap();
        assert_eq!(hex_encode(&otp), AUTH_STORE_OTP);
    }

    #[test]
    fn test_device_key_decoding_parity() {
        let sec272: Vec<u8> = (0..272).map(|i| (i * 17 + 5) as u8).collect();
        let decoded = decode_store_secondary(&sec272).unwrap();
        let key = decode_store_device_key(&decoded).unwrap();
        assert_eq!(hex_encode(&key), AUTH_DEVICE_KEY);
    }

    #[test]
    fn test_store_provisioning_session_reference_vectors() {
        let challenge = hex_decode(REF_SPIMHEX);
        let selector = hex_decode(ENT_SELECTORHEX);
        let hw = hex_decode(HW_HASHHEX);
        let entropy_raw = hex_decode(ENT_BODY_RAWHEX);
        let nonce = nonce16(ENT_NONCEHEX);
        let session = StoreProvisioningSession::new(
            &challenge,
            &selector,
            &hw,
            make_entropy(&entropy_raw),
            &nonce,
            1_743_703_500,
        )
        .unwrap();
        assert_eq!(hex_encode(session.request_body()), REF_STORE_CPIMHEX);
        assert_eq!(session.client_data(), session.request_body());
        let state = session
            .finish(&hex_decode(REF_STORE_PTMHEX), &hex_decode(TRUST_KEYHEX))
            .unwrap();
        assert_eq!(state.profile, PROFILE_STORE);
        assert_eq!(state.secondary.len(), 272);
        assert_eq!(hex_encode(&state.encrypted_seed), REF_STORE_ENCRYPTED_SEED);
        assert_eq!(state.machine_id_header(), REF_STORE_MACHINE_ID_HEADER);
        let device_key = state.device_key().unwrap();
        assert_eq!(hex_encode(&device_key), REF_STORE_DEVICE_KEY);
        let seed = state.seed().unwrap();
        let payload = generate_store_otp(&seed, 58_123_456, &device_key).unwrap();
        assert_eq!(hex_encode(&payload), REF_STORE_OTP);
        let header = state.otp_header(58_123_456 * 30).unwrap();
        assert_eq!(header, REF_STORE_OTP_HEADER);
    }

    fn encrypt_state_seed(seed: &[u8; 32]) -> [u8; 32] {
        let (key, iv) = state_seed_cipher();
        let mut previous = iv;
        let mut out = [0u8; 32];
        for offset in (0..32usize).step_by(16) {
            let mut block = [0u8; 16];
            for i in 0..16usize {
                block[i] = seed[offset + i] ^ previous[i];
            }
            previous = aes_block_encrypt(&key, &block).unwrap();
            out[offset..offset + 16].copy_from_slice(&previous);
        }
        out
    }

    #[test]
    fn test_store_adi_vectors_and_profile_gsa_selection() {
        let seed = hex_decode(SEEDHEX);
        let dkey = hex_decode(DKEYHEX);
        let counter = 58_123_456u32;
        let msg56: Vec<u8> = (0..56).map(|i| (1 + i * 7) as u8).collect();
        let msg64: Vec<u8> = (0..64).map(|i| (2 + i * 0x0b) as u8).collect();
        let empty: &[u8] = &[];
        let cases: [(&[u8], &str); 4] = [
            (empty, ARITH_HASH_CASE_0),
            (&seed, ARITH_HASH_CASE_1),
            (&msg56, ARITH_HASH_CASE_2),
            (&msg64, ARITH_HASH_CASE_3),
        ];
        for (index, (data, want)) in cases.iter().enumerate() {
            assert_eq!(
                hex_encode(&arithmetic_hash(data)),
                *want,
                "arithmetic_hash case {index}"
            );
        }
        let otp = generate_store_otp(&seed, counter, &dkey).unwrap();
        assert_eq!(hex_encode(&otp), STORE_OTP_2);
        let seed_hash = arithmetic_hash(&seed);
        let expanded = expand_arithmetic_digest(&seed_hash);
        assert_eq!(hex_encode(&expanded), WANT_EXPANDED_DIGEST);
        let counter_message = store_counter_message(&seed, counter).unwrap();
        assert_eq!(hex_encode(&counter_message), WANT_COUNTER_MESSAGE);

        let seed32 = fixed_array::<32>(&seed);
        let encrypted_seed = encrypt_state_seed(&seed32);
        let gsa_cases = [(384usize, 4u8), (400usize, 1u8), (208usize, 2u8)];
        for (size, platform) in gsa_cases {
            let state = StateBody {
                profile: PROFILE_GRANDSLAM,
                profile_data: [0u8; 60],
                secondary: vec![0u8; size],
                encrypted_seed,
                extra_data: [0u8; 8],
                option: None,
            };
            state.device_key().unwrap();
            let header = state.otp_header(1_700_000_000).unwrap();
            let raw = STANDARD.decode(&header).unwrap();
            assert_eq!(raw.len(), 28);
            assert_eq!(raw[3], 5);
            assert_eq!(raw[27], platform);
        }
    }

    #[test]
    fn test_android_and_mac_gsa_parity() {
        let seed = hex_decode(SEEDHEX);
        let dkey = hex_decode(DKEYHEX);
        let counter = 58_123_456u32;
        let msg56: Vec<u8> = (0..56).map(|i| (1 + i * 7) as u8).collect();
        let empty: &[u8] = &[];
        let data_cases: [(&[u8], &str); 3] = [
            (empty, ANDROID_HASH_CASE_0),
            (&seed, ANDROID_HASH_CASE_1),
            (&msg56, ANDROID_HASH_CASE_2),
        ];
        for (index, (data, want)) in data_cases.iter().enumerate() {
            assert_eq!(
                hex_encode(&android_hash(data)),
                *want,
                "androidHash[{index}]"
            );
        }
        let android_otp = generate_android_otp(&seed, counter, &dkey).unwrap();
        assert_eq!(hex_encode(&android_otp), ANDROID_OTP);
        let android_sec: Vec<u8> = (0..384).map(|i| (0x33 + i * 0x17) as u8).collect();
        let android_key = decode_android_device_key(&android_sec).unwrap();
        assert_eq!(hex_encode(&android_key), ANDROID_DEVICE_KEY);

        let mac_cases: [(&[u8], &str); 3] = [
            (empty, MAC_HASH_CASE_0),
            (&seed, MAC_HASH_CASE_1),
            (&msg56, MAC_HASH_CASE_2),
        ];
        for (index, (data, want)) in mac_cases.iter().enumerate() {
            assert_eq!(hex_encode(&mac_hash(data)), *want, "macHash[{index}]");
        }
        let mac_otp = generate_mac_otp(&seed, counter, &dkey).unwrap();
        assert_eq!(hex_encode(&mac_otp), MAC_OTP);
        let mac_sec: Vec<u8> = (0..400).map(|i| (0x45 + i * 0x13) as u8).collect();
        let mac_key = decode_mac_device_key(&mac_sec).unwrap();
        assert_eq!(hex_encode(&mac_key), MAC_DEVICE_KEY);
    }

    #[test]
    fn test_grandslam_provisioning_all_platforms() {
        let challenge = hex_decode(REF_SPIMHEX);
        let selector = hex_decode(ENT_SELECTORHEX);
        let hw = hex_decode(HW_HASHHEX);
        let entropy_raw = hex_decode(ENT_BODY_RAWHEX);
        let nonce = nonce16(ENT_NONCEHEX);
        let trust = hex_decode(TRUST_KEYHEX);
        let cases: [(u32, &str, &str, usize); 3] = [
            (
                PLATFORM_ANDROID,
                REF_ANDROID_CPIMHEX,
                REF_ANDROID_PTMHEX,
                384,
            ),
            (PLATFORM_MAC, REF_MAC_CPIMHEX, REF_MAC_PTMHEX, 400),
            (PLATFORM_WINDOWS, REF_WIN_CPIMHEX, REF_WIN_PTMHEX, 208),
        ];
        for (platform, cpim_hex, ptm_hex, want_sec) in cases {
            let session = GrandSlamProvisioningSession::new(
                &challenge,
                &selector,
                &hw,
                make_entropy(&entropy_raw),
                &nonce,
                1_743_703_500,
                platform,
            )
            .unwrap();
            assert_eq!(hex_encode(session.request_body()), cpim_hex);
            let state = session.finish(&hex_decode(ptm_hex), &trust).unwrap();
            assert_eq!(state.profile, PROFILE_GRANDSLAM);
            assert_eq!(state.secondary.len(), want_sec);
        }
    }

    fn make_signed_test_spim(target_key: &[u8]) -> Vec<u8> {
        let start = parse_prov_start_params().unwrap();
        let end = parse_prov_end_params().unwrap();
        let params = start.response_key;
        let mut tail64 = [0u8; 64];
        let mut matrices = [[0u8; 8]; 4];
        let mut found = false;
        for idx in 0..5000 {
            let digest = Sha512::digest(format!("win-spim-tail-{idx}").as_bytes());
            let mut ok = true;
            for matrix_idx in 0..4usize {
                let codec = &params.input_matrix_codecs[matrix_idx];
                let mut basis = codec.basis_offset;
                for column in &codec.columns {
                    let image =
                        apply_linear(&column.column_map, digest[column.source_byte as usize]);
                    for bit in 0..8usize {
                        if ((column.row_mask >> bit) & 1) != 0 {
                            basis[bit] ^= image;
                        }
                    }
                }
                if invert_byte_map(&basis).is_err() {
                    ok = false;
                    break;
                }
                matrices[matrix_idx] = basis;
            }
            if ok {
                tail64.copy_from_slice(&digest[..64]);
                found = true;
                break;
            }
        }
        assert!(found, "failed to locate invertible SPIM tail");
        let mut inv_dec = [[0u8; 8]; 4];
        let mut inv_enc = [[0u8; 8]; 4];
        for i in 0..4usize {
            inv_dec[i] = invert_byte_map(&params.decoded_key_maps[i]).unwrap();
            inv_enc[i] = invert_byte_map(&params.encoded_key_maps[i]).unwrap();
        }
        let schedule = expand_aes128_key(target_key).unwrap();
        let mut material = [0u8; 240];
        for pos in 0..176usize {
            let want = schedule[pos / 16][pos % 16];
            let row = pos % 4;
            let mut value = apply_linear(&inv_dec[row], want);
            value = apply_linear(&matrices[row], value);
            value ^= params.round_key_masks[pos];
            material[pos] = apply_linear(&inv_enc[row], value);
        }
        material[176..240].copy_from_slice(&tail64);
        let mut previous = start.spim.iv;
        let mut enc_mat = [0u8; 240];
        for offset in (0..240usize).step_by(16) {
            let mut block = [0u8; 16];
            for i in 0..16usize {
                block[i] = material[offset + i] ^ previous[i];
            }
            previous = aes_block_encrypt(&start.spim.key, &block).unwrap();
            enc_mat[offset..offset + 16].copy_from_slice(&previous);
        }
        let mut body = vec![0u8; 347];
        body[0..4].copy_from_slice(&4u32.to_be_bytes());
        body[4..8].copy_from_slice(&240u32.to_be_bytes());
        body[8..248].copy_from_slice(&enc_mat);
        for i in 0..16usize {
            body[248 + i] = (i * 11 + 3) as u8;
        }
        body[264..268].copy_from_slice(&52u32.to_be_bytes());
        body[268..272].copy_from_slice(&4u32.to_be_bytes());
        for i in 0..48usize {
            body[272 + i] = (i * 13 + 7) as u8;
        }
        body[320..324].copy_from_slice(&PROV_PTM_MARKER.to_be_bytes());
        let sum = sha1_digest20(&body[4..324]);
        let tag = transform_end_digest(&sum, &end.auth_key).unwrap();
        body[324..344].copy_from_slice(&tag);
        body
    }

    fn make_signed_test_ptm(spim: &[u8], trust_key: &[u8], payload: &[u8], iv: &[u8]) -> Vec<u8> {
        let end = parse_prov_end_params().unwrap();
        let material = decode_spim_material(&spim[8..248], &end.spim).unwrap();
        let resp_key = decode_response_key(&material, &end.response_key).unwrap();
        let inter = aes_block_encrypt(&resp_key, trust_key).unwrap();
        let payload_key = aes_block_encrypt(&end.key_derivation_key, &inter).unwrap();
        let mut previous = fixed_array::<16>(iv);
        let mut ct = vec![0u8; payload.len()];
        for offset in (0..payload.len()).step_by(16) {
            let mut block = [0u8; 16];
            for i in 0..16usize {
                block[i] = payload[offset + i] ^ previous[i];
            }
            previous = aes_block_encrypt(&payload_key, &block).unwrap();
            ct[offset..offset + 16].copy_from_slice(&previous);
        }
        let size = ct.len() + 55;
        let mut packet = vec![0u8; size];
        packet[0..4].copy_from_slice(&4u32.to_be_bytes());
        packet[4..20].copy_from_slice(iv);
        packet[20..24].copy_from_slice(&(ct.len() as u32).to_be_bytes());
        packet[24..24 + ct.len()].copy_from_slice(&ct);
        packet[size - 31..size - 27].copy_from_slice(&PROV_PTM_MARKER.to_be_bytes());
        let sum = sha1_digest20(&packet[4..size - 27]);
        let tag = transform_end_digest(&sum, &end.auth_key).unwrap();
        packet[size - 27..size - 7].copy_from_slice(&tag);
        packet
    }

    #[test]
    fn test_provisioning_input_validation() {
        let entropy = BodyEntropy {
            session_random: [1u8; 32],
            first_nonce: [2u8; 20],
            second_nonce: [3u8; 20],
            padding: [4u8; 12],
        };
        let nonce = [0u8; 16];
        // Truncated challenge.
        assert!(StoreProvisioningSession::new(
            &[0u8; 323],
            &[1u8; 32],
            &[0u8; 20],
            entropy,
            &nonce,
            0,
        )
        .is_err());
        let entropy = BodyEntropy {
            session_random: [1u8; 32],
            first_nonce: [2u8; 20],
            second_nonce: [3u8; 20],
            padding: [4u8; 12],
        };
        // Bad hardware hash length.
        assert!(StoreProvisioningSession::new(
            &[0u8; 324],
            &[1u8; 32],
            &[0u8; 19],
            entropy,
            &nonce,
            0,
        )
        .is_err());
        let entropy = BodyEntropy {
            session_random: [1u8; 32],
            first_nonce: [2u8; 20],
            second_nonce: [3u8; 20],
            padding: [4u8; 12],
        };
        // Unsupported GrandSlam platform.
        assert!(GrandSlamProvisioningSession::new(
            &[0u8; 347],
            &[1u8; 32],
            &[0u8; 20],
            entropy,
            &nonce,
            0,
            99,
        )
        .is_err());
        // Selector must contain 32 nonzero bytes.
        assert!(take_selector_entropy(&[0u8; 64]).is_err());
        assert_eq!(take_selector_entropy(&[1u8; 64]).unwrap(), [1u8; 32]);
        // PTM framing/tag rejection must not panic.
        assert!(!has_end_packet_format(&[]));
        assert!(!has_end_packet_format(&[0u8; 311]));
        assert!(!has_end_packet_format(&[0u8; 310]));
        assert!(!verify_end_packet(&[0u8; 311], &[0u8; 16]));
        assert!(!verify_end_packet(&[0u8; 311], &[0u8; 15]));
        // OTP counter range and StateBody profile checks.
        assert!(time_counter(-1).is_err());
        assert!(time_counter(30 * (u32::MAX as i64 + 1)).is_err());
        assert_eq!(time_counter(58_123_456 * 30).unwrap(), 58_123_456);
        let state = StateBody {
            profile: PROFILE_STORE,
            profile_data: [0u8; 60],
            secondary: vec![0u8; 271],
            encrypted_seed: [0u8; 32],
            extra_data: [0u8; 8],
            option: None,
        };
        assert!(state.validate().is_err());
        let state = StateBody {
            profile: 7,
            profile_data: [0u8; 60],
            secondary: Vec::new(),
            encrypted_seed: [0u8; 32],
            extra_data: [0u8; 8],
            option: None,
        };
        assert!(state.validate().is_err());
    }

    #[test]
    fn test_windows_grandslam_provisioning_round_trip() {
        let spim = make_signed_test_spim(b"0123456789abcdef");
        let mut selector_random = [0u8; 64];
        for i in 0..64usize {
            selector_random[i] = (i + 1) as u8;
        }
        let mut hw = [0u8; 20];
        for i in 0..20usize {
            hw[i] = (0xA0 + i) as u8;
        }
        let mut entropy = BodyEntropy {
            session_random: [0u8; 32],
            first_nonce: [0u8; 20],
            second_nonce: [0u8; 20],
            padding: [0u8; 12],
        };
        for i in 0..32usize {
            entropy.session_random[i] = (0x20 + i) as u8;
        }
        let session_random = entropy.session_random;
        let nonce = *b"0123456789ABCDEF";
        let session = GrandSlamProvisioningSession::new(
            &spim,
            &selector_random,
            &hw,
            entropy,
            &nonce,
            1_733_700_000,
            PLATFORM_WINDOWS,
        )
        .unwrap();
        assert_eq!(session.request_body().len(), PROV_GSA_PKT_LEN);

        let mut secondary = vec![0u8; WINDOWS_SECONDARY_SIZE];
        for i in 0..WINDOWS_SECONDARY_SIZE {
            secondary[i] = ((i * 17 + 3) & 0xFF) as u8;
        }
        let mut payload = vec![0u8; WINDOWS_SECONDARY_SIZE + 48];
        payload[0..4].copy_from_slice(&(WINDOWS_SECONDARY_SIZE as u32).to_be_bytes());
        payload[4..4 + WINDOWS_SECONDARY_SIZE].copy_from_slice(&secondary);
        payload[WINDOWS_SECONDARY_SIZE + 4..WINDOWS_SECONDARY_SIZE + 8]
            .copy_from_slice(&32u32.to_be_bytes());
        payload[WINDOWS_SECONDARY_SIZE + 8..WINDOWS_SECONDARY_SIZE + 40]
            .copy_from_slice(&session_random);

        let trust_key = *b"fedcba9876543210";
        let iv = b"1122334455667788";
        let ptm = make_signed_test_ptm(&spim, &trust_key, &payload, iv);
        let state = session.finish(&ptm, &trust_key).unwrap();
        assert_eq!(state.profile, PROFILE_GRANDSLAM);
        assert_eq!(state.secondary.len(), WINDOWS_SECONDARY_SIZE);
        let header = state.otp_header(1_733_700_000).unwrap();
        let raw = STANDARD.decode(&header).unwrap();
        assert_eq!(raw.len(), 28);
        assert_eq!(raw[3], 5);
        assert_eq!(raw[27], 2);
    }
}
