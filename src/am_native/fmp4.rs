use aes::cipher::{BlockDecrypt, KeyInit};
use aes::Aes128;
use zeroize::Zeroize;

pub const FAIRPLAY_KEY_SIZE: usize = 16;
pub const FAIRPLAY_IV_SIZE: usize = 16;
pub const DEFAULT_PLAUSIBLE_SAMPLES: usize = 8;
pub const MIN_ENCRYPTED_SAMPLE_LEN: usize = 16;

/// FairPlay content key + fixed IV. Decryption is AES-128-CBC over the
/// 16-byte-aligned prefix; the tail is preserved and no padding is removed.
#[derive(PartialEq, Eq)]
pub struct FairPlayKey {
    key: [u8; FAIRPLAY_KEY_SIZE],
    iv: [u8; FAIRPLAY_IV_SIZE],
}

impl std::fmt::Debug for FairPlayKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FairPlayKey")
            .field("key", &"[REDACTED]")
            .field("iv", &"[REDACTED]")
            .finish()
    }
}

impl Drop for FairPlayKey {
    fn drop(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
    }
}

impl FairPlayKey {
    pub fn new(key: [u8; FAIRPLAY_KEY_SIZE], iv: [u8; FAIRPLAY_IV_SIZE]) -> Self {
        Self { key, iv }
    }

    pub fn from_slices(key: &[u8], iv: &[u8]) -> Result<Self, &'static str> {
        let key: [u8; 16] = key.try_into().map_err(|_| "invalid FairPlay key length")?;
        let iv: [u8; 16] = iv.try_into().map_err(|_| "invalid FairPlay IV length")?;
        Ok(Self { key, iv })
    }

    pub fn key_bytes(&self) -> &[u8; 16] {
        &self.key
    }

    pub fn iv_bytes(&self) -> &[u8; 16] {
        &self.iv
    }

    pub fn decrypt_sample_in_place(&self, sample: &mut [u8]) {
        let _ = decrypt_sample_cbc(&self.key, &self.iv, sample);
    }
}

/// Decrypts the 16-byte-aligned prefix of `sample` in place and leaves any
/// trailing bytes untouched. Never unpads. Returns the number of bytes
/// processed (a multiple of 16).
pub fn decrypt_sample_cbc(key: &[u8; 16], iv: &[u8; 16], sample: &mut [u8]) -> usize {
    let aligned = sample.len() & !15usize;
    if aligned == 0 {
        return 0;
    }
    let cipher = Aes128::new_from_slice(key).expect("fixed AES-128 key");
    let mut prev = *iv;
    for chunk in sample[..aligned].chunks_exact_mut(16) {
        let mut ciphertext = [0u8; 16];
        ciphertext.copy_from_slice(chunk);
        let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(&ciphertext);
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            chunk[i] = block[i] ^ prev[i];
        }
        prev = ciphertext;
    }
    aligned
}

/// ALAC packet plausibility check: single/pair channel element, instance 0,
/// twelve zero unused bits. Wrong keys fail this with overwhelming probability.
pub fn plausible_alac(sample: &[u8]) -> bool {
    if sample.len() < 3 {
        return false;
    }
    let element = sample[0] >> 5;
    let instance = (sample[0] >> 1) & 0x0f;
    let unused = ((sample[0] & 1) as u16) << 11
        | (sample[1] as u16) << 3
        | (sample[2] as u16) >> 5;
    matches!(element, 0 | 1) && instance == 0 && unused == 0
}

pub fn plausible_aac(sample: &[u8]) -> bool {
    let Some(&b) = sample.first() else {
        return false;
    };
    let element = b >> 5;
    let instance = (b >> 1) & 0x0f;
    matches!(element, 0 | 1) && instance == 0
}

/// Runs the codec plausibility heuristic over the first up-to-8 samples whose
/// length meets the FairPlay encryption threshold.
pub fn plausible_batch<'a, I>(samples: I, predicate: fn(&[u8]) -> bool) -> bool
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut checked = 0usize;
    for sample in samples {
        if checked >= DEFAULT_PLAUSIBLE_SAMPLES {
            break;
        }
        if sample.len() < MIN_ENCRYPTED_SAMPLE_LEN {
            continue;
        }
        if !predicate(sample) {
            return false;
        }
        checked += 1;
    }
    checked > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_cbc_decrypts_aligned_prefix_and_preserves_tail() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let iv: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut sample = [
            0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9,
            0x19, 0x7d, 0xaa, 0xbb, 0xcc, // three-byte tail must remain untouched
        ];
        let n = decrypt_sample_cbc(&key, &iv, &mut sample);
        assert_eq!(n, 16);
        assert_eq!(
            &sample[..16],
            &[
                0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
                0x17, 0x2a
            ]
        );
        assert_eq!(&sample[16..], &[0xaa, 0xbb, 0xcc]);
    }

    #[test]
    fn chained_cbc_blocks_use_previous_ciphertext_as_iv() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let iv: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut sample = [
            0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9,
            0x19, 0x7d, 0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee, 0x95, 0xdb, 0x11, 0x3a,
            0x91, 0x76, 0x78, 0xb2,
        ];
        let key_obj = FairPlayKey::new(key, iv);
        key_obj.decrypt_sample_in_place(&mut sample);
        assert_eq!(
            &sample[..32],
            &[
                0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
                0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
                0x45, 0xaf, 0x8e, 0x51
            ]
        );
    }

    #[test]
    fn alac_plausibility_accepts_element0_or1_and_rejects_noise() {
        assert!(plausible_alac(&[0x00, 0x00, 0x00, 0, 0, 0]));
        assert!(plausible_alac(&[0x20, 0x00, 0x00, 0]));
        assert!(!plausible_alac(&[0x40, 0x00, 0x00, 0]));
        assert!(!plausible_alac(&[0x00, 0x00, 0x20, 0]));
        assert!(!plausible_alac(&[0x00, 0x00]));
        assert!(plausible_batch(
            [&[0u8; 16][..], &[0u8; 32][..]].into_iter(),
            plausible_alac
        ));
        assert!(!plausible_batch(
            [&[0x40u8; 16][..]].into_iter(),
            plausible_alac
        ));
        assert!(!plausible_batch(
            [&[0u8; 4][..]].into_iter(),
            plausible_alac
        ));
        assert!(!plausible_batch(
            std::iter::empty::<&[u8]>(),
            plausible_alac
        ));
    }
}
