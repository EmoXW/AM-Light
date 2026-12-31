//! Minimal pure-Rust ISO-BMFF fragmented MP4 (fMP4) FairPlay decryption.
//!
//! Apple Music HLS audio is delivered as an encrypted fMP4 initialization
//! segment followed by encrypted `moof`+`mdat` media fragments.  The sample
//! entry in the init segment is `enca` with a `sinf` child (`frma` carries the
//! real codec, `schm` carries the scheme such as `cbcs`) and Apple encrypts
//! every sample with AES-128-CBC over its 16-byte-aligned prefix using one
//! fixed key/IV, ignoring the ISO-BMFF `senc`/subsample metadata.
//!
//! This module implements only the box parsing and rewriting needed to hand a
//! plaintext fMP4 sequence to Symphonia:
//!
//! * [`prepare_init`] collapses `stsd` to one plaintext sample entry and strips
//!   encryption-only boxes while rebuilding parent box sizes.
//! * [`decrypt_fmp4`] walks the init segment and each fragment's `moof`/`mdat`
//!   pair, decrypts the selected audio track's samples in place, and leaves
//!   every other box and byte untouched.
//!
//! Malformed or truncated input is rejected with [`Mp4DecryptError`]; no input
//! is trusted to keep box sizes, offsets, or counts in range.

use std::fmt;

/// Defensive ceiling for any single MP4 box (512 MiB). Boxes claiming to be
/// larger are rejected before any allocation or arithmetic can overflow.
const MAX_BOX_SIZE: u64 = 512 * 1024 * 1024;

/// Defensive ceiling for samples declared by one `trun` box. Real audio
/// fragments contain at most a few thousand samples; this bounds work and
/// memory for hostile boxes that use the "default sample size" form.
const MAX_SAMPLES_PER_TRUN: usize = 1_048_576;

/// Maximum nesting depth searched inside a QuickTime `wave` container.
const MAX_WAVE_DEPTH: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mp4DecryptError {
    Invalid(String),
    Unsupported(String),
}

impl fmt::Display for Mp4DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => write!(f, "invalid MP4: {message}"),
            Self::Unsupported(message) => write!(f, "unsupported MP4: {message}"),
        }
    }
}

impl std::error::Error for Mp4DecryptError {}

impl Mp4DecryptError {
    fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }

    fn unsupported(message: impl Into<String>) -> Self {
        Self::Unsupported(message.into())
    }
}

/// Result of inspecting/rewriting an init segment.
#[derive(Clone, Debug)]
pub struct PreparedInit {
    pub track_id: u32,
    pub timescale: u32,
    /// Real sample-entry codec, e.g. `"alac"`, `"mp4a"`, `"ec-3"`, `"ac-3"`.
    pub codec: String,
    /// `sinf`/`schm` scheme type, e.g. `"cbcs"`, `"cenc"`, `"cbc1"`; empty if clear.
    pub scheme: String,
    pub encrypted: bool,
    /// Rewritten init segment suitable for Symphonia (plaintext sample entry).
    pub bytes: Vec<u8>,
}

/// Inspect an init segment (`ftyp` + `moov`), extract the first audio track's
/// metadata, and produce a plaintext-readable init segment.
///
/// When the selected sample entry is `enca`/`encv`, its `sinf` child supplies
/// the original codec (`frma`) and scheme (`schm`). The entry type is rewritten
/// to that codec (falling back to `mp4a`/`avc1`), encryption-only children are
/// stripped, and `stsd` is collapsed to one entry because Symphonia rejects
/// `stsd` entry counts above one.  A clear init with a single plaintext entry
/// and no encryption metadata is returned byte-for-byte unchanged.
pub fn prepare_init(init: &[u8]) -> Result<PreparedInit, Mp4DecryptError> {
    if init.is_empty() {
        return Err(Mp4DecryptError::invalid("init segment is empty"));
    }

    let top = parse_boxes(init, "init segment")?;
    match top.first() {
        Some(first) if first.box_type == *b"ftyp" => {}
        _ => return Err(Mp4DecryptError::invalid("init segment does not start with an ftyp box")),
    }

    let moov_count = top.iter().filter(|b| b.box_type == *b"moov").count();
    if moov_count == 0 {
        return Err(Mp4DecryptError::invalid("init segment has no moov box"));
    }
    if moov_count > 1 {
        return Err(Mp4DecryptError::invalid("init segment has multiple moov boxes"));
    }
    let moov_index = top
        .iter()
        .position(|b| b.box_type == *b"moov")
        .ok_or_else(|| Mp4DecryptError::invalid("init segment has no moov box"))?;
    let moov = top[moov_index];

    let moov_children = parse_boxes(moov.payload, "moov")?;
    let traks: Vec<BoxSlice<'_>> = moov_children
        .iter()
        .copied()
        .filter(|child| child.box_type == *b"trak")
        .collect();
    if traks.is_empty() {
        return Err(Mp4DecryptError::invalid("moov box has no trak box"));
    }

    // Prefer the first audio track; if no handler identifies one (minimal
    // synthetic input), fall back to the first track. Other tracks (video,
    // auxiliary audio) are preserved in the rewritten init but not decrypted.
    let mut selected_trak_index = 0usize;
    for (index, trak) in traks.iter().enumerate() {
        if let Some(handler) = trak_handler_type(trak)? {
            if handler == *b"soun" {
                selected_trak_index = index;
                break;
            }
        }
    }
    let selected_trak = traks[selected_trak_index];

    let tkhd = find_path(&selected_trak, &[b"tkhd"])?
        .ok_or_else(|| Mp4DecryptError::invalid("selected track is missing a tkhd box"))?;
    let track_id = parse_tkhd_track_id(&tkhd)?;

    let mdhd = find_path(&selected_trak, &[b"mdia", b"mdhd"])?
        .ok_or_else(|| Mp4DecryptError::invalid("selected track is missing an mdhd box"))?;
    let timescale = parse_mdhd_timescale(&mdhd)?;

    let stsd = find_path(&selected_trak, &[b"mdia", b"minf", b"stbl", b"stsd"])?
        .ok_or_else(|| Mp4DecryptError::invalid("selected track is missing an stsd box"))?;
    let collapse_selected = stsd_needs_collapse(&stsd)?;

    let moov_rewrite = rewrite_moov(&moov, selected_trak_index, track_id, collapse_selected)?;
    let stsd_outcome = moov_rewrite
        .stsd
        .ok_or_else(|| Mp4DecryptError::invalid("selected track is missing an stsd box"))?;
    let info = stsd_outcome.info;

    let bytes = if !moov_rewrite.changed {
        init.to_vec()
    } else {
        let mut out = Vec::with_capacity(init.len());
        for (index, top_box) in top.iter().enumerate() {
            if index == moov_index {
                out.extend_from_slice(&moov_rewrite.bytes);
            } else {
                out.extend_from_slice(top_box.raw);
            }
        }
        out
    };

    Ok(PreparedInit {
        track_id,
        timescale,
        codec: fourcc_string(&info.codec),
        scheme: if info.encrypted { info.scheme } else { String::new() },
        encrypted: info.encrypted,
        bytes,
    })
}

/// Decrypt one complete fMP4 file (init + all `moof`/`mdat` fragments) into a
/// plaintext fMP4 sequence.
///
/// * `prepare_init` rewrites the init segment for Symphonia.
/// * Each fragment's top-level boxes are validated and copied in order;
///   `styp`/`sidx`/`emsg`/`free` and similar boxes pass through unchanged.
/// * For every `moof`/`mdat` pair, the track fragment whose `tfhd.track_id`
///   matches the selected init track is located, its sample byte ranges are
///   computed from `tfhd`/`trex` defaults and `trun` records, and (when `key`
///   is present and the init was encrypted) each sample is decrypted in place
///   with FairPlay's fixed-key fixed-IV AES-128-CBC prefix rule.
///
/// Only the selected track's samples are decrypted. All other boxes, including
/// `senc`/`saiz`/`saio` metadata, are preserved with their original lengths so
/// in-fragment offsets remain valid.
pub fn decrypt_fmp4(
    init: &[u8],
    fragments: &[Vec<u8>],
    key: Option<&crate::am_native::fmp4::FairPlayKey>,
) -> Result<Vec<u8>, Mp4DecryptError> {
    decrypt_fmp4_impl(init, fragments, key.map(std::slice::from_ref), 0, false)
}

/// Decrypts an fMP4 sequence using a per-sample-description key table.
///
/// `keys` is ordered like the HLS playlist's key list: a fragment whose
/// `tfhd.sample_description_index` is `n` (1-based; defaults to the selected
/// track's `trex.default_sample_description_index`, or 1) uses `keys[n - 1]`,
/// falling back to the last key when the index is out of range (matching the
/// reference native downloader).
pub fn decrypt_fmp4_with_keys(
    init: &[u8],
    fragments: &[Vec<u8>],
    keys: &[crate::am_native::fmp4::FairPlayKey],
) -> Result<Vec<u8>, Mp4DecryptError> {
    if keys.is_empty() {
        return Err(Mp4DecryptError::invalid(
            "decrypt_fmp4_with_keys requires at least one key",
        ));
    }
    decrypt_fmp4_impl(init, fragments, Some(keys), 0, false)
}

/// Decrypts one or more fragments that begin after `fragments_base_offset`
/// original bytes following the init segment. Streaming callers that decrypt
/// fragments one at a time use this to keep absolute
/// `tfhd.base_data_offset` values meaningful without holding all fragments in
/// memory at once.
pub fn decrypt_fmp4_with_keys_at_offset(
    init: &[u8],
    fragments_base_offset: u64,
    fragments: &[Vec<u8>],
    keys: &[crate::am_native::fmp4::FairPlayKey],
) -> Result<Vec<u8>, Mp4DecryptError> {
    if keys.is_empty() {
        return Err(Mp4DecryptError::invalid(
            "decrypt_fmp4_with_keys_at_offset requires at least one key",
        ));
    }
    decrypt_fmp4_impl(init, fragments, Some(keys), fragments_base_offset, false)
}

/// Streaming variant that accepts either a key table or `None` for
/// unencrypted media. Encrypted init segments still require at least one key.
pub fn decrypt_fmp4_with_optional_keys_at_offset(
    init: &[u8],
    fragments_base_offset: u64,
    fragments: &[Vec<u8>],
    keys: Option<&[crate::am_native::fmp4::FairPlayKey]>,
) -> Result<Vec<u8>, Mp4DecryptError> {
    if let Some(keys) = keys {
        if keys.is_empty() {
            return Err(Mp4DecryptError::invalid(
                "decrypt_fmp4_with_optional_keys_at_offset received an empty key table",
            ));
        }
    }
    let prepared = prepare_init(init)?;
    if prepared.encrypted && keys.is_none() {
        return Err(Mp4DecryptError::invalid(
            "encrypted fMP4 requires a FairPlay key",
        ));
    }
    decrypt_fmp4_impl(init, fragments, keys, fragments_base_offset, true)
}

fn decrypt_fmp4_impl(
    init: &[u8],
    fragments: &[Vec<u8>],
    keys: Option<&[crate::am_native::fmp4::FairPlayKey]>,
    fragments_base_offset: u64,
    validate_alac_plausibility: bool,
) -> Result<Vec<u8>, Mp4DecryptError> {
    let prepared = prepare_init(init)?;
    let trex_defaults = parse_trex_defaults(init, prepared.track_id)?;
    let decrypt_enabled = prepared.encrypted && keys.is_some_and(|k| !k.is_empty());

    let mut fragments_len = 0usize;
    for fragment in fragments {
        fragments_len = fragments_len
            .checked_add(fragment.len())
            .ok_or_else(|| Mp4DecryptError::invalid("total fragment size overflows address space"))?;
    }
    let total_len = prepared
        .bytes
        .len()
        .checked_add(fragments_len)
        .ok_or_else(|| Mp4DecryptError::invalid("output fMP4 size overflows address space"))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&prepared.bytes);

    // Original absolute layout is `init` followed by the fragment buffers in
    // order. Explicit `tfhd.base_data_offset` values are absolute file offsets
    // in that original layout, so track it separately from the rewritten output
    // (which starts with `prepared.bytes` and may be shorter than `init`).
    let original_init_len = u64::try_from(init.len())
        .map_err(|_| Mp4DecryptError::invalid("init segment is too large"))?;
    let new_init_len = u64::try_from(prepared.bytes.len())
        .map_err(|_| Mp4DecryptError::invalid("prepared init segment is too large"))?;
    let init_len_delta = i128::from(new_init_len) - i128::from(original_init_len);
    let mut original_cursor = original_init_len
        .checked_add(fragments_base_offset)
        .ok_or_else(|| Mp4DecryptError::invalid("fragment base offset overflow"))?;
    let mut pending_moof: Option<PendingMoof> = None;
    let mut sample_ranges: Vec<(usize, usize, usize)> = Vec::new();

    for fragment in fragments {
        let out_fragment_start = out.len();
        let boxes = parse_boxes(fragment, "fragment")?;
        let mut base_offset_patches: Vec<(usize, u64)> = Vec::new();
        let mut sdi_patches: Vec<usize> = Vec::new();

        for box_slice in &boxes {
            if box_slice.box_type == *b"moof" {
                if pending_moof.is_some() {
                    return Err(Mp4DecryptError::invalid(
                        "moof box is missing a matching mdat before the next moof",
                    ));
                }
                let local_offset = u64::try_from(box_slice.offset)
                    .map_err(|_| Mp4DecryptError::invalid("fragment box offset is too large"))?;
                let moof_abs_orig = original_cursor
                    .checked_add(local_offset)
                    .ok_or_else(|| Mp4DecryptError::invalid("original moof offset overflow"))?;
                pending_moof = Some(parse_moof(
                    box_slice,
                    moof_abs_orig,
                    prepared.track_id,
                )?);
                sdi_patches.extend(collect_tfhd_sdi_offsets(box_slice, prepared.track_id)?);
                if init_len_delta != 0 {
                    // The output init may shrink (e.g. stripped sinf), shifting
                    // every fragment byte by the same delta. Keep explicit
                    // absolute anchors valid in the rewritten file.
                    base_offset_patches.extend(collect_shifted_base_data_offsets(
                        box_slice,
                        original_init_len,
                        init_len_delta,
                    )?);
                }
            } else if box_slice.box_type == *b"mdat" {
                let moof = pending_moof
                    .take()
                    .ok_or_else(|| Mp4DecryptError::invalid("mdat box without a preceding moof box"))?;

                let header_len = box_slice
                    .raw
                    .len()
                    .checked_sub(box_slice.payload.len())
                    .ok_or_else(|| Mp4DecryptError::invalid("invalid mdat header length"))?;
                let header_len_u64 = u64::try_from(header_len)
                    .map_err(|_| Mp4DecryptError::invalid("mdat header is too large"))?;
                let local_offset = u64::try_from(box_slice.offset)
                    .map_err(|_| Mp4DecryptError::invalid("fragment box offset is too large"))?;
                let mdat_payload_abs_orig = original_cursor
                    .checked_add(local_offset)
                    .and_then(|v| v.checked_add(header_len_u64))
                    .ok_or_else(|| Mp4DecryptError::invalid("mdat payload offset overflow"))?;

                let ranges = compute_traf_ranges(
                    moof.moof_abs_orig,
                    &moof.traf,
                    trex_defaults.default_sample_size,
                    mdat_payload_abs_orig,
                    box_slice.payload.len() as u64,
                )?;
                let default_sdi = trex_defaults
                    .default_sample_description_index
                    .unwrap_or(1);
                let key_index = moof
                    .traf
                    .tfhd
                    .sample_description_index
                    .unwrap_or(default_sdi)
                    .saturating_sub(1) as usize;

                if decrypt_enabled {
                    let out_payload_start = out_fragment_start
                        .checked_add(box_slice.offset)
                        .and_then(|v| v.checked_add(header_len))
                        .ok_or_else(|| Mp4DecryptError::invalid("output sample offset overflow"))?;
                    for (relative_offset, size) in ranges {
                        let relative_offset = usize::try_from(relative_offset).map_err(|_| {
                            Mp4DecryptError::invalid("sample offset does not fit in memory")
                        })?;
                        let size = usize::try_from(size).map_err(|_| {
                            Mp4DecryptError::invalid("sample size does not fit in memory")
                        })?;
                        let start = out_payload_start.checked_add(relative_offset).ok_or_else(|| {
                            Mp4DecryptError::invalid("output sample offset overflow")
                        })?;
                        let end = start
                            .checked_add(size)
                            .ok_or_else(|| Mp4DecryptError::invalid("output sample end overflow"))?;
                        sample_ranges.push((start, end, key_index));
                    }
                }
            }
        }

        out.extend_from_slice(fragment);
        for field_offset in sdi_patches {
            let start = out_fragment_start
                .checked_add(field_offset)
                .ok_or_else(|| Mp4DecryptError::invalid("patched tfhd sdi offset overflow"))?;
            let end = start
                .checked_add(4)
                .ok_or_else(|| Mp4DecryptError::invalid("patched tfhd sdi offset overflow"))?;
            let field = out.get_mut(start..end).ok_or_else(|| {
                Mp4DecryptError::invalid("patched tfhd sample_description_index is outside output")
            })?;
            field.copy_from_slice(&1u32.to_be_bytes());
        }
        for (field_offset, new_base) in base_offset_patches {
            let start = out_fragment_start
                .checked_add(field_offset)
                .ok_or_else(|| Mp4DecryptError::invalid("patched tfhd offset overflow"))?;
            let end = start
                .checked_add(8)
                .ok_or_else(|| Mp4DecryptError::invalid("patched tfhd offset overflow"))?;
            let field = out.get_mut(start..end).ok_or_else(|| {
                Mp4DecryptError::invalid("patched tfhd base_data_offset is outside output")
            })?;
            field.copy_from_slice(&new_base.to_be_bytes());
        }
        original_cursor = original_cursor
            .checked_add(
                u64::try_from(fragment.len())
                    .map_err(|_| Mp4DecryptError::invalid("fragment is too large"))?,
            )
            .ok_or_else(|| Mp4DecryptError::invalid("original fragment offset overflow"))?;
    }

    if pending_moof.is_some() {
        return Err(Mp4DecryptError::invalid(
            "moof box is missing a matching mdat at end of stream",
        ));
    }

    let codec_lower = prepared.codec.to_ascii_lowercase();
    let validate_alac = codec_lower == "alac";
    let validate_aac = codec_lower.starts_with("mp4a")
        || codec_lower == "aac"
        || codec_lower == "he-aac";
    let mut validation_ranges: Vec<(usize, usize)> = Vec::new();
    if decrypt_enabled {
        if let Some(keys) = keys.filter(|keys| !keys.is_empty()) {
            for (start, end, key_index) in sample_ranges {
                let sample = out.get_mut(start..end).ok_or_else(|| {
                    Mp4DecryptError::invalid("computed sample range is outside output buffer")
                })?;
                let key = &keys[key_index.min(keys.len() - 1)];
                key.decrypt_sample_in_place(sample);
                if validate_alac_plausibility
                    && (validate_alac || validate_aac)
                    && sample.len() >= 16
                    && validation_ranges.len() < 8
                {
                    validation_ranges.push((start, end));
                }
            }
        }
    }
    // Samples shorter than one AES block are left unchanged by the CBC
    // decryptor, so plausibility validation is only meaningful when at least
    // one >=16-byte protected sample was decrypted.
    if validate_alac_plausibility
        && (validate_alac || validate_aac)
        && !validation_ranges.is_empty()
    {
        let predicate: fn(&[u8]) -> bool = if validate_alac {
            crate::am_native::fmp4::plausible_alac
        } else {
            crate::am_native::fmp4::plausible_aac
        };
        let plausible = crate::am_native::fmp4::plausible_batch(
            validation_ranges
                .iter()
                .map(|&(start, end)| &out[start..end]),
            predicate,
        );
        if !plausible {
            return Err(Mp4DecryptError::invalid(
                "decrypted audio samples failed codec plausibility check (wrong key?)",
            ));
        }
    }

    Ok(out)
}

/// A parsed box slice. `offset` is the box start relative to the slice passed
/// to [`parse_boxes`], `raw` is the complete box (including header), and
/// `payload` excludes the box header (and `uuid` user type, if present).
#[derive(Clone, Copy, Debug)]
struct BoxSlice<'a> {
    box_type: [u8; 4],
    offset: usize,
    raw: &'a [u8],
    payload: &'a [u8],
}

fn read_array<'a, const N: usize>(
    data: &'a [u8],
    offset: usize,
    what: &str,
) -> Result<&'a [u8; N], Mp4DecryptError> {
    let end = offset
        .checked_add(N)
        .ok_or_else(|| Mp4DecryptError::invalid(format!("offset overflow while reading {what}")))?;
    let slice = data
        .get(offset..end)
        .ok_or_else(|| Mp4DecryptError::invalid(format!("truncated {what}")))?;
    let array: &[u8; N] = slice
        .try_into()
        .map_err(|_| Mp4DecryptError::invalid(format!("truncated {what}")))?;
    Ok(array)
}

fn read_u16(data: &[u8], offset: usize, what: &str) -> Result<u16, Mp4DecryptError> {
    Ok(u16::from_be_bytes(*read_array::<2>(data, offset, what)?))
}

fn read_u32(data: &[u8], offset: usize, what: &str) -> Result<u32, Mp4DecryptError> {
    Ok(u32::from_be_bytes(*read_array::<4>(data, offset, what)?))
}

fn read_u64(data: &[u8], offset: usize, what: &str) -> Result<u64, Mp4DecryptError> {
    Ok(u64::from_be_bytes(*read_array::<8>(data, offset, what)?))
}

fn fourcc_string(bytes: &[u8; 4]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Parse consecutive ISO-BMFF boxes filling `data` exactly.
fn parse_boxes<'a>(
    data: &'a [u8],
    context: &str,
) -> Result<Vec<BoxSlice<'a>>, Mp4DecryptError> {
    let mut boxes = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        let remaining = data.len() - pos;
        if remaining < 8 {
            return Err(Mp4DecryptError::invalid(format!(
                "truncated box header in {context}: {remaining} trailing bytes at offset {pos}"
            )));
        }

        let size32 = read_u32(data, pos, "box size")?;
        let box_type = *read_array::<4>(data, pos + 4, "box type")?;
        let type_name = fourcc_string(&box_type);

        let (header_len, total_len): (usize, u64) = if size32 == 1 {
            if remaining < 16 {
                return Err(Mp4DecryptError::invalid(format!(
                    "truncated extended header for box '{type_name}' in {context}"
                )));
            }
            let large_size = read_u64(data, pos + 8, "extended box size")?;
            if large_size < 16 {
                return Err(Mp4DecryptError::invalid(format!(
                    "box '{type_name}' in {context} has invalid extended size {large_size}"
                )));
            }
            (16, large_size)
        } else if size32 == 0 {
            // Size zero means "extends to end of enclosing container/file".
            (8, remaining as u64)
        } else {
            if size32 < 8 {
                return Err(Mp4DecryptError::invalid(format!(
                    "box '{type_name}' in {context} has invalid size {size32}"
                )));
            }
            (8, u64::from(size32))
        };

        if total_len > MAX_BOX_SIZE {
            return Err(Mp4DecryptError::invalid(format!(
                "box '{type_name}' in {context} declares {total_len} bytes, exceeding the {MAX_BOX_SIZE}-byte limit"
            )));
        }
        if total_len > remaining as u64 {
            return Err(Mp4DecryptError::invalid(format!(
                "truncated box '{type_name}' in {context}: declares {total_len} bytes, only {remaining} remain"
            )));
        }

        let total_len = total_len as usize;
        let mut payload_start = header_len;
        if box_type == *b"uuid" {
            let user_type_end = header_len.checked_add(16).ok_or_else(|| {
                Mp4DecryptError::invalid(format!("header length overflow for uuid box in {context}"))
            })?;
            if total_len < user_type_end {
                return Err(Mp4DecryptError::invalid(format!(
                    "truncated uuid box in {context}: {total_len} bytes, expected at least {user_type_end}"
                )));
            }
            payload_start = user_type_end;
        }

        boxes.push(BoxSlice {
            box_type,
            offset: pos,
            raw: &data[pos..pos + total_len],
            payload: &data[pos + payload_start..pos + total_len],
        });
        pos += total_len;
    }

    Ok(boxes)
}

fn encode_box(box_type: &[u8; 4], payload: &[u8]) -> Result<Vec<u8>, Mp4DecryptError> {
    let total_len = payload
        .len()
        .checked_add(8)
        .ok_or_else(|| Mp4DecryptError::invalid("rewritten box size overflow"))?;
    if total_len > MAX_BOX_SIZE as usize || total_len > u32::MAX as usize {
        return Err(Mp4DecryptError::invalid(format!(
            "rewritten box '{}' is too large ({total_len} bytes)",
            fourcc_string(box_type)
        )));
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(total_len as u32).to_be_bytes());
    out.extend_from_slice(box_type);
    out.extend_from_slice(payload);
    Ok(out)
}

fn concatenate_children(children: &[Vec<u8>]) -> Result<Vec<u8>, Mp4DecryptError> {
    let mut total_len = 0usize;
    for child in children {
        total_len = total_len
            .checked_add(child.len())
            .ok_or_else(|| Mp4DecryptError::invalid("container payload size overflow"))?;
    }
    if total_len > MAX_BOX_SIZE as usize {
        return Err(Mp4DecryptError::invalid(format!(
            "rewritten container payload is too large ({total_len} bytes)"
        )));
    }
    let mut out = Vec::with_capacity(total_len);
    for child in children {
        out.extend_from_slice(child);
    }
    Ok(out)
}

fn encode_container(box_type: &[u8; 4], children: &[Vec<u8>]) -> Result<Vec<u8>, Mp4DecryptError> {
    let payload = concatenate_children(children)?;
    encode_box(box_type, &payload)
}

fn is_audio_codec(box_type: &[u8; 4]) -> bool {
    const CODECS: [&[u8; 4]; 22] = [
        b"alac", b"mp4a", b"ec-3", b"ac-3", b"ac-4", b"Opus", b"fLaC", b"mp3 ", b".mp3",
        b"samr", b"sawb", b"lpcm", b"raw ", b"twos", b"sowt", b"in24", b"in32", b"fl32",
        b"fl64", b"ulaw", b"alaw", b"drms",
    ];
    CODECS.iter().any(|codec| *codec == box_type)
}

fn is_visual_codec(box_type: &[u8; 4]) -> bool {
    const CODECS: [&[u8; 4]; 10] = [
        b"avc1", b"avc3", b"hvc1", b"hev1", b"vp08", b"vp09", b"av01", b"mp4v", b"dvh1",
        b"dvhe",
    ];
    CODECS.iter().any(|codec| *codec == box_type)
}

fn find_child<'a>(children: &[BoxSlice<'a>], box_type: &[u8; 4]) -> Option<BoxSlice<'a>> {
    children
        .iter()
        .copied()
        .find(|child| child.box_type == *box_type)
}

fn find_path<'a>(
    root: &BoxSlice<'a>,
    path: &[&[u8; 4]],
) -> Result<Option<BoxSlice<'a>>, Mp4DecryptError> {
    let mut current = *root;
    for target in path {
        let name = fourcc_string(&current.box_type);
        let children = parse_boxes(current.payload, &name)?;
        match find_child(&children, target) {
            Some(child) => current = child,
            None => return Ok(None),
        }
    }
    Ok(Some(current))
}

fn trak_handler_type(trak: &BoxSlice<'_>) -> Result<Option<[u8; 4]>, Mp4DecryptError> {
    let Some(hdlr) = find_path(trak, &[b"mdia", b"hdlr"])? else {
        return Ok(None);
    };
    let handler = *read_array::<4>(hdlr.payload, 8, "hdlr handler_type")?;
    Ok(Some(handler))
}

fn parse_tkhd_track_id(tkhd: &BoxSlice<'_>) -> Result<u32, Mp4DecryptError> {
    let version = *tkhd
        .payload
        .first()
        .ok_or_else(|| Mp4DecryptError::invalid("truncated tkhd box"))?;
    let offset = match version {
        0 => 12usize,
        1 => 20usize,
        other => {
            return Err(Mp4DecryptError::unsupported(format!(
                "tkhd version {other}"
            )))
        }
    };
    read_u32(tkhd.payload, offset, "tkhd track_ID")
}

fn parse_mdhd_timescale(mdhd: &BoxSlice<'_>) -> Result<u32, Mp4DecryptError> {
    let version = *mdhd
        .payload
        .first()
        .ok_or_else(|| Mp4DecryptError::invalid("truncated mdhd box"))?;
    let offset = match version {
        0 => 12usize,
        1 => 20usize,
        other => {
            return Err(Mp4DecryptError::unsupported(format!(
                "mdhd version {other}"
            )))
        }
    };
    read_u32(mdhd.payload, offset, "mdhd timescale")
}

fn parse_stsd_entries<'a>(
    stsd: &BoxSlice<'a>,
) -> Result<(u32, Vec<BoxSlice<'a>>), Mp4DecryptError> {
    let entry_count = read_u32(stsd.payload, 4, "stsd entry_count")?;
    if entry_count == 0 {
        return Err(Mp4DecryptError::invalid("stsd entry_count is 0"));
    }
    let entries_data = stsd
        .payload
        .get(8..)
        .ok_or_else(|| Mp4DecryptError::invalid("truncated stsd box header"))?;
    let entries = parse_boxes(entries_data, "stsd")?;
    if entries.is_empty() {
        return Err(Mp4DecryptError::invalid("stsd contains no sample entries"));
    }
    if entries.len() != entry_count as usize {
        return Err(Mp4DecryptError::invalid(format!(
            "stsd entry_count {entry_count} does not match {} parsed sample entries",
            entries.len()
        )));
    }
    Ok((entry_count, entries))
}

fn stsd_needs_collapse(stsd: &BoxSlice<'_>) -> Result<bool, Mp4DecryptError> {
    let (entry_count, entries) = parse_stsd_entries(stsd)?;
    Ok(entry_count != 1 || entries.len() != 1)
}

#[derive(Clone, Debug)]
struct SampleEntryInfo {
    codec: [u8; 4],
    scheme: String,
    encrypted: bool,
    entry_bytes: Vec<u8>,
    entry_changed: bool,
}

#[derive(Clone, Debug)]
struct StsdOutcome {
    info: SampleEntryInfo,
}

fn inspect_sinf(
    sinf: &BoxSlice<'_>,
    sinf_found: &mut bool,
    tenc_found: &mut bool,
    frma_format: &mut Option<[u8; 4]>,
    scheme: &mut String,
) -> Result<(), Mp4DecryptError> {
    *sinf_found = true;
    let children = parse_boxes(sinf.payload, "sinf")?;
    for child in &children {
        if child.box_type == *b"frma" {
            let format = *read_array::<4>(child.payload, 0, "frma data_format")?;
            if frma_format.is_none() {
                *frma_format = Some(format);
            }
        } else if child.box_type == *b"schm" {
            let scheme_type = *read_array::<4>(child.payload, 4, "schm scheme_type")?;
            if scheme.is_empty() {
                *scheme = fourcc_string(&scheme_type);
            }
        } else if child.box_type == *b"schi" {
            let schi_children = parse_boxes(child.payload, "schi")?;
            for schi_child in &schi_children {
                if schi_child.box_type == *b"tenc" {
                    *tenc_found = true;
                }
            }
        }
    }
    Ok(())
}

fn inspect_encryption_children(
    children: &[BoxSlice<'_>],
    depth: u8,
    sinf_found: &mut bool,
    tenc_found: &mut bool,
    frma_format: &mut Option<[u8; 4]>,
    scheme: &mut String,
) -> Result<(), Mp4DecryptError> {
    for child in children {
        if child.box_type == *b"sinf" {
            inspect_sinf(child, sinf_found, tenc_found, frma_format, scheme)?;
        } else if child.box_type == *b"tenc" {
            *tenc_found = true;
        } else if child.box_type == *b"wave" && depth < MAX_WAVE_DEPTH {
            let wave_children = parse_boxes(child.payload, "wave")?;
            inspect_encryption_children(
                &wave_children,
                depth + 1,
                sinf_found,
                tenc_found,
                frma_format,
                scheme,
            )?;
        }
    }
    Ok(())
}

fn strip_encryption_children(
    children: &[BoxSlice<'_>],
    depth: u8,
) -> Result<(Vec<u8>, bool), Mp4DecryptError> {
    let mut out = Vec::new();
    let mut changed = false;
    for child in children {
        if child.box_type == *b"sinf" || child.box_type == *b"tenc" {
            changed = true;
            continue;
        }
        if child.box_type == *b"wave" && depth < MAX_WAVE_DEPTH {
            let wave_children = parse_boxes(child.payload, "wave")?;
            let (inner, inner_changed) = strip_encryption_children(&wave_children, depth + 1)?;
            if inner_changed {
                let rebuilt = encode_box(b"wave", &inner)?;
                out.extend_from_slice(&rebuilt);
                changed = true;
            } else {
                out.extend_from_slice(child.raw);
            }
            continue;
        }
        out.extend_from_slice(child.raw);
    }
    Ok((out, changed))
}

fn analyze_and_rewrite_sample_entry(
    entry: &BoxSlice<'_>,
) -> Result<SampleEntryInfo, Mp4DecryptError> {
    let is_enca = entry.box_type == *b"enca";
    let is_encv = entry.box_type == *b"encv";
    let entry_name = fourcc_string(&entry.box_type);

    let layout = if is_enca || is_audio_codec(&entry.box_type) {
        let version = read_u16(
            entry.payload,
            8,
            &format!("audio sample entry '{entry_name}' version"),
        )?;
        let fixed_len = match version {
            0 => 28usize,
            1 => 44usize,
            2 => 64usize,
            other => {
                return Err(Mp4DecryptError::unsupported(format!(
                    "audio sample entry '{entry_name}' has unsupported version {other}"
                )))
            }
        };
        Some(fixed_len)
    } else if is_encv || is_visual_codec(&entry.box_type) {
        Some(78usize)
    } else {
        None
    };

    let (fixed_len, children) = match layout {
        Some(fixed_len) => {
            if entry.payload.len() < fixed_len {
                return Err(Mp4DecryptError::invalid(format!(
                    "truncated sample entry '{entry_name}': {} payload bytes, expected at least {fixed_len}",
                    entry.payload.len()
                )));
            }
            let children = parse_boxes(
                &entry.payload[fixed_len..],
                &format!("sample entry '{entry_name}'"),
            )?;
            (fixed_len, children)
        }
        None => (entry.payload.len(), Vec::new()),
    };

    let mut sinf_found = false;
    let mut tenc_found = false;
    let mut frma_format = None;
    let mut scheme = String::new();
    inspect_encryption_children(
        &children,
        0,
        &mut sinf_found,
        &mut tenc_found,
        &mut frma_format,
        &mut scheme,
    )?;

    let encrypted = is_enca || is_encv || sinf_found || tenc_found;
    let codec = if let Some(format) = frma_format {
        format
    } else if is_enca {
        *b"mp4a"
    } else if is_encv {
        *b"avc1"
    } else {
        entry.box_type
    };
    let scheme = if encrypted { scheme } else { String::new() };

    let (children_bytes, children_changed) = strip_encryption_children(&children, 0)?;
    let type_changed = codec != entry.box_type;
    let entry_changed = type_changed || children_changed;
    let entry_bytes = if entry_changed {
        let payload_len = fixed_len
            .checked_add(children_bytes.len())
            .ok_or_else(|| Mp4DecryptError::invalid("sample entry size overflow"))?;
        let mut payload = Vec::with_capacity(payload_len);
        payload.extend_from_slice(&entry.payload[..fixed_len]);
        payload.extend_from_slice(&children_bytes);
        encode_box(&codec, &payload)?
    } else {
        entry.raw.to_vec()
    };

    Ok(SampleEntryInfo {
        codec,
        scheme,
        encrypted,
        entry_bytes,
        entry_changed,
    })
}

fn rewrite_stsd(
    stsd: &BoxSlice<'_>,
) -> Result<(Vec<u8>, bool, StsdOutcome), Mp4DecryptError> {
    let (entry_count, entries) = parse_stsd_entries(stsd)?;
    let chosen_index = entries
        .iter()
        .position(|entry| entry.box_type == *b"enca" || entry.box_type == *b"encv")
        .or_else(|| {
            entries
                .iter()
                .position(|entry| is_audio_codec(&entry.box_type))
        })
        .unwrap_or(0);
    let info = analyze_and_rewrite_sample_entry(&entries[chosen_index])?;
    let collapsed = entries.len() != 1 || entry_count != 1;
    let changed = collapsed || info.entry_changed;

    if !changed {
        return Ok((stsd.raw.to_vec(), false, StsdOutcome { info }));
    }

    let mut payload = Vec::new();
    // parse_stsd_entries validated payload length >= 8, so [..4] is safe.
    payload.extend_from_slice(&stsd.payload[..4]);
    payload.extend_from_slice(&1u32.to_be_bytes());
    payload.extend_from_slice(&info.entry_bytes);
    let bytes = encode_box(b"stsd", &payload)?;
    Ok((bytes, true, StsdOutcome { info }))
}

fn is_encryption_sample_group(child: &BoxSlice<'_>) -> Result<bool, Mp4DecryptError> {
    let grouping_type = *read_array::<4>(child.payload, 4, "sample group grouping_type")?;
    Ok(grouping_type == *b"seig" || grouping_type == *b"seam")
}

fn rewrite_stbl(
    stbl: &BoxSlice<'_>,
    process_stsd: bool,
) -> Result<(Vec<u8>, bool, Option<StsdOutcome>), Mp4DecryptError> {
    let children = parse_boxes(stbl.payload, "stbl")?;
    let mut out = Vec::with_capacity(children.len());
    let mut changed = false;
    let mut stsd_outcome = None;

    for child in &children {
        if child.box_type == *b"pssh" {
            changed = true;
            continue;
        }
        if child.box_type == *b"sbgp" || child.box_type == *b"sgpd" {
            if is_encryption_sample_group(child)? {
                changed = true;
                continue;
            }
            out.push(child.raw.to_vec());
            continue;
        }
        if process_stsd && child.box_type == *b"stsd" {
            if stsd_outcome.is_some() {
                return Err(Mp4DecryptError::invalid("stbl contains duplicate stsd boxes"));
            }
            let (bytes, stsd_changed, outcome) = rewrite_stsd(child)?;
            if stsd_changed {
                out.push(bytes);
                changed = true;
            } else {
                out.push(child.raw.to_vec());
            }
            stsd_outcome = Some(outcome);
            continue;
        }
        out.push(child.raw.to_vec());
    }

    if changed {
        Ok((encode_container(b"stbl", &out)?, true, stsd_outcome))
    } else {
        Ok((stbl.raw.to_vec(), false, stsd_outcome))
    }
}

fn rewrite_single_path_container(
    container: &BoxSlice<'_>,
    container_name: &str,
    child_type: &[u8; 4],
    child_name: &str,
    mut rewrite_child: impl FnMut(
        &BoxSlice<'_>,
    ) -> Result<(Vec<u8>, bool, Option<StsdOutcome>), Mp4DecryptError>,
) -> Result<(Vec<u8>, bool, Option<StsdOutcome>), Mp4DecryptError> {
    let children = parse_boxes(container.payload, container_name)?;
    let mut out = Vec::with_capacity(children.len());
    let mut changed = false;
    let mut found = false;
    let mut outcome = None;

    for child in &children {
        if child.box_type == *b"pssh" {
            changed = true;
            continue;
        }
        if child.box_type == *child_type {
            if found {
                return Err(Mp4DecryptError::invalid(format!(
                    "duplicate {child_name} box in {container_name}"
                )));
            }
            found = true;
            let (bytes, child_changed, child_outcome) = rewrite_child(child)?;
            if child_changed {
                out.push(bytes);
                changed = true;
            } else {
                out.push(child.raw.to_vec());
            }
            outcome = child_outcome;
            continue;
        }
        out.push(child.raw.to_vec());
    }

    if !found {
        return Err(Mp4DecryptError::invalid(format!(
            "{container_name} is missing a {child_name} box"
        )));
    }
    if changed {
        Ok((
            encode_container(&container.box_type, &out)?,
            true,
            outcome,
        ))
    } else {
        Ok((container.raw.to_vec(), false, outcome))
    }
}

fn rewrite_minf(
    minf: &BoxSlice<'_>,
    process_stsd: bool,
) -> Result<(Vec<u8>, bool, Option<StsdOutcome>), Mp4DecryptError> {
    rewrite_single_path_container(minf, "minf", b"stbl", "stbl", |stbl| {
        rewrite_stbl(stbl, process_stsd)
    })
}

fn rewrite_mdia(
    mdia: &BoxSlice<'_>,
    process_stsd: bool,
) -> Result<(Vec<u8>, bool, Option<StsdOutcome>), Mp4DecryptError> {
    rewrite_single_path_container(mdia, "mdia", b"minf", "minf", |minf| {
        rewrite_minf(minf, process_stsd)
    })
}

fn rewrite_trak(
    trak: &BoxSlice<'_>,
    process_stsd: bool,
) -> Result<(Vec<u8>, bool, Option<StsdOutcome>), Mp4DecryptError> {
    rewrite_single_path_container(trak, "trak", b"mdia", "mdia", |mdia| {
        rewrite_mdia(mdia, process_stsd)
    })
}

fn rewrite_mvex(
    mvex: &BoxSlice<'_>,
    selected_track_id: u32,
    normalize_desc_index: bool,
) -> Result<(Vec<u8>, bool), Mp4DecryptError> {
    let children = parse_boxes(mvex.payload, "mvex")?;
    let mut out = Vec::with_capacity(children.len());
    let mut changed = false;

    for child in &children {
        if child.box_type == *b"pssh" {
            changed = true;
            continue;
        }
        if child.box_type == *b"trex" {
            if child.payload.len() < 24 {
                return Err(Mp4DecryptError::invalid(format!(
                    "truncated trex box: {} payload bytes, expected 24",
                    child.payload.len()
                )));
            }
            let track_id = read_u32(child.payload, 4, "trex track_ID")?;
            let desc_index =
                read_u32(child.payload, 8, "trex default_sample_description_index")?;
            if normalize_desc_index && track_id == selected_track_id && desc_index != 1 {
                let mut patched = child.raw.to_vec();
                let header_len = patched
                    .len()
                    .checked_sub(child.payload.len())
                    .ok_or_else(|| Mp4DecryptError::invalid("invalid trex header length"))?;
                let field_start = header_len
                    .checked_add(8)
                    .ok_or_else(|| Mp4DecryptError::invalid("trex field offset overflow"))?;
                let field_end = field_start
                    .checked_add(4)
                    .ok_or_else(|| Mp4DecryptError::invalid("trex field offset overflow"))?;
                let field = patched.get_mut(field_start..field_end).ok_or_else(|| {
                    Mp4DecryptError::invalid("truncated trex default_sample_description_index")
                })?;
                field.copy_from_slice(&1u32.to_be_bytes());
                out.push(patched);
                changed = true;
            } else {
                out.push(child.raw.to_vec());
            }
            continue;
        }
        out.push(child.raw.to_vec());
    }

    if changed {
        Ok((encode_container(b"mvex", &out)?, true))
    } else {
        Ok((mvex.raw.to_vec(), false))
    }
}

struct MoovRewrite {
    bytes: Vec<u8>,
    changed: bool,
    stsd: Option<StsdOutcome>,
}

fn rewrite_moov(
    moov: &BoxSlice<'_>,
    selected_trak_index: usize,
    selected_track_id: u32,
    _collapse_selected: bool,
) -> Result<MoovRewrite, Mp4DecryptError> {
    let children = parse_boxes(moov.payload, "moov")?;
    let mut out = Vec::with_capacity(children.len());
    let mut changed = false;
    let mut stsd_outcome = None;
    let mut trak_index = 0usize;

    for child in &children {
        if child.box_type == *b"pssh" {
            changed = true;
            continue;
        }
        if child.box_type == *b"trak" {
            let is_selected = trak_index == selected_trak_index;
            trak_index += 1;
            let (bytes, trak_changed, outcome) = rewrite_trak(child, is_selected)?;
            if is_selected {
                stsd_outcome = Some(outcome.ok_or_else(|| {
                    Mp4DecryptError::invalid("selected track is missing an stsd box")
                })?);
            }
            if trak_changed {
                out.push(bytes);
                changed = true;
            } else {
                out.push(child.raw.to_vec());
            }
            continue;
        }
        if child.box_type == *b"mvex" {
            let (bytes, mvex_changed) =
                rewrite_mvex(child, selected_track_id, true)?;
            if mvex_changed {
                out.push(bytes);
                changed = true;
            } else {
                out.push(child.raw.to_vec());
            }
            continue;
        }
        out.push(child.raw.to_vec());
    }

    if changed {
        Ok(MoovRewrite {
            bytes: encode_container(b"moov", &out)?,
            changed: true,
            stsd: stsd_outcome,
        })
    } else {
        Ok(MoovRewrite {
            bytes: moov.raw.to_vec(),
            changed: false,
            stsd: stsd_outcome,
        })
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct TrexDefaults {
    default_sample_size: Option<u32>,
    default_sample_description_index: Option<u32>,
}

fn parse_trex_defaults(
    init: &[u8],
    track_id: u32,
) -> Result<TrexDefaults, Mp4DecryptError> {
    let top = parse_boxes(init, "init segment")?;
    let moov = top
        .iter()
        .copied()
        .find(|box_slice| box_slice.box_type == *b"moov")
        .ok_or_else(|| Mp4DecryptError::invalid("init segment has no moov box"))?;
    let moov_children = parse_boxes(moov.payload, "moov")?;
    let Some(mvex) = find_child(&moov_children, b"mvex") else {
        return Ok(TrexDefaults::default());
    };
    let mvex_children = parse_boxes(mvex.payload, "mvex")?;
    let mut fallback = None;
    let mut matched = None;
    let mut trex_count = 0usize;

    for child in &mvex_children {
        if child.box_type != *b"trex" {
            continue;
        }
        if child.payload.len() < 24 {
            return Err(Mp4DecryptError::invalid(format!(
                "truncated trex box: {} payload bytes, expected 24",
                child.payload.len()
            )));
        }
        let trex_track_id = read_u32(child.payload, 4, "trex track_ID")?;
        let default_description_index =
            read_u32(child.payload, 8, "trex default_sample_description_index")?;
        let default_sample_size = read_u32(child.payload, 16, "trex default_sample_size")?;
        trex_count += 1;
        if fallback.is_none() {
            fallback = Some((default_sample_size, default_description_index));
        }
        if trex_track_id == track_id && matched.is_none() {
            matched = Some((default_sample_size, default_description_index));
        }
    }

    let selected = matched.or_else(|| if trex_count == 1 { fallback } else { None });
    Ok(TrexDefaults {
        default_sample_size: selected.map(|(size, _)| size),
        default_sample_description_index: selected.map(|(_, desc)| desc),
    })
}

#[derive(Clone, Debug)]
struct ParsedTfhd {
    track_id: u32,
    base_data_offset: Option<u64>,
    sample_description_index: Option<u32>,
    default_sample_size: Option<u32>,
}

#[derive(Clone, Debug)]
struct ParsedTrun {
    data_offset: Option<i32>,
    sample_sizes: Option<Vec<u32>>,
    sample_count: u32,
}

#[derive(Clone, Debug)]
struct ParsedTraf {
    tfhd: ParsedTfhd,
    truns: Vec<ParsedTrun>,
}

struct PendingMoof {
    moof_abs_orig: u64,
    traf: ParsedTraf,
}

fn parse_tfhd(tfhd: &BoxSlice<'_>) -> Result<ParsedTfhd, Mp4DecryptError> {
    let version_flags = read_u32(tfhd.payload, 0, "tfhd version/flags")?;
    let flags = version_flags & 0x00FF_FFFF;
    let track_id = read_u32(tfhd.payload, 4, "tfhd track_ID")?;
    let mut cursor = 8usize;
    let mut base_data_offset = None;
    let mut sample_description_index = None;
    let mut default_sample_size = None;

    if flags & 0x000001 != 0 {
        base_data_offset = Some(read_u64(tfhd.payload, cursor, "tfhd base_data_offset")?);
        cursor = cursor
            .checked_add(8)
            .ok_or_else(|| Mp4DecryptError::invalid("tfhd offset overflow"))?;
    }
    if flags & 0x000002 != 0 {
        sample_description_index = Some(read_u32(
            tfhd.payload,
            cursor,
            "tfhd sample_description_index",
        )?);
        cursor = cursor
            .checked_add(4)
            .ok_or_else(|| Mp4DecryptError::invalid("tfhd offset overflow"))?;
    }
    if flags & 0x000008 != 0 {
        let _ = read_u32(tfhd.payload, cursor, "tfhd default_sample_duration")?;
        cursor = cursor
            .checked_add(4)
            .ok_or_else(|| Mp4DecryptError::invalid("tfhd offset overflow"))?;
    }
    if flags & 0x000010 != 0 {
        default_sample_size = Some(read_u32(
            tfhd.payload,
            cursor,
            "tfhd default_sample_size",
        )?);
        cursor = cursor
            .checked_add(4)
            .ok_or_else(|| Mp4DecryptError::invalid("tfhd offset overflow"))?;
    }
    if flags & 0x000020 != 0 {
        let _ = read_u32(tfhd.payload, cursor, "tfhd default_sample_flags")?;
    }

    Ok(ParsedTfhd {
        track_id,
        base_data_offset,
        sample_description_index,
        default_sample_size,
    })
}

fn parse_trun(trun: &BoxSlice<'_>) -> Result<ParsedTrun, Mp4DecryptError> {
    let version_flags = read_u32(trun.payload, 0, "trun version/flags")?;
    let flags = version_flags & 0x00FF_FFFF;
    let sample_count = read_u32(trun.payload, 4, "trun sample_count")?;
    let sample_count_usize = sample_count as usize;
    if sample_count_usize > MAX_SAMPLES_PER_TRUN {
        return Err(Mp4DecryptError::invalid(format!(
            "trun sample_count {sample_count} exceeds defensive limit {MAX_SAMPLES_PER_TRUN}"
        )));
    }

    let mut cursor = 8usize;
    let mut data_offset = None;
    if flags & 0x000001 != 0 {
        let raw_offset = read_u32(trun.payload, cursor, "trun data_offset")?;
        data_offset = Some(raw_offset as i32);
        cursor = cursor
            .checked_add(4)
            .ok_or_else(|| Mp4DecryptError::invalid("trun offset overflow"))?;
    }
    if flags & 0x000004 != 0 {
        let _ = read_u32(trun.payload, cursor, "trun first_sample_flags")?;
        cursor = cursor
            .checked_add(4)
            .ok_or_else(|| Mp4DecryptError::invalid("trun offset overflow"))?;
    }

    let has_duration = flags & 0x000100 != 0;
    let has_size = flags & 0x000200 != 0;
    let has_flags = flags & 0x000400 != 0;
    let has_cto = flags & 0x000800 != 0;
    let field_count = [has_duration, has_size, has_flags, has_cto]
        .iter()
        .filter(|present| **present)
        .count() as u64;
    let entry_size = field_count
        .checked_mul(4)
        .ok_or_else(|| Mp4DecryptError::invalid("trun entry size overflow"))?;
    let needed = u64::from(sample_count)
        .checked_mul(entry_size)
        .ok_or_else(|| Mp4DecryptError::invalid("trun sample table size overflow"))?;
    let available = (trun.payload.len() as u64)
        .checked_sub(cursor as u64)
        .ok_or_else(|| Mp4DecryptError::invalid("truncated trun box header"))?;
    if needed > available {
        return Err(Mp4DecryptError::invalid(format!(
            "truncated trun sample table: need {needed} bytes, have {available}"
        )));
    }

    let sample_sizes = if has_size {
        let mut sizes = Vec::with_capacity(sample_count_usize);
        for _ in 0..sample_count_usize {
            if has_duration {
                cursor = cursor
                    .checked_add(4)
                    .ok_or_else(|| Mp4DecryptError::invalid("trun offset overflow"))?;
            }
            let size = read_u32(trun.payload, cursor, "trun sample_size")?;
            cursor = cursor
                .checked_add(4)
                .ok_or_else(|| Mp4DecryptError::invalid("trun offset overflow"))?;
            sizes.push(size);
            if has_flags {
                cursor = cursor
                    .checked_add(4)
                    .ok_or_else(|| Mp4DecryptError::invalid("trun offset overflow"))?;
            }
            if has_cto {
                cursor = cursor
                    .checked_add(4)
                    .ok_or_else(|| Mp4DecryptError::invalid("trun offset overflow"))?;
            }
        }
        Some(sizes)
    } else {
        None
    };

    Ok(ParsedTrun {
        data_offset,
        sample_sizes,
        sample_count,
    })
}

fn parse_traf(traf: &BoxSlice<'_>) -> Result<ParsedTraf, Mp4DecryptError> {
    let children = parse_boxes(traf.payload, "traf")?;
    let mut tfhd = None;
    let mut truns = Vec::new();
    for child in &children {
        if child.box_type == *b"tfhd" {
            if tfhd.is_some() {
                return Err(Mp4DecryptError::invalid("traf contains duplicate tfhd boxes"));
            }
            tfhd = Some(parse_tfhd(child)?);
        } else if child.box_type == *b"trun" {
            truns.push(parse_trun(child)?);
        }
    }
    let tfhd = tfhd.ok_or_else(|| Mp4DecryptError::invalid("traf is missing a tfhd box"))?;
    Ok(ParsedTraf { tfhd, truns })
}

fn parse_moof(
    moof: &BoxSlice<'_>,
    moof_abs_orig: u64,
    target_track_id: u32,
) -> Result<PendingMoof, Mp4DecryptError> {
    let children = parse_boxes(moof.payload, "moof")?;
    let mut matched = None;
    for child in &children {
        if child.box_type != *b"traf" {
            continue;
        }
        let traf = parse_traf(child)?;
        if matched.is_none() && traf.tfhd.track_id == target_track_id {
            matched = Some(traf);
        }
    }
    let traf = matched.ok_or_else(|| {
        Mp4DecryptError::invalid(format!("moof has no traf for track_id {target_track_id}"))
    })?;
    Ok(PendingMoof {
        moof_abs_orig,
        traf,
    })
}

fn add_signed_offset(base: u64, delta: i32) -> Result<u64, Mp4DecryptError> {
    if delta >= 0 {
        base.checked_add(delta as u64).ok_or_else(|| {
            Mp4DecryptError::invalid("trun data_offset overflows absolute sample offset")
        })
    } else {
        let magnitude = (delta as i64).unsigned_abs();
        base.checked_sub(magnitude).ok_or_else(|| {
            Mp4DecryptError::invalid("trun data_offset precedes the start of the file")
        })
    }
}

fn collect_tfhd_sdi_offsets(
    moof: &BoxSlice<'_>,
    track_id: u32,
) -> Result<Vec<usize>, Mp4DecryptError> {
    let moof_header = moof.raw.len().saturating_sub(moof.payload.len());
    let moof_payload_abs = moof.offset.saturating_add(moof_header);
    let mut offsets = Vec::new();
    for traf in parse_boxes(moof.payload, "moof")? {
        if traf.box_type != *b"traf" {
            continue;
        }
        let traf_header = traf.raw.len().saturating_sub(traf.payload.len());
        let traf_abs = moof_payload_abs.saturating_add(traf.offset).saturating_add(traf_header);
        for child in parse_boxes(traf.payload, "traf")? {
            if child.box_type != *b"tfhd" {
                continue;
            }
            let flags = read_u32(child.payload, 0, "tfhd version/flags")? & 0x00ff_ffff;
            let tid = read_u32(child.payload, 4, "tfhd track_id")?;
            if tid != track_id || flags & 0x000002 == 0 {
                continue;
            }
            let tfhd_header = child.raw.len().saturating_sub(child.payload.len());
            let mut field_rel = 8usize;
            if flags & 0x000001 != 0 {
                field_rel = field_rel.saturating_add(8);
            }
            let field_abs = traf_abs
                .saturating_add(child.offset)
                .saturating_add(tfhd_header)
                .saturating_add(field_rel);
            offsets.push(field_abs);
        }
    }
    Ok(offsets)
}

fn compute_traf_ranges(
    moof_abs_orig: u64,
    traf: &ParsedTraf,
    trex_default_size: Option<u32>,
    mdat_payload_abs_orig: u64,
    mdat_payload_len: u64,
) -> Result<Vec<(u64, u64)>, Mp4DecryptError> {
    // When base_data_offset is absent, anchor at the start of the enclosing
    // moof. This covers default-base-is-moof (the normal Apple audio layout)
    // and matches the reference implementation's moof-relative fallback.
    let base_abs = traf.tfhd.base_data_offset.unwrap_or(moof_abs_orig);
    let mut ranges = Vec::new();
    let mut prev_end = 0u64;
    let mut has_prev = false;
    let mut abs_mode = false;
    let mut cur_abs = 0u64;
    let mut sample_index = 0u64;

    for (trun_index, trun) in traf.truns.iter().enumerate() {
        if let Some(offset) = trun.data_offset {
            cur_abs = add_signed_offset(base_abs, offset)?;
            abs_mode = true;
        } else if trun_index == 0 {
            if traf.tfhd.base_data_offset.is_some() {
                cur_abs = base_abs;
                abs_mode = true;
            } else {
                // No data_offset on the first run: treat the first sample as
                // starting at mdat payload byte zero and run sequentially.
                abs_mode = false;
            }
        }

        let count = trun.sample_count as usize;
        let default_size = match (
            &trun.sample_sizes,
            traf.tfhd.default_sample_size.or(trex_default_size),
        ) {
            (Some(_), _) => 0u32,
            (None, Some(size)) => size,
            (None, None) => {
                if trun.sample_count > 0 {
                    return Err(Mp4DecryptError::invalid(format!(
                        "trun {trun_index} has {count} samples but no sample-size source \
                         (missing per-sample sizes, tfhd default_sample_size, and trex default_sample_size)"
                    )));
                }
                0u32
            }
        };

        if let Some(sizes) = &trun.sample_sizes {
            if sizes.len() != count {
                return Err(Mp4DecryptError::invalid(
                    "trun sample-size table length does not match sample_count",
                ));
            }
        }

        for sample_in_trun in 0..count {
            let size = match &trun.sample_sizes {
                Some(sizes) => sizes[sample_in_trun],
                None => default_size,
            };
            let rel_offset = if abs_mode {
                if cur_abs < mdat_payload_abs_orig {
                    return Err(Mp4DecryptError::invalid(format!(
                        "sample {sample_index} offset precedes the mdat payload"
                    )));
                }
                cur_abs - mdat_payload_abs_orig
            } else {
                prev_end
            };

            if has_prev && rel_offset < prev_end {
                return Err(Mp4DecryptError::invalid(format!(
                    "overlapping or out-of-order sample {sample_index} in mdat payload"
                )));
            }

            let size_u64 = u64::from(size);
            let end = rel_offset.checked_add(size_u64).ok_or_else(|| {
                Mp4DecryptError::invalid(format!("sample {sample_index} end offset overflow"))
            })?;
            if end > mdat_payload_len {
                return Err(Mp4DecryptError::invalid(format!(
                    "sample {sample_index} range {rel_offset}..{end} exceeds mdat payload length {mdat_payload_len}"
                )));
            }

            ranges.push((rel_offset, size_u64));
            prev_end = end;
            has_prev = true;
            if abs_mode {
                cur_abs = cur_abs.checked_add(size_u64).ok_or_else(|| {
                    Mp4DecryptError::invalid("absolute sample offset overflow")
                })?;
            }
            sample_index = sample_index
                .checked_add(1)
                .ok_or_else(|| Mp4DecryptError::invalid("sample index overflow"))?;
        }
    }

    Ok(ranges)
}

/// Locate every `tfhd.base_data_offset` in `moof` and return the fragment-local
/// byte position of its 8-byte field together with its value shifted by
/// `init_len_delta`. Only offsets at or after the original init segment are
/// shifted; those bytes moved by a constant delta when the init was rewritten.
fn collect_shifted_base_data_offsets(
    moof: &BoxSlice<'_>,
    original_init_len: u64,
    init_len_delta: i128,
) -> Result<Vec<(usize, u64)>, Mp4DecryptError> {
    let mut patches = Vec::new();
    if init_len_delta == 0 {
        return Ok(patches);
    }
    let moof_header_len = moof
        .raw
        .len()
        .checked_sub(moof.payload.len())
        .ok_or_else(|| Mp4DecryptError::invalid("invalid moof header length"))?;
    let moof_children = parse_boxes(moof.payload, "moof")?;

    for traf in &moof_children {
        if traf.box_type != *b"traf" {
            continue;
        }
        let traf_header_len = traf
            .raw
            .len()
            .checked_sub(traf.payload.len())
            .ok_or_else(|| Mp4DecryptError::invalid("invalid traf header length"))?;
        let traf_children = parse_boxes(traf.payload, "traf")?;
        for tfhd in &traf_children {
            if tfhd.box_type != *b"tfhd" {
                continue;
            }
            let version_flags = read_u32(tfhd.payload, 0, "tfhd version/flags")?;
            if version_flags & 0x000001 == 0 {
                continue;
            }
            let old_base = read_u64(tfhd.payload, 8, "tfhd base_data_offset")?;
            if old_base < original_init_len {
                continue;
            }
            let shifted = i128::from(old_base) + init_len_delta;
            if shifted < 0 || shifted > i128::from(u64::MAX) {
                return Err(Mp4DecryptError::invalid(
                    "shifted tfhd base_data_offset is out of range",
                ));
            }
            let shifted = shifted as u64;
            if shifted == old_base {
                continue;
            }
            let tfhd_header_len = tfhd
                .raw
                .len()
                .checked_sub(tfhd.payload.len())
                .ok_or_else(|| Mp4DecryptError::invalid("invalid tfhd header length"))?;
            let field_offset = moof
                .offset
                .checked_add(moof_header_len)
                .and_then(|v| v.checked_add(traf.offset))
                .and_then(|v| v.checked_add(traf_header_len))
                .and_then(|v| v.checked_add(tfhd.offset))
                .and_then(|v| v.checked_add(tfhd_header_len))
                .and_then(|v| v.checked_add(8))
                .ok_or_else(|| {
                    Mp4DecryptError::invalid("tfhd base_data_offset position overflow")
                })?;
            patches.push((field_offset, shifted));
        }
    }

    Ok(patches)
}

/// Rewrites the movie, track and media duration fields of a fragmented-MP4
/// initialization segment without changing any box sizes. Apple's HLS init
/// leaves these durations at zero; filling in the playlist duration lets
/// Symphonia report the real track length (and enables native near-end
/// handover/prefetching).
pub fn patch_duration(init: &[u8], duration_sec: f64) -> Result<Vec<u8>, Mp4DecryptError> {
    let mut out = init.to_vec();
    if !duration_sec.is_finite() || duration_sec <= 0.0 {
        return Ok(out);
    }
    let top = parse_boxes(init, "init segment")?;
    let Some(moov) = top.iter().copied().find(|b| b.box_type == *b"moov") else {
        return Ok(out);
    };
    let moov_header = moov.raw.len().saturating_sub(moov.payload.len());
    let moov_payload_abs = moov.offset + moov_header;
    let children = parse_boxes(moov.payload, "moov")?;

    let mut movie_timescale: Option<u32> = None;
    for child in &children {
        if child.box_type == *b"mvhd" && child.payload.len() >= 20 {
            if let Some((ts, _, _)) = fullbox_timescale_duration(child.payload) {
                movie_timescale = Some(ts);
                break;
            }
        }
    }
    let movie_ts = movie_timescale.unwrap_or(1000).max(1);
    let mut patches: Vec<(usize, u8, u64)> = Vec::new();

    for child in &children {
        let child_header = child.raw.len().saturating_sub(child.payload.len());
        let payload_abs = moov_payload_abs + child.offset + child_header;
        match &child.box_type {
            b"mvhd" => {
                if let Some((ts, rel, width)) = fullbox_timescale_duration(child.payload) {
                    let value = scaled_duration(duration_sec, ts);
                    patches.push((payload_abs + rel, width, value));
                }
            }
            b"mehd" => {
                if let Some((rel, width)) = fullbox_fragment_duration(child.payload) {
                    let value = scaled_duration(duration_sec, movie_ts);
                    patches.push((payload_abs + rel, width, value));
                }
            }
            b"mvex" => {
                if let Ok(mvex_children) = parse_boxes(child.payload, "mvex") {
                    for sub in &mvex_children {
                        if sub.box_type != *b"mehd" {
                            continue;
                        }
                        let sub_header = sub.raw.len().saturating_sub(sub.payload.len());
                        let sub_abs = payload_abs + sub.offset + sub_header;
                        if let Some((rel, width)) =
                            fullbox_fragment_duration(sub.payload)
                        {
                            let value = scaled_duration(duration_sec, movie_ts);
                            patches.push((sub_abs + rel, width, value));
                        }
                    }
                }
            }
            b"trak" => {
                let Ok(trak_children) = parse_boxes(child.payload, "trak") else {
                    continue;
                };
                for tk in &trak_children {
                    let tk_header = tk.raw.len().saturating_sub(tk.payload.len());
                    let tk_abs = payload_abs + tk.offset + tk_header;
                    if tk.box_type == *b"tkhd" {
                        if let Some((rel, width)) = tkhd_duration(tk.payload) {
                            let value = scaled_duration(duration_sec, movie_ts);
                            patches.push((tk_abs + rel, width, value));
                        }
                    } else if tk.box_type == *b"mdia" {
                        let Ok(mdia_children) = parse_boxes(tk.payload, "mdia") else {
                            continue;
                        };
                        for md in &mdia_children {
                            if md.box_type != *b"mdhd" {
                                continue;
                            }
                            let md_header = md.raw.len().saturating_sub(md.payload.len());
                            let md_abs = tk_abs + md.offset + md_header;
                            if let Some((ts, rel, width)) =
                                fullbox_timescale_duration(md.payload)
                            {
                                let value = scaled_duration(duration_sec, ts.max(1));
                                patches.push((md_abs + rel, width, value));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for (offset, width, value) in patches {
        if width == 8 {
            let field = out
                .get_mut(offset..offset + 8)
                .ok_or_else(|| Mp4DecryptError::invalid("duration field exceeds init segment"))?;
            field.copy_from_slice(&value.to_be_bytes());
        } else {
            let clamped = value.min(u64::from(u32::MAX)) as u32;
            let field = out
                .get_mut(offset..offset + 4)
                .ok_or_else(|| Mp4DecryptError::invalid("duration field exceeds init segment"))?;
            field.copy_from_slice(&clamped.to_be_bytes());
        }
    }
    Ok(out)
}

fn scaled_duration(duration_sec: f64, timescale: u32) -> u64 {
    let scaled = (duration_sec * f64::from(timescale)).round();
    if scaled.is_finite() && scaled > 0.0 {
        scaled.min(u64::MAX as f64) as u64
    } else {
        0
    }
}

fn fullbox_timescale_duration(payload: &[u8]) -> Option<(u32, usize, u8)> {
    let version = *payload.first()?;
    if version == 1 {
        if payload.len() < 32 {
            return None;
        }
        let timescale = u32::from_be_bytes(payload[20..24].try_into().ok()?);
        Some((timescale, 24, 8))
    } else {
        if payload.len() < 20 {
            return None;
        }
        let timescale = u32::from_be_bytes(payload[12..16].try_into().ok()?);
        Some((timescale, 16, 4))
    }
}

fn tkhd_duration(payload: &[u8]) -> Option<(usize, u8)> {
    let version = *payload.first()?;
    if version == 1 {
        (payload.len() >= 36).then_some((28, 8))
    } else {
        (payload.len() >= 24).then_some((20, 4))
    }
}

fn fullbox_fragment_duration(payload: &[u8]) -> Option<(usize, u8)> {
    let version = *payload.first()?;
    if version == 1 {
        (payload.len() >= 12).then_some((4, 8))
    } else {
        (payload.len() >= 8).then_some((4, 4))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockEncrypt, KeyInit};
    use aes::Aes128;
    use crate::am_native::fmp4::FairPlayKey;

    const TEST_KEY: [u8; 16] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    const TEST_IV: [u8; 16] = [
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
        0x2e, 0x2f,
    ];

    fn test_key() -> FairPlayKey {
        FairPlayKey::new(TEST_KEY, TEST_IV)
    }

    fn encrypt_sample_cbc(key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
        let aligned = plaintext.len() & !15usize;
        let mut out = plaintext.to_vec();
        if aligned == 0 {
            return out;
        }
        let cipher = Aes128::new_from_slice(key).expect("test AES key");
        let mut prev = *iv;
        for chunk in out[..aligned].chunks_exact_mut(16) {
            let mut block = [0u8; 16];
            for i in 0..16 {
                block[i] = chunk[i] ^ prev[i];
            }
            let mut generic = aes::cipher::generic_array::GenericArray::clone_from_slice(&block);
            cipher.encrypt_block(&mut generic);
            for i in 0..16 {
                chunk[i] = generic[i];
            }
            prev.copy_from_slice(chunk);
        }
        out
    }

    fn mp4_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        out.extend_from_slice(box_type);
        out.extend_from_slice(payload);
        out
    }

    fn full_box(box_type: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
        let version_flags = (u32::from(version) << 24) | (flags & 0x00FF_FFFF);
        let mut payload = Vec::with_capacity(4 + body.len());
        payload.extend_from_slice(&version_flags.to_be_bytes());
        payload.extend_from_slice(body);
        mp4_box(box_type, &payload)
    }

    fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for part in parts {
            out.extend_from_slice(part);
        }
        out
    }

    fn ftyp_box() -> Vec<u8> {
        mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2")
    }

    fn mvhd_box(timescale: u32) -> Vec<u8> {
        let mut body = vec![0u8; 96];
        body[8..12].copy_from_slice(&timescale.to_be_bytes());
        full_box(b"mvhd", 0, 0, &body)
    }

    fn tkhd_box(track_id: u32) -> Vec<u8> {
        let mut body = vec![0u8; 80];
        body[8..12].copy_from_slice(&track_id.to_be_bytes());
        full_box(b"tkhd", 0, 0x000007, &body)
    }

    fn mdhd_box(timescale: u32) -> Vec<u8> {
        let mut body = vec![0u8; 20];
        body[8..12].copy_from_slice(&timescale.to_be_bytes());
        full_box(b"mdhd", 0, 0, &body)
    }

    fn hdlr_box(handler: &[u8; 4]) -> Vec<u8> {
        let mut body = vec![0u8; 26];
        body[4..8].copy_from_slice(handler);
        body[20..26].copy_from_slice(b"Sound\0");
        full_box(b"hdlr", 0, 0, &body)
    }

    fn audio_sample_entry(entry_type: &[u8; 4], children: &[Vec<u8>]) -> Vec<u8> {
        let mut fixed = vec![0u8; 28];
        fixed[6..8].copy_from_slice(&1u16.to_be_bytes());
        fixed[8..10].copy_from_slice(&0u16.to_be_bytes());
        fixed[16..18].copy_from_slice(&2u16.to_be_bytes());
        fixed[18..20].copy_from_slice(&16u16.to_be_bytes());
        fixed[24..28].copy_from_slice(&(44_100u32 << 16).to_be_bytes());
        let mut payload = fixed;
        for child in children {
            payload.extend_from_slice(child);
        }
        mp4_box(entry_type, &payload)
    }

    fn alac_entry() -> Vec<u8> {
        audio_sample_entry(b"alac", &[mp4_box(b"alac", &[0u8; 24])])
    }

    fn tenc_box(iv: &[u8; 16]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0, 0, 1, 0]); // reserved, crypt/skip, isProtected, per-sample IV size
        body.extend_from_slice(&[0x11; 16]); // default KID
        body.push(16); // constant IV size
        body.extend_from_slice(iv);
        full_box(b"tenc", 0, 0, &body)
    }

    fn sinf_box(codec: &[u8; 4], scheme: &[u8; 4], iv: &[u8; 16]) -> Vec<u8> {
        let frma = mp4_box(b"frma", codec);
        let mut schm_payload = Vec::new();
        schm_payload.extend_from_slice(&[0u8; 4]);
        schm_payload.extend_from_slice(scheme);
        schm_payload.extend_from_slice(&0x0001_0000u32.to_be_bytes());
        let schm = mp4_box(b"schm", &schm_payload);
        let schi = mp4_box(b"schi", &tenc_box(iv));
        mp4_box(b"sinf", &concat(&[frma, schm, schi]))
    }

    fn enca_alac_entry(iv: &[u8; 16], scheme: &[u8; 4]) -> Vec<u8> {
        audio_sample_entry(
            b"enca",
            &[mp4_box(b"alac", &[0u8; 24]), sinf_box(b"alac", scheme, iv)],
        )
    }

    fn stsd_box(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0u8; 4]);
        payload.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for entry in entries {
            payload.extend_from_slice(entry);
        }
        mp4_box(b"stsd", &payload)
    }

    fn trak_box(
        track_id: u32,
        timescale: u32,
        stsd: Vec<u8>,
        extra_stbl: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut stbl_children = vec![stsd];
        stbl_children.extend(extra_stbl.iter().cloned());
        let stbl = mp4_box(b"stbl", &concat(&stbl_children));
        let minf = mp4_box(b"minf", &stbl);
        let mdia = mp4_box(
            b"mdia",
            &concat(&[mdhd_box(timescale), hdlr_box(b"soun"), minf]),
        );
        mp4_box(b"trak", &concat(&[tkhd_box(track_id), mdia]))
    }

    fn trex_box(track_id: u32, desc_index: u32, default_sample_size: u32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&track_id.to_be_bytes());
        body.extend_from_slice(&desc_index.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&default_sample_size.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        full_box(b"trex", 0, 0, &body)
    }

    fn build_init(
        track_id: u32,
        timescale: u32,
        entries: &[Vec<u8>],
        extra_stbl: &[Vec<u8>],
        trex_desc_index: Option<u32>,
        trex_default_sample_size: u32,
    ) -> Vec<u8> {
        let mut moov_parts = vec![mvhd_box(timescale)];
        moov_parts.push(trak_box(
            track_id,
            timescale,
            stsd_box(entries),
            extra_stbl,
        ));
        if let Some(desc_index) = trex_desc_index {
            let mvex = mp4_box(
                b"mvex",
                &trex_box(track_id, desc_index, trex_default_sample_size),
            );
            moov_parts.push(mvex);
        }
        concat(&[ftyp_box(), mp4_box(b"moov", &concat(&moov_parts))])
    }

    fn inspect_stsd_entries(data: &[u8]) -> (u32, Vec<[u8; 4]>) {
        let top = parse_boxes(data, "test init").expect("valid top-level init boxes");
        let moov = top
            .iter()
            .copied()
            .find(|b| b.box_type == *b"moov")
            .expect("moov");
        let children = parse_boxes(moov.payload, "moov").expect("valid moov");
        let trak = children
            .iter()
            .copied()
            .find(|b| b.box_type == *b"trak")
            .expect("trak");
        let stsd = find_path(&trak, &[b"mdia", b"minf", b"stbl", b"stsd"])
            .expect("valid path")
            .expect("stsd");
        let (count, entries) = parse_stsd_entries(&stsd).expect("valid stsd");
        (count, entries.iter().map(|entry| entry.box_type).collect())
    }

    fn inspect_trex_desc_index(data: &[u8]) -> Option<u32> {
        let top = parse_boxes(data, "test init").expect("valid top-level init boxes");
        let moov = top.iter().copied().find(|b| b.box_type == *b"moov")?;
        let children = parse_boxes(moov.payload, "moov").ok()?;
        let mvex = find_child(&children, b"mvex")?;
        let mvex_children = parse_boxes(mvex.payload, "mvex").ok()?;
        let trex = find_child(&mvex_children, b"trex")?;
        read_u32(trex.payload, 8, "trex desc index").ok()
    }

    fn first_mdat_payload<'a>(data: &'a [u8]) -> &'a [u8] {
        let boxes = parse_boxes(data, "test fragment").expect("valid fragment boxes");
        boxes
            .into_iter()
            .find(|b| b.box_type == *b"mdat")
            .expect("mdat")
            .payload
    }

    fn tfhd_box(
        track_id: u32,
        default_sample_size: Option<u32>,
        base_data_offset: Option<u64>,
    ) -> Vec<u8> {
        let mut flags = 0u32;
        if base_data_offset.is_some() {
            flags |= 0x000001;
        }
        if default_sample_size.is_some() {
            flags |= 0x000010;
        }
        if base_data_offset.is_none() {
            flags |= 0x020000; // default-base-is-moof
        }
        let mut body = Vec::new();
        body.extend_from_slice(&track_id.to_be_bytes());
        if let Some(base) = base_data_offset {
            body.extend_from_slice(&base.to_be_bytes());
        }
        if let Some(size) = default_sample_size {
            body.extend_from_slice(&size.to_be_bytes());
        }
        full_box(b"tfhd", 0, flags, &body)
    }

    fn trun_sizes_box(data_offset: Option<i32>, sizes: &[u32]) -> Vec<u8> {
        let mut flags = 0x000200u32;
        if data_offset.is_some() {
            flags |= 0x000001;
        }
        let mut body = Vec::new();
        body.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
        if let Some(offset) = data_offset {
            body.extend_from_slice(&offset.to_be_bytes());
        }
        for size in sizes {
            body.extend_from_slice(&size.to_be_bytes());
        }
        full_box(b"trun", 0, flags, &body)
    }

    fn trun_default_box(data_offset: Option<i32>, count: u32) -> Vec<u8> {
        let mut flags = 0u32;
        if data_offset.is_some() {
            flags |= 0x000001;
        }
        let mut body = Vec::new();
        body.extend_from_slice(&count.to_be_bytes());
        if let Some(offset) = data_offset {
            body.extend_from_slice(&offset.to_be_bytes());
        }
        full_box(b"trun", 0, flags, &body)
    }

    #[derive(Clone, Copy)]
    enum BaseMode {
        DefaultBaseIsMoof,
        ExplicitBaseDataOffset,
    }

    fn build_fragment(
        track_id: u32,
        sequence: u32,
        samples: &[Vec<u8>],
        trun_sizes: bool,
        tfhd_default_size: Option<u32>,
        base_mode: BaseMode,
        original_init_len: usize,
    ) -> Vec<u8> {
        let mdat_payload = concat(samples);
        let mdat = mp4_box(b"mdat", &mdat_payload);
        let mfhd = full_box(b"mfhd", 0, 0, &sequence.to_be_bytes());
        let base_data_offset = match base_mode {
            BaseMode::DefaultBaseIsMoof => None,
            BaseMode::ExplicitBaseDataOffset => Some(original_init_len as u64),
        };
        let tfhd = tfhd_box(track_id, tfhd_default_size, base_data_offset);
        let sizes: Vec<u32> = samples.iter().map(|sample| sample.len() as u32).collect();
        let make_trun = |offset: i32| {
            if trun_sizes {
                trun_sizes_box(Some(offset), &sizes)
            } else {
                trun_default_box(Some(offset), samples.len() as u32)
            }
        };
        let placeholder = make_trun(0);
        let moof_len = 8 + mfhd.len() + 8 + tfhd.len() + placeholder.len();
        let data_offset = i32::try_from(moof_len + 8).expect("test offset fits i32");
        let trun = make_trun(data_offset);
        let traf = mp4_box(b"traf", &concat(&[tfhd, trun]));
        let moof = mp4_box(b"moof", &concat(&[mfhd, traf]));
        assert_eq!(moof.len(), moof_len);
        concat(&[moof, mdat])
    }

    fn build_two_trun_fragment(
        track_id: u32,
        first_sizes: &[u32],
        second_sizes: &[u32],
        mdat_payload: &[u8],
    ) -> Vec<u8> {
        let mfhd = full_box(b"mfhd", 0, 0, &1u32.to_be_bytes());
        let tfhd = tfhd_box(track_id, None, None);
        let first_placeholder = trun_sizes_box(Some(0), first_sizes);
        let second = trun_sizes_box(None, second_sizes);
        let moof_len =
            8 + mfhd.len() + 8 + tfhd.len() + first_placeholder.len() + second.len();
        let first_offset = i32::try_from(moof_len + 8).expect("test offset fits i32");
        let first = trun_sizes_box(Some(first_offset), first_sizes);
        let traf = mp4_box(b"traf", &concat(&[tfhd, first, second]));
        let moof = mp4_box(b"moof", &concat(&[mfhd, traf]));
        assert_eq!(moof.len(), moof_len);
        let mdat = mp4_box(b"mdat", mdat_payload);
        concat(&[moof, mdat])
    }

    fn build_multi_traf_fragment(
        target_track_id: u32,
        other_track_id: u32,
        other_samples: &[Vec<u8>],
        target_samples: &[Vec<u8>],
    ) -> Vec<u8> {
        let other_payload = concat(other_samples);
        let target_payload = concat(target_samples);
        let mut mdat_payload = other_payload.clone();
        mdat_payload.extend_from_slice(&target_payload);
        let mfhd = full_box(b"mfhd", 0, 0, &1u32.to_be_bytes());
        let tfhd_other = tfhd_box(other_track_id, None, None);
        let tfhd_target = tfhd_box(target_track_id, None, None);
        let other_sizes: Vec<u32> = other_samples
            .iter()
            .map(|sample| sample.len() as u32)
            .collect();
        let target_sizes: Vec<u32> = target_samples
            .iter()
            .map(|sample| sample.len() as u32)
            .collect();
        let other_placeholder = trun_sizes_box(Some(0), &other_sizes);
        let target_placeholder = trun_sizes_box(Some(0), &target_sizes);
        let moof_len = 8
            + mfhd.len()
            + 8
            + tfhd_other.len()
            + other_placeholder.len()
            + 8
            + tfhd_target.len()
            + target_placeholder.len();
        let payload_offset = i32::try_from(moof_len + 8).expect("test offset fits i32");
        let target_offset = payload_offset
            + i32::try_from(other_payload.len()).expect("test payload len fits i32");
        let trun_other = trun_sizes_box(Some(payload_offset), &other_sizes);
        let trun_target = trun_sizes_box(Some(target_offset), &target_sizes);
        let traf_other = mp4_box(b"traf", &concat(&[tfhd_other, trun_other]));
        let traf_target = mp4_box(b"traf", &concat(&[tfhd_target, trun_target]));
        let moof = mp4_box(b"moof", &concat(&[mfhd, traf_other, traf_target]));
        assert_eq!(moof.len(), moof_len);
        let mdat = mp4_box(b"mdat", &mdat_payload);
        concat(&[moof, mdat])
    }

    fn plaintext_samples() -> Vec<Vec<u8>> {
        let mut first = vec![0u8; 37];
        for (i, byte) in first.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let second: Vec<u8> = (0..16).map(|i| 0xa0u8 ^ i).collect();
        vec![first, second]
    }

    fn encrypted_fragment_samples(
        samples: &[Vec<u8>],
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let encrypted = samples
            .iter()
            .map(|sample| encrypt_sample_cbc(&TEST_KEY, &TEST_IV, sample))
            .collect();
        (samples.to_vec(), encrypted)
    }

    #[test]
    fn multi_track_init_selects_audio_track() {
        let video_stsd = stsd_box(&[audio_sample_entry(b"avc1", &[])]);
        let video_mdia = mp4_box(
            b"mdia",
            &concat(&[
                mdhd_box(90_000),
                hdlr_box(b"vide"),
                mp4_box(b"minf", &mp4_box(b"stbl", &video_stsd)),
            ]),
        );
        let video_trak = mp4_box(
            b"trak",
            &concat(&[tkhd_box(2), video_mdia]),
        );
        let audio_trak = trak_box(
            5,
            48_000,
            stsd_box(&[enca_alac_entry(&TEST_IV, b"cbcs")]),
            &[],
        );
        let moov = mp4_box(
            b"moov",
            &concat(&[
                mvhd_box(48_000),
                video_trak,
                audio_trak,
                mp4_box(b"mvex", &trex_box(5, 2, 0)),
            ]),
        );
        let init = concat(&[ftyp_box(), moov]);
        let prepared = prepare_init(&init).expect("multi-track init prepares");
        assert_eq!(prepared.track_id, 5);
        assert_eq!(prepared.codec, "alac");
        assert_eq!(prepared.scheme, "cbcs");
        assert!(prepared.encrypted);
        assert_eq!(prepared.timescale, 48_000);
    }

    #[test]
    fn clear_init_and_fragment_roundtrip_unchanged() {
        let init = build_init(1, 44_100, &[alac_entry()], &[], Some(1), 0);
        let prepared = prepare_init(&init).expect("clear init prepares");
        assert!(!prepared.encrypted);
        assert_eq!(prepared.codec, "alac");
        assert_eq!(prepared.scheme, "");
        assert_eq!(prepared.track_id, 1);
        assert_eq!(prepared.timescale, 44_100);
        assert_eq!(prepared.bytes, init);

        let samples = plaintext_samples();
        let fragment = build_fragment(
            1,
            1,
            &samples,
            true,
            None,
            BaseMode::DefaultBaseIsMoof,
            init.len(),
        );
        let expected = concat(&[init.clone(), fragment.clone()]);

        let decrypted = decrypt_fmp4(&init, std::slice::from_ref(&fragment), Some(&test_key()))
            .expect("clear decrypt is passthrough");
        assert_eq!(decrypted, expected);

        let decrypted_none = decrypt_fmp4(&init, std::slice::from_ref(&fragment), None)
            .expect("clear decrypt with no key is passthrough");
        assert_eq!(decrypted_none, expected);
    }

    #[test]
    fn encrypted_alac_init_is_rewritten_to_plaintext() {
        let init = build_init(
            7,
            48_000,
            &[
                enca_alac_entry(&TEST_IV, b"cbcs"),
                alac_entry(),
                alac_entry(),
            ],
            &[],
            Some(2),
            0,
        );
        let prepared = prepare_init(&init).expect("encrypted init prepares");
        assert!(prepared.encrypted);
        assert_eq!(prepared.track_id, 7);
        assert_eq!(prepared.timescale, 48_000);
        assert_eq!(prepared.codec, "alac");
        assert_eq!(prepared.scheme, "cbcs");

        let (count, entries) = inspect_stsd_entries(&prepared.bytes);
        assert_eq!(count, 1);
        assert_eq!(entries, vec![*b"alac"]);
        assert_eq!(inspect_trex_desc_index(&prepared.bytes), Some(1));
        assert!(!prepared
            .bytes
            .windows(4)
            .any(|window| window == b"sinf"));

        // Rewriting the already-plaintext init must be a clear no-op.
        let second = prepare_init(&prepared.bytes).expect("rewritten init is valid");
        assert!(!second.encrypted);
        assert_eq!(second.codec, "alac");
        assert_eq!(second.bytes, prepared.bytes);
    }

    #[test]
    fn scheme_is_preserved_from_schm() {
        for scheme in [b"cbcs", b"cenc", b"cbc1", b"cbc2"] {
            let init = build_init(
                1,
                44_100,
                &[enca_alac_entry(&TEST_IV, scheme)],
                &[],
                Some(1),
                0,
            );
            let prepared = prepare_init(&init).expect("encrypted init prepares");
            assert!(prepared.encrypted);
            assert_eq!(prepared.codec, "alac");
            assert_eq!(prepared.scheme, String::from_utf8_lossy(scheme));
            let (count, entries) = inspect_stsd_entries(&prepared.bytes);
            assert_eq!(count, 1);
            assert_eq!(entries, vec![*b"alac"]);
        }
    }

    #[test]
    fn encrypted_alac_fragments_decrypt_samples_and_tails() {
        let init = build_init(
            1,
            44_100,
            &[enca_alac_entry(&TEST_IV, b"cbcs"), alac_entry()],
            &[],
            Some(2),
            0,
        );
        let prepared = prepare_init(&init).expect("encrypted init prepares");
        assert!(prepared.encrypted);

        let (plain, cipher) = encrypted_fragment_samples(&plaintext_samples());
        let first = build_fragment(
            1,
            1,
            &cipher[..1],
            true,
            None,
            BaseMode::DefaultBaseIsMoof,
            init.len(),
        );
        let second = build_fragment(
            1,
            2,
            &cipher[1..],
            true,
            None,
            BaseMode::DefaultBaseIsMoof,
            init.len(),
        );

        let output = decrypt_fmp4(
            &init,
            &[first.clone(), second.clone()],
            Some(&test_key()),
        )
        .expect("decrypt succeeds");
        assert_eq!(
            output.len(),
            prepared.bytes.len() + first.len() + second.len()
        );
        assert_eq!(&output[..prepared.bytes.len()], prepared.bytes.as_slice());
        let fragments_part = &output[prepared.bytes.len()..];
        let first_out = &fragments_part[..first.len()];
        let second_out = &fragments_part[first.len()..];
        assert_eq!(first_mdat_payload(first_out), concat(&plain[..1]).as_slice());
        assert_eq!(first_mdat_payload(second_out), concat(&plain[1..]).as_slice());

        // All top-level output boxes must have consistent lengths.
        parse_boxes(&output, "test output").expect("output boxes are valid");
    }

    #[test]
    fn key_none_copies_fragments_unchanged_with_rewritten_init() {
        let init = build_init(
            1,
            44_100,
            &[enca_alac_entry(&TEST_IV, b"cbcs")],
            &[],
            Some(1),
            0,
        );
        let prepared = prepare_init(&init).expect("encrypted init prepares");
        let (_, cipher) = encrypted_fragment_samples(&plaintext_samples());
        let fragment = build_fragment(
            1,
            1,
            &cipher,
            true,
            None,
            BaseMode::DefaultBaseIsMoof,
            init.len(),
        );
        let output = decrypt_fmp4(&init, std::slice::from_ref(&fragment), None)
            .expect("keyless copy succeeds");
        assert_eq!(&output[..prepared.bytes.len()], prepared.bytes.as_slice());
        assert_eq!(&output[prepared.bytes.len()..], fragment.as_slice());
    }

    #[test]
    fn tfhd_default_and_trex_default_sample_sizes_are_used() {
        let plain_sample: Vec<u8> = (0..32).map(|i| 0x40u8 ^ i).collect();
        let cipher_sample = encrypt_sample_cbc(&TEST_KEY, &TEST_IV, &plain_sample);
        let samples = vec![cipher_sample.clone()];

        // Default comes from tfhd.default_sample_size.
        let init_tfhd = build_init(1, 44_100, &[enca_alac_entry(&TEST_IV, b"cbcs")], &[], Some(1), 0);
        let frag_tfhd = build_fragment(
            1,
            1,
            &samples,
            false,
            Some(cipher_sample.len() as u32),
            BaseMode::DefaultBaseIsMoof,
            init_tfhd.len(),
        );
        let out = decrypt_fmp4(&init_tfhd, &[frag_tfhd], Some(&test_key())).unwrap();
        let prepared = prepare_init(&init_tfhd).unwrap();
        assert_eq!(first_mdat_payload(&out[prepared.bytes.len()..]), plain_sample.as_slice());

        // Default comes from moov/mvex/trex.default_sample_size.
        let init_trex = build_init(
            1,
            44_100,
            &[enca_alac_entry(&TEST_IV, b"cbcs")],
            &[],
            Some(1),
            cipher_sample.len() as u32,
        );
        let frag_trex = build_fragment(
            1,
            1,
            &samples,
            false,
            None,
            BaseMode::DefaultBaseIsMoof,
            init_trex.len(),
        );
        let out = decrypt_fmp4(&init_trex, &[frag_trex], Some(&test_key())).unwrap();
        let prepared = prepare_init(&init_trex).unwrap();
        assert_eq!(first_mdat_payload(&out[prepared.bytes.len()..]), plain_sample.as_slice());
    }

    #[test]
    fn sequential_trun_without_data_offset_continues_after_previous_run() {
        let plain = vec![
            (0..24).map(|i| i as u8).collect::<Vec<u8>>(),
            (0..16).map(|i| 0x80u8 ^ i).collect::<Vec<u8>>(),
            (0..20).map(|i| 0x55u8.wrapping_add(i)).collect::<Vec<u8>>(),
        ];
        let cipher: Vec<Vec<u8>> = plain
            .iter()
            .map(|sample| encrypt_sample_cbc(&TEST_KEY, &TEST_IV, sample))
            .collect();
        let first_sizes = [plain[0].len() as u32, plain[1].len() as u32];
        let second_sizes = [plain[2].len() as u32];
        let fragment =
            build_two_trun_fragment(1, &first_sizes, &second_sizes, &concat(&cipher));

        let init = build_init(1, 44_100, &[enca_alac_entry(&TEST_IV, b"cbcs")], &[], Some(1), 0);
        let prepared = prepare_init(&init).unwrap();
        let out = decrypt_fmp4(&init, &[fragment], Some(&test_key())).unwrap();
        assert_eq!(first_mdat_payload(&out[prepared.bytes.len()..]), concat(&plain).as_slice());
    }

    #[test]
    fn explicit_base_data_offset_uses_original_absolute_layout() {
        let init = build_init(1, 44_100, &[enca_alac_entry(&TEST_IV, b"cbcs")], &[], Some(1), 0);
        let prepared = prepare_init(&init).unwrap();
        assert!(prepared.bytes.len() < init.len());
        let (plain, cipher) = encrypted_fragment_samples(&plaintext_samples());
        let fragment = build_fragment(
            1,
            1,
            &cipher,
            true,
            None,
            BaseMode::ExplicitBaseDataOffset,
            init.len(),
        );
        let out = decrypt_fmp4(&init, &[fragment], Some(&test_key())).unwrap();
        let out_fragment = &out[prepared.bytes.len()..];
        assert_eq!(first_mdat_payload(out_fragment), concat(&plain).as_slice());

        // The explicit absolute anchor must be shifted to the rewritten output
        // layout so the resulting fMP4 stays valid for demuxers.
        let boxes = parse_boxes(out_fragment, "output fragment").unwrap();
        let moof = boxes.iter().find(|b| b.box_type == *b"moof").unwrap();
        let moof_children = parse_boxes(moof.payload, "moof").unwrap();
        let traf = moof_children.iter().find(|b| b.box_type == *b"traf").unwrap();
        let traf_children = parse_boxes(traf.payload, "traf").unwrap();
        let tfhd = traf_children.iter().find(|b| b.box_type == *b"tfhd").unwrap();
        let version_flags = read_u32(tfhd.payload, 0, "tfhd flags").unwrap();
        assert_eq!(version_flags & 0x000001, 0x000001);
        assert_eq!(
            read_u64(tfhd.payload, 8, "tfhd base_data_offset").unwrap(),
            prepared.bytes.len() as u64
        );
    }

    #[test]
    fn multiple_trafs_only_decrypt_selected_track() {
        let init = build_init(1, 44_100, &[enca_alac_entry(&TEST_IV, b"cbcs")], &[], Some(1), 0);
        let prepared = prepare_init(&init).unwrap();
        let other = vec![vec![0x99u8; 32], vec![0x88u8; 16]];
        let target_plain = plaintext_samples();
        let target_cipher: Vec<Vec<u8>> = target_plain
            .iter()
            .map(|sample| encrypt_sample_cbc(&TEST_KEY, &TEST_IV, sample))
            .collect();
        let fragment =
            build_multi_traf_fragment(1, 2, &other, &target_cipher);
        let out = decrypt_fmp4(&init, &[fragment], Some(&test_key())).unwrap();
        let mut expected = concat(&other);
        expected.extend_from_slice(&concat(&target_plain));
        assert_eq!(first_mdat_payload(&out[prepared.bytes.len()..]), expected.as_slice());
    }

    #[test]
    fn encryption_sample_groups_and_pssh_are_filtered() {
        let sbgp_seig = {
            let mut body = Vec::new();
            body.extend_from_slice(b"seig");
            body.extend_from_slice(&0u32.to_be_bytes());
            full_box(b"sbgp", 0, 0, &body)
        };
        let sgpd_roll = {
            let mut body = Vec::new();
            body.extend_from_slice(b"roll");
            body.extend_from_slice(&0u32.to_be_bytes());
            full_box(b"sgpd", 0, 0, &body)
        };
        let init = build_init(
            1,
            44_100,
            &[alac_entry()],
            &[sbgp_seig, sgpd_roll],
            Some(1),
            0,
        );
        let prepared = prepare_init(&init).expect("init prepares");
        assert!(!prepared.encrypted);
        assert!(!prepared
            .bytes
            .windows(4)
            .any(|window| window == b"seig"));
        assert!(prepared.bytes.windows(4).any(|window| window == b"roll"));
        let top = parse_boxes(&prepared.bytes, "rewritten init").unwrap();
        assert!(!top.is_empty());
    }

    #[test]
    fn malformed_and_truncated_inputs_return_errors() {
        assert!(matches!(prepare_init(&[]), Err(Mp4DecryptError::Invalid(_))));

        let no_moov = ftyp_box();
        assert!(matches!(prepare_init(&no_moov), Err(Mp4DecryptError::Invalid(_))));

        let mut bad_size = ftyp_box();
        bad_size[0..4].copy_from_slice(&4u32.to_be_bytes());
        assert!(matches!(prepare_init(&bad_size), Err(Mp4DecryptError::Invalid(_))));

        let huge = [0xffu8, 0xff, 0xff, 0xff, b'f', b't', b'y', b'p'];
        assert!(matches!(prepare_init(&huge), Err(Mp4DecryptError::Invalid(_))));

        let trailing = vec![0u8, 1, 2];
        assert!(matches!(prepare_init(&trailing), Err(Mp4DecryptError::Invalid(_))));

        let init = build_init(1, 44_100, &[enca_alac_entry(&TEST_IV, b"cbcs")], &[], Some(1), 0);
        let truncated_init = &init[..init.len() - 5];
        assert!(matches!(
            prepare_init(truncated_init),
            Err(Mp4DecryptError::Invalid(_))
        ));

        // mdat without a preceding moof.
        let stray_mdat = mp4_box(b"mdat", b"abcd");
        assert!(matches!(
            decrypt_fmp4(&init, &[stray_mdat], Some(&test_key())),
            Err(Mp4DecryptError::Invalid(_))
        ));

        // moof without an mdat.
        let samples = vec![vec![0u8; 32]];
        let fragment = build_fragment(
            1,
            1,
            &samples,
            true,
            None,
            BaseMode::DefaultBaseIsMoof,
            init.len(),
        );
        let boxes = parse_boxes(&fragment, "test fragment").unwrap();
        let moof_only = boxes
            .iter()
            .find(|b| b.box_type == *b"moof")
            .expect("moof")
            .raw
            .to_vec();
        assert!(matches!(
            decrypt_fmp4(&init, &[moof_only], Some(&test_key())),
            Err(Mp4DecryptError::Invalid(_))
        ));

        // Truncated fragment box.
        let truncated_fragment = &fragment[..fragment.len() - 3];
        assert!(matches!(
            decrypt_fmp4(&init, &[truncated_fragment.to_vec()], Some(&test_key())),
            Err(Mp4DecryptError::Invalid(_))
        ));

        // Sample range extends beyond mdat payload.
        let mfhd = full_box(b"mfhd", 0, 0, &1u32.to_be_bytes());
        let tfhd = tfhd_box(1, None, None);
        let bad_trun = trun_sizes_box(Some(0), &[100u32]);
        let moof_len = 8 + mfhd.len() + 8 + tfhd.len() + bad_trun.len();
        let offset = i32::try_from(moof_len + 8).unwrap();
        let trun = trun_sizes_box(Some(offset), &[100u32]);
        let traf = mp4_box(b"traf", &concat(&[tfhd, trun]));
        let moof = mp4_box(b"moof", &concat(&[mfhd, traf]));
        let fragment = concat(&[moof, mp4_box(b"mdat", b"short")]);
        assert!(matches!(
            decrypt_fmp4(&init, &[fragment], Some(&test_key())),
            Err(Mp4DecryptError::Invalid(_))
        ));
    }

    #[test]
    fn patch_duration_fills_mvhd_tkhd_and_mdhd() {
        let mut mvhd_body = vec![0u8; 16];
        mvhd_body[8..12].copy_from_slice(&1000u32.to_be_bytes());
        let mvhd = full_box(b"mvhd", 0, 0, &mvhd_body);
        let tkhd_body = vec![0u8; 20];
        let tkhd = full_box(b"tkhd", 0, 0, &tkhd_body);
        let mut mdhd_body = vec![0u8; 16];
        mdhd_body[8..12].copy_from_slice(&48_000u32.to_be_bytes());
        let mdhd = full_box(b"mdhd", 0, 0, &mdhd_body);
        let mdia = mp4_box(b"mdia", &mdhd);
        let trak = mp4_box(b"trak", &concat(&[tkhd, mdia]));
        let moov = mp4_box(b"moov", &concat(&[mvhd, trak]));
        let init = concat(&[mp4_box(b"ftyp", b"isom\x00\x00\x00\x00"), moov]);
        let out = patch_duration(&init, 10.0).expect("patch duration");
        assert_eq!(out.len(), init.len());
        let top = parse_boxes(&out, "top").unwrap();
        let moov = top.iter().find(|b| b.box_type == *b"moov").unwrap();
        let kids = parse_boxes(moov.payload, "moov").unwrap();
        let mvhd = kids.iter().find(|b| b.box_type == *b"mvhd").unwrap();
        assert_eq!(
            u32::from_be_bytes(mvhd.payload[16..20].try_into().unwrap()),
            10_000
        );
        let trak = kids.iter().find(|b| b.box_type == *b"trak").unwrap();
        let tkids = parse_boxes(trak.payload, "trak").unwrap();
        let tkhd = tkids.iter().find(|b| b.box_type == *b"tkhd").unwrap();
        assert_eq!(
            u32::from_be_bytes(tkhd.payload[20..24].try_into().unwrap()),
            10_000
        );
        let mdia = tkids.iter().find(|b| b.box_type == *b"mdia").unwrap();
        let mkids = parse_boxes(mdia.payload, "mdia").unwrap();
        let mdhd = mkids.iter().find(|b| b.box_type == *b"mdhd").unwrap();
        assert_eq!(
            u32::from_be_bytes(mdhd.payload[16..20].try_into().unwrap()),
            480_000
        );
    }
    #[test]
    fn trex_default_sample_description_index_selects_second_key() {
        let plain: Vec<u8> = (0..64).map(|i| 0x20 ^ i).collect();
        let second_key = [0x33u8; 16];
        let second_iv = [0x44u8; 16];
        let cipher = encrypt_sample_cbc(&second_key, &second_iv, &plain);
        let init = build_init(
            1,
            44_100,
            &[enca_alac_entry(&TEST_IV, b"cbcs")],
            &[],
            Some(2),
            0,
        );
        let fragment = build_fragment(
            1,
            1,
            &[cipher],
            true,
            None,
            BaseMode::DefaultBaseIsMoof,
            init.len(),
        );
        let keys = [
            FairPlayKey::new(TEST_KEY, TEST_IV),
            FairPlayKey::new(second_key, second_iv),
        ];
        let out = decrypt_fmp4_with_keys(&init, &[fragment], &keys).expect("decrypt");
        assert_eq!(first_mdat_payload(&out), &plain[..]);
    }

    #[test]
    fn at_offset_keeps_explicit_base_data_offset_valid_for_streaming() {
        let plain: Vec<u8> = (0..48).map(|i| 0x30 ^ i).collect();
        let cipher = encrypt_sample_cbc(&TEST_KEY, &TEST_IV, &plain);
        let init = build_init(
            1,
            44_100,
            &[enca_alac_entry(&TEST_IV, b"cbcs")],
            &[],
            Some(1),
            0,
        );
        let previous_fragment_len = 123usize;
        let absolute_base = init.len() + previous_fragment_len;
        let fragment = build_fragment(
            1,
            1,
            &[cipher],
            true,
            None,
            BaseMode::ExplicitBaseDataOffset,
            absolute_base,
        );
        assert!(decrypt_fmp4_with_keys(&init, &[fragment.clone()], &[test_key()]).is_err());
        let out = decrypt_fmp4_with_keys_at_offset(
            &init,
            previous_fragment_len as u64,
            &[fragment],
            &[test_key()],
        )
        .expect("offset decrypt");
        assert_eq!(first_mdat_payload(&out), &plain[..]);
    }

}
