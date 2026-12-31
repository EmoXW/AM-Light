use url::Url;

pub const PREFETCH_KEY: &str = "skd://itunes.apple.com/P000000000/s1/e1";
pub const FAIRPLAY_KEY_FORMAT: &str = "com.apple.streamingkeydelivery";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AudioCodec {
    Alac,
    Aac,
    He,
    Xhe,
    AacBinaural,
    AacDownmix,
    HeBinaural,
    HeDownmix,
    Ec3,
    Ac3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioVariant {
    pub uri: String,
    pub audio_group: String,
    pub codecs: String,
    pub bandwidth: u32,
    pub bit_depth: Option<u8>,
    pub sample_rate: Option<u32>,
    pub channels: Option<String>,
}

impl AudioVariant {
    pub fn bit_rate(&self) -> u32 {
        if self.audio_group.to_ascii_lowercase().starts_with("audio-alac") {
            self.bandwidth
        } else {
            group_bit_rate(&self.audio_group).unwrap_or(self.bandwidth)
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelectLimits {
    pub max_sample_rate: Option<u32>,
    pub max_bit_depth: Option<u8>,
    pub max_bit_rate: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectError {
    CodecNotFound(AudioCodec),
    NoVariantInsideLimits(AudioCodec),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    pub length: u64,
    pub offset: u64,
    pub has_offset: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MediaSegment {
    pub uri: String,
    pub key_uri: Option<String>,
    pub key_iv: Option<String>,
    pub key_method: Option<String>,
    pub map_uri: Option<String>,
    pub map_range: Option<ByteRange>,
    pub byte_range: Option<ByteRange>,
    pub duration: f64,
    pub media_sequence: i64,
    pub program_date_time: Option<String>,
    pub discontinuity: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MediaPlaylist {
    pub media_uri: String,
    pub map_range: Option<ByteRange>,
    pub head_len: u64,
    pub keys: Vec<String>,
    pub duration: f64,
    pub target_duration: Option<f64>,
    pub media_sequence: i64,
    pub end_list: bool,
    pub segments: Vec<MediaSegment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HlsError {
    EmptyPlaylist,
    NoMediaUri,
    InvalidAttribute(String),
    Unsupported(String),
}

impl std::fmt::Display for HlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyPlaylist => f.write_str("empty HLS playlist"),
            Self::NoMediaUri => f.write_str("HLS playlist has no EXT-X-MAP media URI"),
            Self::InvalidAttribute(s) => write!(f, "invalid HLS attribute: {s}"),
            Self::Unsupported(s) => write!(f, "unsupported HLS encryption: {s}"),
        }
    }
}
impl std::error::Error for HlsError {}

pub fn normalize_codec(codec: &str) -> Option<AudioCodec> {
    match codec.trim().to_ascii_lowercase().as_str() {
        "alac" => Some(AudioCodec::Alac),
        "aac" | "mp4a" | "aac-lc" => Some(AudioCodec::Aac),
        "he" | "he-aac" | "heaac" => Some(AudioCodec::He),
        "xhe" | "xhe-aac" | "usac" => Some(AudioCodec::Xhe),
        "binaural" | "aac-binaural" => Some(AudioCodec::AacBinaural),
        "downmix" | "aac-downmix" => Some(AudioCodec::AacDownmix),
        "he-binaural" => Some(AudioCodec::HeBinaural),
        "he-downmix" => Some(AudioCodec::HeDownmix),
        "atmos" | "ec3" | "ec-3" | "eac3" => Some(AudioCodec::Ec3),
        "ac3" | "ac-3" => Some(AudioCodec::Ac3),
        _ => None,
    }
}

pub fn is_master_playlist(body: &str) -> bool {
    body.lines().any(|line| {
        let line = line.trim();
        line.starts_with("#EXT-X-STREAM-INF:") || line.starts_with("#EXT-X-MEDIA:")
    })
}

/// Parses an HLS attribute list. Quoted values may contain commas and equals
/// signs; outer quotes are stripped.
pub fn parse_attrs(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut key = String::new();
    let mut val = String::new();
    let mut in_key = true;
    let mut in_quote = false;
    let mut flush = |key: &mut String, val: &mut String| {
        let k = key.trim().to_string();
        if !k.is_empty() {
            let mut v = val.trim().to_string();
            if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                v = v[1..v.len() - 1].to_string();
            }
            out.push((k, v));
        }
        key.clear();
        val.clear();
    };
    for ch in raw.chars() {
        if in_key && ch == '=' {
            in_key = false;
        } else if !in_key && ch == '"' {
            in_quote = !in_quote;
            val.push(ch);
        } else if !in_key && ch == ',' && !in_quote {
            flush(&mut key, &mut val);
            in_key = true;
        } else if in_key {
            key.push(ch);
        } else {
            val.push(ch);
        }
    }
    flush(&mut key, &mut val);
    out
}

fn attr_map(raw: &str) -> Vec<(String, String)> {
    parse_attrs(raw)
}

fn attr_get<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

pub fn resolve_url(base: &str, reference: &str) -> String {
    let reference = reference.trim();
    if let Ok(abs) = Url::parse(reference) {
        return abs.to_string();
    }
    match Url::parse(base) {
        Ok(base_url) => base_url
            .join(reference)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| reference.to_string()),
        Err(_) => reference.to_string(),
    }
}

/// Resolves a media reference, preserving the base query string for relative
/// references that carry no query of their own.
pub fn resolve_media_url(base: &str, reference: &str) -> String {
    let reference = reference.trim();
    if reference.is_empty() {
        return String::new();
    }
    let Ok(base_url) = Url::parse(base) else {
        return reference.to_string();
    };
    let is_absolute = reference.contains("://") || reference.starts_with("//");
    let base_query = base_url.query().map(str::to_string);
    let has_own_query = reference.contains('?') || reference.contains('#');
    let Ok(mut joined) = base_url.join(reference) else {
        return reference.to_string();
    };
    if !is_absolute && !has_own_query && joined.query().is_none() {
        if let Some(q) = base_query {
            joined.set_query(Some(&q));
        }
    }
    joined.to_string()
}

pub fn parse_byte_range(raw: &str) -> Option<ByteRange> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let (len_raw, off_raw) = match raw.split_once('@') {
        Some((l, o)) => (l, Some(o)),
        None => (raw, None),
    };
    let length = len_raw.trim().parse::<u64>().ok()?;
    let (offset, has_offset) = match off_raw {
        Some(o) => (o.trim().parse::<u64>().ok()?, true),
        None => (0, false),
    };
    Some(ByteRange {
        length,
        offset,
        has_offset,
    })
}

/// Parses `audio-alac-[stereo|mono-]<rate>-<depth>` into (sample_rate, bit_depth).
pub fn parse_alac_group(group: &str) -> Option<(u32, u8)> {
    let lower = group.trim().to_ascii_lowercase();
    let mut rest = lower.strip_prefix("audio-alac-")?;
    if let Some(r) = rest.strip_prefix("stereo-") {
        rest = r;
    } else if let Some(r) = rest.strip_prefix("mono-") {
        rest = r;
    }
    let mut parts = rest.split('-');
    let rate_raw = parts.next()?;
    let depth_raw = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let number = rate_raw.parse::<f64>().ok()?;
    if !number.is_finite() || number <= 0.0 {
        return None;
    }
    let sample_rate = if number < 1000.0 {
        (number * 1000.0).round() as u32
    } else {
        number.round() as u32
    };
    if !(8000..=384_000).contains(&sample_rate) {
        return None;
    }
    let depth = depth_raw.parse::<u8>().ok()?;
    if !matches!(depth, 16 | 20 | 24 | 32) {
        return None;
    }
    Some((sample_rate, depth))
}

pub fn group_bit_rate(group: &str) -> Option<u32> {
    let lower = group.trim().to_ascii_lowercase();
    let prefix = lower.strip_prefix("audio-")?;
    let rest = prefix
        .strip_prefix("he-")
        .unwrap_or(prefix)
        .strip_prefix("stereo-")
        .or_else(|| prefix.strip_prefix("he-").unwrap_or(prefix).strip_prefix("mono-"))
        .or_else(|| prefix.strip_prefix("stereo-"))
        .or_else(|| prefix.strip_prefix("mono-"))?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() < 2 || digits.len() > 3 {
        return None;
    }
    let kbps = digits.parse::<u32>().ok()?;
    Some(kbps.saturating_mul(1000))
}

fn parse_first_i32(values: &[Option<&str>]) -> Option<u32> {
    values
        .iter()
        .flatten()
        .find_map(|v| v.trim().parse::<u32>().ok())
}

pub fn parse_master(body: &str, base_url: &str) -> Vec<AudioVariant> {
    let mut media: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let mut out = Vec::new();
    let mut pending: Option<Vec<(String, String)>> = None;
    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXT-X-MEDIA:") {
            let attrs = attr_map(rest);
            if let Some(gid) = attr_get(&attrs, "GROUP-ID") {
                media.push((gid.to_string(), attrs));
            }
        } else if let Some(rest) = line.strip_prefix("#EXT-X-STREAM-INF:") {
            pending = Some(attr_map(rest));
        } else if line.starts_with('#') {
            continue;
        } else if let Some(attrs) = pending.take() {
            let audio = attr_get(&attrs, "AUDIO").unwrap_or_default().to_string();
            let extras = media
                .iter()
                .find(|(gid, _)| gid == &audio)
                .map(|(_, a)| a.as_slice())
                .unwrap_or(&[]);
            let mut sample_rate = parse_first_i32(&[
                attr_get(extras, "SAMPLE-RATE"),
                attr_get(extras, "sample_rate"),
                attr_get(&attrs, "SAMPLE-RATE"),
            ]);
            let mut bit_depth = parse_first_i32(&[
                attr_get(extras, "BIT-DEPTH"),
                attr_get(extras, "bit_depth"),
                attr_get(&attrs, "BIT-DEPTH"),
            ])
            .and_then(|v| u8::try_from(v).ok());
            if sample_rate.is_none() || bit_depth.is_none() {
                if let Some((sr, bd)) = parse_alac_group(&audio) {
                    sample_rate.get_or_insert(sr);
                    bit_depth.get_or_insert(bd);
                }
            }
            let bandwidth = attr_get(&attrs, "AVERAGE-BANDWIDTH")
                .or_else(|| attr_get(&attrs, "BANDWIDTH"))
                .and_then(|v| v.trim().parse::<u32>().ok())
                .unwrap_or(0);
            out.push(AudioVariant {
                uri: resolve_media_url(base_url, line),
                audio_group: audio,
                codecs: attr_get(&attrs, "CODECS").unwrap_or_default().to_string(),
                bandwidth,
                bit_depth,
                sample_rate,
                channels: attr_get(extras, "CHANNELS").map(str::to_string),
            });
        }
    }
    out
}

fn codec_group_matches(codec: AudioCodec, group: &str, variant: &AudioVariant) -> bool {
    let g = group.trim().to_ascii_lowercase();
    match codec {
        AudioCodec::Alac => parse_alac_group(&g).is_some(),
        AudioCodec::Aac => {
            (g.starts_with("audio-stereo-") || g.starts_with("audio-mono-"))
                && group_bit_rate(&g).is_some()
                && !g.ends_with("-binaural")
                && !g.ends_with("-downmix")
        }
        AudioCodec::He => g.starts_with("audio-he-stereo-") || g.starts_with("audio-he-mono-"),
        AudioCodec::Xhe => {
            g.starts_with("audio-xhe-")
                || g.starts_with("audio-usac-")
                || variant.codecs.to_ascii_lowercase().contains("mp4a.40.42")
        }
        AudioCodec::AacBinaural => {
            (g.starts_with("audio-stereo-") || g.starts_with("audio-he-stereo-"))
                && g.ends_with("-binaural")
        }
        AudioCodec::AacDownmix => {
            (g.starts_with("audio-stereo-") || g.starts_with("audio-he-stereo-"))
                && g.ends_with("-downmix")
        }
        AudioCodec::HeBinaural => g.starts_with("audio-he-") && g.ends_with("-binaural"),
        AudioCodec::HeDownmix => g.starts_with("audio-he-") && g.ends_with("-downmix"),
        AudioCodec::Ec3 => g.starts_with("audio-atmos-") || g.starts_with("audio-ec3-"),
        AudioCodec::Ac3 => g.starts_with("audio-ac3-"),
    }
}

pub fn select_variant(
    variants: &[AudioVariant],
    codec: AudioCodec,
    limits: SelectLimits,
) -> Result<AudioVariant, SelectError> {
    let matching: Vec<&AudioVariant> = variants
        .iter()
        .filter(|v| codec_group_matches(codec, &v.audio_group, v))
        .collect();
    if matching.is_empty() {
        return Err(SelectError::CodecNotFound(codec));
    }
    let mut filtered: Vec<AudioVariant> = matching
        .into_iter()
        .filter(|v| {
            if let Some(max) = limits.max_bit_rate {
                let br = v.bit_rate();
                if br > 0 && br > max {
                    return false;
                }
            }
            if matches!(codec, AudioCodec::Alac) {
                let parsed = parse_alac_group(&v.audio_group);
                let sr = v
                    .sample_rate
                    .or_else(|| parsed.map(|(s, _)| s));
                let bd = v.bit_depth.or_else(|| parsed.map(|(_, b)| b).map(|b| b as u8));
                if let Some(max) = limits.max_sample_rate {
                    if sr.is_some_and(|s| s > max) {
                        return false;
                    }
                }
                if let Some(max) = limits.max_bit_depth {
                    if bd.is_some_and(|b| b > max) {
                        return false;
                    }
                }
            }
            true
        })
        .cloned()
        .collect();
    if filtered.is_empty() {
        return Err(SelectError::NoVariantInsideLimits(codec));
    }
    filtered.sort_by(|a, b| b.bandwidth.cmp(&a.bandwidth));
    Ok(filtered.remove(0))
}

fn is_fairplay_key(attrs: &[(String, String)]) -> bool {
    let Some(uri) = attr_get(attrs, "URI") else {
        return false;
    };
    if !uri.starts_with("skd://") {
        return false;
    }
    if let Some(format) = attr_get(attrs, "KEYFORMAT") {
        if !format.is_empty() && !format.eq_ignore_ascii_case(FAIRPLAY_KEY_FORMAT) {
            return false;
        }
    }
    if let Some(method) = attr_get(attrs, "METHOD") {
        if !method.is_empty() && !method.eq_ignore_ascii_case("SAMPLE-AES") {
            return false;
        }
    }
    true
}

fn resolve_implicit_byte_range(
    pending: &mut Option<ByteRange>,
    seg_uri: &str,
    segments: &[MediaSegment],
    map_uri: Option<&str>,
    map_range: Option<ByteRange>,
) {
    let Some(br) = pending.as_mut() else {
        return;
    };
    if br.has_offset {
        return;
    }
    for prev in segments.iter().rev() {
        if prev.uri == seg_uri {
            if let Some(prev_br) = prev.byte_range {
                br.offset = prev_br.offset + prev_br.length;
                br.has_offset = true;
            }
            return;
        }
    }
    if let (Some(mu), Some(mr)) = (map_uri, map_range) {
        if mu == seg_uri {
            br.offset = mr.offset + mr.length;
            br.has_offset = true;
        }
    }
}

pub fn parse_media_playlist(body: &str, base_url: &str) -> Result<MediaPlaylist, HlsError> {
    if body.trim().is_empty() {
        return Err(HlsError::EmptyPlaylist);
    }
    let mut out = MediaPlaylist::default();
    let mut current_key: Option<String> = None;
    let mut current_iv: Option<String> = None;
    let mut current_method: Option<String> = None;
    let mut current_map_uri: Option<String> = None;
    let mut current_map_range: Option<ByteRange> = None;
    let mut pending_duration = 0.0f64;
    let mut pending_range: Option<ByteRange> = None;
    let mut pending_date_time: Option<String> = None;
    let mut pending_discontinuity = false;
    let mut seq_offset = 0i64;

    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXT-X-TARGETDURATION:") {
            if let Ok(v) = rest.trim().parse::<f64>() {
                if v.is_finite() && v > 0.0 {
                    out.target_duration = Some(v);
                }
            }
        } else if let Some(rest) = line.strip_prefix("#EXT-X-MEDIA-SEQUENCE:") {
            if let Ok(v) = rest.trim().parse::<i64>() {
                if v >= 0 {
                    out.media_sequence = v;
                }
            }
        } else if line == "#EXT-X-ENDLIST" {
            out.end_list = true;
        } else if line == "#EXT-X-DISCONTINUITY" {
            pending_discontinuity = true;
        } else if let Some(rest) = line.strip_prefix("#EXT-X-PROGRAM-DATE-TIME:") {
            pending_date_time = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("#EXT-X-KEY:") {
            let attrs = attr_map(rest);
            let method = attr_get(&attrs, "METHOD").unwrap_or_default();
            if method.eq_ignore_ascii_case("NONE") {
                current_key = None;
                current_iv = None;
                current_method = None;
            } else if method.eq_ignore_ascii_case("SAMPLE-AES-CTR") {
                return Err(HlsError::Unsupported(
                    "SAMPLE-AES-CTR is not supported by the CBC decryptor".to_string(),
                ));
            } else if method.is_empty()
                || method.eq_ignore_ascii_case("SAMPLE-AES")
            {
                if !is_fairplay_key(&attrs) {
                    return Err(HlsError::Unsupported(
                        "non-FairPlay EXT-X-KEY is not supported".to_string(),
                    ));
                }
                let uri = attr_get(&attrs, "URI").unwrap_or_default().to_string();
                current_key = Some(uri.clone());
                current_iv = attr_get(&attrs, "IV").map(str::to_string);
                current_method = Some(method.to_string());
                if out.keys.is_empty() {
                    out.keys.push(PREFETCH_KEY.to_string());
                }
                if !out.keys.iter().any(|k| k == &uri) {
                    out.keys.push(uri);
                }
            } else {
                return Err(HlsError::Unsupported(format!(
                    "EXT-X-KEY method {method} is not supported"
                )));
            }
        } else if let Some(rest) = line.strip_prefix("#EXT-X-MAP:") {
            let attrs = attr_map(rest);
            let range = attr_get(&attrs, "BYTERANGE").and_then(parse_byte_range);
            if let Some(uri) = attr_get(&attrs, "URI") {
                let resolved = resolve_media_url(base_url, uri);
                current_map_uri = Some(resolved.clone());
                current_map_range = range;
                if out.media_uri.is_empty() {
                    out.media_uri = resolved;
                    out.map_range = range;
                    if let Some(r) = range {
                        if !r.has_offset || r.offset == 0 {
                            out.head_len = r.length;
                        }
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("#EXTINF:") {
            let dur = rest
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .parse::<f64>()
                .ok();
            if let Some(v) = dur {
                if v.is_finite() && v > 0.0 {
                    pending_duration = v;
                    out.duration += v;
                }
            }
        } else if let Some(rest) = line.strip_prefix("#EXT-X-BYTERANGE:") {
            pending_range = parse_byte_range(rest);
        } else if line.starts_with('#') {
            continue;
        } else {
            let seg_uri = resolve_media_url(base_url, line);
            let mut range = pending_range.take();
            resolve_implicit_byte_range(
                &mut range,
                &seg_uri,
                &out.segments,
                current_map_uri.as_deref(),
                current_map_range,
            );
            out.segments.push(MediaSegment {
                uri: seg_uri,
                key_uri: current_key.clone(),
                key_iv: current_iv.clone(),
                key_method: current_method.clone(),
                map_uri: current_map_uri.clone(),
                map_range: current_map_range,
                byte_range: range,
                duration: pending_duration,
                media_sequence: out.media_sequence + seq_offset,
                program_date_time: pending_date_time.take(),
                discontinuity: pending_discontinuity,
            });
            seq_offset += 1;
            pending_duration = 0.0;
            pending_date_time = None;
            pending_discontinuity = false;
        }
    }
    if out.media_uri.is_empty() {
        return Err(HlsError::NoMediaUri);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_attributes_with_commas_and_resolves_alac_group() {
        let attrs = parse_attrs(
            r#"TYPE=AUDIO,GROUP-ID="audio-alac-stereo-96000-24",NAME="Hi-Res, Lossless",URI="hi.m3u8""#,
        );
        assert_eq!(
            attr_get(&attrs, "GROUP-ID"),
            Some("audio-alac-stereo-96000-24")
        );
        assert_eq!(attr_get(&attrs, "NAME"), Some("Hi-Res, Lossless"));
        assert_eq!(parse_alac_group("audio-alac-stereo-96000-24"), Some((96_000, 24)));
        assert_eq!(parse_alac_group("audio-alac-stereo-44.1-16"), Some((44_100, 16)));
    }

    #[test]
    fn parses_master_and_selects_highest_alac_within_limits() {
        let body = r#"#EXTM3U
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-alac-stereo-48000-24",NAME="Lossless",CHANNELS="2"
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-alac-stereo-96000-24",NAME="Hi-Res",CHANNELS="2"
#EXT-X-STREAM-INF:BANDWIDTH=2000000,CODECS="alac",AUDIO="audio-alac-stereo-48000-24"
lossless.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=5000000,CODECS="alac",AUDIO="audio-alac-stereo-96000-24"
hires.m3u8
"#;
        let variants = parse_master(body, "https://example.test/master.m3u8?token=abc");
        assert_eq!(variants.len(), 2);
        let hi = select_variant(
            &variants,
            AudioCodec::Alac,
            SelectLimits {
                max_sample_rate: Some(192_000),
                max_bit_depth: Some(24),
                max_bit_rate: None,
            },
        )
        .expect("hires selected");
        assert_eq!(hi.sample_rate, Some(96_000));
        assert_eq!(hi.bit_depth, Some(24));
        assert!(hi.uri.ends_with("hires.m3u8?token=abc"));
        let lossless = select_variant(
            &variants,
            AudioCodec::Alac,
            SelectLimits {
                max_sample_rate: Some(48_000),
                max_bit_depth: Some(24),
                max_bit_rate: None,
            },
        )
        .expect("lossless selected");
        assert_eq!(lossless.uri, "https://example.test/lossless.m3u8?token=abc");
    }

    #[test]
    fn parses_media_playlist_with_fairplay_keys_maps_and_byte_ranges() {
        let body = r#"#EXTM3U
#EXT-X-VERSION:7
#EXT-X-TARGETDURATION:10
#EXT-X-MEDIA-SEQUENCE:12
#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://itunes.apple.com/123",KEYFORMAT="com.apple.streamingkeydelivery",KEYFORMATVERSIONS="1"
#EXT-X-MAP:URI="media.mp4",BYTERANGE="1024@0"
#EXTINF:3.5,
#EXT-X-BYTERANGE:2048@1024
media.mp4
#EXTINF:2.5,
#EXT-X-BYTERANGE:4096
media.mp4
#EXT-X-ENDLIST
"#;
        let pl = parse_media_playlist(body, "https://cdn.example.test/a/track.m3u8?sig=1")
            .expect("media playlist");
        assert_eq!(pl.media_uri, "https://cdn.example.test/a/media.mp4?sig=1");
        assert_eq!(pl.head_len, 1024);
        assert_eq!(pl.duration, 6.0);
        assert_eq!(pl.media_sequence, 12);
        assert_eq!(pl.keys.len(), 2);
        assert_eq!(pl.keys[0], PREFETCH_KEY);
        assert_eq!(pl.keys[1], "skd://itunes.apple.com/123");
        assert!(pl.end_list);
        assert_eq!(pl.segments.len(), 2);
        let seg0 = &pl.segments[0];
        assert_eq!(seg0.byte_range.unwrap().offset, 1024);
        assert_eq!(seg0.key_uri.as_deref(), Some("skd://itunes.apple.com/123"));
        let seg1 = &pl.segments[1];
        assert_eq!(seg1.byte_range.unwrap().offset, 3072);
        assert_eq!(seg1.byte_range.unwrap().length, 4096);
    }

    #[test]
    fn plaintext_media_playlist_has_no_fairplay_keys() {
        let body = r#"#EXTM3U
#EXT-X-VERSION:7
#EXT-X-TARGETDURATION:10
#EXT-X-MAP:URI="media.mp4"
#EXTINF:3.0,
media.mp4
#EXT-X-ENDLIST
"#;
        let pl = parse_media_playlist(body, "https://cdn.example.test/a/track.m3u8")
            .expect("plaintext media playlist");
        assert!(pl.keys.is_empty(), "plaintext HLS must not synthesize keys");
        assert!(pl.segments[0].key_uri.is_none());
    }

    #[test]
    fn rejects_media_playlist_without_map_uri() {
        let body = "#EXTM3U\n#EXTINF:1,\nseg.m4s\n#EXT-X-ENDLIST\n";
        assert_eq!(
            parse_media_playlist(body, "https://example.test/x.m3u8"),
            Err(HlsError::NoMediaUri)
        );
    }
}
