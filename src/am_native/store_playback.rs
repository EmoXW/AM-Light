//! Native Apple Music catalog playback resolution for the Store-authenticated
//! pure-Rust backend.
//!
//! Flow (matching `amcore-hiro-go/client.go` + `download/native.go`):
//! `subPlaybackDispatch` (SBSync) -> HLS master -> quality variant ->
//! encrypted HLS media playlist -> FairPlay SPC v2 -> `/music/fps` ->
//! CKC unwrap -> segment fetch -> fMP4 sample decryption -> decrypted fMP4 cache.
//!
//! The resulting file is a plaintext fragmented MP4 (init + moof/mdat
//! fragments) that Symphonia 0.6 can decode directly. No Go helper or browser
//! is involved.

use super::engine::{AtmosMode, QualityAsk, QualityLevel};
use super::fairplay_wire::{
    build_sbsync_os, machine_id18_from_guid, unwrap_ckc, ContentKey, FairPlayError, SbsSyncInput,
    SBSYNC_SYNC_TYPE_TRACK,
};
use super::hls::{
    parse_media_playlist, parse_master, select_variant, AudioCodec, AudioVariant, ByteRange,
    MediaPlaylist, SelectLimits,
};
use super::mp4_decrypt;
use super::plist::{self, decode_json_or_plist, PlistValue};
use super::runtime::RuntimeStoreAuth;
use super::store_auth::{
    StoreHeaders, StoreRequestOptions, StoreSessionState, DEFAULT_AGENT,
};
use super::types::NativeError;
use super::{cache, fairplay_spc};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use once_cell::sync::Lazy;
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

const DISPATCH_URL: &str =
    "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/subPlaybackDispatch";
const FPS_URL: &str =
    "https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps";
const FPS_CERT_URL: &str = "https://s.mzstatic.com/skdtool_2021_certbundle.bin";

/// Static public FPS certificate bundle cache (leaf cert bundle from Apple CDN).
static FPS_CERT_CACHE: Lazy<Mutex<Option<Vec<u8>>>> = Lazy::new(|| Mutex::new(None));

/// Short-lived resolved-stream cache: next-track prefetch resolves a song ~20s
/// before auto-advance, and the playback handoff should reuse the dispatch/HLS
/// selection instead of repeating the round trips. URLs are signed, so entries
/// expire quickly and are only reused within one track transition window.
static RESOLVED_STREAM_CACHE: Lazy<Mutex<HashMap<String, CachedResolution>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
const RESOLVED_STREAM_TTL: Duration = Duration::from_secs(120);
const MAX_STREAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;

struct CachedResolution {
    at: Instant,
    stream: ResolvedAppleStream,
}

/// Clears cached resolved-stream metadata (called on native account logout).
pub fn clear_resolved_cache() {
    lock_unpoison(&RESOLVED_STREAM_CACHE).clear();
}

fn lock_unpoison<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn hex_decode(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.len() % 2 != 0 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)? as u8;
        let lo = (bytes[i + 1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn map_fairplay_error(error: FairPlayError) -> NativeError {
    match error {
        FairPlayError::Invalid(msg) => NativeError::Protocol(format!("FairPlay 数据无效：{msg}")),
        FairPlayError::Verify(msg) => NativeError::Protocol(format!("FairPlay 校验失败：{msg}")),
        FairPlayError::Unsupported(msg) => NativeError::Protocol(format!("FairPlay 暂不支持：{msg}")),
        FairPlayError::Random(msg) => NativeError::Protocol(format!("随机数生成失败：{msg}")),
        FairPlayError::Crypto(msg) => NativeError::Protocol(format!("FairPlay 解密失败：{msg}")),
    }
}

fn map_spc_error(error: fairplay_spc::SpcError) -> NativeError {
    NativeError::Protocol(format!("FairPlay 请求生成失败：{error}"))
}

fn map_mp4_error(error: mp4_decrypt::Mp4DecryptError) -> NativeError {
    NativeError::Protocol(format!("音频容器解密失败：{error}"))
}

/// Result of `subPlaybackDispatch`.
#[derive(Clone, Debug)]
pub struct StoreDispatchResult {
    pub master_url: String,
    pub title: String,
}

/// One selected encrypted HLS thumbnail rendition plus everything needed to
/// acquire its FairPlay key and decrypt its fMP4 segments.
#[derive(Clone, Debug)]
pub struct ResolvedAppleStream {
    pub account_id: String,
    pub adam_id: String,
    pub title: String,
    pub master_url: String,
    pub variant_uri: String,
    pub codec: String,
    pub audio_codec: AudioCodec,
    pub sample_rate: Option<u32>,
    pub bit_depth: Option<u8>,
    pub bit_rate: Option<u32>,
    pub quality_label: String,
    pub cache_quality: String,
    pub duration_sec: f64,
    /// FairPlay key URIs in `MediaPlaylist::keys` order; fragments reference
    /// them by 1-based `tfhd.sample_description_index`.
    pub key_uris: Vec<String>,
    pub media: MediaPlaylist,
    pub user_agent: String,
}

fn first_song_item(doc: &PlistValue) -> Option<&PlistValue> {
    doc.get("songList")?.as_array()?.first()
}

fn looks_like_non_hls_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let path = lower.split(['?', '#']).next().unwrap_or(lower.as_str());
    [
        ".m4p", ".m4a", ".mp4", ".m4v", ".mov", ".aac", ".mp3", ".flac", ".alac", ".wav",
    ]
    .iter()
    .any(|ext| path.ends_with(ext))
}

fn is_hls_url(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    let path = lower.split(['?', '#']).next().unwrap_or(lower.as_str());
    path.ends_with(".m3u8") || path.ends_with(".m3u")
}

fn extract_master_url(doc: &PlistValue) -> Option<String> {
    let item = first_song_item(doc)?;
    for key in ["mp-hls-playlist-url", "hls-playlist-url"] {
        if let Some(url) = item.get_str(key).map(str::trim).filter(|u| !u.is_empty()) {
            if !looks_like_non_hls_url(url) {
                return Some(url.to_owned());
            }
        }
    }
    if let Some(assets) = item.get("assets").and_then(PlistValue::as_array) {
        for asset in assets {
            if let Some(url) = asset
                .get_str("URL")
                .or_else(|| asset.get_str("url"))
                .map(str::trim)
                .filter(|u| !u.is_empty())
            {
                if is_hls_url(url) {
                    return Some(url.to_owned());
                }
            }
        }
    }
    None
}

fn extract_title(doc: &PlistValue) -> String {
    let Some(item) = first_song_item(doc) else {
        return String::new();
    };
    let mut containers: Vec<&PlistValue> = Vec::new();
    if let Some(meta) = item.get("metadata") {
        containers.push(meta);
    }
    if let Some(assets) = item.get("assets").and_then(PlistValue::as_array) {
        if let Some(meta) = assets
            .iter()
            .find_map(|asset| asset.get("metadata").filter(|m| m.as_dict().is_some()))
        {
            containers.push(meta);
        }
    }
    containers.push(item);
    containers.push(doc);
    for container in containers {
        for key in ["itemName", "songName", "name", "title"] {
            if let Some(text) = container
                .get_str(key)
                .map(str::trim)
                .filter(|text| !text.is_empty())
            {
                return text.to_owned();
            }
        }
    }
    String::new()
}

fn is_amd_clock_retryable(doc: &PlistValue) -> bool {
    if first_song_item(doc).is_some() {
        return false;
    }
    let m_allowed = doc.get_bool("m-allowed");
    if m_allowed != Some(false) {
        return false;
    }
    if doc
        .get_str("failureType")
        .map(str::trim)
        .is_some_and(|v| !v.is_empty())
    {
        return false;
    }
    doc.get_str("customerMessage")
        .map(str::trim)
        .is_some_and(|m| m.starts_with("AMD-Action:subPlaybackDispatch"))
}

fn dispatch_failure_detail(doc: &PlistValue) -> String {
    let mut parts = Vec::new();
    for key in ["failureType", "errorCode", "status", "customerMessage"] {
        if let Some(value) = doc.get_str(key).map(str::trim).filter(|v| !v.is_empty()) {
            parts.push(format!("{key}={value}"));
        }
    }
    if let Some(dialog) = doc.get("dialog") {
        if let Some(msg) = dialog
            .get_str("message")
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            parts.push(format!("message={msg}"));
        }
    }
    if doc.get_bool("m-allowed") == Some(false) {
        parts.push("m-allowed=false".to_owned());
    }
    if parts.is_empty() {
        "no HLS playlist URL".to_owned()
    } else {
        parts.join(", ")
    }
}

fn decode_plist_body(body: &[u8], label: &str) -> Result<PlistValue, NativeError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| NativeError::Protocol(format!("{label} 响应不是 UTF-8")))?;
    decode_json_or_plist(text)
        .map_err(|error| NativeError::Protocol(format!("{label} 响应解析失败：{error}")))
}

fn account_guid(state: &StoreSessionState) -> Result<String, NativeError> {
    let guid = state
        .profile
        .as_ref()
        .map(|profile| profile.guid.trim())
        .filter(|guid| !guid.is_empty())
        .or_else(|| {
            state
                .session
                .guid
                .as_deref()
                .map(str::trim)
                .filter(|guid| !guid.is_empty())
        })
        .or_else(|| {
            state
                .profile
                .as_ref()
                .map(|profile| profile.store_guid.trim())
                .filter(|guid| !guid.is_empty())
        })
        .ok_or_else(|| {
            NativeError::Protocol("账号缺少设备 GUID，请重新登录".to_owned())
        })?;
    Ok(guid.to_owned())
}

fn profile_data_60(state: &StoreSessionState) -> Result<[u8; 60], NativeError> {
    let profile = state
        .profile
        .as_ref()
        .ok_or_else(|| NativeError::Protocol("账号缺少设备配置，请重新登录".to_owned()))?;
    let bytes = hex_decode(&profile.state.profile_data)
        .filter(|bytes| bytes.len() == 60)
        .ok_or_else(|| NativeError::Protocol("设备 profile_data 无效".to_owned()))?;
    let mut out = [0u8; 60];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn build_dispatch_body(
    guid: &str,
    adam_id: &str,
    sbsync: &[u8],
) -> Result<Vec<u8>, NativeError> {
    let mut fields = BTreeMap::new();
    fields.insert("guid".to_owned(), PlistValue::String(guid.to_owned()));
    fields.insert(
        "salableAdamId".to_owned(),
        PlistValue::String(adam_id.to_owned()),
    );
    fields.insert(
        "productType".to_owned(),
        PlistValue::String("S".to_owned()),
    );
    fields.insert(
        "pricingParameters".to_owned(),
        PlistValue::String("SUBS".to_owned()),
    );
    fields.insert("price".to_owned(), PlistValue::String("0".to_owned()));
    // Reference sends the raw SBSync packet base64-encoded in a plist <string>,
    // not a <data> element.
    fields.insert(
        "sbsync".to_owned(),
        PlistValue::String(STANDARD.encode(sbsync)),
    );
    Ok(plist::encode_xml(&PlistValue::Dict(fields)).into_bytes())
}

/// Requests the device HLS master playlist for `adam_id`.
pub async fn dispatch(
    runtime: &RuntimeStoreAuth,
    selector: Option<&str>,
    adam_id: &str,
) -> Result<StoreDispatchResult, NativeError> {
    let adam_id = adam_id.trim();
    if adam_id.is_empty() || !adam_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NativeError::Protocol("无效的 Apple Music 歌曲 ID".to_owned()));
    }
    let (account_id, _dir, state) = runtime.session_state_for(selector).await?;
    let dsid: u64 = state
        .session
        .dsid
        .trim()
        .parse()
        .map_err(|_| NativeError::Protocol("账号 DSID 无效".to_owned()))?;
    let guid = account_guid(&state)?;
    let profile_data = profile_data_60(&state)?;
    let mid18 = machine_id18_from_guid(&guid).map_err(map_fairplay_error)?;

    let mut headers = StoreHeaders::new();
    headers.set("Content-Type", "application/x-apple-plist");
    headers.set("Accept", "*/*");
    let options = StoreRequestOptions::signed();

    let mut last_error = None;
    for attempt in 0..2 {
        let mut sbsync_input = SbsSyncInput::new(
            dsid,
            SBSYNC_SYNC_TYPE_TRACK,
            &profile_data,
            &mid18,
        );
        sbsync_input.timestamp = Some(runtime.server_now_unix_secs().max(1) as u64);
        let sbsync = build_sbsync_os(&sbsync_input).map_err(map_fairplay_error)?;
        let body = build_dispatch_body(&guid, adam_id, &sbsync)?;
        let (_account_id, _account_dir, _state, response) = runtime
            .authenticated_store_request(
                Some(account_id.as_str()),
                "POST",
                DISPATCH_URL,
                &headers,
                &body,
                &options,
            )
            .await
            .map_err(|error| match error {
                NativeError::Protocol(msg) => {
                    NativeError::Protocol(format!("subPlaybackDispatch 请求失败：{msg}"))
                }
                other => other,
            })?;
        if response.status != 200 {
            return Err(match response.status {
                401..=403 => NativeError::SessionExpired,
                status => NativeError::Protocol(format!("subPlaybackDispatch HTTP {status}")),
            });
        }
        let doc = decode_plist_body(&response.body, "subPlaybackDispatch")?;
        if attempt == 0 && is_amd_clock_retryable(&doc) {
            // OTP clock skew: the response's Date header has been folded into
            // the Store clock, retry once with a fresh SBSync timestamp.
            continue;
        }
        let Some(master_url) = extract_master_url(&doc) else {
            last_error = Some(NativeError::Protocol(format!(
                "subPlaybackDispatch 未返回 HLS 播放列表（{}）",
                dispatch_failure_detail(&doc)
            )));
            break;
        };
        validate_media_https_url(&master_url)?;
        let title = extract_title(&doc);
        return Ok(StoreDispatchResult { master_url, title });
    }
    Err(last_error.unwrap_or_else(|| {
        NativeError::Protocol("subPlaybackDispatch 失败".to_owned())
    }))
}

fn validate_media_https_url(raw_url: &str) -> Result<(), NativeError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(NativeError::Protocol("音频媒体地址无效".to_string()));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| NativeError::Protocol("音频媒体地址无效".to_string()))?;
    if !parsed.scheme().eq_ignore_ascii_case("https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(NativeError::Protocol("音频媒体地址无效".to_string()));
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .ok_or_else(|| NativeError::Protocol("音频媒体地址无效".to_string()))?;
    let allowed = host == "apple.com"
        || host.ends_with(".apple.com")
        || host == "mzstatic.com"
        || host.ends_with(".mzstatic.com");
    if allowed {
        return Ok(());
    }
    #[cfg(test)]
    {
        if host.ends_with(".test") || host.ends_with(".example") || host == "localhost" {
            return Ok(());
        }
    }
    Err(NativeError::Protocol(
        "音频媒体地址主机不受信任".to_string(),
    ))
}

fn cdn_headers(user_agent: &str) -> StoreHeaders {
    let mut headers = StoreHeaders::new();
    let ua = if user_agent.trim().is_empty() {
        DEFAULT_AGENT
    } else {
        user_agent.trim()
    };
    headers.set("User-Agent", ua.to_owned());
    headers
}

async fn fetch_cdn_text(
    runtime: &RuntimeStoreAuth,
    url: &str,
    user_agent: &str,
) -> Result<String, NativeError> {
    let headers = cdn_headers(user_agent);
    let response = runtime.fetch_public_http("GET", url, &headers, Vec::new()).await?;
    if response.status != 200 {
        return Err(NativeError::Protocol(format!(
            "加载 HLS 列表失败（HTTP {}）",
            response.status
        )));
    }
    String::from_utf8(response.body)
        .map_err(|_| NativeError::Protocol("HLS 列表不是 UTF-8".to_owned()))
}

fn content_range_matches(value: &str, offset: u64, length: u64) -> bool {
    let Some(rest) = value.trim().strip_prefix("bytes ") else {
        return false;
    };
    let Some((range, total)) = rest.split_once('/') else {
        return false;
    };
    let Some((start, end)) = range.split_once('-') else {
        return false;
    };
    let (Ok(start), Ok(end)) = (start.trim().parse::<u64>(), end.trim().parse::<u64>()) else {
        return false;
    };
    let Some(expected_end) = offset.checked_add(length.saturating_sub(1)) else {
        return false;
    };
    let total_ok = if total.trim() == "*" {
        true
    } else {
        total
            .trim()
            .parse::<u64>()
            .is_ok_and(|total_len| end < total_len)
    };
    start == offset && end == expected_end && end >= start && total_ok
}

async fn fetch_cdn_bytes(
    runtime: &RuntimeStoreAuth,
    url: &str,
    user_agent: &str,
    range: Option<ByteRange>,
) -> Result<Vec<u8>, NativeError> {
    let mut headers = cdn_headers(user_agent);
    if let Some(range) = range {
        if range.length == 0 {
            return Err(NativeError::Protocol("无效的零长度 Range 请求".to_string()));
        }
        if range.length > MAX_STREAM_BYTES {
            return Err(NativeError::Protocol("音频片段超过大小上限".to_string()));
        }
    }
    let requested = range;
    if let Some(range) = requested {
        let end = range
            .offset
            .checked_add(range.length.saturating_sub(1))
            .ok_or_else(|| NativeError::Protocol("音频片段 Range 溢出".to_string()))?;
        headers.set("Range", format!("bytes={}-{}", range.offset, end));
    }
    let response = runtime.fetch_public_http("GET", url, &headers, Vec::new()).await?;
    if response.status != 200 && response.status != 206 {
        return Err(NativeError::Protocol(format!(
            "加载音频片段失败（HTTP {}）",
            response.status
        )));
    }
    if let Some(range) = requested {
        let expected_len = usize::try_from(range.length)
            .map_err(|_| NativeError::Protocol("音频片段长度超出内存".to_string()))?;
        if response.status == 206 {
            if response.body.len() as u64 > MAX_STREAM_BYTES {
                return Err(NativeError::Protocol("音频片段响应超过大小上限".to_string()));
            }
            if response.body.len() != expected_len {
                return Err(NativeError::Protocol(format!(
                    "音频片段 Range 响应长度不匹配（期望 {expected_len}，实际 {}）",
                    response.body.len()
                )));
            }
            let Some(content_range) = response.headers.get("Content-Range") else {
                return Err(NativeError::Protocol(
                    "音频片段 206 响应缺少 Content-Range".to_string(),
                ));
            };
            if !content_range_matches(content_range, range.offset, range.length) {
                return Err(NativeError::Protocol(format!(
                    "音频片段 Content-Range 不匹配：{content_range}"
                )));
            }
            return Ok(response.body);
        }
        if response.body.len() as u64 > MAX_STREAM_BYTES {
            return Err(NativeError::Protocol("音频片段完整响应超过大小上限".to_string()));
        }
        let start = usize::try_from(range.offset)
            .map_err(|_| NativeError::Protocol("音频片段偏移超出内存".to_string()))?;
        let end = start
            .checked_add(expected_len)
            .ok_or_else(|| NativeError::Protocol("音频片段 Range 溢出".to_string()))?;
        if end > response.body.len() {
            return Err(NativeError::Protocol(format!(
                "音频片段完整响应长度不足（需要 {end}，实际 {}）",
                response.body.len()
            )));
        }
        return Ok(response.body[start..end].to_vec());
    }
    if response.status != 200 {
        return Err(NativeError::Protocol(format!(
            "加载音频数据失败（HTTP {}）",
            response.status
        )));
    }
    if response.body.len() as u64 > MAX_STREAM_BYTES {
        return Err(NativeError::Protocol("音频响应超过大小上限".to_string()));
    }
    Ok(response.body)
}

async fn wait_for_cancel(cancel: CancelCheck, epoch: u64) {
    loop {
        if current_stream_epoch() != epoch || cancel.as_ref().is_some_and(|check| check()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

fn resolve_variant(stream: &StoreSessionState) -> String {
    stream
        .profile
        .as_ref()
        .map(|profile| profile.user_agent.trim().to_owned())
        .filter(|ua| !ua.is_empty())
        .unwrap_or_else(|| DEFAULT_AGENT.to_owned())
}

fn select_playback_variant(
    variants: &[AudioVariant],
    ask: QualityAsk,
) -> Result<AudioVariant, NativeError> {
    let mut attempts: Vec<(AudioCodec, SelectLimits)> = Vec::new();
    match ask.level {
        QualityLevel::HiRes => {
            attempts.push((
                AudioCodec::Alac,
                SelectLimits {
                    max_sample_rate: Some(192_000),
                    max_bit_depth: Some(24),
                    max_bit_rate: None,
                },
            ));
            attempts.push((
                AudioCodec::Alac,
                SelectLimits {
                    max_sample_rate: Some(48_000),
                    max_bit_depth: Some(24),
                    max_bit_rate: None,
                },
            ));
            attempts.push((AudioCodec::Alac, SelectLimits::default()));
        }
        QualityLevel::Lossless => {
            attempts.push((
                AudioCodec::Alac,
                SelectLimits {
                    max_sample_rate: Some(48_000),
                    max_bit_depth: Some(24),
                    max_bit_rate: None,
                },
            ));
            // If the track only offers >48kHz ALAC, prefer real ALAC over AAC.
            attempts.push((
                AudioCodec::Alac,
                SelectLimits {
                    max_sample_rate: Some(192_000),
                    max_bit_depth: Some(24),
                    max_bit_rate: None,
                },
            ));
            attempts.push((AudioCodec::Alac, SelectLimits::default()));
        }
        QualityLevel::High => {}
        QualityLevel::Efficient => {
            attempts.push((AudioCodec::He, SelectLimits::default()));
        }
    }
    if !matches!(ask.level, QualityLevel::Efficient) {
        attempts.push((AudioCodec::Aac, SelectLimits::default()));
        attempts.push((AudioCodec::He, SelectLimits::default()));
    } else {
        attempts.push((AudioCodec::Aac, SelectLimits::default()));
    }
    if ask.binaural && ask.atmos != AtmosMode::Off {
        // Apple Music Web Dolby binaural: prefer the E-AC-3/Atmos variant;
        // when it is unavailable the existing ALAC/AAC attempts remain.
        attempts.insert(0, (AudioCodec::Ec3, SelectLimits::default()));
    }
    let mut last_error = None;
    for (codec, limits) in attempts {
        match select_variant(variants, codec, limits) {
            Ok(v) => return Ok(v),
            Err(error) => last_error = Some(error),
        }
    }
    let detail = last_error
        .map(|e| format!("{e:?}"))
        .unwrap_or_else(|| "无可用音频版本".to_owned());
    Err(NativeError::Protocol(format!(
        "该歌曲没有可用的音质版本（{detail}）"
    )))
}

fn classify_variant(variant: &AudioVariant) -> (String, AudioCodec) {
    let group = variant.audio_group.to_ascii_lowercase();
    let codecs = variant.codecs.to_ascii_lowercase();
    if super::hls::parse_alac_group(&group).is_some() || codecs.contains("alac") {
        ("alac".to_owned(), AudioCodec::Alac)
    } else if group.starts_with("audio-he") || codecs.contains("mp4a.40.5") || codecs.contains("he-aac") {
        ("he-aac".to_owned(), AudioCodec::He)
    } else if group.starts_with("audio-atmos") || group.starts_with("audio-ec3") || codecs.contains("ec-3") {
        ("ec-3".to_owned(), AudioCodec::Ec3)
    } else {
        ("aac".to_owned(), AudioCodec::Aac)
    }
}

fn has_key_suffix(key: &str, suffix: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if !lower.ends_with(suffix) {
        return false;
    }
    if lower.len() == suffix.len() {
        return true;
    }
    let prev = lower.as_bytes()[lower.len() - suffix.len() - 1] as char;
    matches!(prev, '/' | '-' | '_' | '.' | ':')
}

fn filter_keys_for_codec(keys: &[String], codec: &str) -> Vec<String> {
    let mut dedup: Vec<String> = Vec::with_capacity(keys.len());
    for key in keys {
        let key = key.trim();
        if key.is_empty() || dedup.iter().any(|existing| existing == key) {
            continue;
        }
        dedup.push(key.to_string());
    }
    if dedup.is_empty() {
        return dedup;
    }
    let primary = match codec.trim().to_ascii_lowercase().as_str() {
        "alac" => Some("c23"),
        "aac" | "he-aac" | "xhe" | "xhe-aac" => Some("c22"),
        "ec-3" | "ac3" | "atmos" => Some("c24"),
        _ => None,
    };
    let select_by_suffix = |suffix: &str| {
        let mut out = Vec::new();
        let mut matched_content = false;
        for key in &dedup {
            if key == super::hls::PREFETCH_KEY {
                out.push(key.clone());
            } else if has_key_suffix(key, suffix) {
                out.push(key.clone());
                matched_content = true;
            }
        }
        (out, matched_content)
    };
    if let Some(suffix) = primary {
        let (out, matched) = select_by_suffix(suffix);
        if matched {
            return out;
        }
    }
    let (out, matched) = select_by_suffix("c6");
    if matched {
        return out;
    }
    dedup
}

fn select_key_uris(media: &MediaPlaylist, codec: &str) -> Result<Vec<String>, NativeError> {
    let mut keys: Vec<String> = media
        .keys
        .iter()
        .map(|uri| uri.trim().to_string())
        .filter(|uri| !uri.is_empty())
        .collect();
    if keys.is_empty() {
        for segment in &media.segments {
            if let Some(uri) = segment
                .key_uri
                .as_deref()
                .map(str::trim)
                .filter(|uri| !uri.is_empty())
            {
                if !keys.iter().any(|existing| existing == uri) {
                    keys.push(uri.to_string());
                }
            }
        }
    }
    // A plaintext media playlist legitimately has no key URIs; callers skip
    // FPS/key fetching and decrypt in pass-through mode in that case.
    Ok(filter_keys_for_codec(&keys, codec))
}

/// Resolves the selected quality rendition plus its parsed encrypted media
/// playlist. No key is fetched here; call [`fetch_key`] /
/// [`download_to_cache`] next.
pub async fn resolve_stream(
    runtime: &RuntimeStoreAuth,
    selector: Option<&str>,
    adam_id: &str,
    ask: QualityAsk,
) -> Result<ResolvedAppleStream, NativeError> {
    let resolution_epoch = current_stream_epoch();
    let (account_id, _dir, state) = runtime.session_state_for(selector).await?;
    let user_agent = resolve_variant(&state);
    let resolution_key = format!(
        "{}|{}|{}|{:?}|{:?}|{}",
        account_id,
        adam_id.trim(),
        state.session.effective_storefront(),
        ask.level,
        ask.atmos,
        ask.binaural
    );
    if let Some(stream) = {
        let cache = lock_unpoison(&RESOLVED_STREAM_CACHE);
        cache
            .get(&resolution_key)
            .filter(|entry| entry.at.elapsed() < RESOLVED_STREAM_TTL)
            .map(|entry| entry.stream.clone())
    } {
        return Ok(stream);
    }
    let dispatch_result = dispatch(runtime, Some(account_id.as_str()), adam_id).await?;
    let master_text = fetch_cdn_text(runtime, &dispatch_result.master_url, &user_agent).await?;
    let variants = parse_master(&master_text, &dispatch_result.master_url);
    if variants.is_empty() {
        return Err(NativeError::Protocol("HLS 主列表没有音频版本".to_owned()));
    }
    let variant = select_playback_variant(&variants, ask)?;
    let (codec, audio_codec) = classify_variant(&variant);
    let parsed_alac = super::hls::parse_alac_group(&variant.audio_group);
    let sample_rate = variant
        .sample_rate
        .or_else(|| parsed_alac.map(|(sr, _)| sr));
    let bit_depth = variant
        .bit_depth
        .or_else(|| parsed_alac.map(|(_, bd)| bd));
    let bit_rate = match variant.bit_rate() {
        0 => None,
        value => Some(value),
    };
    let quality_label = match audio_codec {
        AudioCodec::Alac => {
            let hires = sample_rate.is_some_and(|sr| sr > 48_000);
            if hires {
                "高解析度无损".to_owned()
            } else {
                "无损".to_owned()
            }
        }
        AudioCodec::He | AudioCodec::Xhe => "高效 AAC".to_owned(),
        AudioCodec::Ec3 | AudioCodec::Ac3 => {
            if ask.binaural {
                match crate::dolby_binaural::dolby_output_mode() {
                    crate::dolby_binaural::DolbyOutputMode::Speaker => {
                        "杜比全景声 · 7.1.4 扬声器".to_owned()
                    }
                    crate::dolby_binaural::DolbyOutputMode::Passthrough => {
                        "杜比全景声 · 直通".to_owned()
                    }
                    crate::dolby_binaural::DolbyOutputMode::Binaural => {
                        "杜比全景声 · 双耳".to_owned()
                    }
                    crate::dolby_binaural::DolbyOutputMode::HeadphoneSpatial => {
                        "杜比全景声 · 空间直通".to_owned()
                    }
                }
            } else {
                "杜比全景声".to_owned()
            }
        }
        _ => "AAC".to_owned(),
    };
    let cache_quality = format!(
        "{}-{}-{}",
        codec,
        sample_rate.unwrap_or(0),
        bit_depth.unwrap_or(0)
    );

    let media_text = fetch_cdn_text(runtime, &variant.uri, &user_agent).await?;
    let media = parse_media_playlist(&media_text, &variant.uri)
        .map_err(|error| NativeError::Protocol(format!("解析媒体播放列表失败：{error}")))?;
    if media.segments.is_empty() {
        return Err(NativeError::Protocol("媒体播放列表没有音频片段".to_owned()));
    }
    let key_uris = select_key_uris(&media, &codec)?;
    let title = if dispatch_result.title.trim().is_empty() {
        adam_id.trim().to_owned()
    } else {
        dispatch_result.title
    };
    let resolved = ResolvedAppleStream {
        account_id: account_id.clone(),
        adam_id: adam_id.trim().to_string(),
        title,
        master_url: dispatch_result.master_url,
        variant_uri: variant.uri,
        codec,
        audio_codec,
        sample_rate,
        bit_depth,
        bit_rate,
        quality_label,
        cache_quality,
        duration_sec: media.duration,
        key_uris,
        media,
        user_agent,
    };
    if current_stream_epoch() != resolution_epoch {
        return Err(NativeError::Closed);
    }
    if runtime
        .session_state_for(Some(account_id.as_str()))
        .await
        .is_err()
    {
        return Err(NativeError::SessionExpired);
    }
    {
        let mut cache = lock_unpoison(&RESOLVED_STREAM_CACHE);
        cache.retain(|_, entry| entry.at.elapsed() < RESOLVED_STREAM_TTL);
        if cache.len() >= 32 {
            cache.clear();
        }
        cache.insert(
            resolution_key,
            CachedResolution {
                at: Instant::now(),
                stream: resolved.clone(),
            },
        );
    }
    Ok(resolved)
}

/// Fetches the FPS certificate bundle (cached for the process).
async fn fps_certificate_bundle(
    runtime: &RuntimeStoreAuth,
    user_agent: &str,
) -> Result<Vec<u8>, NativeError> {
    if let Some(cached) = lock_unpoison(&FPS_CERT_CACHE).clone() {
        return Ok(cached);
    }
    let cert = fetch_cdn_bytes(runtime, FPS_CERT_URL, user_agent, None).await?;
    if cert.is_empty() {
        return Err(NativeError::Protocol("FPS 证书包为空".to_owned()));
    }
    *lock_unpoison(&FPS_CERT_CACHE) = Some(cert.clone());
    Ok(cert)
}

/// Acquires and unwraps the FairPlay content key for `key_uri` / `adam_id`
/// via an SPC v2 request to Apple's `/music/fps` endpoint.
pub async fn fetch_key(
    runtime: &RuntimeStoreAuth,
    selector: Option<&str>,
    adam_id: &str,
    key_uri: &str,
) -> Result<ContentKey, NativeError> {
    let key_uri = key_uri.trim();
    if key_uri.is_empty() {
        return Err(NativeError::Protocol("FairPlay keyURI 为空".to_owned()));
    }
    let adam_numeric = adam_id.trim().parse::<u64>().unwrap_or(0);
    let (account_id, _dir, state) = runtime.session_state_for(selector).await?;
    let guid = account_guid(&state)?;
    let user_agent = resolve_variant(&state);
    let mut last_error = None;
    for attempt in 0..2 {
        let cert_bundle = fps_certificate_bundle(runtime, &user_agent).await?;
        let now_ts = u32::try_from(runtime.server_now_unix_secs().max(1))
            .unwrap_or(u32::MAX);
        let artifact =
            match fairplay_spc::build_spc_at(&cert_bundle, key_uri, adam_numeric, now_ts) {
            Ok(artifact) => artifact,
            Err(error) => {
                *lock_unpoison(&FPS_CERT_CACHE) = None;
                last_error = Some(map_spc_error(error));
                if attempt == 0 {
                    continue;
                }
                break;
            }
        };
        let payload = serde_json::json!({
            "guid": guid,
            "offline": "true",
            "adamId": adam_id.trim(),
            "spc": STANDARD.encode(&artifact.data),
            "keyUri": key_uri,
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|_| NativeError::Protocol("编码 /music/fps 请求失败".to_string()))?;
        let mut headers = StoreHeaders::new();
        headers.set("Content-Type", "application/json");
        let options = StoreRequestOptions::signed();
        let (_id, _dir2, _state2, response) = runtime
            .authenticated_store_request(
                Some(account_id.as_str()),
                "POST",
                FPS_URL,
                &headers,
                &body,
                &options,
            )
            .await
            .map_err(|error| match error {
                NativeError::Protocol(msg) => NativeError::Protocol(format!("/music/fps 请求失败：{msg}")),
                other => other,
            })?;
        if response.status == 401 || response.status == 403 {
            if attempt == 0 {
                // /music/fps uses SAP/cookie auth, not Media-User-Token; a
                // 401/403 can be caused by stale FPS cert/SPC state, so clear
                // the certificate cache and rebuild the SPC once.
                *lock_unpoison(&FPS_CERT_CACHE) = None;
                last_error = Some(NativeError::SessionExpired);
                continue;
            }
            return Err(NativeError::SessionExpired);
        }
        if response.status != 200 {
            return Err(NativeError::Protocol(format!("/music/fps HTTP {}", response.status)));
        }
        let parsed: Result<ContentKey, NativeError> = (|| {
            let doc: JsonValue = serde_json::from_slice(&response.body)
                .map_err(|_| NativeError::Protocol("/music/fps 响应不是 JSON".to_string()))?;
            let status = doc.get("status").and_then(JsonValue::as_i64).unwrap_or(0);
            if status != 0 {
                let code = doc
                    .get("errorCode")
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "<none>".to_string());
                return Err(NativeError::Protocol(format!(
                    "/music/fps 拒绝 SPC（status={status}, errorCode={code}）"
                )));
            }
            let ckc_text = doc
                .get("ckc")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .ok_or_else(|| NativeError::Protocol("/music/fps 响应缺少 ckc".to_string()))?;
            let ckc_bytes = STANDARD
                .decode(ckc_text)
                .map_err(|_| NativeError::Protocol("/music/fps ckc 不是有效 base64".to_string()))?;
            let materials = &artifact.materials;
            unwrap_ckc(
                &ckc_bytes,
                &materials.r1,
                &materials.anti_replay_seed,
                &materials.sk,
            )
            .map_err(map_fairplay_error)
        })();
        match parsed {
            Ok(key) => return Ok(key),
            Err(error) => {
                *lock_unpoison(&FPS_CERT_CACHE) = None;
                last_error = Some(error);
                if attempt == 0 {
                    continue;
                }
            }
        }
    }
    Err(last_error.unwrap_or(NativeError::SessionExpired))
}

fn fragment_ranges_consistent(media: &MediaPlaylist) -> bool {
    let Some(first) = media.segments.first() else {
        return false;
    };
    let base_uri = first.map_uri.as_deref().unwrap_or(media.media_uri.as_str());
    let base_range = first.map_range;
    media.segments.iter().all(|segment| {
        let uri = segment.map_uri.as_deref().unwrap_or(media.media_uri.as_str());
        uri == base_uri && segment.map_range == base_range
    })
}

const GROWING_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

struct GrowingProgress {
    written: u64,
    buffered_media_sec: f64,
    done: bool,
    error: Option<String>,
}

/// Progress shared between the streaming cache writer and a Symphonia
/// `MediaSource` reading the same growing cache file.
pub(crate) struct GrowingFileState {
    progress: Mutex<GrowingProgress>,
    cond: Condvar,
    total_len: u64,
    cancel: CancelCheck,
    epoch: u64,
    writer_abort: Mutex<Option<tokio::task::AbortHandle>>,
    aborted: std::sync::atomic::AtomicBool,
}

impl GrowingFileState {
    fn new(total_len: u64, cancel: CancelCheck, epoch: u64) -> Self {
        Self {
            progress: Mutex::new(GrowingProgress {
                written: 0,
                buffered_media_sec: 0.0,
                done: false,
                error: None,
            }),
            cond: Condvar::new(),
            total_len,
            cancel,
            epoch,
            writer_abort: Mutex::new(None),
            aborted: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn bind_writer(&self, handle: tokio::task::AbortHandle) {
        let cancel_now = self.aborted.load(std::sync::atomic::Ordering::Acquire)
            || self.epoch != current_stream_epoch();
        *lock_unpoison(&self.writer_abort) = Some(handle.clone());
        if cancel_now {
            handle.abort();
        }
    }

    pub(crate) fn abort(&self) {
        self.aborted
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(handle) = lock_unpoison(&self.writer_abort).take() {
            handle.abort();
        }
        self.cond.notify_all();
    }

    fn is_cancelled(&self) -> bool {
        self.aborted.load(std::sync::atomic::Ordering::Acquire)
            || self.epoch != current_stream_epoch()
            || self.cancel.as_ref().is_some_and(|cancel| cancel())
    }

    #[allow(dead_code)]
    fn set_written(&self, written: u64) {
        let mut guard = lock_unpoison(&self.progress);
        guard.written = written;
        self.cond.notify_all();
    }

    fn set_written_at(&self, written: u64, buffered_media_sec: f64) {
        let mut guard = lock_unpoison(&self.progress);
        guard.written = written;
        guard.buffered_media_sec = buffered_media_sec.max(0.0);
        self.cond.notify_all();
    }

    fn finish(&self) {
        let mut guard = lock_unpoison(&self.progress);
        guard.done = true;
        self.cond.notify_all();
    }

    fn fail(&self, message: String) {
        let mut guard = lock_unpoison(&self.progress);
        guard.error = Some(message);
        guard.done = true;
        self.cond.notify_all();
    }

    fn written_len(&self) -> u64 {
        lock_unpoison(&self.progress).written
    }

    fn is_usable(&self) -> bool {
        lock_unpoison(&self.progress).error.is_none() && !self.is_cancelled()
    }

    /// Blocks until `pos` has been written, the stream ended cleanly, an
    /// error/cancellation occurred, or the bounded buffering timeout elapses.
    /// Returns `false` at clean EOF.
    fn wait_until_readable(&self, pos: u64) -> std::io::Result<bool> {
        let deadline = Instant::now() + GROWING_WAIT_TIMEOUT;
        let io_epoch = current_growing_io_epoch();
        let mut guard = lock_unpoison(&self.progress);
        loop {
            if current_growing_io_epoch() != io_epoch {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "streaming audio wait interrupted",
                ));
            }
            if let Some(message) = &guard.error {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    message.clone(),
                ));
            }
            if pos < guard.written {
                return Ok(true);
            }
            if guard.done {
                return Ok(false);
            }
            if self.is_cancelled() {
                guard.error = Some("原生 Apple Music 流式下载已取消".to_string());
                guard.done = true;
                self.cond.notify_all();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "streaming download cancelled",
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out waiting for streaming audio data",
                ));
            }
            let wait = (deadline - now).min(Duration::from_millis(100));
            let (next, _) = self
                .cond
                .wait_timeout(guard, wait)
                .unwrap_or_else(|poison| poison.into_inner());
            guard = next;
        }
    }

    fn wait_until_written(&self, target: u64, timeout: Duration) -> std::io::Result<()> {
        let deadline = Instant::now() + timeout;
        let io_epoch = current_growing_io_epoch();
        let mut guard = lock_unpoison(&self.progress);
        loop {
            if current_growing_io_epoch() != io_epoch {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "streaming audio seek wait interrupted",
                ));
            }
            if let Some(message) = &guard.error {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    message.clone(),
                ));
            }
            if target <= guard.written {
                return Ok(());
            }
            if guard.done {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "streaming audio cache ended before the seek target was written",
                ));
            }
            if self.is_cancelled() {
                guard.error = Some("原生 Apple Music 流式下载已取消".to_string());
                guard.done = true;
                self.cond.notify_all();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "streaming download cancelled",
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out waiting for streaming audio seek target",
                ));
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            let (next, _) = self
                .cond
                .wait_timeout(guard, wait)
                .unwrap_or_else(|poison| poison.into_inner());
            guard = next;
        }
    }

    fn wait_for_media_time(
        &self,
        target_sec: f64,
        timeout: Duration,
        poll: &mut dyn FnMut() -> bool,
    ) -> Result<GrowingWaitOutcome, String> {
        let deadline = Instant::now() + timeout;
        let mut guard = lock_unpoison(&self.progress);
        loop {
            if let Some(message) = &guard.error {
                return Err(message.clone());
            }
            if guard.done || guard.buffered_media_sec + 0.05 >= target_sec {
                return Ok(GrowingWaitOutcome::Ready);
            }
            if self.is_cancelled() {
                return Err("原生 Apple Music 流式下载已取消".to_string());
            }
            if poll() {
                return Ok(GrowingWaitOutcome::Aborted);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(GrowingWaitOutcome::TimedOut);
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            let (next, _) = self
                .cond
                .wait_timeout(guard, wait)
                .unwrap_or_else(|poison| poison.into_inner());
            guard = next;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrowingWaitOutcome {
    Ready,
    Aborted,
    TimedOut,
}

/// Waits until the streaming writer has committed HLS segments covering
/// `target_sec` of media time (or the writer finished/failed), while polling
/// `poll` so pause/stop/new-seek can abort the wait.
pub(crate) fn wait_for_growing_media_time(
    path: &Path,
    target_sec: f64,
    timeout: Duration,
    poll: &mut dyn FnMut() -> bool,
) -> Result<GrowingWaitOutcome, String> {
    if !target_sec.is_finite() || target_sec <= 0.0 {
        return Ok(GrowingWaitOutcome::Ready);
    }
    let state = {
        let files = lock_unpoison(&GROWING_FILES);
        files.get(&growing_key(path)).cloned()
    };
    let Some(state) = state else {
        return Ok(GrowingWaitOutcome::Ready);
    };
    state.wait_for_media_time(target_sec, timeout, poll)
}

static GROWING_FILES: Lazy<Mutex<HashMap<PathBuf, Arc<GrowingFileState>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

fn growing_key(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn register_growing(path: &Path, state: Arc<GrowingFileState>) -> bool {
    let mut files = lock_unpoison(&GROWING_FILES);
    if state.epoch != current_stream_epoch() {
        return false;
    }
    files.insert(growing_key(path), state);
    true
}

fn unregister_growing(path: &Path, state: &Arc<GrowingFileState>) {
    let mut files = lock_unpoison(&GROWING_FILES);
    let key = growing_key(path);
    if files
        .get(&key)
        .is_some_and(|current| Arc::ptr_eq(current, state))
    {
        files.remove(&key);
    }
}

#[derive(Clone)]
struct InFlightPrep {
    id: u64,
    ready: tokio::sync::watch::Receiver<Option<Result<(), String>>>,
    state: Option<Arc<GrowingFileState>>,
    cancel: SharedCancel,
}

static IN_FLIGHT_PREP: Lazy<Mutex<HashMap<PathBuf, InFlightPrep>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static NEXT_INFLIGHT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static FALLBACK_LOCKS: Lazy<Mutex<HashMap<PathBuf, Weak<tokio::sync::Mutex<()>>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
/// Serializes cache-file ownership/cleanup per final path: a new owner waits
/// until the previous writer's cleanup guards have removed its file before it
/// may create/truncate the same path.
static PATH_OWNERS: Lazy<Mutex<HashMap<PathBuf, Weak<tokio::sync::Mutex<()>>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

fn shared_lock_for(
    map: &Mutex<HashMap<PathBuf, Weak<tokio::sync::Mutex<()>>>>,
    key: &Path,
) -> Arc<tokio::sync::Mutex<()>> {
    let mut guard = lock_unpoison(map);
    guard.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = guard.get(key).and_then(Weak::upgrade) {
        return existing;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    guard.insert(key.to_path_buf(), Arc::downgrade(&lock));
    lock
}

fn path_owner_lock(key: &Path) -> Arc<tokio::sync::Mutex<()>> {
    shared_lock_for(&PATH_OWNERS, key)
}

fn fallback_lock_for(key: &Path) -> Arc<tokio::sync::Mutex<()>> {
    shared_lock_for(&FALLBACK_LOCKS, key)
}
type CancelFn = Arc<dyn Fn() -> bool + Send + Sync>;
type CancelCheck = Option<CancelFn>;
type SharedCancel = Arc<Mutex<CancelCheck>>;
/// Bumped on logout/account switch. Every in-flight setup and writer checks
/// this epoch so work started under the old account cannot recreate cache
/// files after logout.
static STREAM_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Bumped by the player on seek/stop/track changes so growing-file read/seek waits
/// abort promptly instead of stalling the decoder thread until the 30 s timeout.
static GROWING_IO_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ACTIVE_WRITERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub(crate) fn current_stream_epoch() -> u64 {
    STREAM_EPOCH.load(std::sync::atomic::Ordering::Acquire)
}

pub(crate) fn current_growing_io_epoch() -> u64 {
    GROWING_IO_EPOCH.load(std::sync::atomic::Ordering::Acquire)
}

pub(crate) fn bump_growing_io_epoch() {
    GROWING_IO_EPOCH.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

fn shared_cancel_triggered(slot: &SharedCancel) -> bool {
    let check = lock_unpoison(slot).clone();
    check.is_some_and(|cancel| cancel())
}

struct ActiveWriterGuard;

impl ActiveWriterGuard {
    fn acquire() -> Self {
        ACTIVE_WRITERS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self
    }
}

impl Drop for ActiveWriterGuard {
    fn drop(&mut self) {
        ACTIVE_WRITERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Waits briefly for aborted streaming writer tasks to run their cleanup
/// guards and exit. Used before deleting the native stream cache on logout.
pub(crate) fn wait_for_streaming_writers(timeout: Duration) -> bool {
    let started = Instant::now();
    while ACTIVE_WRITERS.load(std::sync::atomic::Ordering::Acquire) != 0 {
        if started.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

fn remove_inflight_if_id(key: &Path, id: u64) {
    let mut map = lock_unpoison(&IN_FLIGHT_PREP);
    if map.get(key).is_some_and(|entry| entry.id == id) {
        map.remove(key);
    }
}

struct WriterCleanupGuard {
    path: PathBuf,
    state: Arc<GrowingFileState>,
    armed: bool,
}

impl WriterCleanupGuard {
    fn new(path: PathBuf, state: Arc<GrowingFileState>) -> Self {
        Self {
            path,
            state,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WriterCleanupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.state.fail("音频流写入任务异常结束".to_string());
        unregister_growing(&self.path, &self.state);
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(self.path.with_extension("json"));
    }
}

struct WriterTaskGuards {
    cleanup: WriterCleanupGuard,
    _path_guard: tokio::sync::OwnedMutexGuard<()>,
}

struct InFlightGuard {
    key: PathBuf,
    id: u64,
    armed: bool,
}

impl InFlightGuard {
    fn new(key: PathBuf, id: u64) -> Self {
        Self {
            key,
            id,
            armed: true,
        }
    }

    fn remove_now(&mut self) {
        if self.armed {
            self.armed = false;
            remove_inflight_if_id(&self.key, self.id);
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

fn inflight_key(path: &Path) -> PathBuf {
    if let Some(parent) = path.parent() {
        if let Ok(canonical_parent) = std::fs::canonicalize(parent) {
            if let Some(name) = path.file_name() {
                return canonical_parent.join(name);
            }
        }
    }
    path.to_path_buf()
}

struct GrowingFileSource {
    file: File,
    pos: u64,
    state: Arc<GrowingFileState>,
}

impl Read for GrowingFileSource {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.state.wait_until_readable(self.pos)? {
            return Ok(0);
        }
        let written = self.state.written_len();
        let available = written.saturating_sub(self.pos);
        if available == 0 {
            return Ok(0);
        }
        let want = (available as usize).min(buf.len());
        self.file.seek(SeekFrom::Start(self.pos))?;
        let got = self.file.read(&mut buf[..want])?;
        if got == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "streaming audio cache ended before the writer finished",
            ));
        }
        self.pos += got as u64;
        Ok(got)
    }
}

impl Seek for GrowingFileSource {
    fn seek(&mut self, style: SeekFrom) -> std::io::Result<u64> {
        let next: i128 = match style {
            SeekFrom::Start(pos) => i128::from(pos),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
            SeekFrom::End(delta) => i128::from(self.state.total_len) + i128::from(delta),
        };
        if next < 0 || next > i128::from(self.state.total_len) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek outside streaming audio cache",
            ));
        }
        let seek_end_probe =
            matches!(style, SeekFrom::End(0)) && next == i128::from(self.state.total_len);
        if next > i128::from(self.state.written_len()) && !seek_end_probe {
            self.state
                .wait_until_written(next as u64, GROWING_WAIT_TIMEOUT)?;
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

impl symphonia::core::io::MediaSource for GrowingFileSource {
    fn is_seekable(&self) -> bool {
        true
    }

    fn byte_len(&self) -> Option<u64> {
        Some(self.state.total_len)
    }
}

/// Cancels every active streaming writer and clears single-flight/growing
/// registries (used on logout or account switch).
pub fn cancel_all_streaming() -> u64 {
    let (epoch, states) = {
        let mut files = lock_unpoison(&GROWING_FILES);
        let epoch = STREAM_EPOCH.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
        let states: Vec<Arc<GrowingFileState>> = files.values().cloned().collect();
        files.clear();
        (epoch, states)
    };
    lock_unpoison(&IN_FLIGHT_PREP).clear();
    for state in states {
        state.abort();
    }
    epoch
}

pub(crate) fn is_growing_path(path: &Path) -> bool {
    lock_unpoison(&GROWING_FILES).contains_key(&growing_key(path))
}

/// Returns a wait-aware media source for a cache file that is still being
/// written, or `None` for ordinary complete files.
pub(crate) fn growing_media_source_for(
    path: &Path,
) -> Option<Box<dyn symphonia::core::io::MediaSource>> {
    let state = lock_unpoison(&GROWING_FILES)
        .get(&growing_key(path))
        .cloned()?;
    let file = File::open(path).ok()?;
    Some(Box::new(GrowingFileSource {
        file,
        pos: 0,
        state,
    }))
}

async fn fetch_all_keys(
    runtime: &RuntimeStoreAuth,
    selector: Option<&str>,
    stream: &ResolvedAppleStream,
) -> Result<Vec<super::fmp4::FairPlayKey>, NativeError> {
    if stream.key_uris.is_empty() {
        return Ok(Vec::new());
    }
    let mut keys: Vec<Option<super::fmp4::FairPlayKey>> = Vec::with_capacity(stream.key_uris.len());
    let account_selector = if stream.account_id.trim().is_empty() {
        selector
    } else {
        Some(stream.account_id.as_str())
    };
    let has_other_key = stream
        .key_uris
        .iter()
        .any(|uri| uri != super::hls::PREFETCH_KEY);
    for uri in &stream.key_uris {
        // Apple Music prepends the universal prefetch key URI at key index 0
        // and opening segments use it; it must be fetched with adamId "0"
        // first (falling back to the track adamId on rejection).
        let prefetch = uri == super::hls::PREFETCH_KEY;
        let first_adam = if prefetch { "0" } else { stream.adam_id.as_str() };
        let key = match fetch_key(runtime, account_selector, first_adam, uri).await {
            Ok(key) => Some(key.to_fairplay_key()),
            Err(_error) if prefetch && first_adam != stream.adam_id => {
                match fetch_key(runtime, account_selector, &stream.adam_id, uri).await {
                    Ok(key) => Some(key.to_fairplay_key()),
                    Err(_) if has_other_key => None,
                    Err(error) => return Err(error),
                }
            }
            Err(_) if prefetch && has_other_key => None,
            Err(error) => return Err(error),
        };
        keys.push(key);
    }
    let fallback_index = keys
        .iter()
        .position(Option::is_some)
        .ok_or_else(|| NativeError::Protocol("没有可用的 FairPlay 密钥".to_string()))?;
    let fallback = keys[fallback_index]
        .as_ref()
        .expect("fallback index points to a fetched key");
    let fallback_arrays = (*fallback.key_bytes(), *fallback.iv_bytes());
    Ok(keys
        .into_iter()
        .map(|key| {
            key.unwrap_or_else(|| {
                super::fmp4::FairPlayKey::new(fallback_arrays.0, fallback_arrays.1)
            })
        })
        .collect())
}

fn cache_id_for(stream: &ResolvedAppleStream) -> String {
    format!(
        "{}:{}",
        stream.account_id.trim(),
        stream.adam_id.trim()
    )
}

fn validate_prepared_codec(
    stream: &ResolvedAppleStream,
    prepared: &mp4_decrypt::PreparedInit,
) -> Result<(), NativeError> {
    let actual = prepared.codec.to_ascii_lowercase();
    let matches = match stream.audio_codec {
        AudioCodec::Alac => actual == "alac",
        AudioCodec::Aac
        | AudioCodec::He
        | AudioCodec::Xhe
        | AudioCodec::AacBinaural
        | AudioCodec::AacDownmix
        | AudioCodec::HeBinaural
        | AudioCodec::HeDownmix => {
            actual.starts_with("mp4a") || actual == "aac" || actual.starts_with("he-aac")
        }
        AudioCodec::Ec3 | AudioCodec::Ac3 => {
            matches!(actual.as_str(), "ec-3" | "ac-3" | "ec3" | "ac3")
        }
    };
    if !matches {
        return Err(NativeError::Protocol(format!(
            "音频编码与所选音质不一致（期望 {:?}，实际 {actual}）",
            stream.audio_codec
        )));
    }
    if stream.audio_codec == AudioCodec::Alac {
        if let Some((actual_rate, actual_depth)) = alac_config_from_init(&prepared.bytes) {
            if stream.sample_rate.is_some_and(|declared| actual_rate > declared)
                || stream.bit_depth.is_some_and(|declared| actual_depth > declared)
            {
                return Err(NativeError::Protocol(format!(
                    "ALAC 实际规格（{actual_rate}Hz/{actual_depth}bit）高于所选变体声明"
                )));
            }
        }
    }
    Ok(())
}

fn alac_config_from_init(init: &[u8]) -> Option<(u32, u8)> {
    if init.len() < 36 {
        return None;
    }
    let mut i = 4usize;
    while i + 32 <= init.len() {
        if &init[i..i + 4] == b"alac" {
            let size = u32::from_be_bytes([init[i - 4], init[i - 3], init[i - 2], init[i - 1]]);
            if size >= 36 && i + 32 <= init.len() {
                let bit_depth = init[i + 13];
                let channels = init[i + 17];
                let sample_rate = u32::from_be_bytes([
                    init[i + 28],
                    init[i + 29],
                    init[i + 30],
                    init[i + 31],
                ]);
                if (16..=32).contains(&bit_depth)
                    && (1..=8).contains(&channels)
                    && (8_000..=384_000).contains(&sample_rate)
                {
                    return Some((sample_rate, bit_depth));
                }
            }
        }
        i += 1;
    }
    None
}

fn cache_meta(stream: &ResolvedAppleStream) -> cache::StreamMeta {
    cache::StreamMeta {
        cache_id: cache_id_for(stream),
        quality: stream.cache_quality.clone(),
        codec: stream.codec.clone(),
        sample_rate: stream.sample_rate,
        bit_depth: stream.bit_depth,
        bit_rate: stream.bit_rate,
        size: 0,
        no_atmos: !matches!(stream.audio_codec, AudioCodec::Ec3 | AudioCodec::Ac3),
        no_hires: !matches!(stream.audio_codec, AudioCodec::Alac)
            || !stream.sample_rate.is_some_and(|sr| sr > 48_000),
    }
}

/// Downloads, decrypts and atomically caches the full selected track as a
/// plaintext fMP4 file. Returns the cached path and metadata. A complete cache
/// hit skips all network/key work.
pub async fn download_to_cache(
    runtime: &RuntimeStoreAuth,
    selector: Option<&str>,
    stream: &ResolvedAppleStream,
    song_cache: &cache::SongCache,
    cancel: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
) -> Result<(PathBuf, cache::StreamMeta), NativeError> {
    if cancel.as_ref().is_some_and(|check| check()) {
        return Err(NativeError::Protocol("播放已取消".to_string()));
    }
    let download_epoch = current_stream_epoch();
    let _active_writer_guard = ActiveWriterGuard::acquire();
    let cache_id = cache_id_for(stream);
    let final_path = song_cache.path_for(&cache_id, &stream.cache_quality);
    if let Some(parent) = final_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| NativeError::Storage(format!("创建音频缓存目录失败：{error}")))?;
    }
    let path_lock = path_owner_lock(&inflight_key(&final_path));
    let _path_guard = path_lock.lock().await;
    if cancel.as_ref().is_some_and(|check| check()) {
        return Err(NativeError::Protocol("播放已取消".to_string()));
    }
    if let Some((_file, meta)) = song_cache.lookup(&cache_id, &stream.cache_quality) {
        return Ok((
            song_cache.path_for(&cache_id, &stream.cache_quality),
            meta,
        ));
    }
    if !fragment_ranges_consistent(&stream.media) {
        return Err(NativeError::NotSupported(
            "暂不支持片段间切换初始化段的不连续 HLS 音频".to_string(),
        ));
    }
    let keys = fetch_all_keys(runtime, selector, stream).await?;

    let first = stream
        .media
        .segments
        .first()
        .ok_or_else(|| NativeError::Protocol("媒体播放列表没有音频片段".to_owned()))?;
    let init_uri = first
        .map_uri
        .as_deref()
        .unwrap_or(stream.media.media_uri.as_str());
    let init_range = first.map_range;
    let init_bytes = fetch_cdn_bytes(
        runtime,
        init_uri,
        &stream.user_agent,
        init_range,
    )
    .await?;
    if init_bytes.is_empty() {
        return Err(NativeError::Protocol("HLS 初始化段为空".to_owned()));
    }

    let init_bytes = match mp4_decrypt::patch_duration(&init_bytes, stream.duration_sec) {
        Ok(patched) => patched,
        Err(error) => {
            crate::logger::warn(
                "am_native",
                &format!("init duration patch failed; using player fallback duration: {error}"),
            );
            init_bytes
        }
    };
    // Fetch media segments concurrently (like the reference HLS byte-stream
    // reader): a lossless/hi-res song is a few dozen CDN byte-ranges, and
    // sequential requests would make first playback noticeably slower.
    let segment_count = stream.media.segments.len();
    let mut results: Vec<Option<Vec<u8>>> = (0..segment_count).map(|_| None).collect();
    let mut tasks: tokio::task::JoinSet<Result<(usize, Vec<u8>), NativeError>> =
        tokio::task::JoinSet::new();
    let mut next_segment = 0usize;
    let mut received_bytes = init_bytes.len() as u64;
    const SEGMENT_FETCH_CONCURRENCY: usize = 6;
    while next_segment < segment_count || !tasks.is_empty() {
        while next_segment < segment_count && tasks.len() < SEGMENT_FETCH_CONCURRENCY {
            let index = next_segment;
            next_segment += 1;
            let segment = &stream.media.segments[index];
            let uri = segment.uri.clone();
            let range = segment.byte_range;
            let user_agent = stream.user_agent.clone();
            let runtime = runtime.clone();
            tasks.spawn(async move {
                let bytes = fetch_cdn_bytes(&runtime, &uri, &user_agent, range).await?;
                if bytes.is_empty() {
                    return Err(NativeError::Protocol("HLS 音频片段为空".to_string()));
                }
                Ok((index, bytes))
            });
        }
        if cancel.as_ref().is_some_and(|check| check()) {
            tasks.abort_all();
            return Err(NativeError::Protocol("播放已取消".to_string()));
        }
        match tasks.join_next().await {
            Some(Ok(Ok((index, bytes)))) => {
                received_bytes = received_bytes.saturating_add(bytes.len() as u64);
                if received_bytes > MAX_STREAM_BYTES {
                    tasks.abort_all();
                    return Err(NativeError::Protocol("音频流超过大小上限".to_string()));
                }
                results[index] = Some(bytes);
            }
            Some(Ok(Err(error))) => {
                tasks.abort_all();
                return Err(error);
            }
            Some(Err(join_error)) => {
                tasks.abort_all();
                return Err(NativeError::Protocol(format!(
                    "下载音频片段任务失败：{join_error}"
                )));
            }
            None => break,
        }
    }
    let mut fragments: Vec<Vec<u8>> = Vec::with_capacity(segment_count);
    for (index, result) in results.into_iter().enumerate() {
        fragments.push(result.ok_or_else(|| {
            NativeError::Protocol(format!("音频片段 {index} 下载结果缺失"))
        })?);
    }

    if cancel.as_ref().is_some_and(|check| check())
        || current_stream_epoch() != download_epoch
    {
        return Err(NativeError::Protocol("播放已取消".to_string()));
    }
    let init_prepared = mp4_decrypt::prepare_init(&init_bytes).map_err(map_mp4_error)?;
    validate_prepared_codec(stream, &init_prepared)?;
    if init_prepared.encrypted && keys.is_empty() {
        return Err(NativeError::Protocol(
            "加密音频缺少 FairPlay 密钥".to_string(),
        ));
    }
    let mut total_planned = init_bytes.len() as u64;
    for segment in &stream.media.segments {
        total_planned = total_planned
            .checked_add(segment.byte_range.map(|range| range.length).unwrap_or(0))
            .ok_or_else(|| NativeError::Protocol("音频总长度溢出".to_string()))?;
        if total_planned > MAX_STREAM_BYTES {
            return Err(NativeError::Protocol("音频流超过大小上限".to_string()));
        }
    }
    let plaintext = mp4_decrypt::decrypt_fmp4_with_optional_keys_at_offset(
        &init_bytes,
        0,
        &fragments,
        if keys.is_empty() { None } else { Some(keys.as_slice()) },
    )
    .map_err(map_mp4_error)?;
    if plaintext.is_empty() {
        return Err(NativeError::Protocol("解密后的音频为空".to_owned()));
    }

    if cancel.as_ref().is_some_and(|check| check())
        || current_stream_epoch() != download_epoch
    {
        return Err(NativeError::Protocol("播放已取消".to_string()));
    }
    if !stream.account_id.trim().is_empty()
        && runtime
            .session_state_for(Some(stream.account_id.as_str()))
            .await
            .is_err()
    {
        return Err(NativeError::SessionExpired);
    }
    let mut meta = cache_meta(stream);
    meta.size = plaintext.len() as u64;
    let mut writer = song_cache
        .open_part(&cache_id, &stream.cache_quality)
        .map_err(|error| NativeError::Storage(format!("创建音频缓存失败：{error}")))?;
    writer
        .write_all(&plaintext)
        .map_err(|error| NativeError::Storage(format!("写入音频缓存失败：{error}")))?;
    if cancel.as_ref().is_some_and(|check| check())
        || current_stream_epoch() != download_epoch
    {
        return Err(NativeError::Protocol("播放已取消".to_string()));
    }
    let path = writer
        .commit(meta.clone())
        .map_err(|error| NativeError::Storage(format!("提交音频缓存失败：{error}")))?;
    song_cache.enforce_limit(Some(&path));
    Ok((path, meta))
}

/// Prepares a cache file for immediate playback while the rest of the song is
/// still downloading.
///
/// The initialization segment and first media fragment are fetched, decrypted
/// and written before this returns; a background task keeps fetching and
/// decrypting the remaining fragments sequentially and publishes the cache
/// metadata sidecar only after the complete file is on disk. The returned path
/// is backed by a wait-aware `symphonia::core::io::MediaSource` while the
/// writer is active, so playback starts after the first fragment instead of
/// waiting for the whole lossless track. Returns early from a complete cache
/// hit; playlists without byte ranges fall back to the full-download path.
pub async fn prepare_streaming_cache(
    runtime: &RuntimeStoreAuth,
    selector: Option<&str>,
    stream: &ResolvedAppleStream,
    song_cache: &cache::SongCache,
    cancel: CancelCheck,
) -> Result<PathBuf, NativeError> {
    prepare_streaming_cache_inner(runtime, selector, stream, song_cache, cancel, true).await
}

async fn prepare_streaming_cache_inner(
    runtime: &RuntimeStoreAuth,
    selector: Option<&str>,
    stream: &ResolvedAppleStream,
    song_cache: &cache::SongCache,
    cancel: CancelCheck,
    allow_join_retry: bool,
) -> Result<PathBuf, NativeError> {
    if cancel.as_ref().is_some_and(|check| check()) {
        return Err(NativeError::Protocol("音频流准备已取消".to_string()));
    }
    let epoch = current_stream_epoch();
    let cache_id = cache_id_for(stream);
    let final_path = song_cache.path_for(&cache_id, &stream.cache_quality);
    if let Some((_file, _meta)) = song_cache.lookup(&cache_id, &stream.cache_quality) {
        return Ok(final_path);
    }
    if !fragment_ranges_consistent(&stream.media) {
        return Err(NativeError::NotSupported(
            "暂不支持片段间切换初始化段的不连续 HLS 音频".to_string(),
        ));
    }
    let segments = &stream.media.segments;
    if segments.is_empty() {
        return Err(NativeError::Protocol("媒体播放列表没有音频片段".to_string()));
    }
    if let Some(parent) = final_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| NativeError::Storage(format!("创建音频缓存目录失败：{error}")))?;
    }
    if segments.iter().any(|segment| segment.byte_range.is_none()) {
        let fallback_lock = fallback_lock_for(&inflight_key(&final_path));
        let _guard = fallback_lock.lock().await;
        if cancel.as_ref().is_some_and(|check| check()) {
            return Err(NativeError::Protocol("播放已取消".to_string()));
        }
        if song_cache.lookup(&cache_id, &stream.cache_quality).is_some() {
            return Ok(final_path);
        }
        let download = download_to_cache(runtime, selector, stream, song_cache, cancel.clone());
        tokio::pin!(download);
        let result = tokio::select! {
            result = &mut download => result,
            _ = wait_for_cancel(cancel.clone(), epoch) => {
                Err(NativeError::Protocol("播放已取消".to_string()))
            }
        };
        let (path, _meta) = result?;
        return Ok(path);
    }
    let first = &segments[0];
    let init_uri = first
        .map_uri
        .as_deref()
        .unwrap_or(stream.media.media_uri.as_str())
        .to_string();
    let init_range = first.map_range;
    if let Some(parent) = final_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| NativeError::Storage(format!("创建音频缓存目录失败：{error}")))?;
    }
    if cancel.as_ref().is_some_and(|check| check()) {
        return Err(NativeError::Protocol("播放已取消".to_string()));
    }

    // Single-flight: a prefetched track may already be streaming into this
    // cache path; join its ready signal instead of truncating the file.
    let prep_key = inflight_key(&final_path);
    enum PrepSlot {
        Join(InFlightPrep),
        Owner(
            tokio::sync::watch::Sender<Option<Result<(), String>>>,
            u64,
            SharedCancel,
        ),
    }
    let prep_slot = {
        let mut map = lock_unpoison(&IN_FLIGHT_PREP);
        if let Some(existing) = map.get(&prep_key).cloned() {
            PrepSlot::Join(existing)
        } else if song_cache
            .lookup(&cache_id, &stream.cache_quality)
            .is_some()
        {
            return Ok(final_path);
        } else {
            let id = NEXT_INFLIGHT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let (tx, rx) = tokio::sync::watch::channel::<Option<Result<(), String>>>(None);
            let cancel_slot: SharedCancel = Arc::new(Mutex::new(cancel.clone()));
            map.insert(
                prep_key.clone(),
                InFlightPrep {
                    id,
                    ready: rx,
                    state: None,
                    cancel: Arc::clone(&cancel_slot),
                },
            );
            PrepSlot::Owner(tx, id, cancel_slot)
        }
    };
    let (watch_tx, mut inflight_guard, cancel_slot, path_guard) = match prep_slot {
        PrepSlot::Join(existing) => {
            // Shared streams follow the newest requester's cancellation
            // scope instead of the request that happened to start the writer.
            *lock_unpoison(&existing.cancel) = cancel.clone();
            let mut ready = existing.ready.clone();
            let wait = ready.wait_for(|value| value.is_some());
            tokio::pin!(wait);
            let waited_value: Result<Option<Result<(), String>>, ()> = {
                let waited = tokio::select! {
                    result = &mut wait => result,
                    _ = wait_for_cancel(cancel.clone(), epoch) => {
                        return Err(NativeError::Protocol(
                            "音频流准备已取消".to_string(),
                        ));
                    }
                };
                match waited {
                    Ok(value) => Ok(value.clone()),
                    Err(_) => Err(()),
                }
            };
            if current_stream_epoch() != epoch
                || cancel.as_ref().is_some_and(|check| check())
            {
                return Err(NativeError::Protocol(
                    "音频流准备已取消".to_string(),
                ));
            }
            let join_result: Result<PathBuf, NativeError> = match waited_value {
                Ok(Some(Ok(()))) => {
                    let usable = {
                        let map = lock_unpoison(&IN_FLIGHT_PREP);
                        map.get(&prep_key).is_some_and(|entry| {
                            entry.id == existing.id
                                && entry
                                    .state
                                    .as_ref()
                                    .is_some_and(|state| state.is_usable())
                                && final_path.is_file()
                        })
                    };
                    if usable {
                        Ok(final_path)
                    } else if song_cache
                        .lookup(&cache_id, &stream.cache_quality)
                        .is_some()
                    {
                        Ok(final_path)
                    } else {
                        Err(NativeError::Protocol(
                            "音频流准备失效，请重试".to_string(),
                        ))
                    }
                }
                Ok(Some(Err(message))) => Err(NativeError::Protocol(message)),
                Ok(None) => Err(NativeError::Protocol(
                    "音频流准备未完成".to_string(),
                )),
                Err(()) => Err(NativeError::Protocol(
                    "音频流准备任务已结束".to_string(),
                )),
            };
            if let Err(error) = join_result {
                remove_inflight_if_id(&prep_key, existing.id);
                if allow_join_retry
                    && current_stream_epoch() == epoch
                    && !cancel.as_ref().is_some_and(|check| check())
                {
                    return Box::pin(prepare_streaming_cache_inner(
                        runtime,
                        selector,
                        stream,
                        song_cache,
                        cancel,
                        false,
                    ))
                    .await;
                }
                return Err(error);
            }
            return join_result;
        }
        PrepSlot::Owner(tx, id, cancel_slot) => {
            let path_lock = path_owner_lock(&prep_key);
            let path_guard = path_lock.lock_owned().await;
            if current_stream_epoch() != epoch
                || cancel.as_ref().is_some_and(|check| check())
            {
                let error = NativeError::Protocol(
                    "音频流准备已取消".to_string(),
                );
                let message = error.user_message();
                remove_inflight_if_id(&prep_key, id);
                let _ = tx.send(Some(Err(message)));
                return Err(error);
            }
            (
                tx,
                InFlightGuard::new(prep_key.clone(), id),
                cancel_slot,
                path_guard,
            )
        }
    };
    let cancel_slot_for_shared = Arc::clone(&cancel_slot);
    let shared_cancel: CancelCheck = Some(Arc::new(move || {
        shared_cancel_triggered(&cancel_slot_for_shared)
    }));

    let setup_future = async {
        let keys = fetch_all_keys(runtime, selector, stream).await?;
        let init_bytes =
            fetch_cdn_bytes(runtime, &init_uri, &stream.user_agent, init_range).await?;
        if init_bytes.is_empty() {
            return Err(NativeError::Protocol("HLS 初始化段为空".to_string()));
        }
        let init_bytes = match mp4_decrypt::patch_duration(&init_bytes, stream.duration_sec) {
            Ok(patched) => patched,
            Err(error) => {
                crate::logger::warn(
                    "am_native",
                    &format!("init duration patch failed; using player fallback duration: {error}"),
                );
                init_bytes
            }
        };
        let prepared = mp4_decrypt::prepare_init(&init_bytes).map_err(map_mp4_error)?;
        validate_prepared_codec(stream, &prepared)?;
        if prepared.encrypted && keys.is_empty() {
            return Err(NativeError::Protocol(
                "加密音频缺少 FairPlay 密钥".to_string(),
            ));
        }
        let prepared_len = prepared.bytes.len();
        let mut total_len = prepared_len as u64;
        for segment in segments {
            let length = segment.byte_range.map(|range| range.length).unwrap_or(0);
            total_len = total_len
                .checked_add(length)
                .ok_or_else(|| NativeError::Protocol("音频总长度溢出".to_string()))?;
            if total_len > MAX_STREAM_BYTES {
                return Err(NativeError::Protocol("音频流超过大小上限".to_string()));
            }
        }
        if current_stream_epoch() != epoch || shared_cancel_triggered(&cancel_slot) {
            return Err(NativeError::Protocol("播放已取消".to_string()));
        }
        let _ = std::fs::remove_file(&final_path);
        let _ = std::fs::remove_file(final_path.with_extension("json"));
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&final_path)
            .map_err(|error| NativeError::Storage(format!("打开音频缓存失败：{error}")))?;
        file.set_len(total_len)
            .map_err(|error| NativeError::Storage(format!("预分配音频缓存失败：{error}")))?;
        file.write_all(&prepared.bytes)
            .map_err(|error| NativeError::Storage(format!("写入音频缓存失败：{error}")))?;
        file.flush()
            .map_err(|error| NativeError::Storage(format!("刷写音频缓存失败：{error}")))?;
        if current_stream_epoch() != epoch || shared_cancel_triggered(&cancel_slot) {
            return Err(NativeError::Protocol("播放已取消".to_string()));
        }
        Ok((keys, init_bytes, prepared.bytes, total_len, file))
    };
    tokio::pin!(setup_future);
    let setup_result: Result<
        (
            Vec<super::fmp4::FairPlayKey>,
            Vec<u8>,
            Vec<u8>,
            u64,
            File,
        ),
        NativeError,
    > = tokio::select! {
        result = &mut setup_future => result,
        _ = wait_for_cancel(shared_cancel.clone(), epoch) => {
            Err(NativeError::Protocol("播放已取消".to_string()))
        }
    };
    let (keys, init_bytes, prepared_bytes, total_len, mut file) = match setup_result {
        Ok(values) => values,
        Err(error) => {
            let message = error.user_message();
            let _ = std::fs::remove_file(&final_path);
            let _ = std::fs::remove_file(final_path.with_extension("json"));
            inflight_guard.remove_now();
            let _ = watch_tx.send(Some(Err(message)));
            return Err(error);
        }
    };
    if current_stream_epoch() != epoch || shared_cancel_triggered(&cancel_slot) {
        drop(file);
        let error = NativeError::Protocol("播放已取消".to_string());
        let message = error.user_message();
        let _ = std::fs::remove_file(&final_path);
        let _ = std::fs::remove_file(final_path.with_extension("json"));
        inflight_guard.remove_now();
        let _ = watch_tx.send(Some(Err(message)));
        return Err(error);
    }
    let prepared_len = prepared_bytes.len();

    let state = Arc::new(GrowingFileState::new(total_len, shared_cancel.clone(), epoch));
    let active_writer_guard = ActiveWriterGuard::acquire();
    if !register_growing(&final_path, Arc::clone(&state)) {
        drop(file);
        let error = NativeError::Protocol("账号已切换，播放已取消".to_string());
        let message = error.user_message();
        let _ = std::fs::remove_file(&final_path);
        let _ = std::fs::remove_file(final_path.with_extension("json"));
        inflight_guard.remove_now();
        let _ = watch_tx.send(Some(Err(message)));
        return Err(error);
    }
    {
        let mut map = lock_unpoison(&IN_FLIGHT_PREP);
        if let Some(entry) = map.get_mut(&prep_key) {
            if entry.id == inflight_guard.id {
                entry.state = Some(Arc::clone(&state));
            }
        }
    }
    if state.is_cancelled() {
        drop(file);
        let error = NativeError::Protocol("播放已取消".to_string());
        let message = error.user_message();
        state.fail(message.clone());
        unregister_growing(&final_path, &state);
        let _ = std::fs::remove_file(&final_path);
        let _ = std::fs::remove_file(final_path.with_extension("json"));
        inflight_guard.remove_now();
        let _ = watch_tx.send(Some(Err(message)));
        return Err(error);
    }
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<PathBuf, NativeError>>();
    let writer_stream = stream.clone();
    let writer_runtime = runtime.clone();
    let writer_cache = song_cache.clone();
    let writer_path = final_path.clone();
    let writer_prepared = prepared_bytes;
    let state_for_writer = Arc::clone(&state);
    let writer_cleanup = WriterCleanupGuard::new(writer_path.clone(), Arc::clone(&state));
    let writer_guards = WriterTaskGuards {
        cleanup: writer_cleanup,
        _path_guard: path_guard,
    };
    let writer_handle = tokio::spawn(async move {
        let _active_writer_guard = active_writer_guard;
        let mut writer_task = writer_guards;
        let mut ready_tx = Some(ready_tx);
        let mut written = prepared_len as u64;
        let mut buffered_media_sec = 0.0f64;
        let mut original_fragment_offset = 0u64;
        let run_result: Result<(), NativeError> = async {
            const SEGMENT_FETCH_CONCURRENCY: usize = 4;
            let segment_count = writer_stream.media.segments.len();
            let mut next_fetch = 0usize;
            let mut next_commit = 0usize;
            let mut buffered: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            let mut fetch_tasks: tokio::task::JoinSet<
                Result<(usize, Vec<u8>), NativeError>,
            > = tokio::task::JoinSet::new();
            while next_commit < segment_count {
                if let Some(tx) = ready_tx.as_ref() {
                    if tx.is_closed() {
                        fetch_tasks.abort_all();
                        return Err(NativeError::Protocol(
                            "播放请求已取消".to_string(),
                        ));
                    }
                }
                if state_for_writer.is_cancelled() {
                    fetch_tasks.abort_all();
                    return Err(NativeError::Protocol("播放已取消".to_string()));
                }
                while next_fetch < segment_count
                    && fetch_tasks.len() + buffered.len() < SEGMENT_FETCH_CONCURRENCY
                {
                    let index = next_fetch;
                    next_fetch += 1;
                    let segment = &writer_stream.media.segments[index];
                    let uri = segment.uri.clone();
                    let range = segment.byte_range;
                    let user_agent = writer_stream.user_agent.clone();
                    let runtime = writer_runtime.clone();
                    fetch_tasks.spawn(async move {
                        let bytes = fetch_cdn_bytes(&runtime, &uri, &user_agent, range).await?;
                        if bytes.is_empty() {
                            return Err(NativeError::Protocol(
                                "HLS 音频片段为空".to_string(),
                            ));
                        }
                        Ok((index, bytes))
                    });
                }
                let Some(fragment) = buffered.remove(&next_commit) else {
                    let joined = {
                        let mut tick = tokio::time::interval(Duration::from_millis(80));
                        loop {
                            tokio::select! {
                                result = fetch_tasks.join_next() => break result,
                                _ = tick.tick() => {
                                    if state_for_writer.is_cancelled()
                                        || ready_tx
                                            .as_ref()
                                            .is_some_and(|tx| tx.is_closed())
                                    {
                                        fetch_tasks.abort_all();
                                        return Err(NativeError::Protocol(
                                            "播放已取消".to_string(),
                                        ));
                                    }
                                }
                            }
                        }
                    };
                    match joined {
                        Some(Ok(Ok((index, bytes)))) => {
                            buffered.insert(index, bytes);
                            continue;
                        }
                        Some(Ok(Err(error))) => {
                            fetch_tasks.abort_all();
                            return Err(error);
                        }
                        Some(Err(join_error)) => {
                            fetch_tasks.abort_all();
                            if join_error.is_cancelled() {
                                return Err(NativeError::Protocol(
                                    "播放已取消".to_string(),
                                ));
                            }
                            return Err(NativeError::Protocol(format!(
                                "下载音频片段任务失败：{join_error}"
                            )));
                        }
                        None => {
                            return Err(NativeError::Protocol(
                                "音频片段下载任务提前结束".to_string(),
                            ));
                        }
                    }
                };
                if state_for_writer.is_cancelled() {
                    fetch_tasks.abort_all();
                    return Err(NativeError::Protocol("播放已取消".to_string()));
                }
                let index = next_commit;
                let segment = &writer_stream.media.segments[index];
                let expected_len = segment
                    .byte_range
                    .map(|range| range.length)
                    .unwrap_or(fragment.len() as u64);
                let segment_duration = segment.duration.max(0.0);
                if fragment.is_empty() || fragment.len() as u64 != expected_len {
                    fetch_tasks.abort_all();
                    return Err(NativeError::Protocol(format!(
                        "音频片段 {index} 长度与 HLS 播放列表不符"
                    )));
                }
                let decrypted = mp4_decrypt::decrypt_fmp4_with_optional_keys_at_offset(
                    &init_bytes,
                    original_fragment_offset,
                    std::slice::from_ref(&fragment),
                    if keys.is_empty() { None } else { Some(keys.as_slice()) },
                )
                .map_err(map_mp4_error)?;
                if decrypted.len() != prepared_len + fragment.len()
                    || decrypted[..prepared_len] != writer_prepared[..]
                {
                    return Err(NativeError::Protocol(
                        "解密后的音频片段结构异常".to_string(),
                    ));
                }
                let payload = &decrypted[prepared_len..];
                file.write_all(payload)
                    .map_err(|error| NativeError::Storage(format!("写入音频缓存失败：{error}")))?;
                file.flush()
                    .map_err(|error| NativeError::Storage(format!("刷写音频缓存失败：{error}")))?;
                original_fragment_offset = original_fragment_offset
                    .checked_add(fragment.len() as u64)
                    .ok_or_else(|| NativeError::Protocol("音频片段偏移溢出".to_string()))?;
                written = written
                    .checked_add(payload.len() as u64)
                    .ok_or_else(|| NativeError::Protocol("音频缓存长度溢出".to_string()))?;
                buffered_media_sec += segment_duration;
                state_for_writer.set_written_at(written, buffered_media_sec);
                if index == 0 {
                    let _ = watch_tx.send(Some(Ok(())));
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Ok(writer_path.clone()));
                    }
                }
                next_commit += 1;
            }
            fetch_tasks.abort_all();
            if written != total_len {
                return Err(NativeError::Protocol(format!(
                    "音频缓存写入不完整（{written}/{total_len}）"
                )));
            }
            if state_for_writer.is_cancelled() {
                return Err(NativeError::Protocol("播放已取消".to_string()));
            }
            file.sync_all()
                .map_err(|error| NativeError::Storage(format!("同步音频缓存失败：{error}")))?;
            drop(file);
            let mut meta = cache_meta(&writer_stream);
            meta.size = total_len;
            writer_cache
                .write_meta_for(&writer_path, meta)
                .map_err(|error| NativeError::Storage(format!("写入音频缓存元数据失败：{error}")))?;
            Ok(())
        }
        .await;
        match run_result {
            Ok(()) => {
                state_for_writer.finish();
                unregister_growing(&writer_path, &state_for_writer);
                writer_task.cleanup.disarm();
                inflight_guard.remove_now();
                writer_cache.enforce_limit(Some(&writer_path));
            }
            Err(error) => {
                let message = error.user_message();
                state_for_writer.fail(message.clone());
                unregister_growing(&writer_path, &state_for_writer);
                let _ = std::fs::remove_file(&writer_path);
                let _ = std::fs::remove_file(writer_path.with_extension("json"));
                writer_task.cleanup.disarm();
                let _ = watch_tx.send(Some(Err(message)));
                inflight_guard.remove_now();
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(error));
                }
            }
        }
    });
    let writer_abort = writer_handle.abort_handle();
    state.bind_writer(writer_abort.clone());
    let ready_result = tokio::select! {
        result = ready_rx => result,
        _ = wait_for_cancel(shared_cancel.clone(), epoch) => {
            writer_abort.abort();
            return Err(NativeError::Protocol(
                "音频流准备已取消".to_string(),
            ));
        }
    };
    match ready_result {
        Ok(Ok(path)) => Ok(path),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(NativeError::Protocol(
            "音频流准备任务异常结束".to_string(),
        )),
    }
}

/// Convenience helper used by callers that only need the default account and
/// default hi-res request.
pub async fn resolve_for_account(
    runtime: &RuntimeStoreAuth,
    adam_id: &str,
) -> Result<ResolvedAppleStream, NativeError> {
    resolve_stream(runtime, None, adam_id, QualityAsk::default()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_dispatch_master_and_title_from_plist_like_doc() {
        let mut item = BTreeMap::new();
        item.insert(
            "hls-playlist-url".to_owned(),
            PlistValue::String("https://example.apple.com/master.m3u8".to_owned()),
        );
        let mut meta = BTreeMap::new();
        meta.insert("itemName".to_owned(), PlistValue::String("Test Song".to_owned()));
        item.insert("metadata".to_owned(), PlistValue::Dict(meta));
        let mut root = BTreeMap::new();
        root.insert(
            "songList".to_owned(),
            PlistValue::Array(vec![PlistValue::Dict(item)]),
        );
        let doc = PlistValue::Dict(root);
        assert_eq!(
            extract_master_url(&doc).as_deref(),
            Some("https://example.apple.com/master.m3u8")
        );
        assert_eq!(extract_title(&doc), "Test Song");
    }

    #[test]
    fn classifies_alac_aac_and_key_uri() {
        let variant = AudioVariant {
            uri: "https://example.apple.com/alac.m3u8".to_owned(),
            audio_group: "audio-alac-stereo-96000-24".to_owned(),
            codecs: "alac".to_owned(),
            bandwidth: 2_304_000,
            bit_depth: None,
            sample_rate: None,
            channels: Some("2".to_owned()),
        };
        let (codec, audio) = classify_variant(&variant);
        assert_eq!(codec, "alac");
        assert_eq!(audio, AudioCodec::Alac);
        assert_eq!(
            super::super::hls::parse_alac_group(&variant.audio_group),
            Some((96_000, 24))
        );
        let mut media = MediaPlaylist::default();
        media.segments.push(super::super::hls::MediaSegment {
            uri: "https://example.apple.com/seg.m4s".to_owned(),
            key_uri: Some("skd://itunes.apple.com/123".to_owned()),
            key_iv: None,
            key_method: Some("SAMPLE-AES".to_owned()),
            map_uri: None,
            map_range: None,
            byte_range: None,
            duration: 4.0,
            media_sequence: 1,
            program_date_time: None,
            discontinuity: false,
        });
        media.keys = vec!["skd://itunes.apple.com/123".to_string()];
        assert_eq!(
            select_key_uris(&media, "alac").unwrap(),
            vec!["skd://itunes.apple.com/123".to_string()]
        );
    }

    #[test]
    fn growing_file_source_waits_for_appended_bytes_and_seeks() {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let path = std::env::temp_dir().join(format!(
            "am_native_growing_test_{}.m4a",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.set_len(8).unwrap();
        file.write_all(b"abcd").unwrap();
        file.flush().unwrap();
        let state = Arc::new(GrowingFileState::new(8, None, current_stream_epoch()));
        state.set_written(4);
        register_growing(&path, Arc::clone(&state));
        let mut source = growing_media_source_for(&path).unwrap();
        assert_eq!(source.seek(SeekFrom::End(0)).unwrap(), 8);
        let writer_state = Arc::clone(&state);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            file.write_all(b"efgh").unwrap();
            file.flush().unwrap();
            writer_state.set_written_at(8, 2.0);
            writer_state.finish();
        });
        // Forward seek beyond `written` waits for the writer instead of failing
        // with WouldBlock; the following bytes are then readable immediately.
        let started = std::time::Instant::now();
        assert_eq!(source.seek(SeekFrom::Start(5)).unwrap(), 5);
        assert!(started.elapsed() >= Duration::from_millis(60));
        let mut tail = [0u8; 3];
        source.read_exact(&mut tail).unwrap();
        assert_eq!(&tail, b"fgh");
        handle.join().unwrap();
        source.seek(SeekFrom::Start(0)).unwrap();
        let mut all = [0u8; 8];
        source.read_exact(&mut all).unwrap();
        assert_eq!(&all, b"abcdefgh");
        let mut eof = [0u8; 1];
        assert_eq!(source.read(&mut eof).unwrap(), 0);
        unregister_growing(&path, &state);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn growing_media_time_wait_reports_ready_aborted_and_timed_out() {
        let path = std::env::temp_dir().join(format!(
            "am_native_growing_media_time_{}.m4a",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        File::create(&path).unwrap();
        let state = Arc::new(GrowingFileState::new(8, None, current_stream_epoch()));
        state.set_written_at(4, 1.0);
        register_growing(&path, Arc::clone(&state));

        let started = std::time::Instant::now();
        assert_eq!(
            wait_for_growing_media_time(
                &path,
                2.0,
                Duration::from_millis(80),
                &mut || false,
            )
            .unwrap(),
            GrowingWaitOutcome::TimedOut
        );
        assert!(started.elapsed() >= Duration::from_millis(50));

        assert_eq!(
            wait_for_growing_media_time(&path, 2.0, Duration::from_secs(2), &mut || true)
                .unwrap(),
            GrowingWaitOutcome::Aborted
        );

        let writer_state = Arc::clone(&state);
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            writer_state.set_written_at(8, 2.5);
        });
        let started = std::time::Instant::now();
        assert_eq!(
            wait_for_growing_media_time(
                &path,
                2.0,
                Duration::from_secs(2),
                &mut || false,
            )
            .unwrap(),
            GrowingWaitOutcome::Ready
        );
        assert!(started.elapsed() >= Duration::from_millis(50));
        writer.join().unwrap();
        unregister_growing(&path, &state);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn filter_keys_for_codec_keeps_prefetch_and_matching_suffix() {
        let keys = vec![
            super::super::hls::PREFETCH_KEY.to_string(),
            "skd://itunes.apple.com/p1/c22".to_string(),
            "skd://itunes.apple.com/p1/c23".to_string(),
            "skd://itunes.apple.com/p1/c24".to_string(),
            "skd://itunes.apple.com/p1/c6".to_string(),
        ];
        assert_eq!(
            filter_keys_for_codec(&keys, "alac"),
            vec![
                super::super::hls::PREFETCH_KEY.to_string(),
                "skd://itunes.apple.com/p1/c23".to_string()
            ]
        );
        assert_eq!(
            filter_keys_for_codec(&keys, "aac"),
            vec![
                super::super::hls::PREFETCH_KEY.to_string(),
                "skd://itunes.apple.com/p1/c22".to_string()
            ]
        );
        assert_eq!(
            filter_keys_for_codec(&keys, "ec-3"),
            vec![
                super::super::hls::PREFETCH_KEY.to_string(),
                "skd://itunes.apple.com/p1/c24".to_string()
            ]
        );
        assert_eq!(
            filter_keys_for_codec(&keys, "unknown"),
            vec![
                super::super::hls::PREFETCH_KEY.to_string(),
                "skd://itunes.apple.com/p1/c6".to_string()
            ]
        );
    }

    #[test]
    fn binaural_request_prefers_atmos_ec3_and_falls_back_to_alac() {
        let variants = vec![
            AudioVariant {
                uri: "https://example.apple.com/alac.m3u8".to_string(),
                audio_group: "audio-alac-stereo-96000-24".to_string(),
                codecs: "alac".to_string(),
                bandwidth: 2_000_000,
                bit_depth: None,
                sample_rate: None,
                channels: Some("2".to_string()),
            },
            AudioVariant {
                uri: "https://example.apple.com/atmos.m3u8".to_string(),
                audio_group: "audio-atmos-2768".to_string(),
                codecs: "ec-3".to_string(),
                bandwidth: 770_200,
                bit_depth: None,
                sample_rate: Some(48_000),
                channels: Some("6".to_string()),
            },
        ];
        let binaural = QualityAsk {
            level: QualityLevel::HiRes,
            atmos: AtmosMode::Automatic,
            binaural: true,
        };
        let chosen = select_playback_variant(&variants, binaural).expect("atmos selected");
        assert_eq!(classify_variant(&chosen).1, AudioCodec::Ec3);

        let stereo = QualityAsk {
            binaural: false,
            ..binaural
        };
        let chosen = select_playback_variant(&variants, stereo).expect("alac selected");
        assert_eq!(classify_variant(&chosen).1, AudioCodec::Alac);

        let only_alac = vec![variants[0].clone()];
        let chosen = select_playback_variant(&only_alac, binaural).expect("stereo fallback");
        assert_eq!(classify_variant(&chosen).1, AudioCodec::Alac);
    }

}
