//! Multi-source lossless download resolvers ported from `cheng8214/LenoMusic` /
//! `cheng8214/LenoMusicSources` into pure Rust.
//!
//! Resolvers prioritize lossless / Hi-Res streams, verify HTTP reachability & non-trial byte
//! sizes (> 128 KiB), reject `"音乐试听"` preview responses, and infer the real container
//! extension from the returned stream URL or `Content-Type` rather than trusting requested labels.

use crate::backends::ResolvedAudioStream;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::Value;
use std::collections::HashSet;
use std::time::Duration;

/// Minimum stream size (bytes) accepted as a full track rather than a trial snippet.
pub const MIN_FULL_TRACK_BYTES: u64 = 128 * 1024;

const QQ_DIRECT_SOURCE_API: &str = "http://music.xn--q35am7h.site/";
const VKEYS_QQ_LINK_API: &str = "https://api.vkeys.cn/music/tencent/song/link";
const VKEYS_QQ_V2_API: &str = "https://api.vkeys.cn/v2/music/tencent";
const BAKA_METING_API: &str = "https://api.baka.plus/meting/";
const NETEASE_DM_API: &str = "https://dm.jfjt.cc/Song_V1";
const NETEASE_HAITANG_API: &str = "https://musicapi.haitangw.net/music/wy.php";
const KUGOU_TRACKER_API: &str = "https://trackercdn.kugou.com/i/v2/";
const KUGOU_HYW_API: &str = "http://103.79.184.97/api/music/url";
const KUGOU_MOBILE_SEARCH_API: &str = "https://mobilecdn.kugou.com/api/v3/search/song";
const KUWO_SEARCH_API: &str = "http://www.kuwo.cn/search/searchMusicBykeyWord";

const PROBE_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Clone, Debug, PartialEq)]
pub struct SearchCandidate {
    pub source: &'static str,
    pub id: String,
    pub title: String,
    pub artist: String,
    pub duration_sec: Option<f64>,
    pub score: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamProbe {
    pub status: u16,
    pub total_bytes: Option<u64>,
    pub content_type: Option<String>,
}

fn enc(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

/// Normalizes title/artist strings for cross-source candidate matching.
pub fn normalize_match_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let lower = s.to_lowercase();
    let mut in_paren = false;
    for ch in lower.chars() {
        match ch {
            '(' | '（' | '[' | '【' => {
                in_paren = true;
                continue;
            }
            ')' | '）' | ']' | '】' => {
                in_paren = false;
                continue;
            }
            _ if in_paren => continue,
            c if c.is_alphanumeric() => out.push(c),
            _ => {}
        }
    }
    if out.is_empty() {
        lower.chars().filter(|c| c.is_alphanumeric()).collect()
    } else {
        out
    }
}

/// Scores how well a cross-source search result matches the target track.
pub fn score_candidate(
    target_title: &str,
    target_artist: &str,
    target_dur_sec: f64,
    cand_title: &str,
    cand_artist: &str,
    cand_dur_sec: Option<f64>,
) -> i32 {
    let tt = normalize_match_text(target_title);
    let ta = normalize_match_text(target_artist);
    let ct = normalize_match_text(cand_title);
    let ca = normalize_match_text(cand_artist);

    if tt.is_empty() || ct.is_empty() {
        return -100;
    }
    let mut score = 0i32;
    if ct == tt {
        score += 60;
    } else if ct.contains(&tt) || tt.contains(&ct) {
        score += 36;
    } else {
        score -= 40;
    }

    if !ta.is_empty() && !ca.is_empty() {
        if ca == ta {
            score += 35;
        } else if ca.contains(&ta) || ta.contains(&ca) {
            score += 22;
        } else {
            let parts: Vec<String> = target_artist
                .split(['/', ',', '&', '、'])
                .map(normalize_match_text)
                .filter(|p| !p.is_empty())
                .collect();
            if parts.iter().any(|p| ca.contains(p.as_str())) {
                score += 18;
            } else {
                score -= 20;
            }
        }
    }

    if target_dur_sec > 5.0 {
        if let Some(cd) = cand_dur_sec.filter(|d| *d > 5.0) {
            let diff = (cd - target_dur_sec).abs();
            if diff <= 3.0 {
                score += 20;
            } else if diff <= 8.0 {
                score += 10;
            } else if diff > 25.0 {
                score -= 25;
            }
        }
    }
    score
}

/// Infers the actual audio file extension from a stream URL path or `Content-Type` header,
/// never blindly trusting a requested quality label.
pub fn infer_audio_ext_from_url_and_ct(url: &str, content_type: Option<&str>) -> String {
    let base = url.split('?').next().unwrap_or(url).to_ascii_lowercase();
    for ext in ["flac", "m4a", "mp4", "wav", "ape", "ogg", "opus", "aac", "mp3"] {
        if base.ends_with(&format!(".{ext}")) {
            return if ext == "mp4" { "m4a" } else { ext }.to_string();
        }
    }
    if let Some(ct) = content_type {
        let low = ct.to_ascii_lowercase();
        if low.contains("flac") {
            return "flac".to_string();
        }
        if low.contains("mp4") || low.contains("m4a") || low.contains("aac") {
            return "m4a".to_string();
        }
        if low.contains("wav") {
            return "wav".to_string();
        }
        if low.contains("ogg") || low.contains("opus") {
            return "ogg".to_string();
        }
        if low.contains("mpeg") || low.contains("mp3") {
            return "mp3".to_string();
        }
    }
    "mp3".to_string()
}

fn is_valid_http_url(url: &str) -> bool {
    let u = url.trim();
    u.starts_with("http://") || u.starts_with("https://")
}

/// Parses `http://music.xn--q35am7h.site/?api=get_song_with_source` JSON response, preferring FLAC.
pub fn parse_qq_direct_source_json(val: &Value) -> Option<(String, String)> {
    let data = val.get("data")?.as_array()?;
    let mut fallback: Option<(String, String)> = None;
    for item in data {
        let url = item
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| is_valid_http_url(s))?;
        let typ = item
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let label = item
            .get("quality")
            .or_else(|| item.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if label.contains("试听") {
            continue;
        }
        if typ == "flac" || url.to_ascii_lowercase().contains(".flac") {
            return Some((url.to_string(), "FLAC".to_string()));
        }
        if fallback.is_none() {
            let lbl = if typ.is_empty() {
                "HQ".to_string()
            } else {
                typ.to_ascii_uppercase()
            };
            fallback = Some((url.to_string(), lbl));
        }
    }
    fallback
}

/// Parses vkeys Tencent link / V2 JSON response, strictly rejecting `"音乐试听"` trials.
pub fn parse_vkeys_qq_json(val: &Value, expected_mid: Option<&str>) -> Option<(String, String)> {
    let data = val.get("data")?;
    let obj = if data.is_object() {
        data
    } else if let Some(arr) = data.as_array() {
        arr.first()?
    } else {
        return None;
    };
    let quality_str = obj
        .get("quality")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if quality_str.contains("音乐试听") || quality_str.contains("试听") {
        return None;
    }
    if let Some(exp) = expected_mid.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(got_mid) = obj.get("mid").and_then(|v| v.as_str()).map(str::trim) {
            if !got_mid.is_empty() && !got_mid.eq_ignore_ascii_case(exp) {
                return None;
            }
        }
    }
    let url = obj
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| is_valid_http_url(s))?;
    let label = if quality_str.is_empty() {
        infer_audio_ext_from_url_and_ct(url, None).to_ascii_uppercase()
    } else {
        quality_str.to_string()
    };
    Some((url.to_string(), label))
}

/// Parses `dm.jfjt.cc/Song_V1` response (`status == 200`).
pub fn parse_netease_dm_json(val: &Value) -> Option<(String, String)> {
    let status = val
        .get("status")
        .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse::<i64>().ok()));
    if status != Some(200) {
        return None;
    }
    let url = val
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| is_valid_http_url(s))?;
    let level = val
        .get("level")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if level.contains("试听") {
        return None;
    }
    let label = if level.is_empty() {
        "Lossless".to_string()
    } else {
        level.to_string()
    };
    Some((url.to_string(), label))
}

/// Parses `musicapi.haitangw.net/music/wy.php` response.
pub fn parse_netease_haitang_json(val: &Value) -> Option<(String, String)> {
    let code = val
        .get("code")
        .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse::<i64>().ok()));
    if let Some(c) = code {
        if c != 200 {
            return None;
        }
    }
    let url = val
        .get("url")
        .or_else(|| val.get("data").and_then(|d| d.get("url")))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| is_valid_http_url(s))?;
    let q = val
        .get("level")
        .or_else(|| val.get("quality"))
        .and_then(|v| v.as_str())
        .unwrap_or("Lossless")
        .trim();
    Some((url.to_string(), q.to_string()))
}

/// Parses KuGou official `trackercdn.kugou.com/i/v2/` response.
pub fn parse_kugou_tracker_json(val: &Value) -> Option<(String, String)> {
    let status = val.get("status").and_then(|v| v.as_i64()).unwrap_or(0);
    if status != 1 {
        return None;
    }
    let url = val
        .get("url")
        .and_then(|v| {
            if let Some(arr) = v.as_array() {
                arr.iter().find_map(|x| x.as_str())
            } else {
                v.as_str()
            }
        })
        .map(str::trim)
        .filter(|s| is_valid_http_url(s))?;
    let br = val
        .get("bitRate")
        .or_else(|| val.get("bitrate"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let label = if br >= 800_000 {
        "FLAC".to_string()
    } else if br >= 320_000 {
        "320k".to_string()
    } else {
        infer_audio_ext_from_url_and_ct(url, None).to_ascii_uppercase()
    };
    Some((url.to_string(), label))
}

/// Parses KuGou HYW JSON response.
pub fn parse_kugou_hyw_json(val: &Value) -> Option<(String, String)> {
    let url = val
        .get("url")
        .and_then(|v| v.as_str())
        .or_else(|| {
            val.get("data").and_then(|d| {
                d.get("url")
                    .and_then(|v| v.as_str())
                    .or_else(|| d.as_str())
            })
        })
        .map(str::trim)
        .filter(|s| is_valid_http_url(s))?;
    Some((
        url.to_string(),
        infer_audio_ext_from_url_and_ct(url, None).to_ascii_uppercase(),
    ))
}

/// Computes KuGou tracker `key = md5(HASH + "kgcloudv2")`, preserving the caller's hash casing.
pub fn kugou_tracker_key(hash: &str) -> String {
    let payload = format!("{hash}kgcloudv2");
    crate::listen_together::md5_hex(payload.as_bytes())
}

/// Parses `Content-Range: bytes 0-0/123456` into total byte length.
pub fn parse_content_range_total(header_val: &str) -> Option<u64> {
    let slash = header_val.rsplit('/').next()?.trim();
    if slash == "*" {
        return None;
    }
    slash.parse::<u64>().ok()
}

/// Verifies a stream URL via HEAD (or fallback `Range: bytes=0-0` GET) and confirms it is a
/// reachable HTTP 2xx/206 response larger than [`MIN_FULL_TRACK_BYTES`].
pub async fn verify_and_measure_stream(
    url: &str,
    extra_headers: &[(String, String)],
) -> Result<StreamProbe, String> {
    if !is_valid_http_url(url) {
        return Err("无效的音频 URL".to_string());
    }
    let client = crate::http_client::cdn_media();
    let apply_headers = |mut req: reqwest::RequestBuilder| {
        for (k, v) in extra_headers {
            if let (Ok(hn), Ok(hv)) = (
                reqwest::header::HeaderName::from_bytes(k.trim().as_bytes()),
                reqwest::header::HeaderValue::from_str(v),
            ) {
                req = req.header(hn, hv);
            }
        }
        req.timeout(PROBE_TIMEOUT)
    };

    if let Ok(resp) = apply_headers(client.head(url)).send().await {
        let code = resp.status().as_u16();
        if (200..300).contains(&code) {
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            if ct
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains("text/html"))
            {
                return Err("返回网页而非音频流".to_string());
            }
            let total = resp.content_length();
            if let Some(len) = total {
                if len <= MIN_FULL_TRACK_BYTES {
                    return Err(format!("音频体积过小（{len} 字节），疑似试听片段"));
                }
                return Ok(StreamProbe {
                    status: code,
                    total_bytes: Some(len),
                    content_type: ct,
                });
            }
        }
    }

    let resp = apply_headers(client.get(url))
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
        .await
        .map_err(|e| format!("音频流探测失败: {e}"))?;
    let code = resp.status().as_u16();
    if code != 200 && code != 206 {
        return Err(format!("音频流不可用: HTTP {code}"));
    }
    let ct = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if ct
        .as_deref()
        .is_some_and(|s| s.to_ascii_lowercase().contains("text/html"))
    {
        return Err("返回网页而非音频流".to_string());
    }
    let total = resp
        .headers()
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_content_range_total)
        .or_else(|| (code == 200).then(|| resp.content_length()).flatten());
    if let Some(len) = total {
        if len <= MIN_FULL_TRACK_BYTES {
            return Err(format!("音频体积过小（{len} 字节），疑似试听片段"));
        }
    }
    Ok(StreamProbe {
        status: code,
        total_bytes: total,
        content_type: ct,
    })
}

async fn resolve_verified(
    url: String,
    quality_label: String,
    referer: &str,
) -> Result<ResolvedAudioStream, String> {
    let extra_headers = if referer.is_empty() {
        Vec::new()
    } else {
        vec![("Referer".to_string(), referer.to_string())]
    };
    let probe = verify_and_measure_stream(&url, &extra_headers).await?;
    let file_ext = infer_audio_ext_from_url_and_ct(&url, probe.content_type.as_deref());
    Ok(ResolvedAudioStream {
        url,
        file_ext,
        quality_label,
        referer: referer.to_string(),
        is_trial: false,
        ..Default::default()
    })
}

async fn resolve_baka_redirect(server: &str, id: &str, br: &str) -> Option<String> {
    let url = format!(
        "{BAKA_METING_API}?server={}&type=url&id={}&br={}",
        enc(server),
        enc(id),
        enc(br)
    );
    let resp = crate::http_client::browser_no_redirect()
        .get(&url)
        .timeout(Duration::from_secs(8))
        .send()
        .await
        .ok()?;
    let loc = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)?;
    is_valid_http_url(loc).then(|| loc.to_string())
}

/// Resolves a lossless QQ Music stream using the LenoMusicSources priority chain.
pub async fn resolve_qq_lossless(
    mid: &str,
    title: &str,
    artist: &str,
    _duration_sec: f64,
) -> Result<ResolvedAudioStream, String> {
    let clean_mid = mid.trim().strip_prefix("qq:").unwrap_or(mid.trim());
    if clean_mid.is_empty() {
        return Err("缺少 QQ 音乐曲目 MID".to_string());
    }
    let client = crate::http_client::browser_api();

    // 1. Direct multi-source FLAC API
    if let Ok(resp) = client
        .get(format!(
            "{QQ_DIRECT_SOURCE_API}?api=get_song_with_source&id={}&source=QQ%E9%9F%B3%E4%B9%90",
            enc(clean_mid)
        ))
        .timeout(Duration::from_secs(8))
        .send()
        .await
    {
        if let Ok(val) = resp.json::<Value>().await {
            if let Some((url, lbl)) = parse_qq_direct_source_json(&val) {
                if let Ok(s) = resolve_verified(url, lbl, "").await {
                    return Ok(s);
                }
            }
        }
    }

    // 2. vkeys song/link descending lossless qualities [14..=9]
    for q in [14u8, 13, 12, 11, 10, 9] {
        let api_url = format!("{VKEYS_QQ_LINK_API}?mid={}&quality={q}", enc(clean_mid));
        if let Ok(resp) = client.get(&api_url).timeout(Duration::from_secs(7)).send().await {
            if let Ok(val) = resp.json::<Value>().await {
                if let Some((url, lbl)) = parse_vkeys_qq_json(&val, Some(clean_mid)) {
                    if let Ok(s) = resolve_verified(url, lbl, "").await {
                        return Ok(s);
                    }
                }
            }
        }
    }

    // 3. vkeys V2 word search (only when title/artist are known; strictly checks mid & rejects trials)
    let word = format!("{} {}", title.trim(), artist.trim()).trim().to_string();
    if !word.is_empty() {
        for q in [14u8, 12, 11, 10, 9] {
            let api_url = format!(
                "{VKEYS_QQ_V2_API}?word={}&choose=1&quality={q}",
                enc(&word)
            );
            if let Ok(resp) = client.get(&api_url).timeout(Duration::from_secs(7)).send().await {
                if let Ok(val) = resp.json::<Value>().await {
                    if let Some((url, lbl)) = parse_vkeys_qq_json(&val, Some(clean_mid)) {
                        if let Ok(s) = resolve_verified(url, lbl, "").await {
                            return Ok(s);
                        }
                    }
                }
            }
        }
    }

    // 4. baka meting 302 Location redirect
    if let Some(url) = resolve_baka_redirect("tencent", clean_mid, "flac").await {
        if let Ok(s) = resolve_verified(url, "FLAC".to_string(), "").await {
            return Ok(s);
        }
    }

    Err("多源无损解析暂未找到可用的 QQ 音乐完整音频".to_string())
}

/// Resolves a lossless NetEase stream using `dm.jfjt.cc/Song_V1` -> `musicapi.haitangw.net`.
pub async fn resolve_netease_lossless(song_id: &str) -> Result<ResolvedAudioStream, String> {
    let clean_id = song_id.trim().strip_prefix("ne:").unwrap_or(song_id.trim());
    if clean_id.is_empty() {
        return Err("缺少网易云歌曲 ID".to_string());
    }
    let client = crate::http_client::browser_api();
    let levels = ["jymaster", "hires", "lossless", "exhigh"];

    // 1. dm.jfjt.cc POST form
    for level in levels {
        let form = format!("url={}&level={level}&type=json", enc(clean_id));
        if let Ok(resp) = client
            .post(NETEASE_DM_API)
            .header(reqwest::header::REFERER, "https://dm.jfjt.cc/")
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(form)
            .timeout(Duration::from_secs(9))
            .send()
            .await
        {
            if let Ok(val) = resp.json::<Value>().await {
                if let Some((url, lbl)) = parse_netease_dm_json(&val) {
                    if let Ok(s) = resolve_verified(url, lbl, "").await {
                        return Ok(s);
                    }
                }
            }
        }
    }

    // 2. haitangw GET
    for level in levels {
        let api_url = format!("{NETEASE_HAITANG_API}?id={}&level={level}&type=json", enc(clean_id));
        if let Ok(resp) = client.get(&api_url).timeout(Duration::from_secs(9)).send().await {
            if let Ok(val) = resp.json::<Value>().await {
                if let Some((url, lbl)) = parse_netease_haitang_json(&val) {
                    if let Ok(s) = resolve_verified(url, lbl, "").await {
                        return Ok(s);
                    }
                }
            }
        }
    }

    Err("多源无损解析暂未找到可用的网易云完整音频".to_string())
}

/// Resolves a lossless KuGou stream using tracker CDN -> baka meting -> HYW.
pub async fn resolve_kugou_lossless(hash: &str) -> Result<ResolvedAudioStream, String> {
    let raw_hash = hash.trim().strip_prefix("kg:").unwrap_or(hash.trim());
    if raw_hash.is_empty() {
        return Err("缺少酷狗音频 Hash".to_string());
    }
    let client = crate::http_client::browser_api();

    // 1. Official free tracker CDN (preserves exact hash casing for md5 key)
    let key = kugou_tracker_key(raw_hash);
    let tracker_url = format!(
        "{KUGOU_TRACKER_API}?cdnBackup=1&behavior=download&pid=1&cmd=21&appid=1001&hash={}&key={key}",
        enc(raw_hash)
    );
    if let Ok(resp) = client
        .get(&tracker_url)
        .timeout(Duration::from_secs(8))
        .send()
        .await
    {
        if let Ok(val) = resp.json::<Value>().await {
            if let Some((url, lbl)) = parse_kugou_tracker_json(&val) {
                if let Ok(s) = resolve_verified(url, lbl, "").await {
                    return Ok(s);
                }
            }
        }
    }

    // 2. baka meting redirects
    for br in ["2000", "999000"] {
        if let Some(url) = resolve_baka_redirect("kugou", raw_hash, br).await {
            if let Ok(s) = resolve_verified(url, "FLAC".to_string(), "").await {
                return Ok(s);
            }
        }
    }

    // 3. HYW fallback
    let hyw_url = format!(
        "{KUGOU_HYW_API}?source=kg&songId={}&quality=flac&key=6C1F-53W0-GRKI-EVFG",
        enc(raw_hash)
    );
    if let Ok(resp) = client.get(&hyw_url).timeout(Duration::from_secs(8)).send().await {
        if let Ok(val) = resp.json::<Value>().await {
            if let Some((url, lbl)) = parse_kugou_hyw_json(&val) {
                if let Ok(s) = resolve_verified(url, lbl, "").await {
                    return Ok(s);
                }
            }
        }
    }

    Err("多源无损解析暂未找到可用的酷狗完整音频".to_string())
}

async fn resolve_kuwo_lossless(rid: &str) -> Result<ResolvedAudioStream, String> {
    let clean = rid.trim().strip_prefix("MUSIC_").unwrap_or(rid.trim());
    if clean.is_empty() {
        return Err("缺少酷我曲目 ID".to_string());
    }
    let url = format!(
        "https://musicapi.haitangw.net/music/kw.php?id={}&level=lossless&type=json",
        enc(clean)
    );
    let resp = crate::http_client::browser_api()
        .get(&url)
        .timeout(Duration::from_secs(8))
        .send()
        .await
        .map_err(|e| format!("酷我解析失败: {e}"))?;
    let val: Value = resp.json().await.map_err(|e| format!("酷我响应无效: {e}"))?;
    let (stream_url, lbl) =
        parse_netease_haitang_json(&val).ok_or_else(|| "酷我未返回可用直链".to_string())?;
    resolve_verified(stream_url, lbl, "").await
}

async fn search_qq_v2(title: &str, artist: &str, dur_sec: f64) -> Vec<SearchCandidate> {
    let word = format!("{} {}", title.trim(), artist.trim()).trim().to_string();
    if word.is_empty() {
        return Vec::new();
    }
    let url = format!("{VKEYS_QQ_V2_API}?word={}&num=8", enc(&word));
    let Ok(resp) = crate::http_client::browser_api()
        .get(&url)
        .timeout(Duration::from_secs(7))
        .send()
        .await
    else {
        return Vec::new();
    };
    let Ok(val) = resp.json::<Value>().await else {
        return Vec::new();
    };
    let Some(arr) = val.get("data").and_then(|d| d.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let mid = item
            .get("mid")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if mid.is_empty() {
            continue;
        }
        let ct = item
            .get("song")
            .or_else(|| item.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let ca = item
            .get("singer")
            .or_else(|| item.get("artist"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let cd = item.get("interval").and_then(|v| v.as_f64());
        let score = score_candidate(title, artist, dur_sec, ct, ca, cd);
        if score >= 30 {
            out.push(SearchCandidate {
                source: "qq",
                id: mid.to_string(),
                title: ct.to_string(),
                artist: ca.to_string(),
                duration_sec: cd,
                score,
            });
        }
    }
    out
}

async fn search_kugou_mobile(title: &str, artist: &str, dur_sec: f64) -> Vec<SearchCandidate> {
    let word = format!("{} {}", title.trim(), artist.trim()).trim().to_string();
    if word.is_empty() {
        return Vec::new();
    }
    let url = format!(
        "{KUGOU_MOBILE_SEARCH_API}?format=json&keyword={}&page=1&pagesize=8&showtype=1",
        enc(&word)
    );
    let Ok(resp) = crate::http_client::browser_api()
        .get(&url)
        .timeout(Duration::from_secs(7))
        .send()
        .await
    else {
        return Vec::new();
    };
    let Ok(val) = resp.json::<Value>().await else {
        return Vec::new();
    };
    let Some(arr) = val
        .get("data")
        .and_then(|d| d.get("info"))
        .and_then(|i| i.as_array())
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let hash = item
            .get("sqhash")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| item.get("hash").and_then(|v| v.as_str()))
            .unwrap_or("")
            .trim();
        if hash.is_empty() {
            continue;
        }
        let ct = item.get("songname").and_then(|v| v.as_str()).unwrap_or("");
        let ca = item.get("singername").and_then(|v| v.as_str()).unwrap_or("");
        let cd = item.get("duration").and_then(|v| v.as_f64());
        let score = score_candidate(title, artist, dur_sec, ct, ca, cd);
        if score >= 30 {
            out.push(SearchCandidate {
                source: "kg",
                id: hash.to_string(),
                title: ct.to_string(),
                artist: ca.to_string(),
                duration_sec: cd,
                score,
            });
        }
    }
    out
}

async fn search_kuwo(title: &str, artist: &str, dur_sec: f64) -> Vec<SearchCandidate> {
    let word = format!("{} {}", title.trim(), artist.trim()).trim().to_string();
    if word.is_empty() {
        return Vec::new();
    }
    let url = format!(
        "{KUWO_SEARCH_API}?vipver=1&client=kt&ft=music&cluster=0&strategy=2012&encoding=utf8&rformat=json&mobi=1&issubtitle=1&show_copyright_off=1&pn=0&rn=8&all={}",
        enc(&word)
    );
    let Ok(resp) = crate::http_client::browser_api()
        .get(&url)
        .timeout(Duration::from_secs(7))
        .send()
        .await
    else {
        return Vec::new();
    };
    let Ok(val) = resp.json::<Value>().await else {
        return Vec::new();
    };
    let Some(arr) = val.get("abslist").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let rid = item
            .get("MUSICRID")
            .or_else(|| item.get("DC_TARGETID"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if rid.is_empty() {
            continue;
        }
        let ct = item
            .get("SONGNAME")
            .or_else(|| item.get("NAME"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let ca = item.get("ARTIST").and_then(|v| v.as_str()).unwrap_or("");
        let cd = item
            .get("DURATION")
            .and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse::<f64>().ok()));
        let score = score_candidate(title, artist, dur_sec, ct, ca, cd);
        if score >= 30 {
            out.push(SearchCandidate {
                source: "kw",
                id: rid.to_string(),
                title: ct.to_string(),
                artist: ca.to_string(),
                duration_sec: cd,
                score,
            });
        }
    }
    out
}

/// Searches QQ V2, KuGou mobile, and KuWo in parallel and resolves the best verified lossless stream.
pub async fn resolve_cross_source_lossless(
    title: &str,
    artist: &str,
    duration_sec: f64,
) -> Result<ResolvedAudioStream, String> {
    if title.trim().is_empty() {
        return Err("缺少曲目标题，无法执行多源无损匹配".to_string());
    }
    let (qq_hits, kg_hits, kw_hits) = tokio::join!(
        search_qq_v2(title, artist, duration_sec),
        search_kugou_mobile(title, artist, duration_sec),
        search_kuwo(title, artist, duration_sec),
    );
    let mut cands: Vec<SearchCandidate> = Vec::new();
    cands.extend(qq_hits);
    cands.extend(kg_hits);
    cands.extend(kw_hits);
    cands.sort_by(|a, b| b.score.cmp(&a.score));

    let mut tried = HashSet::new();
    for cand in cands.into_iter().take(6) {
        if !tried.insert((cand.source, cand.id.clone())) {
            continue;
        }
        let res = match cand.source {
            "qq" => resolve_qq_lossless(&cand.id, title, artist, duration_sec).await,
            "kg" => resolve_kugou_lossless(&cand.id).await,
            "kw" => resolve_kuwo_lossless(&cand.id).await,
            _ => continue,
        };
        if let Ok(stream) = res {
            return Ok(stream);
        }
    }
    Err("多源无损匹配未找到可用的完整音频".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_qq_direct_source_preferring_flac_and_ignoring_trials() {
        let val = json!({
            "data": [
                { "url": "https://cdn.example.com/a.mp3", "type": "mp3", "quality": "320k" },
                { "url": "https://cdn.example.com/preview.flac", "type": "flac", "quality": "试听" },
                { "url": "https://cdn.example.com/full.flac?token=1", "type": "flac", "quality": "FLAC" }
            ]
        });
        let (url, lbl) = parse_qq_direct_source_json(&val).expect("flac hit");
        assert!(url.ends_with("full.flac?token=1"));
        assert_eq!(lbl, "FLAC");
    }

    #[test]
    fn vkeys_qq_rejects_trial_and_mismatched_mid() {
        let trial = json!({
            "data": { "mid": "001", "quality": "音乐试听", "url": "https://cdn.example.com/t.mp3" }
        });
        assert!(parse_vkeys_qq_json(&trial, Some("001")).is_none());

        let wrong_mid = json!({
            "data": { "mid": "002", "quality": "FLAC", "url": "https://cdn.example.com/a.flac" }
        });
        assert!(parse_vkeys_qq_json(&wrong_mid, Some("001")).is_none());

        let ok = json!({
            "data": { "mid": "001", "quality": "SQ无损音质", "url": "https://cdn.example.com/a.flac" }
        });
        let (url, lbl) = parse_vkeys_qq_json(&ok, Some("001")).expect("ok");
        assert_eq!(url, "https://cdn.example.com/a.flac");
        assert_eq!(lbl, "SQ无损音质");
    }

    #[test]
    fn parses_netease_dm_and_haitang_and_infers_real_ext() {
        let dm = json!({ "status": 200, "level": "jymaster", "url": "https://m801.music.126.net/song.flac?vuutv=x" });
        let (url, lbl) = parse_netease_dm_json(&dm).expect("dm");
        assert_eq!(lbl, "jymaster");
        assert_eq!(infer_audio_ext_from_url_and_ct(&url, Some("audio/mpeg")), "flac");

        let dm_fail = json!({ "status": 403, "url": "https://m801.music.126.net/song.flac" });
        assert!(parse_netease_dm_json(&dm_fail).is_none());

        let ht = json!({ "code": 200, "url": "https://m801.music.126.net/song.mp3?x=1", "level": "lossless" });
        let (url2, _) = parse_netease_haitang_json(&ht).expect("ht");
        assert_eq!(infer_audio_ext_from_url_and_ct(&url2, None), "mp3");
        assert_eq!(
            infer_audio_ext_from_url_and_ct("https://cdn.example.com/stream?id=1", Some("audio/mp4")),
            "m4a"
        );
    }

    #[test]
    fn parses_kugou_tracker_and_computes_case_sensitive_md5_key() {
        let k_upper = kugou_tracker_key("ABCDEF");
        let k_lower = kugou_tracker_key("abcdef");
        assert_ne!(k_upper, k_lower);
        assert_eq!(k_upper.len(), 32);

        let val = json!({
            "status": 1,
            "bitRate": 960000,
            "url": ["https://fs.open.kugou.com/track.flac"]
        });
        let (url, lbl) = parse_kugou_tracker_json(&val).expect("tracker");
        assert_eq!(url, "https://fs.open.kugou.com/track.flac");
        assert_eq!(lbl, "FLAC");
    }

    #[test]
    fn candidate_scoring_favors_exact_title_artist_and_duration() {
        let exact = score_candidate("晴天 (Live)", "周杰伦", 269.0, "晴天", "周杰伦", Some(270.0));
        let wrong = score_candidate("晴天", "周杰伦", 269.0, "夜曲", "某翻唱", Some(180.0));
        assert!(exact >= 100, "exact={exact}");
        assert!(wrong < 0, "wrong={wrong}");
        assert_eq!(parse_content_range_total("bytes 0-0/12345678"), Some(12345678));
        assert_eq!(parse_content_range_total("bytes 0-0/*"), None);
    }
}
