use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

static CACHE_PART_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static CACHE_COMMIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// Cache paths recently returned/used as playback hits; eviction pins them
/// until the player publishes its own PLAYING_FILE protection.
static PINNED_CACHE_PATHS: once_cell::sync::Lazy<std::sync::Mutex<HashMap<PathBuf, Instant>>> =
    once_cell::sync::Lazy::new(|| std::sync::Mutex::new(HashMap::new()));
const CACHE_PIN_TTL: Duration = Duration::from_secs(30);

/// Metadata stored beside each cached stream. The key/IV/token never appears
/// here; only the public stream attributes needed to resume/skip work.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StreamMeta {
    pub cache_id: String,
    pub quality: String,
    pub codec: String,
    pub sample_rate: Option<u32>,
    pub bit_depth: Option<u8>,
    pub bit_rate: Option<u32>,
    pub size: u64,
    #[serde(default)]
    pub no_atmos: bool,
    #[serde(default)]
    pub no_hires: bool,
}

/// Cache key matches the reference layout: first 16 bytes of SHA-256(cache_id)
/// as 32 lowercase hex characters, followed by the sanitized quality key.
pub fn cache_key(cache_id: &str, quality: &str) -> String {
    let digest = Sha256::digest(cache_id.as_bytes());
    let mut prefix = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(prefix, "{b:02x}");
    }
    let safe_quality: String = quality
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let quality = if safe_quality.is_empty() {
        "default".to_string()
    } else {
        safe_quality
    };
    format!("{prefix}-{quality}.m4a")
}

fn meta_path(audio_path: &Path) -> PathBuf {
    audio_path.with_extension("json")
}

#[derive(Clone, Debug)]
pub struct SongCache {
    dir: PathBuf,
    limit_bytes: u64,
}

impl SongCache {
    pub fn new(dir: PathBuf, limit_bytes: u64) -> Self {
        Self { dir, limit_bytes }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn limit_bytes(&self) -> u64 {
        self.limit_bytes
    }

    pub fn path_for(&self, cache_id: &str, quality: &str) -> PathBuf {
        self.dir.join(cache_key(cache_id, quality))
    }

    pub fn lookup(&self, cache_id: &str, quality: &str) -> Option<(File, StreamMeta)> {
        let path = self.path_for(cache_id, quality);
        let meta_raw = fs::read(meta_path(&path)).ok()?;
        let meta: StreamMeta = serde_json::from_slice(&meta_raw).ok()?;
        if meta.cache_id != cache_id || meta.quality != quality {
            return None;
        }
        let file = File::open(&path).ok()?;
        let len = file.metadata().ok()?.len();
        if meta.size == 0 || len != meta.size {
            return None;
        }
        // Refresh mtime so eviction treats a cache hit as recently used.
        // On Windows, a read-only handle lacks FILE_WRITE_ATTRIBUTES and
        // `set_modified` silently fails; open a metadata-write handle instead.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
            let _ = OpenOptions::new()
                .access_mode(FILE_WRITE_ATTRIBUTES)
                .open(&path)
                .and_then(|meta_file| meta_file.set_modified(SystemTime::now()));
        }
        #[cfg(not(windows))]
        {
            let _ = file.set_modified(SystemTime::now());
        }
        PINNED_CACHE_PATHS
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .insert(path, Instant::now());
        Some((file, meta))
    }

    pub fn open_part(&self, cache_id: &str, quality: &str) -> io::Result<CacheWriter> {
        fs::create_dir_all(&self.dir)?;
        let final_path = self.path_for(cache_id, quality);
        let part_seq = CACHE_PART_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let part_path = final_path.with_extension(format!(
            "m4a.{}.{}.part",
            std::process::id(),
            part_seq
        ));
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&part_path)?;
        Ok(CacheWriter {
            file: Some(file),
            part_path,
            final_path,
            cache_id: cache_id.to_string(),
            quality: quality.to_string(),
            committed: false,
        })
    }

    /// Publishes the JSON metadata sidecar for a file written directly to its
    /// final cache path (used by streaming writes that become visible to the
    /// player before the download finishes). A file without its sidecar is
    /// never treated as a cache hit.
    pub fn write_meta_for(&self, final_path: &Path, mut meta: StreamMeta) -> io::Result<()> {
        meta.size = fs::metadata(final_path)?.len();
        let _commit_guard = CACHE_COMMIT_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let meta_path = meta_path(final_path);
        let tmp_meta = meta_path.with_extension(format!(
            "json.{}.{}.tmp",
            std::process::id(),
            CACHE_PART_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let raw = serde_json::to_vec(&meta)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp_meta, raw)?;
        fs::rename(&tmp_meta, &meta_path)?;
        Ok(())
    }

    /// Removes least-recently-modified files until the directory is under the
    /// configured limit. The optional `protect` file is never evicted.
    pub fn enforce_limit(&self, protect: Option<&Path>) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        let now = SystemTime::now();
        let mut total = 0u64;
        let mut files: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            if matches!(ext, "part" | "tmp") {
                if now.duration_since(modified).is_ok_and(|age| age.as_secs() > 3600) {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
            if ext == "json" {
                let audio = path.with_extension("m4a");
                if !audio.exists()
                    && now
                        .duration_since(modified)
                        .is_ok_and(|age| age.as_secs() > 3600)
                {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
            if ext != "m4a" {
                continue;
            }
            let valid_meta = fs::read(meta_path(&path))
                .ok()
                .and_then(|raw| serde_json::from_slice::<StreamMeta>(&raw).ok())
                .filter(|saved| saved.size != 0 && saved.size == meta.len());
            if valid_meta.is_none() {
                if now.duration_since(modified).is_ok_and(|age| age.as_secs() > 86400) {
                    let _ = fs::remove_file(&path);
                    let _ = fs::remove_file(meta_path(&path));
                }
                continue;
            }
            total = total.saturating_add(meta.len());
            files.push((modified, meta.len(), path));
        }
        if self.limit_bytes == 0 || total <= self.limit_bytes {
            return;
        }
        files.sort_by_key(|(mtime, _, _)| *mtime);
        let playing = crate::native_player::currently_playing_path();
        {
            let mut pins = PINNED_CACHE_PATHS
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            pins.retain(|_, pinned_at| pinned_at.elapsed() < CACHE_PIN_TTL);
        }
        let pinned_any = |path: &Path| -> bool {
            PINNED_CACHE_PATHS
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .get(path)
                .is_some_and(|pinned_at| pinned_at.elapsed() < CACHE_PIN_TTL)
        };
        for (_modified, len, path) in files {
            if total <= self.limit_bytes {
                break;
            }
            if protect.is_some_and(|p| p == path)
                || playing.as_deref() == Some(path.as_path())
                || pinned_any(&path)
            {
                continue;
            }
            if fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(len);
                let _ = fs::remove_file(meta_path(&path));
            }
        }
    }

    pub fn size_bytes(&self) -> u64 {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return 0;
        };
        entries
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("m4a"))
            .filter_map(|e| e.metadata().ok())
            .filter(|m| m.is_file())
            .map(|m| m.len())
            .sum()
    }

    pub fn clear(&self) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        let playing = crate::native_player::currently_playing_path();
        let playing_meta = playing.as_ref().map(|p| p.with_extension("json"));
        let now = SystemTime::now();
        for entry in entries.flatten() {
            let path = entry.path();
            let growing_audio = path.with_extension("m4a");
            let active_growing = crate::am_native::store_playback::is_growing_path(&path)
                || crate::am_native::store_playback::is_growing_path(&growing_audio);
            let recent_temp = matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("part" | "tmp")
            ) && fs::metadata(&path)
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(|mtime| now.duration_since(mtime).ok())
                .is_some_and(|age| age.as_secs() < 600);
            if playing.as_deref() == Some(path.as_path())
                || playing_meta.as_deref() == Some(path.as_path())
                || active_growing
                || recent_temp
            {
                continue;
            }
            if path.is_file() {
                let _ = fs::remove_file(path);
            }
        }
    }
}

pub struct CacheWriter {
    file: Option<File>,
    part_path: PathBuf,
    final_path: PathBuf,
    cache_id: String,
    quality: String,
    committed: bool,
}

impl CacheWriter {
    pub fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "cache writer closed"))?
            .write_all(bytes)
    }

    /// Atomically publishes the part file and writes the JSON sidecar. Returns
    /// the final audio path.
    pub fn commit(mut self, mut meta: StreamMeta) -> io::Result<PathBuf> {
        if meta.cache_id.is_empty() {
            meta.cache_id = self.cache_id.clone();
        }
        if meta.quality.is_empty() {
            meta.quality = self.quality.clone();
        }
        if let Some(file) = self.file.take() {
            file.sync_data()?;
            drop(file);
        }
        meta.size = fs::metadata(&self.part_path)?.len();
        let _commit_guard = CACHE_COMMIT_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        fs::rename(&self.part_path, &self.final_path)?;
        let meta_path = meta_path(&self.final_path);
        let tmp_meta = meta_path.with_extension(format!(
            "json.{}.{}.tmp",
            std::process::id(),
            CACHE_PART_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let raw = serde_json::to_vec(&meta)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp_meta, raw)?;
        fs::rename(&tmp_meta, &meta_path)?;
        self.committed = true;
        Ok(self.final_path.clone())
    }
}

impl Drop for CacheWriter {
    fn drop(&mut self) {
        self.file.take();
        if !self.committed {
            let _ = fs::remove_file(&self.part_path);
        }
    }
}

/// Convenience helper that copies a complete reader into the cache.
pub fn store_stream(
    cache: &SongCache,
    meta: StreamMeta,
    mut reader: impl Read,
) -> io::Result<PathBuf> {
    let mut writer = cache.open_part(&meta.cache_id, &meta.quality)?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    let path = writer.commit(meta)?;
    cache.enforce_limit(Some(&path));
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_cache(limit: u64) -> (SongCache, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "am_native_cache_test_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        (SongCache::new(dir.clone(), limit), dir)
    }

    fn meta(id: &str, quality: &str) -> StreamMeta {
        StreamMeta {
            cache_id: id.to_string(),
            quality: quality.to_string(),
            codec: "alac".to_string(),
            sample_rate: Some(96_000),
            bit_depth: Some(24),
            bit_rate: None,
            size: 0,
            no_atmos: true,
            no_hires: false,
        }
    }

    #[test]
    fn cache_key_uses_sha256_prefix_and_sanitized_quality() {
        let key = cache_key("12345", "lossless 24/96");
        assert_eq!(key.len(), 32 + 1 + "lossless_24_96".len() + 4);
        assert!(key.ends_with("-lossless_24_96.m4a"));
        assert_eq!(cache_key("12345", "x"), cache_key("12345", "x"));
        assert_ne!(cache_key("12345", "x"), cache_key("12346", "x"));
    }

    #[test]
    fn write_commit_lookup_and_abandon_part_cleanup() {
        let (cache, dir) = temp_cache(1_000_000);
        let path = store_stream(&cache, meta("track-a", "alac-hires"), &b"decrypted"[..])
            .expect("store stream");
        assert!(path.is_file());
        assert_eq!(fs::read(&path).unwrap(), b"decrypted");
        let (mut file, saved) = cache.lookup("track-a", "alac-hires").expect("lookup");
        assert_eq!(saved.size, 9);
        let mut data = String::new();
        file.read_to_string(&mut data).unwrap();
        assert_eq!(data, "decrypted");

        // Dropping an uncommitted writer removes the .part file.
        let writer = cache.open_part("abandoned", "alac").unwrap();
        let part = writer.part_path.clone();
        drop(writer);
        assert!(!part.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn enforce_limit_evicts_but_keeps_protected_file() {
        let (cache, dir) = temp_cache(100);
        let first = store_stream(&cache, meta("first", "alac"), &[1u8; 80][..]).unwrap();
        let second = store_stream(&cache, meta("second", "alac"), &[2u8; 80][..]).unwrap();
        // Protect the newest; oldest should be removed even if mtime ties.
        cache.enforce_limit(Some(&second));
        let remaining = cache.size_bytes();
        assert!(remaining <= 200);
        // Lower limit to 80 and protect second: only second remains.
        let cache2 = SongCache::new(dir.clone(), 80);
        cache2.enforce_limit(Some(&second));
        assert!(second.is_file());
        assert!(!first.exists());
        let _ = fs::remove_dir_all(dir);
    }
}
