use super::hls::{AudioCodec, MediaPlaylist};
use super::types::{BoxFuture, NativeError};
use crate::am_agent::AgentTrackInput;
use crate::backends::RepeatMode;
use crate::viz_support::AudioPrefs;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportState {
    Stopped,
    Loading,
    Playing,
    Paused,
    Buffering,
    Error,
}

impl Default for TransportState {
    fn default() -> Self {
        Self::Stopped
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityLevel {
    Efficient,
    High,
    Lossless,
    HiRes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AtmosMode {
    Off,
    Automatic,
    Always,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityAsk {
    pub level: QualityLevel,
    pub atmos: AtmosMode,
    /// Apple Music Web only: select E-AC-3 and render it as binaural stereo.
    #[serde(default)]
    pub binaural: bool,
}

impl Default for QualityAsk {
    fn default() -> Self {
        Self {
            level: QualityLevel::HiRes,
            atmos: AtmosMode::Automatic,
            binaural: false,
        }
    }
}

impl QualityAsk {
    pub fn from_audio_prefs(prefs: &AudioPrefs) -> Self {
        let level = if !prefs.lossless_enabled {
            QualityLevel::High
        } else if prefs.streaming_audio_quality >= 20 {
            QualityLevel::HiRes
        } else if prefs.streaming_audio_quality >= 15 {
            QualityLevel::Lossless
        } else {
            QualityLevel::High
        };
        let atmos = match prefs.dolby_atmos_setting {
            20 => AtmosMode::Always,
            30 => AtmosMode::Off,
            _ => AtmosMode::Automatic,
        };
        Self { level, atmos, binaural: false }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityPolicy {
    pub max_sample_rate: Option<u32>,
    pub max_bit_depth: Option<u8>,
    pub max_bit_rate: Option<u32>,
    pub fallback_allowed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamRequest {
    pub track_id: String,
    pub quality: QualityAsk,
    #[serde(default)]
    pub policy: QualityPolicy,
    #[serde(default)]
    pub ahead: bool,
}

#[derive(Clone, Debug)]
pub struct ResolvedStream {
    pub media_url: String,
    pub media_playlist: MediaPlaylist,
    pub codec: AudioCodec,
    pub quality_label: String,
    pub sample_rate: Option<u32>,
    pub bit_depth: Option<u8>,
    pub bit_rate: Option<u32>,
    pub duration_sec: Option<f64>,
    pub fallback_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRequest {
    pub adam_id: String,
    pub key_uri: String,
    pub fresh: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyResponse {
    pub key: [u8; 16],
    pub iv: [u8; 16],
    pub cached: bool,
}

/// Resolves a catalog/library song into a playable FairPlay HLS manifest.
pub trait StreamProvider: Send + Sync {
    fn resolve<'a>(
        &'a self,
        request: StreamRequest,
    ) -> BoxFuture<'a, Result<ResolvedStream, NativeError>>;
}

/// Acquires (and caches) FairPlay sample keys for `skd://` URIs.
pub trait FairPlayKeyProvider: Send + Sync {
    fn acquire_key<'a>(
        &'a self,
        request: KeyRequest,
    ) -> BoxFuture<'a, Result<KeyResponse, NativeError>>;
}

/// Fetches encrypted media bytes, optionally with an HTTP Range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FetchRange {
    pub offset: u64,
    pub length: u64,
}

pub trait MediaFetcher: Send + Sync {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
        range: Option<FetchRange>,
    ) -> BoxFuture<'a, Result<Vec<u8>, NativeError>>;
}

#[derive(Clone, Debug, PartialEq)]
pub struct PlayerSnapshot {
    pub state: TransportState,
    pub active: bool,
    pub track: Option<AgentTrackInput>,
    pub queue_index: Option<usize>,
    pub position_sec: f64,
    pub duration_sec: f64,
    pub volume: Option<f64>,
    pub shuffle: bool,
    pub repeat: RepeatMode,
    pub buffering: bool,
    pub quality: Option<String>,
    pub prefetch_id: Option<String>,
    pub error: Option<String>,
    pub position_is_calibrated: bool,
}

impl Default for PlayerSnapshot {
    fn default() -> Self {
        Self {
            state: TransportState::Stopped,
            active: false,
            track: None,
            queue_index: None,
            position_sec: 0.0,
            duration_sec: 0.0,
            volume: None,
            shuffle: false,
            repeat: RepeatMode::Off,
            buffering: false,
            quality: None,
            prefetch_id: None,
            error: None,
            position_is_calibrated: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum PlayerEvent {
    State(PlayerSnapshot),
    TrackChanged { track_id: String, queue_index: usize },
    QueueChanged,
    Buffering(bool),
    QualityChanged(String),
    Error(String),
}

#[derive(Clone, Debug)]
pub enum EngineCommand {
    PlayTracks {
        tracks: Vec<AgentTrackInput>,
        start_index: usize,
    },
    PlayContainer {
        kind: String,
        id: String,
    },
    JumpQueueIndex(usize),
    Control {
        action: String,
        value: Option<f64>,
    },
    SetShuffle(bool),
    SetRepeat(RepeatMode),
    SetAudioPrefs(AudioPrefs),
    Poll,
}

/// Engine boundary implemented by the pure-Rust player actor. UI callers only
/// depend on this trait; the real player can be swapped with fakes in tests.
pub trait NativePlaybackEngine: Send + Sync {
    fn send(&self, command: EngineCommand) -> Result<(), NativeError>;
    fn snapshot(&self) -> PlayerSnapshot;
    fn queue(&self) -> Vec<AgentTrackInput>;
    fn take_events(&self) -> Vec<PlayerEvent>;
    fn is_active(&self) -> bool {
        self.snapshot().active
    }
}

/// Convenience alias used by the facade once the concrete engine is wired.
pub type NativeEngine = dyn NativePlaybackEngine;
