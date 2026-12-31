//! Pure-Rust Apple Music native engine.
//!
//! This module replaces the browser/CDP MusicKit backend. It is intentionally
//! independent of the UI/D2D layers: `web_am_player` will be a thin facade
//! over these types. All network/crypto/audio capabilities are expressed as
//! testable interfaces so the live service can be verified separately.

pub mod adi;
pub mod auth;
pub mod cache;
pub mod engine;
pub mod fairplay_spc;
pub mod fairplay_wire;
pub mod fmp4;
pub mod hls;
pub mod mp4_decrypt;
pub mod identity;
pub mod plist;
pub mod provisioning;
pub mod queue;
pub mod runtime;
pub mod sap;
pub mod session_store;
pub mod store_auth;
pub mod store_playback;
pub mod storefront;
pub mod types;

pub use auth::{NativeAuthBackend, NativeAuthCoordinator};
pub use cache::{CacheWriter, SongCache, StreamMeta};
pub use engine::{EngineCommand, NativeEngine, PlayerEvent, PlayerSnapshot, TransportState};
pub use fmp4::{FairPlayKey, FAIRPLAY_IV_SIZE, FAIRPLAY_KEY_SIZE};
pub use hls::{AudioCodec, AudioVariant, MediaPlaylist, MediaSegment, SelectLimits};
pub use queue::Queue;
pub use runtime::{NativeStoreRuntime, RuntimeStoreAuth};
pub use types::{
    AuthPhase, AuthSnapshot, LoginResult, LoginStatus, MediaToken, NativeAccount, NativeError,
    NativeErrorCategory, SecretString,
};
