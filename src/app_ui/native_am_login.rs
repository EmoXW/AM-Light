//! In-app native Apple ID login modal.
//!
//! The modal owns only transient UI input (Apple ID, password, 2FA code); the
//! password/code live in memory until the flow completes and are never written
//! to settings. Network work goes through the pure-Rust [`RuntimeStoreAuth`]
//! backend via [`NativeAuthCoordinator`].

use super::*;
use crate::am_native::runtime::RuntimeStoreAuth;
use crate::am_native::types::NativeAccount;
use crate::am_native::{
    AuthPhase, AuthSnapshot, NativeAuthBackend, NativeAuthCoordinator, NativeError,
};
use once_cell::sync::Lazy;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::app_ui) enum NativeAmLoginField {
    AppleId,
    Password,
    TwoFactor,
}

#[derive(Clone)]
pub(in crate::app_ui) struct NativeAmLoginUi {
    pub open: bool,
    pub apple_id: String,
    pub password: String,
    pub code: String,
    pub focus: NativeAmLoginField,
    pub awaiting_two_factor: bool,
    pub pending_login_id: Option<String>,
    pub busy: bool,
    pub status_text: String,
    pub error: Option<String>,
    pub field_rects: [RectF; 3],
    pub accounts: Vec<NativeAccount>,
    pub account: Option<NativeAccount>,
    seq: u64,
}

impl Default for NativeAmLoginUi {
    fn default() -> Self {
        Self {
            open: false,
            apple_id: String::new(),
            password: String::new(),
            code: String::new(),
            focus: NativeAmLoginField::AppleId,
            awaiting_two_factor: false,
            pending_login_id: None,
            busy: false,
            status_text: String::new(),
            error: None,
            field_rects: [RectF::default(); 3],
            accounts: Vec::new(),
            account: None,
            seq: 0,
        }
    }
}

impl NativeAmLoginUi {
    pub(in crate::app_ui) fn initial() -> Self {
        let accounts = load_stored_accounts();
        set_stored_native_account_flag(!accounts.is_empty());
        let account = preferred_native_account(&accounts);
        Self {
            account,
            accounts,
            ..Self::default()
        }
    }

    pub(in crate::app_ui) fn current_account(&self) -> Option<&NativeAccount> {
        self.account.as_ref().or_else(|| self.accounts.first())
    }

    pub(in crate::app_ui) fn active_field(&self) -> NativeAmLoginField {
        if self.awaiting_two_factor {
            NativeAmLoginField::TwoFactor
        } else {
            match self.focus {
                NativeAmLoginField::TwoFactor => NativeAmLoginField::Password,
                other => other,
            }
        }
    }

    fn clear_secret_fields(&mut self) {
        self.password.zeroize();
        self.code.zeroize();
        self.clear_pending();
    }

    fn clear_code(&mut self) {
        self.code.zeroize();
    }

    fn clear_pending(&mut self) {
        self.pending_login_id = None;
    }
}

fn state_dir() -> Option<PathBuf> {
    crate::paths::roaming_root().map(|root| root.join("native_am"))
}

fn load_stored_accounts() -> Vec<NativeAccount> {
    state_dir()
        .map(|dir| RuntimeStoreAuth::stored_accounts(&dir))
        .unwrap_or_default()
}

static STORED_NATIVE_ACCOUNT: AtomicBool = AtomicBool::new(false);

pub(in crate::app_ui) fn set_stored_native_account_flag(has_account: bool) {
    STORED_NATIVE_ACCOUNT.store(has_account, Ordering::Release);
}

/// Primes the cached account-existence flag once during startup so render
/// paths never touch account files synchronously.
pub(in crate::app_ui) fn prime_stored_native_account_flag() -> bool {
    let has_account = !load_stored_accounts().is_empty();
    set_stored_native_account_flag(has_account);
    has_account
}

pub(in crate::app_ui) fn has_stored_native_account() -> bool {
    STORED_NATIVE_ACCOUNT.load(Ordering::Acquire)
}

fn preferred_native_account(accounts: &[NativeAccount]) -> Option<NativeAccount> {
    let default_id = state_dir()
        .and_then(|dir| crate::am_native::session_store::load_default_account(&dir).ok().flatten());
    default_id
        .and_then(|id| accounts.iter().find(|account| account.id == id).cloned())
        .or_else(|| accounts.first().cloned())
}

struct NativeAmRuntime {
    backend: Arc<RuntimeStoreAuth>,
    coordinator: NativeAuthCoordinator,
}

/// Shared pure-Rust Store runtime used by both the login modal and the native
/// Apple Music stream resolver.
pub(in crate::app_ui) fn shared_store_runtime() -> Result<Arc<RuntimeStoreAuth>, String> {
    runtime().map(|runtime| Arc::clone(&runtime.backend))
}

/// Cancels all native streams and stops active web-am playback on logout/login.
async fn stop_web_am_playback_if_active() {
    super::helpers::cancel_web_am_prefetch();
    crate::am_native::store_playback::cancel_all_streaming();
    if runtime_ctx::get_active_playing_backend() != PlaybackBackend::AppleMusicWeb {
        return;
    }
    let _ = tokio::task::spawn_blocking(|| {
        let _ = crate::native_player::stop_and_clear_timed(std::time::Duration::from_millis(800));
    })
    .await;
}

pub(in crate::app_ui) fn preferred_native_account_id() -> Option<String> {
    preferred_native_account(&load_stored_accounts()).map(|account| account.id)
}

pub(in crate::app_ui) enum MediaTokenRefreshResult {
    Updated {
        epoch: u64,
        account_id: Option<String>,
        token: Option<String>,
        warning: Option<String>,
        retryable: bool,
    },
    Idle,
    Stale,
}

pub(in crate::app_ui) async fn refresh_active_store_media_token_result() -> MediaTokenRefreshResult {
    let epoch = runtime_ctx::am_account_epoch();
    let expected_id = preferred_native_account_id();
    let Some(expected_id) = expected_id else {
        runtime_ctx::set_native_media_token(None);
        return MediaTokenRefreshResult::Idle;
    };
    let runtime = match shared_store_runtime() {
        Ok(runtime) => runtime,
        Err(message) => {
            return MediaTokenRefreshResult::Updated {
                epoch,
                account_id: Some(expected_id),
                token: runtime_ctx::native_media_token(),
                warning: Some(message),
                retryable: false,
            }
        }
    };
    match runtime.media_user_token(None, false).await {
        Ok(token) => {
            let value = token.music_token.expose().trim().to_owned();
            let account_mismatch = token.account_id.trim() != expected_id;
            if runtime_ctx::am_account_epoch() != epoch
                || preferred_native_account_id().as_deref() != Some(expected_id.as_str())
                || account_mismatch
            {
                return MediaTokenRefreshResult::Stale;
            }
            if value.is_empty() {
                runtime_ctx::set_native_media_token(None);
                return MediaTokenRefreshResult::Updated {
                    epoch,
                    account_id: Some(expected_id),
                    token: None,
                    warning: Some("Apple 媒体令牌为空".to_string()),
                    retryable: false,
                };
            }
            runtime_ctx::set_native_media_token(Some(value.clone()));
            MediaTokenRefreshResult::Updated {
                epoch,
                account_id: Some(expected_id),
                token: Some(value),
                warning: None,
                retryable: false,
            }
        }
        Err(error) => {
            if runtime_ctx::am_account_epoch() != epoch
                || preferred_native_account_id().as_deref() != Some(expected_id.as_str())
                || matches!(error, NativeError::Closed | NativeError::AccountNotFound)
            {
                return MediaTokenRefreshResult::Stale;
            }
            if matches!(
                error,
                NativeError::Unauthorized
                    | NativeError::SessionExpired
                    | NativeError::AuthenticationFailed(_)
            ) {
                runtime_ctx::set_native_media_token(None);
                MediaTokenRefreshResult::Updated {
                    epoch,
                    account_id: Some(expected_id),
                    token: None,
                    warning: Some(error.user_message()),
                    retryable: false,
                }
            } else {
                MediaTokenRefreshResult::Updated {
                    epoch,
                    account_id: Some(expected_id),
                    token: runtime_ctx::native_media_token(),
                    warning: Some(error.user_message()),
                    retryable: true,
                }
            }
        }
    }
}

pub(in crate::app_ui) async fn active_store_media_token() -> Option<String> {
    match refresh_active_store_media_token_result().await {
        MediaTokenRefreshResult::Updated { token, .. } => token,
        MediaTokenRefreshResult::Idle | MediaTokenRefreshResult::Stale => {
            runtime_ctx::native_media_token()
        }
    }
}

#[allow(dead_code)]
pub(in crate::app_ui) async fn refresh_store_media_token() -> Option<String> {
    active_store_media_token().await
}

fn runtime() -> Result<Arc<NativeAmRuntime>, String> {
    static RUNTIME: OnceLock<Result<Arc<NativeAmRuntime>, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            let dir = state_dir().ok_or_else(|| "无法定位应用数据目录".to_owned())?;
            let backend = Arc::new(RuntimeStoreAuth::new(dir).map_err(|e| e.user_message())?);
            let backend_trait: Arc<dyn NativeAuthBackend> = backend.clone();
            let coordinator = NativeAuthCoordinator::new(backend_trait);
            let _ = crate::am_api::set_media_token_refresher(Arc::new(
                |rejected: String| -> std::pin::Pin<
                    Box<dyn std::future::Future<Output = Option<String>> + Send>,
                > {
                    Box::pin(async move {
                        let epoch = runtime_ctx::am_account_epoch();
                        let expected_account = preferred_native_account_id();
                        let current = runtime_ctx::native_media_token();
                        if let Some(current) = current.as_deref() {
                            if !current.trim().is_empty()
                                && current != rejected.as_str()
                            {
                                // Another concurrent AMP request already refreshed
                                // the token; reuse it instead of stampeding FPS/token
                                // endpoints.
                                return Some(current.to_string());
                            }
                        }
                        let clear_rejected_if_current = || {
                            if runtime_ctx::native_media_token().as_deref()
                                == Some(rejected.as_str())
                            {
                                runtime_ctx::set_native_media_token(None);
                            }
                        };
                        let Ok(runtime) = shared_store_runtime() else {
                            clear_rejected_if_current();
                            return None;
                        };
                        if !rejected.trim().is_empty() {
                            let _ = runtime
                                .clear_rejected_media_token(None, &rejected)
                                .await;
                        }
                        let mut token = match runtime.media_user_token(None, false).await {
                            Ok(token) => token,
                            Err(_) => {
                                clear_rejected_if_current();
                                return None;
                            }
                        };
                        let mut value = token.music_token.expose().trim().to_string();
                        if !value.is_empty()
                            && !rejected.trim().is_empty()
                            && value == rejected.trim()
                        {
                            // The state still returned the rejected token; force a
                            // single refresh.
                            match runtime.media_user_token(None, true).await {
                                Ok(fresh) => {
                                    token = fresh;
                                    value = token
                                        .music_token
                                        .expose()
                                        .trim()
                                        .to_string();
                                }
                                Err(_) => {
                                    clear_rejected_if_current();
                                    return None;
                                }
                            }
                        }
                        let account_mismatch = expected_account
                            .as_deref()
                            .is_some_and(|id| token.account_id.trim() != id);
                        if runtime_ctx::am_account_epoch() != epoch
                            || expected_account.as_deref()
                                != preferred_native_account_id().as_deref()
                            || account_mismatch
                        {
                            clear_rejected_if_current();
                            return None;
                        }
                        if value.is_empty() {
                            clear_rejected_if_current();
                            None
                        } else {
                            runtime_ctx::set_native_media_token(Some(value.clone()));
                            Some(value)
                        }
                    })
                },
            ));
            Ok(Arc::new(NativeAmRuntime {
                backend,
                coordinator,
            }))
        })
        .clone()
}

enum NativeAmLoginEvent {
    Login {
        seq: u64,
        snapshot: AuthSnapshot,
        error: Option<String>,
        accounts: Vec<NativeAccount>,
        warning: Option<String>,
    },
    Logout {
        accounts: Vec<NativeAccount>,
        error: Option<String>,
    },
}

static EVENTS: Lazy<Mutex<Vec<NativeAmLoginEvent>>> = Lazy::new(|| Mutex::new(Vec::new()));
static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);
static ACTIVE_LOGIN_SEQ: AtomicU64 = AtomicU64::new(0);

fn push_event(event: NativeAmLoginEvent) {
    let mut guard = EVENTS.lock().unwrap_or_else(|p| p.into_inner());
    guard.push(event);
}

fn take_events() -> Vec<NativeAmLoginEvent> {
    let mut guard = EVENTS.lock().unwrap_or_else(|p| p.into_inner());
    std::mem::take(&mut *guard)
}

impl AppUi {
    pub(in crate::app_ui) fn open_native_am_login_dialog(&mut self) {
        if self.native_am_login.busy {
            return;
        }
        let accounts = load_stored_accounts();
        let state = &mut self.native_am_login;
        state.accounts = accounts;
        if state.account.is_none() || !state
            .accounts
            .iter()
            .any(|a| state.account.as_ref().is_some_and(|cur| cur.id == a.id))
        {
            state.account = preferred_native_account(&state.accounts);
        }
        state.clear_secret_fields();
        state.open = true;
        state.awaiting_two_factor = false;
        state.busy = false;
        state.error = None;
        state.status_text = "请输入 Apple ID 和密码".to_owned();
        if state.apple_id.trim().is_empty() {
            if let Some(account) = state.current_account() {
                state.apple_id = account.apple_id.clone();
            }
        }
        state.focus = if state.apple_id.trim().is_empty() {
            NativeAmLoginField::AppleId
        } else {
            NativeAmLoginField::Password
        };
        self.search_focused = false;
        self.local_filter_focused = false;
        self.token_box_focused = false;
        self.spotify_token_box_focused = false;
        self.field_edit = Default::default();
    }

    pub(in crate::app_ui) fn native_am_login_focus_at(&mut self, x: f32, y: f32) {
        let state = &mut self.native_am_login;
        if !state.open || state.busy {
            return;
        }
        if state.awaiting_two_factor {
            if state.field_rects[2].contains(x, y) {
                state.focus = NativeAmLoginField::TwoFactor;
            }
            return;
        }
        if state.field_rects[0].contains(x, y) {
            state.focus = NativeAmLoginField::AppleId;
        } else if state.field_rects[1].contains(x, y) {
            state.focus = NativeAmLoginField::Password;
        }
    }

    pub(in crate::app_ui) fn native_am_login_cycle_field(&mut self, backwards: bool) {
        let state = &mut self.native_am_login;
        if !state.open || state.busy || state.awaiting_two_factor {
            return;
        }
        state.focus = match (state.focus, backwards) {
            (NativeAmLoginField::AppleId, true) => NativeAmLoginField::Password,
            (NativeAmLoginField::AppleId, false) => NativeAmLoginField::Password,
            (NativeAmLoginField::Password, true) => NativeAmLoginField::AppleId,
            (NativeAmLoginField::Password, false) => NativeAmLoginField::AppleId,
            (NativeAmLoginField::TwoFactor, _) => NativeAmLoginField::Password,
        };
    }

    pub(in crate::app_ui) fn native_am_login_char_input(&mut self, ch: char) -> bool {
        if !self.native_am_login.open {
            return false;
        }
        if ch == '\u{1b}' {
            self.native_am_login_cancel();
            return true;
        }
        if self.native_am_login.busy {
            return true;
        }
        match ch {
            '\r' | '\n' => {
                self.native_am_login_submit();
            }
            // Tab is handled on WM_KEYDOWN (`on_text_key_down`); Windows may also
            // deliver the translated WM_CHAR tab afterwards, which must not toggle
            // the field a second time.
            '\t' => {}
            '\u{08}' => {
                let field = self.native_am_login.active_field();
                if field == NativeAmLoginField::TwoFactor {
                    self.text_field_char(TextFieldId::NativeAmTwoFactor, ch);
                } else if field == NativeAmLoginField::Password {
                    self.text_field_char(TextFieldId::NativeAmPassword, ch);
                } else {
                    self.text_field_char(TextFieldId::NativeAmAppleId, ch);
                }
            }
            _ => {
                if ch.is_control() {
                    return true;
                }
                let field = self.native_am_login.active_field();
                match field {
                    NativeAmLoginField::AppleId => {
                        if ch.is_whitespace() {
                            return true;
                        }
                        self.text_field_char(TextFieldId::NativeAmAppleId, ch);
                    }
                    NativeAmLoginField::Password => {
                        self.text_field_char(TextFieldId::NativeAmPassword, ch);
                    }
                    NativeAmLoginField::TwoFactor => {
                        if ch.is_ascii_digit() {
                            self.text_field_char(TextFieldId::NativeAmTwoFactor, ch);
                        }
                    }
                }
            }
        }
        true
    }

    pub(in crate::app_ui) fn native_am_login_paste(&mut self, pasted: &str) -> bool {
        if !self.native_am_login.open || self.native_am_login.busy {
            return self.native_am_login.open;
        }
        let field = self.native_am_login.active_field();
        match field {
            NativeAmLoginField::AppleId => {
                let clean: String = pasted
                    .chars()
                    .filter(|c| !c.is_control() && !c.is_whitespace())
                    .collect();
                if !clean.is_empty() {
                    self.text_field_paste(TextFieldId::NativeAmAppleId, &clean);
                }
            }
            NativeAmLoginField::Password => {
                let clean: String = pasted.chars().filter(|c| !c.is_control()).collect();
                if !clean.is_empty() {
                    self.text_field_paste(TextFieldId::NativeAmPassword, &clean);
                }
            }
            NativeAmLoginField::TwoFactor => {
                let clean: String = pasted.chars().filter(|c| c.is_ascii_digit()).collect();
                if !clean.is_empty() {
                    self.text_field_paste(TextFieldId::NativeAmTwoFactor, &clean);
                }
            }
        }
        true
    }

    pub(in crate::app_ui) fn native_am_login_cancel(&mut self) {
        if !self.native_am_login.open {
            return;
        }
        if let Ok(rt) = runtime() {
            if rt.coordinator.snapshot().phase == AuthPhase::SignedIn {
                if self.native_am_login.busy {
                    // The login already committed; let the normal SignedIn
                    // event apply the account and refresh account caches.
                    return;
                }
            } else {
                // Publish cancellation before the backend cancel so any racing
                // login task observes it inside the runtime login gate.
                ACTIVE_LOGIN_SEQ.store(0, Ordering::Release);
                let _ = rt.coordinator.cancel_login();
            }
        }
        ACTIVE_LOGIN_SEQ.store(0, Ordering::Release);
        let accounts = load_stored_accounts();
        set_stored_native_account_flag(!accounts.is_empty());
        let state = &mut self.native_am_login;
        state.seq = EVENT_SEQ.fetch_add(1, Ordering::AcqRel);
        state.accounts = accounts;
        if !state.accounts.iter().any(|a| {
            state
                .account
                .as_ref()
                .is_some_and(|cur| cur.id == a.id)
        }) {
            state.account = preferred_native_account(&state.accounts);
        }
        state.open = false;
        state.awaiting_two_factor = false;
        state.busy = false;
        state.error = None;
        state.status_text.clear();
        state.clear_secret_fields();
    }

    pub(in crate::app_ui) fn native_am_login_submit(&mut self) {
        if !self.native_am_login.open || self.native_am_login.busy {
            return;
        }
        let rt = match runtime() {
            Ok(rt) => rt,
            Err(error) => {
                self.native_am_login.error = Some(error);
                return;
            }
        };
        let seq = EVENT_SEQ.fetch_add(1, Ordering::AcqRel);
        let hwnd = self.wake_hwnd;
        if self.native_am_login.awaiting_two_factor {
            let code: String = self
                .native_am_login
                .code
                .chars()
                .filter(|c| c.is_ascii_digit())
                .collect();
            if code.len() != 6 {
                self.native_am_login.error = Some("请输入 6 位双重认证验证码".to_owned());
                self.native_am_login.focus = NativeAmLoginField::TwoFactor;
                return;
            }
            let Some(login_id) = self.native_am_login.pending_login_id.clone() else {
                self.native_am_login.awaiting_two_factor = false;
                self.native_am_login.error =
                    Some("登录会话已过期，请重新输入 Apple ID 和密码".to_owned());
                return;
            };
            self.native_am_login.seq = seq;
            ACTIVE_LOGIN_SEQ.store(seq, Ordering::Release);
            self.native_am_login.busy = true;
            self.native_am_login.error = None;
            self.native_am_login.status_text = "正在验证双重认证验证码…".to_owned();
            let coordinator = rt.coordinator.clone();
            self.rt.spawn(async move {
                if ACTIVE_LOGIN_SEQ.load(Ordering::Acquire) != seq {
                    return;
                }
                let code = Zeroizing::new(code);
                let outcome = coordinator.submit_two_factor(&login_id, code.as_str()).await;
                finish_login_task(coordinator, seq, outcome, hwnd).await;
            });
        } else {
            let apple_id = self.native_am_login.apple_id.trim().to_owned();
            if apple_id.is_empty() || self.native_am_login.password.is_empty() {
                self.native_am_login.error = Some("请输入 Apple ID 和密码".to_owned());
                self.native_am_login.focus = if apple_id.is_empty() {
                    NativeAmLoginField::AppleId
                } else {
                    NativeAmLoginField::Password
                };
                return;
            }
            let password = Zeroizing::new(self.native_am_login.password.clone());
            self.native_am_login.seq = seq;
            ACTIVE_LOGIN_SEQ.store(seq, Ordering::Release);
            self.native_am_login.busy = true;
            self.native_am_login.error = None;
            self.native_am_login.status_text = "正在登录 Apple ID…".to_owned();
            let coordinator = rt.coordinator.clone();
            self.rt.spawn(async move {
                if ACTIVE_LOGIN_SEQ.load(Ordering::Acquire) != seq {
                    return;
                }
                let seq_cancel: std::sync::Arc<dyn Fn() -> bool + Send + Sync> =
                    std::sync::Arc::new(move || {
                        ACTIVE_LOGIN_SEQ.load(Ordering::Acquire) != seq
                    });
                let outcome = coordinator
                    .start_login_with_cancel(&apple_id, password.as_str(), seq_cancel)
                    .await;
                finish_login_task(coordinator, seq, outcome, hwnd).await;
            });
        }
    }

    pub(in crate::app_ui) fn native_am_logout(&mut self) {
        if self.native_am_login.busy {
            return;
        }
        let Some(account) = self.native_am_login.current_account().cloned() else {
            return;
        };
        let rt = match runtime() {
            Ok(rt) => rt,
            Err(error) => {
                self.set_banner(error, true);
                return;
            }
        };
        self.native_am_login.busy = true;
        let coordinator = rt.coordinator.clone();
        let account_id = account.id.clone();
        let hwnd = self.wake_hwnd;
        self.rt.spawn(async move {
            stop_web_am_playback_if_active().await;
            let result = coordinator.logout(&account_id).await;
            let accounts = coordinator.backend().accounts();
            let error = result.err().map(|e| e.user_message());
            push_event(NativeAmLoginEvent::Logout { accounts, error });
            Self::post_ui_wake(hwnd);
        });
    }

    pub(in crate::app_ui) fn clear_am_account_caches(&mut self) {
        runtime_ctx::bump_am_account_epoch();
        self.abort_hover_detail_prefetch();
        self.abort_pending_detail_fetch();
        self.detail_req_seq = self.detail_req_seq.wrapping_add(1);
        self.playlist_sync_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        self.playlist_cache
            .clear_for_backend(PlaybackBackend::AppleMusicWeb);
        self.playlist_cache
            .clear_for_backend(PlaybackBackend::AppleMusicNative);
        self.detail_mem_cache
            .retain(|k, _| !k.starts_with("AppleMusicNative:") && !k.starts_with("AppleMusicWeb:"));
        self.detail_mem_meta_cache
            .retain(|k, _| !k.starts_with("AppleMusicNative:") && !k.starts_with("AppleMusicWeb:"));
        self.detail_mem_lru
            .retain(|k, _| !k.starts_with("AppleMusicNative:") && !k.starts_with("AppleMusicWeb:"));
        self.detail_history_cache.retain(|(k, _, _)| {
            !k.starts_with("AppleMusicNative:") && !k.starts_with("AppleMusicWeb:")
        });
        self.lib_route_fetched_at.retain(|k, _| {
            !k.contains("AppleMusicNative") && !k.contains("AppleMusicWeb")
        });
        if self.settings.playback_backend.is_apple_music() {
            self.lib_cards.clear();
            self.lib_songs.clear();
            self.sidebar_playlists.clear();
            self.sidebar_playlists_refreshing = false;
            self.home_albums.clear();
            self.home_playlists.clear();
            self.home_songs.clear();
            self.home_shelves.clear();
            self.browse_shelves.clear();
            self.radio_shelves.clear();
            self.radio_cards.clear();
            self.home_sections.clear();
            self.browse_sections.clear();
            self.home_fallback_rev = self.home_fallback_rev.wrapping_add(1);
            self.home_shelves_rev = self.home_shelves_rev.wrapping_add(1);
            self.browse_shelves_rev = self.browse_shelves_rev.wrapping_add(1);
            self.radio_shelves_rev = self.radio_shelves_rev.wrapping_add(1);
            self.radio_cards_rev = self.radio_cards_rev.wrapping_add(1);
            self.lib_cards_rev = self.lib_cards_rev.wrapping_add(1);
            self.lib_songs_rev = self.lib_songs_rev.wrapping_add(1);
            self.detail_data = None;
            self.detail_data_rev = self.detail_data_rev.wrapping_add(1);
            self.detail_loading = false;
            self.bump_sidebar_epoch();
        }
        self.save_playlist_cache_async();
    }

    /// Refetches the currently visible Apple Music pages after account/token
    /// changes so logout, token failure and token rotation never leave blank
    /// Home/Browse/Radio/Library/Detail pages behind.
    pub(in crate::app_ui) fn refresh_native_am_pages(&mut self) {
        if !self.settings.playback_backend.is_apple_music() {
            return;
        }
        self.bump_sidebar_epoch();
        self.fetch_home_charts();
        match self.route.clone() {
            PageRoute::Radio => self.fetch_radio_mixes(),
            PageRoute::Home | PageRoute::Browse => {}
            PageRoute::LibRecent
            | PageRoute::LibArtists
            | PageRoute::LibAlbums
            | PageRoute::LibSongs
            | PageRoute::LibForYou
            | PageRoute::LibDownloads
            | PageRoute::LibPlaylists => {
                let route = self.route.clone();
                self.fetch_library_route(&route);
            }
            PageRoute::ContainerDetail {
                kind,
                id,
                title_hint,
            } => {
                self.fetch_container_detail(kind, id, title_hint);
            }
            _ => {}
        }
    }

    pub(in crate::app_ui) fn spawn_native_media_token_refresh(&self) {
        let tx_tok = self.tx.clone();
        let hwnd_tok = self.wake_hwnd;
        self.rt.spawn(async move {
            let mut retry_delay = 0u64;
            let mut retry_attempts = 0u32;
            let mut last_warning: Option<String> = None;
            loop {
                let epoch = runtime_ctx::am_account_epoch();
                let account_id = preferred_native_account_id();
                let before = runtime_ctx::native_media_token();
                match refresh_active_store_media_token_result().await {
                    MediaTokenRefreshResult::Updated {
                        epoch: ev_epoch,
                        account_id: ev_account,
                        token,
                        warning,
                        retryable,
                    } => {
                        if ev_epoch != epoch
                            || ev_account != account_id
                            || runtime_ctx::am_account_epoch() != epoch
                            || preferred_native_account_id() != account_id
                        {
                            break;
                        }
                        let changed = token != before;
                        let has_warning = warning.is_some();
                        let warning_changed =
                            has_warning && warning != last_warning;
                        let warning_cleared =
                            last_warning.is_some() && !has_warning;
                        if changed || warning_changed || warning_cleared {
                            last_warning = warning.clone();
                            let _ = tx_tok.send(AsyncMsg::NativeAmMediaTokenUpdated {
                                epoch: ev_epoch,
                                account_id: ev_account,
                                token,
                                warning,
                            });
                            Self::post_ui_wake(hwnd_tok);
                        }
                        if !has_warning || !retryable || retry_attempts >= 5 {
                            break;
                        }
                        retry_attempts += 1;
                        retry_delay = if retry_delay == 0 {
                            5
                        } else {
                            (retry_delay * 2).min(60)
                        };
                        tokio::time::sleep(std::time::Duration::from_secs(retry_delay))
                            .await;
                        if runtime_ctx::am_account_epoch() != epoch
                            || preferred_native_account_id() != account_id
                        {
                            break;
                        }
                    }
                    MediaTokenRefreshResult::Idle => break,
                    MediaTokenRefreshResult::Stale => break,
                }
            }
        });
    }

    fn schedule_native_stream_cache_cleanup(&self) {
        super::helpers::cancel_web_am_prefetch();
        let _epoch = crate::am_native::store_playback::cancel_all_streaming();
        crate::am_native::store_playback::clear_resolved_cache();
        let cleanup_before = std::time::SystemTime::now();
        self.rt.spawn(async move {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = crate::am_native::store_playback::wait_for_streaming_writers(
                    std::time::Duration::from_millis(1500),
                );
                let dir = crate::paths::stream_cache_dir().join("native_am");
                let snapshot: Vec<(std::path::PathBuf, std::time::SystemTime, u64)> =
                    std::fs::read_dir(&dir)
                        .into_iter()
                        .flatten()
                        .flatten()
                        .filter_map(|entry| {
                            let path = entry.path();
                            let meta = entry.metadata().ok()?;
                            if !meta.is_file() {
                                return None;
                            }
                            let modified = meta.modified().ok()?;
                            if modified > cleanup_before {
                                return None;
                            }
                            Some((path, modified, meta.len()))
                        })
                        .collect();
                let playing = crate::native_player::currently_playing_path();
                for (path, modified, len) in snapshot {
                    if playing.as_deref() == Some(path.as_path())
                        || crate::am_native::store_playback::is_growing_path(&path)
                    {
                        continue;
                    }
                    let Ok(meta) = std::fs::metadata(&path) else {
                        continue;
                    };
                    if meta.len() != len || meta.modified().ok() != Some(modified) {
                        continue;
                    }
                    let _ = std::fs::remove_file(path);
                }
            })
            .await;
        });
    }

    pub(in crate::app_ui) fn poll_native_am_login_events(&mut self) {
        let events = take_events();
        if events.is_empty() {
            return;
        }
        let mut banner: Option<(String, bool)> = None;
        for event in events {
            match event {
                NativeAmLoginEvent::Login {
                    seq,
                    snapshot,
                    mut error,
                    accounts,
                    warning,
                } => {
                    if seq != self.native_am_login.seq {
                        continue;
                    }
                    ACTIVE_LOGIN_SEQ.store(0, Ordering::Release);
                    self.native_am_login.busy = false;
                    set_stored_native_account_flag(!accounts.is_empty());
                    self.native_am_login.accounts = accounts;
                    if error.is_none() {
                        error = snapshot.error.clone();
                    }
                    self.native_am_login.error = error;
                    self.native_am_login.status_text = snapshot.status_text.clone();
                    match snapshot.phase {
                        AuthPhase::SignedIn => {
                            let account = snapshot
                                .account
                                .clone()
                                .or_else(|| self.native_am_login.accounts.first().cloned());
                            self.native_am_login.account = account;
                            self.native_am_login.open = false;
                            self.native_am_login.awaiting_two_factor = false;
                            self.native_am_login.clear_secret_fields();
                            self.clear_am_account_caches();
                            self.schedule_native_stream_cache_cleanup();
                            runtime_ctx::set_native_media_token(None);
                            self.spawn_native_media_token_refresh();
                            if let Some(warning) = warning {
                                banner = Some((
                                    format!(
                                        "已登录 Apple ID，但令牌获取失败：{warning}"
                                    ),
                                    true,
                                ));
                            } else {
                                banner = Some(("已登录 Apple ID".to_owned(), false));
                            }
                        }
                        AuthPhase::TwoFactorRequired => {
                            self.native_am_login.awaiting_two_factor = true;
                            self.native_am_login.pending_login_id =
                                snapshot.pending_login_id.clone();
                            self.native_am_login.focus = NativeAmLoginField::TwoFactor;
                            self.native_am_login.password.zeroize();
                            self.native_am_login.clear_code();
                            self.native_am_login.error = None;
                        }
                        AuthPhase::Error if snapshot.pending_login_id.is_some() => {
                            self.native_am_login.awaiting_two_factor = true;
                            self.native_am_login.pending_login_id =
                                snapshot.pending_login_id.clone();
                            self.native_am_login.focus = NativeAmLoginField::TwoFactor;
                            self.native_am_login.clear_code();
                        }
                        _ => {
                            self.native_am_login.awaiting_two_factor = false;
                            self.native_am_login.clear_secret_fields();
                            self.native_am_login.focus = NativeAmLoginField::Password;
                        }
                    }
                }
                NativeAmLoginEvent::Logout { accounts, error } => {
                    let previous_account_id = self
                        .native_am_login
                        .current_account()
                        .map(|account| account.id.clone());
                    self.native_am_login.busy = false;
                    set_stored_native_account_flag(!accounts.is_empty());
                    self.native_am_login.accounts = accounts;
                    self.native_am_login.account = previous_account_id
                        .as_ref()
                        .and_then(|id| {
                            self.native_am_login
                                .accounts
                                .iter()
                                .find(|account| &account.id == id)
                                .cloned()
                        })
                        .or_else(|| self.native_am_login.accounts.first().cloned());
                    let previous_still_exists = previous_account_id.as_ref().is_some_and(|id| {
                        self.native_am_login
                            .accounts
                            .iter()
                            .any(|account| &account.id == id)
                    });
                    if let Some(error) = error {
                        if !previous_still_exists {
                            self.clear_am_account_caches();
                            self.schedule_native_stream_cache_cleanup();
                            runtime_ctx::set_native_media_token(None);
                            if !self.native_am_login.accounts.is_empty() {
                                self.spawn_native_media_token_refresh();
                            }
                            self.refresh_native_am_pages();
                        }
                        banner = Some((format!("退出登录失败：{error}"), true));
                    } else {
                        self.clear_am_account_caches();
                        self.schedule_native_stream_cache_cleanup();
                        runtime_ctx::set_native_media_token(None);
                        if !self.native_am_login.accounts.is_empty() {
                            self.spawn_native_media_token_refresh();
                        }
                        self.refresh_native_am_pages();
                        banner = Some(("已退出 Apple ID".to_owned(), false));
                    }
                }
            }
        }
        if let Some((message, is_error)) = banner {
            self.set_banner(message, is_error);
        }
    }

    pub(in crate::app_ui) fn draw_native_am_login_dialog(
        &mut self,
        r: &mut D2DRenderer,
        win_rect: RectF,
    ) {
        if !self.native_am_login.open {
            return;
        }
        let awaiting = self.native_am_login.awaiting_two_factor;
        let busy = self.native_am_login.busy;
        let focus = self.native_am_login.active_field();
        let error = self.native_am_login.error.clone();
        let status = self.native_am_login.status_text.clone();
        let apple_id = self.native_am_login.apple_id.clone();
        let password = Zeroizing::new(self.native_am_login.password.clone());
        let code = Zeroizing::new(self.native_am_login.code.clone());
        let is_light = Theme::is_light();

        let mw = 420.0f32.min(win_rect.w - 24.0).max(280.0);
        let field_h = 38.0f32;
        let label_h = 16.0f32;
        let row_gap = 10.0f32;
        let pad_x = 24.0f32;
        let pw = mw - pad_x * 2.0;

        let (cancel_label, submit_label) = if awaiting {
            ("取消", if busy { "验证中…" } else { "验证" })
        } else {
            ("取消", if busy { "登录中…" } else { "登录" })
        };
        let widths = [
            dialog_button_width(r, cancel_label, 13.0, 600, 84.0),
            dialog_button_width(r, submit_label, 13.0, 600, 96.0),
        ];
        let buttons_h = dialog_buttons_height(&widths, pw, 34.0);
        let fields_h = if awaiting {
            label_h + 20.0 + row_gap + label_h + field_h
        } else {
            (label_h + field_h + row_gap) * 2.0 - row_gap
        };
        let message_h = if error.is_some() { 30.0 } else { 20.0 };
        let mh = 62.0 + fields_h + message_h + 18.0 + buttons_h + 16.0;
        let modal = RectF::new(
            win_rect.center_x() - mw * 0.5,
            win_rect.center_y() - mh * 0.5,
            mw,
            mh,
        );

        let hit_mark = self.hit_regions.len();
        r.fill_rect(win_rect, Theme::scrim(0.44));
        self.hit_regions.push(HitRegion {
            rect: win_rect,
            action: UiAction::NativeAmLoginCancel,
        });
        self.hit_regions.push(HitRegion {
            rect: modal,
            action: UiAction::SwallowClick,
        });

        let morph = self.dialog_frame(modal, RectF::default(), 20.0, 1.0, false);
        r.draw_liquid_glass_ex(
            morph.rect,
            morph.radius,
            22.0,
            if is_light {
                Color::rgba(252, 252, 255, 0.90)
            } else {
                Color::rgba(24, 26, 34, 0.58)
            },
            Theme::glass_rim_light(),
            morph.alpha,
            morph.shadow_scale,
            morph.blur_boost,
            self.glass_off(),
        );
        let morph_guard = self.begin_liquid_glass_more_content(r, modal, &morph);
        let px = modal.x + pad_x;

        r.draw_text(
            "登录 Apple ID",
            RectF::new(px, modal.y + 18.0, pw, 24.0),
            19.0,
            700,
            Theme::text_primary(),
            TextAlign::Left,
            true,
            false,
        );
        let subtitle = if awaiting {
            "请输入双重认证验证码，或取消后重新登录"
        } else {
            "应用内原生登录；密码仅用于本次登录，不会写入设置"
        };
        r.draw_text(
            subtitle,
            RectF::new(px, modal.y + 44.0, pw, 18.0),
            11.8,
            400,
            Theme::text_secondary(),
            TextAlign::Left,
            true,
            false,
        );

        let mut fy = modal.y + 70.0;
        let mut rects = [RectF::default(); 3];
        if awaiting {
            r.draw_text(
                "Apple ID",
                RectF::new(px, fy, pw, label_h),
                12.0,
                500,
                Theme::text_secondary(),
                TextAlign::Left,
                true,
                false,
            );
            fy += label_h;
            r.draw_text_raw(
                &apple_id,
                RectF::new(px + 2.0, fy, pw - 4.0, 20.0),
                14.0,
                500,
                Theme::text_primary(),
                TextAlign::Left,
                true,
                false,
            );
            fy += 20.0 + row_gap;
            r.draw_text(
                "双重认证验证码",
                RectF::new(px, fy, pw, label_h),
                12.0,
                500,
                Theme::text_secondary(),
                TextAlign::Left,
                true,
                false,
            );
            fy += label_h;
            let field = RectF::new(px, fy, pw, field_h);
            rects[2] = field;
            self.draw_native_login_field(
                r,
                TextFieldId::NativeAmTwoFactor,
                field,
                "6 位数字验证码",
                code.as_str(),
                true,
                focus == NativeAmLoginField::TwoFactor,
            );
            fy += field_h;
        } else {
            r.draw_text(
                "Apple ID",
                RectF::new(px, fy, pw, label_h),
                12.0,
                500,
                Theme::text_secondary(),
                TextAlign::Left,
                true,
                false,
            );
            fy += label_h;
            let field = RectF::new(px, fy, pw, field_h);
            rects[0] = field;
            self.draw_native_login_field(
                r,
                TextFieldId::NativeAmAppleId,
                field,
                "name@example.com",
                apple_id.as_str(),
                false,
                focus == NativeAmLoginField::AppleId,
            );
            fy += field_h + row_gap;
            r.draw_text(
                "密码",
                RectF::new(px, fy, pw, label_h),
                12.0,
                500,
                Theme::text_secondary(),
                TextAlign::Left,
                true,
                false,
            );
            fy += label_h;
            let field = RectF::new(px, fy, pw, field_h);
            rects[1] = field;
            self.draw_native_login_field(
                r,
                TextFieldId::NativeAmPassword,
                field,
                "Apple ID 密码",
                password.as_str(),
                true,
                focus == NativeAmLoginField::Password,
            );
            fy += field_h;
        }

        self.native_am_login.field_rects = rects;

        if let Some(error) = error.as_deref().filter(|text| !text.trim().is_empty()) {
            r.draw_text(
                error,
                RectF::new(px, fy + 8.0, pw, 28.0),
                12.0,
                500,
                Theme::signal_red(),
                TextAlign::Left,
                false,
                true,
            );
        } else {
            let shown = if status.is_empty() {
                "准备就绪"
            } else {
                status.as_str()
            };
            r.draw_text(
                shown,
                RectF::new(px, fy + 8.0, pw, 18.0),
                11.6,
                400,
                Theme::text_muted(),
                TextAlign::Left,
                true,
                false,
            );
        }
        fy += message_h + 8.0;

        let rects = layout_dialog_buttons(&widths, px, pw, modal.bottom() - 18.0, 34.0, false);
        let can_submit = !busy
            && if awaiting {
                code.chars().filter(|c| c.is_ascii_digit()).count() == 6
            } else {
                !apple_id.trim().is_empty() && !password.is_empty()
            };
        let cancel_action = Some(UiAction::NativeAmLoginCancel);
        self.draw_modal_capsule_button(
            r,
            rects[0],
            GlassBtnVariant::Regular,
            cancel_label,
            13.0,
            600,
            Theme::text_primary(),
            cancel_action,
        );
        let submit_action = can_submit.then_some(UiAction::NativeAmLoginSubmit);
        let submit_accent = Theme::accent();
        self.draw_modal_capsule_button(
            r,
            rects[1],
            if can_submit {
                GlassBtnVariant::Tinted(submit_accent)
            } else {
                GlassBtnVariant::Subtle
            },
            submit_label,
            13.0,
            600,
            if can_submit {
                Color::rgb(255, 255, 255)
            } else {
                Theme::text_muted()
            },
            submit_action,
        );
        Self::end_popover_morph_content(r, morph_guard);
        let _ = fy;
        let _ = hit_mark;
    }

    fn draw_native_login_field(
        &mut self,
        r: &mut D2DRenderer,
        id: TextFieldId,
        rect: RectF,
        placeholder: &str,
        value: &str,
        secret: bool,
        focused: bool,
    ) {
        r.fill_rounded_rect(rect, 9.0, Theme::ink(0.06));
        if focused {
            r.stroke_rounded_rect_inset(rect, 9.0, Theme::accent().with_alpha(0.85), 1.4);
        } else {
            r.stroke_rounded_rect_inset(rect, 9.0, Theme::ink(0.08), 1.0);
        }
        let text_rect = rect.inset(12.0, 0.0);
        if value.is_empty() {
            r.draw_text(
                placeholder,
                text_rect,
                13.5,
                400,
                Theme::text_muted(),
                TextAlign::Left,
                true,
                false,
            );
        }
        if focused {
            let style = FieldTextStyle {
                size: 13.5,
                weight: 400,
                color: Theme::text_primary(),
                accent: Theme::accent(),
                mono: false,
            };
            self.draw_focused_text_field(r, id, text_rect, style);
        } else if !value.is_empty() {
            if secret {
                let masked = "•".repeat(value.chars().count());
                r.draw_text_raw(
                    &masked,
                    text_rect,
                    13.5,
                    400,
                    Theme::text_primary(),
                    TextAlign::Left,
                    true,
                    false,
                );
            } else {
                r.draw_text_raw(
                    value,
                    text_rect,
                    13.5,
                    400,
                    Theme::text_primary(),
                    TextAlign::Left,
                    true,
                    false,
                );
            }
        }
    }
}

async fn finish_login_task(
    coordinator: NativeAuthCoordinator,
    seq: u64,
    outcome: Result<AuthSnapshot, NativeError>,
    hwnd: usize,
) {
    if seq == 0 || ACTIVE_LOGIN_SEQ.load(Ordering::Acquire) != seq {
        return;
    }
    let error = outcome.err().map(|e| e.user_message());
    let snapshot = coordinator.snapshot();
    let accounts = coordinator.backend().accounts();
    if snapshot.phase == AuthPhase::SignedIn {
        stop_web_am_playback_if_active().await;
    }
    push_event(NativeAmLoginEvent::Login {
        seq,
        snapshot,
        error,
        accounts,
        warning: None,
    });
    AppUi::post_ui_wake(hwnd);
}

/// Current Apple ID summary for the Settings account card.
pub(in crate::app_ui) fn account_status_text(account: &NativeAccount) -> String {
    let region_code = crate::am_native::storefront::region_from_storefront(&account.storefront);
    let region = if region_code.is_empty() {
        String::new()
    } else {
        format!(" · {} 区", region_code.to_uppercase())
    };
    let signed_in = crate::i18n::translate_ui_text("已登录").into_owned();
    if account.apple_id.trim().is_empty() {
        format!("{signed_in}{region}")
    } else {
        format!("{signed_in} {}{region}", account.apple_id.trim())
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_ui::tests::{create_offscreen_test_renderer, destroy_offscreen_test_window};

    #[test]
    fn native_login_modal_captures_memory_only_credentials_and_cancel_clears_them() {
        let _sandbox = crate::paths::ScopedTestDataDir::temp_unique("native_am_modal");
        let (hwnd, com, small) =
            create_offscreen_test_renderer(windows::core::w!("AMLightNativeLoginModalTest"));
        drop(small);
        let mut renderer = D2DRenderer::new(hwnd, 1000, 720, 1.0).expect("renderer");
        let mut ui = AppUi::new(0);
        ui.settings.reduce_motion = true;
        ui.settings.playback_backend = PlaybackBackend::AppleMusicWeb;
        ui.execute_action(UiAction::StartWebAmLogin);
        assert!(ui.native_am_login.open);
        for _ in 0..2 {
            ui.step_and_render_ex(&mut renderer, 0.016, false);
        }
        assert_eq!(renderer.total_d2d_end_draw_errors(), 0);
        let apple_rect = ui.native_am_login.field_rects[0];
        assert!(apple_rect.w > 100.0 && apple_rect.h > 20.0);
        assert!(ui
            .hit_regions
            .iter()
            .any(|h| matches!(h.action, UiAction::NativeAmLoginCancel)));

        ui.on_mouse_down(apple_rect.center_x(), apple_rect.center_y());
        ui.on_mouse_up(apple_rect.center_x(), apple_rect.center_y());
        for ch in "user@example.com".chars() {
            assert!(ui.on_char_input(ch));
        }
        assert_eq!(ui.native_am_login.apple_id, "user@example.com");

        // Tab reaches the modal as WM_KEYDOWN, and the translated WM_CHAR tab may
        // follow it; together they must switch fields exactly once.
        let (handled, _) = ui.on_text_key_down(0x09, false, false);
        assert!(handled);
        assert_eq!(ui.native_am_login.focus, NativeAmLoginField::Password);
        assert!(ui.on_char_input('\t'));
        assert_eq!(ui.native_am_login.focus, NativeAmLoginField::Password);
        for ch in "secret pw".chars() {
            assert!(ui.on_char_input(ch));
        }
        assert_eq!(ui.native_am_login.password, "secret pw");
        // Shift+Tab switches back to the Apple ID field.
        let (handled, _) = ui.on_text_key_down(0x09, false, true);
        assert!(handled);
        assert_eq!(ui.native_am_login.focus, NativeAmLoginField::AppleId);
        for _ in 0..2 {
            ui.step_and_render_ex(&mut renderer, 0.016, false);
        }
        assert_eq!(renderer.total_d2d_end_draw_errors(), 0);

        assert!(ui.handle_escape_key());
        assert!(!ui.native_am_login.open);
        assert!(ui.native_am_login.password.is_empty());
        assert!(ui.native_am_login.code.is_empty());
        let settings_json = serde_json::to_string(&ui.settings).unwrap_or_default();
        assert!(!settings_json.contains("secret pw"));

        drop(renderer);
        destroy_offscreen_test_window(hwnd, com);
    }

    #[test]
    fn native_login_two_factor_field_accepts_only_digits() {
        let _sandbox = crate::paths::ScopedTestDataDir::temp_unique("native_am_2fa_modal");
        let mut ui = AppUi::new(0);
        ui.native_am_login.open = true;
        ui.native_am_login.awaiting_two_factor = true;
        ui.native_am_login.focus = NativeAmLoginField::TwoFactor;
        for ch in "12ab34x56".chars() {
            assert!(ui.on_char_input(ch));
        }
        assert_eq!(ui.native_am_login.code, "123456");
        assert!(ui.on_char_input('7'));
        assert_eq!(ui.native_am_login.code, "123456");
        assert!(ui.on_char_input('\u{08}'));
        assert_eq!(ui.native_am_login.code, "12345");
        ui.on_paste_text("9-8-7");
        assert_eq!(ui.native_am_login.code, "123459");
        ui.native_am_login.pending_login_id = None;
        assert!(ui.handle_escape_key());
        assert!(!ui.native_am_login.open);
        assert!(ui.native_am_login.code.is_empty());
    }
}
