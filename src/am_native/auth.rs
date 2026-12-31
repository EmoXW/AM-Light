use super::types::{
    AuthPhase, AuthSnapshot, BoxFuture, LoginResult, LoginStatus, MediaToken, NativeAccount,
    NativeError,
};
use std::sync::{Arc, Mutex};

/// Pure interface for the in-app Apple ID session. Implementations own the
/// wire protocol, device provisioning and token lifecycle; this trait keeps
/// the UI/player layers independent of those details.
pub trait NativeAuthBackend: Send + Sync {
    fn accounts(&self) -> Vec<NativeAccount>;

    fn preferred_account(&self) -> Option<NativeAccount> {
        self.accounts().into_iter().find(|account| !account.id.is_empty())
    }

    fn start_login<'a>(
        &'a self,
        apple_id: &'a str,
        password: &'a str,
    ) -> BoxFuture<'a, Result<LoginResult, NativeError>>;

    fn start_login_cancellable<'a>(
        &'a self,
        apple_id: &'a str,
        password: &'a str,
        cancelled: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> BoxFuture<'a, Result<LoginResult, NativeError>> {
        let _ = cancelled;
        self.start_login(apple_id, password)
    }

    fn submit_two_factor<'a>(
        &'a self,
        login_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<LoginResult, NativeError>>;

    fn cancel_login(&self, login_id: &str) -> bool;

    fn media_user_token<'a>(
        &'a self,
        selector: Option<&'a str>,
        force_refresh: bool,
    ) -> BoxFuture<'a, Result<MediaToken, NativeError>>;

    fn logout<'a>(&'a self, selector: &'a str) -> BoxFuture<'a, Result<(), NativeError>>;
}

struct CoordinatorState {
    snapshot: AuthSnapshot,
    pending_login_id: Option<String>,
    login_generation: u64,
}

/// Serializes the UI-facing login state machine over a [NativeAuthBackend].
/// Passwords and 2FA codes are never stored in this coordinator.
#[derive(Clone)]
pub struct NativeAuthCoordinator {
    backend: Arc<dyn NativeAuthBackend>,
    state: Arc<Mutex<CoordinatorState>>,
}

impl NativeAuthCoordinator {
    pub fn new(backend: Arc<dyn NativeAuthBackend>) -> Self {
        let active = backend.preferred_account();
        let snapshot = if let Some(account) = active {
            snapshot_signed_in(&account)
        } else {
            AuthSnapshot::default()
        };
        Self {
            backend,
            state: Arc::new(Mutex::new(CoordinatorState {
                snapshot,
                pending_login_id: None,
                login_generation: 0,
            })),
        }
    }

    pub fn backend(&self) -> Arc<dyn NativeAuthBackend> {
        Arc::clone(&self.backend)
    }

    pub fn snapshot(&self) -> AuthSnapshot {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .snapshot
            .clone()
    }

    fn login_generation_is(&self, generation: u64) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .login_generation
            == generation
    }

    fn update(&self, f: impl FnOnce(&mut CoordinatorState)) {
        let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut g);
    }

    pub fn start_login<'a>(
        &'a self,
        apple_id: &'a str,
        password: &'a str,
    ) -> BoxFuture<'a, Result<AuthSnapshot, NativeError>> {
        self.start_login_with_cancel(
            apple_id,
            password,
            std::sync::Arc::new(|| false),
        )
    }

    pub fn start_login_with_cancel<'a>(
        &'a self,
        apple_id: &'a str,
        password: &'a str,
        extra_cancel: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> BoxFuture<'a, Result<AuthSnapshot, NativeError>> {
        let apple_id = apple_id.trim();
        if apple_id.is_empty() || password.is_empty() {
            let err = NativeError::CredentialsUnusable;
            self.fail(err.clone());
            return Box::pin(async move { Err(err) });
        }
        if extra_cancel() {
            return Box::pin(async move { Err(NativeError::Closed) });
        }
        let _ = self.backend.cancel_login("");
        let generation = {
            let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            g.login_generation = g.login_generation.wrapping_add(1);
            let generation = g.login_generation;
            g.pending_login_id = None;
            g.snapshot = AuthSnapshot {
                phase: AuthPhase::SigningIn,
                authorized: false,
                awaiting_two_factor: false,
                pending_login_id: None,
                account: g.snapshot.account.clone(),
                account_label: g.snapshot.account_label.clone(),
                storefront: g.snapshot.storefront.clone(),
                status_text: "正在登录 Apple ID…".to_string(),
                error: None,
            };
            generation
        };
        let extra_for_check = std::sync::Arc::clone(&extra_cancel);
        let cancel_coord = self.clone();
        let cancelled: std::sync::Arc<dyn Fn() -> bool + Send + Sync> =
            std::sync::Arc::new(move || {
                extra_cancel() || !cancel_coord.login_generation_is(generation)
            });
        Box::pin(async move {
            if extra_for_check() || !self.login_generation_is(generation) {
                return Err(NativeError::Closed);
            }
            match self
                .backend
                .start_login_cancellable(apple_id, password, cancelled)
                .await
            {
                Ok(result) => {
                    if !self.login_generation_is(generation) {
                        return Err(NativeError::Closed);
                    }
                    self.apply_login_result(result)
                }
                Err(err) => {
                    if !self.login_generation_is(generation) {
                        return Err(NativeError::Closed);
                    }
                    self.fail(err.clone());
                    Err(err)
                }
            }
        })
    }

    pub fn submit_two_factor<'a>(
        &'a self,
        login_id: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<AuthSnapshot, NativeError>> {
        let login_id = login_id.trim();
        let code = code.trim();
        if login_id.is_empty() {
            let err = NativeError::LoginSessionNotFound;
            self.fail(err.clone());
            return Box::pin(async move { Err(err) });
        }
        if code.is_empty() || !code.chars().all(|c| c.is_ascii_digit()) {
            let err = NativeError::InvalidTwoStepCode;
            self.fail(err.clone());
            return Box::pin(async move { Err(err) });
        }
        let generation = {
            let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            g.login_generation = g.login_generation.wrapping_add(1);
            let generation = g.login_generation;
            g.snapshot.phase = AuthPhase::VerifyingTwoFactor;
            g.snapshot.awaiting_two_factor = false;
            g.snapshot.status_text = "正在验证验证码…".to_string();
            g.snapshot.error = None;
            generation
        };
        Box::pin(async move {
            if !self.login_generation_is(generation) {
                return Err(NativeError::Closed);
            }
            match self.backend.submit_two_factor(login_id, code).await {
                Ok(result) => {
                    if !self.login_generation_is(generation) {
                        return Err(NativeError::Closed);
                    }
                    self.apply_login_result(result)
                }
                Err(err) => {
                    if !self.login_generation_is(generation) {
                        return Err(NativeError::Closed);
                    }
                    self.fail(err.clone());
                    Err(err)
                }
            }
        })
    }

    pub fn cancel_login(&self) -> bool {
        let (login_id, was_active) = {
            let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            g.login_generation = g.login_generation.wrapping_add(1);
            let was_active = matches!(
                g.snapshot.phase,
                AuthPhase::SigningIn
                    | AuthPhase::VerifyingTwoFactor
                    | AuthPhase::TwoFactorRequired
            ) || g.pending_login_id.is_some();
            let id = g.pending_login_id.take();
            if was_active {
                g.snapshot.phase = AuthPhase::SignedOut;
                g.snapshot.awaiting_two_factor = false;
                g.snapshot.pending_login_id = None;
                g.snapshot.error = None;
                g.snapshot.status_text = "未登录".to_string();
            }
            (id, was_active)
        };
        let cancelled = self
            .backend
            .cancel_login(login_id.as_deref().unwrap_or(""));
        was_active || cancelled
    }

    pub fn logout<'a>(
        &'a self,
        selector: &'a str,
    ) -> BoxFuture<'a, Result<AuthSnapshot, NativeError>> {
        Box::pin(async move {
            let _ = self.backend.cancel_login("");
            self.update(|g| {
                g.login_generation = g.login_generation.wrapping_add(1);
                g.pending_login_id = None;
            });
            self.backend.logout(selector).await?;
            self.update(|g| {
                g.pending_login_id = None;
                g.snapshot = AuthSnapshot::default();
            });
            Ok(self.snapshot())
        })
    }

    fn apply_login_result(&self, result: LoginResult) -> Result<AuthSnapshot, NativeError> {
        match result.status {
            LoginStatus::NeedsTwoStep => {
                self.update(|g| {
                    g.pending_login_id = Some(result.login_id.clone());
                    g.snapshot.phase = AuthPhase::TwoFactorRequired;
                    g.snapshot.authorized = false;
                    g.snapshot.awaiting_two_factor = true;
                    g.snapshot.pending_login_id = Some(result.login_id.clone());
                    g.snapshot.status_text = "请输入双重认证验证码".to_string();
                    g.snapshot.error = None;
                });
            }
            LoginStatus::LoggedIn => {
                let account = result.account.ok_or_else(|| {
                    NativeError::Protocol("登录成功但缺少账号信息".to_string())
                })?;
                self.update(|g| {
                    g.pending_login_id = None;
                    g.snapshot = snapshot_signed_in(&account);
                    if !result.message.trim().is_empty() {
                        g.snapshot.status_text = result.message.trim().to_string();
                    }
                });
            }
        }
        Ok(self.snapshot())
    }

    fn fail(&self, err: NativeError) {
        let session_terminated = matches!(
            err,
            NativeError::AuthenticationFailed(_)
                | NativeError::Unauthorized
                | NativeError::SessionExpired
                | NativeError::LoginSessionNotFound
                | NativeError::CredentialsUnusable
        );
        self.update(|g| {
            if session_terminated {
                g.pending_login_id = None;
                g.snapshot.pending_login_id = None;
                g.snapshot.awaiting_two_factor = false;
            }
            g.snapshot.phase = AuthPhase::Error;
            g.snapshot.authorized = false;
            g.snapshot.status_text = "登录失败".to_string();
            g.snapshot.error = Some(err.user_message());
        });
    }
}

fn snapshot_signed_in(account: &NativeAccount) -> AuthSnapshot {
    let label = if !account.account_name.trim().is_empty() {
        account.account_name.trim().to_string()
    } else {
        account.apple_id.trim().to_string()
    };
    let region = crate::am_native::storefront::region_from_storefront(&account.storefront);
    let status_text = if region.is_empty() {
        "已登录 Apple ID".to_string()
    } else {
        format!(
            "已登录 Apple ID（{} 区）",
            region.to_uppercase()
        )
    };
    AuthSnapshot {
        phase: AuthPhase::SignedIn,
        authorized: true,
        awaiting_two_factor: false,
        pending_login_id: None,
        account: Some(account.clone()),
        account_label: label.to_string(),
        storefront: account.storefront.clone(),
        status_text,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use zeroize::Zeroize;

    struct MockAuth {
        result_2fa: AtomicBool,
        cancelled: AtomicBool,
    }

    impl NativeAuthBackend for MockAuth {
        fn accounts(&self) -> Vec<NativeAccount> {
            Vec::new()
        }

        fn start_login<'a>(
            &'a self,
            apple_id: &'a str,
            password: &'a str,
        ) -> BoxFuture<'a, Result<LoginResult, NativeError>> {
            Box::pin(async move {
                if apple_id == "bad@example.com" || password != "secret" {
                    return Err(NativeError::AuthenticationFailed(
                        "incorrect credentials".to_string(),
                    ));
                }
                Ok(LoginResult::needs_two_step("login-1"))
            })
        }

        fn submit_two_factor<'a>(
            &'a self,
            login_id: &'a str,
            code: &'a str,
        ) -> BoxFuture<'a, Result<LoginResult, NativeError>> {
            Box::pin(async move {
                if login_id != "login-1" {
                    return Err(NativeError::LoginSessionNotFound);
                }
                if code != "123456" {
                    return Err(NativeError::InvalidTwoStepCode);
                }
                Ok(LoginResult::logged_in(NativeAccount {
                    id: "acct-1".to_string(),
                    apple_id: "user@example.com".to_string(),
                    storefront: "us".to_string(),
                    account_name: "User".to_string(),
                    dsid: "123".to_string(),
                    subscription_active: Some(true),
                }))
            })
        }

        fn cancel_login(&self, login_id: &str) -> bool {
            self.cancelled
                .store(login_id == "login-1", Ordering::Release);
            true
        }

        fn media_user_token<'a>(
            &'a self,
            _selector: Option<&'a str>,
            _force_refresh: bool,
        ) -> BoxFuture<'a, Result<MediaToken, NativeError>> {
            Box::pin(async move { Err(NativeError::Unauthorized) })
        }

        fn logout<'a>(&'a self, _selector: &'a str) -> BoxFuture<'a, Result<(), NativeError>> {
            self.result_2fa.store(false, Ordering::Release);
            Box::pin(async move { Ok(()) })
        }
    }

    #[test]
    fn coordinator_runs_login_2fa_cancel_and_never_exposes_password() {
        let backend = Arc::new(MockAuth {
            result_2fa: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        });
        let auth = NativeAuthCoordinator::new(backend.clone());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let snap = auth.start_login("user@example.com", "secret").await.unwrap();
            assert_eq!(snap.phase, AuthPhase::TwoFactorRequired);
            assert!(snap.awaiting_two_factor);
            assert_eq!(snap.pending_login_id.as_deref(), Some("login-1"));
            let debug = format!("{snap:?}");
            assert!(!debug.contains("secret"));

            assert_eq!(
                auth.submit_two_factor("login-1", "000000").await,
                Err(NativeError::InvalidTwoStepCode)
            );
            let snap_after_wrong_code = auth.snapshot();
            assert_eq!(
                snap_after_wrong_code.pending_login_id.as_deref(),
                Some("login-1")
            );
            assert_eq!(
                auth.submit_two_factor("missing", "123456").await,
                Err(NativeError::LoginSessionNotFound)
            );
            let snap_after_terminated = auth.snapshot();
            assert_eq!(snap_after_terminated.phase, AuthPhase::Error);
            assert!(snap_after_terminated.pending_login_id.is_none());
            assert!(!snap_after_terminated.awaiting_two_factor);
            let snap = auth.submit_two_factor("login-1", "123456").await.unwrap();
            assert_eq!(snap.phase, AuthPhase::SignedIn);
            assert!(snap.authorized);
            assert_eq!(snap.storefront, "us");
            assert_eq!(snap.account.as_ref().unwrap().dsid, "123");

            assert!(auth.logout("acct-1").await.unwrap().phase == AuthPhase::SignedOut);

            let snap = auth.start_login("user@example.com", "secret").await.unwrap();
            assert_eq!(snap.phase, AuthPhase::TwoFactorRequired);
            assert!(auth.cancel_login());
            assert!(backend.cancelled.load(Ordering::Acquire));
            let snap = auth.snapshot();
            assert_eq!(snap.phase, AuthPhase::SignedOut);
            assert!(!snap.awaiting_two_factor);

            let err = auth.start_login("bad@example.com", "secret").await.unwrap_err();
            assert_eq!(err, NativeError::AuthenticationFailed("incorrect credentials".to_string()));
            assert_eq!(auth.snapshot().phase, AuthPhase::Error);
            assert!(auth.snapshot().error.is_some());

            let mut secret = String::from("password");
            secret.zeroize();
        });
    }

    struct CountingLoginAuth {
        started: AtomicBool,
        cancelled: AtomicBool,
    }

    impl NativeAuthBackend for CountingLoginAuth {
        fn accounts(&self) -> Vec<NativeAccount> {
            Vec::new()
        }

        fn start_login<'a>(
            &'a self,
            _apple_id: &'a str,
            _password: &'a str,
        ) -> BoxFuture<'a, Result<LoginResult, NativeError>> {
            Box::pin(async move {
                self.started.store(true, Ordering::Release);
                Ok(LoginResult::needs_two_step("login-1"))
            })
        }

        fn submit_two_factor<'a>(
            &'a self,
            _login_id: &'a str,
            _code: &'a str,
        ) -> BoxFuture<'a, Result<LoginResult, NativeError>> {
            Box::pin(async { Err(NativeError::LoginSessionNotFound) })
        }

        fn cancel_login(&self, _login_id: &str) -> bool {
            self.cancelled.store(true, Ordering::Release);
            false
        }

        fn media_user_token<'a>(
            &'a self,
            _selector: Option<&'a str>,
            _force_refresh: bool,
        ) -> BoxFuture<'a, Result<MediaToken, NativeError>> {
            Box::pin(async { Err(NativeError::Unauthorized) })
        }

        fn logout<'a>(&'a self, _selector: &'a str) -> BoxFuture<'a, Result<(), NativeError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn cancel_before_first_poll_prevents_backend_start() {
        let backend = Arc::new(CountingLoginAuth {
            started: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        });
        let auth = NativeAuthCoordinator::new(backend.clone());
        let fut = auth.start_login("user@example.com", "secret");
        assert_eq!(auth.snapshot().phase, AuthPhase::SigningIn);
        assert!(auth.cancel_login());
        assert!(backend.cancelled.load(Ordering::Acquire));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert_eq!(fut.await, Err(NativeError::Closed));
        });
        assert!(!backend.started.load(Ordering::Acquire));
        assert_eq!(auth.snapshot().phase, AuthPhase::SignedOut);
    }

    #[test]
    fn extra_cancel_before_start_prevents_backend_start() {
        let backend = Arc::new(CountingLoginAuth {
            started: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        });
        let auth = NativeAuthCoordinator::new(backend.clone());
        let fut = auth.start_login_with_cancel(
            "user@example.com",
            "secret",
            Arc::new(|| true),
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert_eq!(fut.await, Err(NativeError::Closed));
        });
        assert!(!backend.started.load(Ordering::Acquire));
        assert_eq!(auth.snapshot().phase, AuthPhase::SignedOut);
    }

    struct BlockingLoginAuth {
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
        cancelled: AtomicBool,
        cancel_id: Mutex<Option<String>>,
    }

    impl NativeAuthBackend for BlockingLoginAuth {
        fn accounts(&self) -> Vec<NativeAccount> {
            Vec::new()
        }

        fn start_login<'a>(
            &'a self,
            _apple_id: &'a str,
            _password: &'a str,
        ) -> BoxFuture<'a, Result<LoginResult, NativeError>> {
            Box::pin(async move {
                self.started.notify_one();
                self.release.notified().await;
                Ok(LoginResult::logged_in(NativeAccount {
                    id: "acct-1".to_string(),
                    apple_id: "user@example.com".to_string(),
                    storefront: "us".to_string(),
                    account_name: "User".to_string(),
                    dsid: "123".to_string(),
                    subscription_active: Some(true),
                }))
            })
        }

        fn submit_two_factor<'a>(
            &'a self,
            _login_id: &'a str,
            _code: &'a str,
        ) -> BoxFuture<'a, Result<LoginResult, NativeError>> {
            Box::pin(async { Err(NativeError::LoginSessionNotFound) })
        }

        fn cancel_login(&self, login_id: &str) -> bool {
            self.cancelled.store(true, Ordering::Release);
            *self.cancel_id.lock().unwrap() = Some(login_id.to_string());
            true
        }

        fn media_user_token<'a>(
            &'a self,
            _selector: Option<&'a str>,
            _force_refresh: bool,
        ) -> BoxFuture<'a, Result<MediaToken, NativeError>> {
            Box::pin(async { Err(NativeError::Unauthorized) })
        }

        fn logout<'a>(&'a self, _selector: &'a str) -> BoxFuture<'a, Result<(), NativeError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn cancelling_while_signing_in_cancels_backend_and_drops_late_result() {
        let backend = Arc::new(BlockingLoginAuth {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            cancelled: AtomicBool::new(false),
            cancel_id: Mutex::new(None),
        });
        let auth = NativeAuthCoordinator::new(backend.clone());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let login_auth = auth.clone();
            let cancel_auth = auth.clone();
            let cancel_backend = backend.clone();
            let (result, _) = tokio::join!(
                async move {
                    login_auth
                        .start_login("user@example.com", "secret")
                        .await
                },
                async move {
                    cancel_backend.started.notified().await;
                    assert_eq!(cancel_auth.snapshot().phase, AuthPhase::SigningIn);
                    assert!(cancel_auth.cancel_login());
                    cancel_backend.release.notify_one();
                }
            );
            assert_eq!(result, Err(NativeError::Closed));
            assert!(backend.cancelled.load(Ordering::Acquire));
            assert_eq!(*backend.cancel_id.lock().unwrap(), Some(String::new()));
            assert_eq!(auth.snapshot().phase, AuthPhase::SignedOut);
            assert!(auth.snapshot().account.is_none());
        });
    }
}
