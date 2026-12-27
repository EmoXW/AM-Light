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

    fn start_login<'a>(
        &'a self,
        apple_id: &'a str,
        password: &'a str,
    ) -> BoxFuture<'a, Result<LoginResult, NativeError>>;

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
        let accounts = backend.accounts();
        let active = accounts
            .iter()
            .find(|a| !a.id.is_empty())
            .cloned();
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

    fn update(&self, f: impl FnOnce(&mut CoordinatorState)) {
        let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut g);
    }

    pub fn start_login<'a>(
        &'a self,
        apple_id: &'a str,
        password: &'a str,
    ) -> BoxFuture<'a, Result<AuthSnapshot, NativeError>> {
        Box::pin(async move {
            let apple_id = apple_id.trim();
            if apple_id.is_empty() || password.is_empty() {
                let err = NativeError::CredentialsUnusable;
                self.fail(err.clone());
                return Err(err);
            }
            self.update(|g| {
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
            });
            match self.backend.start_login(apple_id, password).await {
                Ok(result) => self.apply_login_result(result),
                Err(err) => {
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
        Box::pin(async move {
            let login_id = login_id.trim();
            let code = code.trim();
            if login_id.is_empty() {
                let err = NativeError::LoginSessionNotFound;
                self.fail(err.clone());
                return Err(err);
            }
            if code.is_empty() || !code.chars().all(|c| c.is_ascii_digit()) {
                let err = NativeError::InvalidTwoStepCode;
                self.fail(err.clone());
                return Err(err);
            }
            self.update(|g| {
                g.snapshot.phase = AuthPhase::VerifyingTwoFactor;
                g.snapshot.awaiting_two_factor = false;
                g.snapshot.status_text = "正在验证验证码…".to_string();
                g.snapshot.error = None;
            });
            match self.backend.submit_two_factor(login_id, code).await {
                Ok(result) => self.apply_login_result(result),
                Err(err) => {
                    self.fail(err.clone());
                    Err(err)
                }
            }
        })
    }

    pub fn cancel_login(&self) -> bool {
        let login_id = {
            let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
            g.pending_login_id.take()
        };
        if let Some(id) = login_id {
            let _ = self.backend.cancel_login(&id);
            self.update(|g| {
                g.snapshot.phase = AuthPhase::SignedOut;
                g.snapshot.awaiting_two_factor = false;
                g.snapshot.pending_login_id = None;
                g.snapshot.error = None;
                g.snapshot.status_text = "未登录".to_string();
            });
            true
        } else {
            false
        }
    }

    pub fn logout<'a>(
        &'a self,
        selector: &'a str,
    ) -> BoxFuture<'a, Result<AuthSnapshot, NativeError>> {
        Box::pin(async move {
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
        self.update(|g| {
            g.snapshot.phase = AuthPhase::Error;
            g.snapshot.authorized = false;
            g.snapshot.awaiting_two_factor = false;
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
    let status_text = if account.storefront.trim().is_empty() {
        "已登录 Apple ID".to_string()
    } else {
        format!(
            "已登录 Apple ID（{} 区）",
            account.storefront.trim().to_uppercase()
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
}
