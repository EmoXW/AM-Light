use serde::{Deserialize, Serialize};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use zeroize::{Zeroize, Zeroizing};

/// A future returned by the async engine interfaces without pulling in an
/// async-trait proc macro.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Categories mirror the reference error grouping so the UI can distinguish
/// bad credentials, setup problems, unavailable content and unknown failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeErrorCategory {
    SignIn,
    Setup,
    Unavailable,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeError {
    CredentialsUnusable,
    TwoFactorRequired,
    InvalidTwoStepCode,
    LoginSessionNotFound,
    LoginSessionBusy,
    AuthenticationFailed(String),
    AccountLimit,
    AccountExists,
    AccountNotFound,
    SessionExpired,
    Unauthorized,
    DeviceLimitReached,
    SubscriptionInactive,
    CredentialLocked,
    CredentialCorrupt,
    Network(String),
    Protocol(String),
    Storage(String),
    Closed,
    NotSupported(String),
}

impl NativeError {
    pub fn category(&self) -> NativeErrorCategory {
        match self {
            Self::CredentialsUnusable
            | Self::InvalidTwoStepCode
            | Self::AuthenticationFailed(_)
            | Self::AccountExists => NativeErrorCategory::SignIn,
            Self::TwoFactorRequired
            | Self::LoginSessionNotFound
            | Self::LoginSessionBusy
            | Self::AccountNotFound
            | Self::SessionExpired
            | Self::Unauthorized
            | Self::CredentialLocked
            | Self::CredentialCorrupt => NativeErrorCategory::SignIn,
            Self::AccountLimit
            | Self::DeviceLimitReached
            | Self::SubscriptionInactive => NativeErrorCategory::Unavailable,
            Self::Network(_)
            | Self::Protocol(_)
            | Self::Storage(_)
            | Self::Closed
            | Self::NotSupported(_) => NativeErrorCategory::Setup,
        }
    }

    pub fn user_message(&self) -> String {
        match self {
            Self::CredentialsUnusable => "请输入有效的 Apple ID 和密码".to_string(),
            Self::TwoFactorRequired => "请输入双重认证验证码".to_string(),
            Self::InvalidTwoStepCode => "验证码无效，请重新输入".to_string(),
            Self::LoginSessionNotFound => "登录会话已过期，请重新提交 Apple ID 和密码".to_string(),
            Self::LoginSessionBusy => "该账号正在登录，请稍候".to_string(),
            Self::AuthenticationFailed(msg) if !msg.trim().is_empty() => {
                format!("Apple ID 登录失败：{}", msg.trim())
            }
            Self::AuthenticationFailed(_) => "Apple ID 登录失败，请检查账号和密码".to_string(),
            Self::AccountLimit => "已达到本机可保存的账号数量上限".to_string(),
            Self::AccountExists => "该 Apple ID 已登录".to_string(),
            Self::AccountNotFound => "未找到该 Apple ID 账号".to_string(),
            Self::SessionExpired => "登录会话已过期，请重新登录".to_string(),
            Self::Unauthorized => "Apple Music 授权已失效，请重新登录".to_string(),
            Self::DeviceLimitReached => "设备数量已达上限，请在 Apple 设备管理中移除旧设备".to_string(),
            Self::SubscriptionInactive => "该 Apple ID 没有有效的 Apple Music 订阅".to_string(),
            Self::CredentialLocked => "凭据已锁定，无法读取".to_string(),
            Self::CredentialCorrupt => "凭据文件损坏，请重新登录".to_string(),
            Self::Network(msg) => format!("网络请求失败：{msg}"),
            Self::Protocol(msg) => format!("Apple 服务返回异常：{msg}"),
            Self::Storage(msg) => format!("本地文件读写失败：{msg}"),
            Self::Closed => "播放引擎已关闭".to_string(),
            Self::NotSupported(msg) => format!("暂不支持：{msg}"),
        }
    }
}

impl fmt::Display for NativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.user_message())
    }
}

impl std::error::Error for NativeError {}

/// A string that does not print or serialize its contents. Used for passwords,
/// 2FA codes, tokens and FairPlay keys.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn wipe(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            f.write_str("SecretString(<empty>)")
        } else {
            f.write_str("SecretString(<redacted>)")
        }
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Native account directory representation. `id` is the stable account
/// directory identifier (never the secret session token).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeAccount {
    pub id: String,
    pub apple_id: String,
    #[serde(default)]
    pub storefront: String,
    #[serde(default)]
    pub account_name: String,
    #[serde(default)]
    pub dsid: String,
    #[serde(default)]
    pub subscription_active: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginStatus {
    LoggedIn,
    NeedsTwoStep,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginResult {
    pub status: LoginStatus,
    pub login_id: String,
    pub account: Option<NativeAccount>,
    #[serde(default)]
    pub message: String,
}

impl LoginResult {
    pub fn needs_two_step(login_id: impl Into<String>) -> Self {
        Self {
            status: LoginStatus::NeedsTwoStep,
            login_id: login_id.into(),
            account: None,
            message: String::new(),
        }
    }

    pub fn logged_in(account: NativeAccount) -> Self {
        Self {
            status: LoginStatus::LoggedIn,
            login_id: account.id.clone(),
            account: Some(account),
            message: String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MediaToken {
    pub music_token: SecretString,
    pub region: String,
    pub account_id: String,
    pub account_name: String,
    pub refreshed_at: std::time::SystemTime,
    pub next_refresh_at: std::time::SystemTime,
}

impl PartialEq for MediaToken {
    fn eq(&self, other: &Self) -> bool {
        self.music_token == other.music_token
            && self.region == other.region
            && self.account_id == other.account_id
            && self.account_name == other.account_name
            && self.refreshed_at == other.refreshed_at
            && self.next_refresh_at == other.next_refresh_at
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthPhase {
    SignedOut,
    SigningIn,
    TwoFactorRequired,
    VerifyingTwoFactor,
    SignedIn,
    Error,
}

/// Read-only view for the settings UI. Contains no password or 2FA code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSnapshot {
    pub phase: AuthPhase,
    pub authorized: bool,
    pub awaiting_two_factor: bool,
    pub pending_login_id: Option<String>,
    pub account: Option<NativeAccount>,
    pub account_label: String,
    pub storefront: String,
    pub status_text: String,
    pub error: Option<String>,
}

impl Default for AuthSnapshot {
    fn default() -> Self {
        Self {
            phase: AuthPhase::SignedOut,
            authorized: false,
            awaiting_two_factor: false,
            pending_login_id: None,
            account: None,
            account_label: String::new(),
            storefront: String::new(),
            status_text: "未登录".to_string(),
            error: None,
        }
    }
}
