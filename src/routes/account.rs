use crate::models::{ApiResponse, Subscription, mask_device_key};
use crate::routes::AppState;
use crate::routes::subscribe::validate_device_key;
use crate::storage::try_now_millis;
use crate::users::{
    LoginOutcome, RegisterOutcome, ResetOutcome, ResetRequestOutcome, generate_verification_code,
    validate_password,
};
use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

const RESET_CODE_TTL_MINUTES: u32 = 10;
const MAX_PASSWORD_CHARS: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountRegisterRequest {
    bark_key: String,
    password: String,
    confirm_password: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountLoginRequest {
    bark_key: String,
    password: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountForgotRequest {
    bark_key: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountResetRequest {
    bark_key: String,
    code: String,
    password: String,
    confirm_password: String,
}

#[derive(Serialize)]
pub(crate) struct AccountLoginResponse {
    subscription: Option<Subscription>,
}

fn error_response<T: Serialize>(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(ApiResponse::<T>::error(message))).into_response()
}

fn ok_response<T: Serialize>(message: impl Into<String>, data: Option<T>) -> Response {
    (StatusCode::OK, Json(ApiResponse::success(message, data))).into_response()
}

fn ok_message(message: impl Into<String>) -> Response {
    ok_response::<()>(message, None)
}

fn internal_error<T: Serialize>(event: &'static str, error: anyhow::Error) -> Response {
    tracing::error!(event = event, error = ?error, event);
    error_response::<T>(
        StatusCode::INTERNAL_SERVER_ERROR,
        "服务内部错误，请稍后重试",
    )
}

struct AccountError {
    status: StatusCode,
    message: String,
}

impl AccountError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn response(self) -> Response {
        error_response::<()>(self.status, self.message)
    }
}

fn accept_body<T>(payload: Result<Json<T>, JsonRejection>) -> std::result::Result<T, AccountError> {
    match payload {
        Ok(Json(value)) => Ok(value),
        Err(_) => Err(AccountError::new(StatusCode::BAD_REQUEST, "请求体无效")),
    }
}

fn validate_bark_key(raw: &str) -> std::result::Result<String, AccountError> {
    validate_device_key(raw).map_err(|(status, message)| AccountError::new(status, message))
}

fn validate_password_pair(
    password: &str,
    confirm_password: &str,
) -> std::result::Result<(), AccountError> {
    if password != confirm_password {
        return Err(AccountError::new(
            StatusCode::BAD_REQUEST,
            "两次输入的口令不一致",
        ));
    }
    validate_password(password)
        .map_err(|message| AccountError::new(StatusCode::BAD_REQUEST, message))
}

pub(crate) async fn account_register_handler(
    State(state): State<AppState>,
    payload: Result<Json<AccountRegisterRequest>, JsonRejection>,
) -> impl IntoResponse {
    let request = match accept_body(payload) {
        Ok(value) => value,
        Err(error) => return error.response(),
    };
    let bark_key = match validate_bark_key(&request.bark_key) {
        Ok(value) => value,
        Err(error) => return error.response(),
    };
    if let Err(error) = validate_password_pair(&request.password, &request.confirm_password) {
        return error.response();
    }
    let Ok(_permit) = state.subscription_concurrency.clone().try_acquire_owned() else {
        return error_response::<()>(StatusCode::SERVICE_UNAVAILABLE, "服务繁忙，请稍后再试");
    };
    let users = state.users.clone();
    let password = request.password;
    let key = bark_key.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let now = try_now_millis()?;
        users.register(&key, &password, now)
    })
    .await;
    match outcome {
        Ok(Ok(RegisterOutcome::Registered)) => {
            tracing::info!(
                event = "account.registered",
                device_key = %mask_device_key(&bark_key),
                "account.registered"
            );
            ok_message("注册成功，请使用 Bark Key 和口令验证")
        }
        Ok(Ok(RegisterOutcome::AlreadyExists)) => error_response::<()>(
            StatusCode::CONFLICT,
            "该 Bark Key 已注册，请直接验证或使用忘记口令",
        ),
        Ok(Err(error)) => internal_error::<()>("account.register_failed", error),
        Err(error) => internal_error::<()>(
            "account.register_task_failed",
            anyhow::anyhow!("register task failed: {error}"),
        ),
    }
}

pub(crate) async fn account_login_handler(
    State(state): State<AppState>,
    payload: Result<Json<AccountLoginRequest>, JsonRejection>,
) -> impl IntoResponse {
    let request = match accept_body(payload) {
        Ok(value) => value,
        Err(error) => return error.response(),
    };
    let bark_key = match validate_bark_key(&request.bark_key) {
        Ok(value) => value,
        Err(error) => return error.response(),
    };
    if request.password.is_empty() || request.password.chars().count() > MAX_PASSWORD_CHARS {
        return error_response::<AccountLoginResponse>(
            StatusCode::UNAUTHORIZED,
            "Bark Key 或口令错误",
        );
    }
    let Ok(_permit) = state.subscription_concurrency.clone().try_acquire_owned() else {
        return error_response::<AccountLoginResponse>(
            StatusCode::SERVICE_UNAVAILABLE,
            "服务繁忙，请稍后再试",
        );
    };
    let users = state.users.clone();
    let password = request.password;
    let key = bark_key.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let now = try_now_millis()?;
        users.login(&key, &password, now)
    })
    .await;
    match outcome {
        Ok(Ok(LoginOutcome::Succeeded)) => {
            let storage = state.storage.clone();
            let lookup_key = bark_key.clone();
            let subscription = tokio::task::spawn_blocking(move || {
                storage
                    .inner()
                    .active_subscription_by_device_key(&lookup_key)
            })
            .await;
            match subscription {
                Ok(Ok(subscription)) => {
                    tracing::info!(
                        event = "account.verified",
                        device_key = %mask_device_key(&bark_key),
                        has_subscription = subscription.is_some(),
                        "account.verified"
                    );
                    ok_response("验证成功", Some(AccountLoginResponse { subscription }))
                }
                Ok(Err(error)) => internal_error::<AccountLoginResponse>(
                    "account.subscription_lookup_failed",
                    error,
                ),
                Err(error) => internal_error::<AccountLoginResponse>(
                    "account.subscription_lookup_task_failed",
                    anyhow::anyhow!("subscription lookup task failed: {error}"),
                ),
            }
        }
        Ok(Ok(LoginOutcome::InvalidCredentials)) => {
            error_response::<AccountLoginResponse>(StatusCode::UNAUTHORIZED, "Bark Key 或口令错误")
        }
        Ok(Ok(LoginOutcome::Locked)) => error_response::<AccountLoginResponse>(
            StatusCode::TOO_MANY_REQUESTS,
            "口令错误次数过多，请稍后再试",
        ),
        Ok(Err(error)) => internal_error::<AccountLoginResponse>("account.login_failed", error),
        Err(error) => internal_error::<AccountLoginResponse>(
            "account.login_task_failed",
            anyhow::anyhow!("login task failed: {error}"),
        ),
    }
}

pub(crate) async fn account_forgot_send_handler(
    State(state): State<AppState>,
    payload: Result<Json<AccountForgotRequest>, JsonRejection>,
) -> impl IntoResponse {
    let generic_message = "如果该 Bark Key 已注册，验证码已发送至你的 Bark 客户端";
    let request = match accept_body(payload) {
        Ok(value) => value,
        Err(error) => return error.response(),
    };
    let bark_key = match validate_bark_key(&request.bark_key) {
        Ok(value) => value,
        Err(error) => return error.response(),
    };
    let Ok(_permit) = state.subscription_concurrency.clone().try_acquire_owned() else {
        return error_response::<()>(StatusCode::SERVICE_UNAVAILABLE, "服务繁忙，请稍后再试");
    };
    let code = match generate_verification_code() {
        Ok(code) => code,
        Err(error) => return internal_error::<()>("account.code_generation_failed", error),
    };
    let users = state.users.clone();
    let key = bark_key.clone();
    let code_for_store = code.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let now = try_now_millis()?;
        users.request_reset_code(&key, &code_for_store, now)
    })
    .await;
    match outcome {
        Ok(Ok(ResetRequestOutcome::CodeCreated)) => {}
        Ok(Ok(ResetRequestOutcome::NotFound | ResetRequestOutcome::Throttled)) => {
            return ok_message(generic_message);
        }
        Ok(Err(error)) => return internal_error::<()>("account.reset_code_failed", error),
        Err(error) => {
            return internal_error::<()>(
                "account.reset_code_task_failed",
                anyhow::anyhow!("reset code task failed: {error}"),
            );
        }
    }

    let storage = state.storage.clone();
    let lookup_key = bark_key.clone();
    let subscription = tokio::task::spawn_blocking(move || {
        storage
            .inner()
            .active_subscription_by_device_key(&lookup_key)
    })
    .await;
    let subscription = match subscription {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => {
            let _result = cancel_code(&state, &bark_key).await;
            return internal_error::<()>("account.reset_subscription_lookup_failed", error);
        }
        Err(error) => {
            let _result = cancel_code(&state, &bark_key).await;
            return internal_error::<()>(
                "account.reset_subscription_lookup_task_failed",
                anyhow::anyhow!("subscription lookup task failed: {error}"),
            );
        }
    };
    let mut bark_url = subscription.map(|value| value.destination.bark_base_url().to_string());
    if bark_url
        .as_deref()
        .is_none_or(|url| !state.bark_notifier.allows_bark_url(url))
    {
        bark_url = state.bark_urls.first().cloned();
    }
    let Some(bark_url) = bark_url else {
        let _result = cancel_code(&state, &bark_key).await;
        return error_response::<()>(
            StatusCode::SERVICE_UNAVAILABLE,
            "实例没有可用的 Bark 服务地址",
        );
    };

    match state
        .bark_notifier
        .send_verification_code(&bark_url, &bark_key, &code, RESET_CODE_TTL_MINUTES)
        .await
    {
        Ok(()) => {
            tracing::info!(
                event = "account.reset_code_sent",
                device_key = %mask_device_key(&bark_key),
                "account.reset_code_sent"
            );
            ok_message(generic_message)
        }
        Err(error) => {
            tracing::warn!(
                event = "account.reset_code_send_failed",
                device_key = %mask_device_key(&bark_key),
                error = ?error,
                "account.reset_code_send_failed"
            );
            let _result = cancel_code(&state, &bark_key).await;
            error_response::<()>(StatusCode::BAD_GATEWAY, "验证码发送失败，请稍后重试")
        }
    }
}

async fn cancel_code(state: &AppState, bark_key: &str) -> anyhow::Result<()> {
    let users = state.users.clone();
    let key = bark_key.to_string();
    tokio::task::spawn_blocking(move || users.cancel_reset_code(&key))
        .await
        .map_err(|error| anyhow::anyhow!("cancel reset code task failed: {error}"))?
}

pub(crate) async fn account_reset_handler(
    State(state): State<AppState>,
    payload: Result<Json<AccountResetRequest>, JsonRejection>,
) -> impl IntoResponse {
    let request = match accept_body(payload) {
        Ok(value) => value,
        Err(error) => return error.response(),
    };
    let bark_key = match validate_bark_key(&request.bark_key) {
        Ok(value) => value,
        Err(error) => return error.response(),
    };
    let code = request.code.trim();
    if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return error_response::<()>(StatusCode::BAD_REQUEST, "验证码必须是 6 位数字");
    }
    if let Err(error) = validate_password_pair(&request.password, &request.confirm_password) {
        return error.response();
    }
    let Ok(_permit) = state.subscription_concurrency.clone().try_acquire_owned() else {
        return error_response::<()>(StatusCode::SERVICE_UNAVAILABLE, "服务繁忙，请稍后再试");
    };
    let users = state.users.clone();
    let code = code.to_string();
    let password = request.password;
    let key = bark_key.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let now = try_now_millis()?;
        users.reset_password(&key, &code, &password, now)
    })
    .await;
    match outcome {
        Ok(Ok(ResetOutcome::Reset)) => {
            tracing::info!(
                event = "account.password_reset",
                device_key = %mask_device_key(&bark_key),
                "account.password_reset"
            );
            ok_message("口令已重置，请使用新口令验证")
        }
        Ok(Ok(ResetOutcome::Invalid)) => {
            error_response::<()>(StatusCode::BAD_REQUEST, "验证码错误或已失效")
        }
        Ok(Ok(ResetOutcome::Expired)) => {
            error_response::<()>(StatusCode::BAD_REQUEST, "验证码已过期，请重新获取")
        }
        Ok(Ok(ResetOutcome::TooManyAttempts)) => error_response::<()>(
            StatusCode::TOO_MANY_REQUESTS,
            "验证码错误次数过多，请重新获取",
        ),
        Ok(Err(error)) => internal_error::<()>("account.password_reset_failed", error),
        Err(error) => internal_error::<()>(
            "account.password_reset_task_failed",
            anyhow::anyhow!("password reset task failed: {error}"),
        ),
    }
}
