use std::{collections::BTreeMap, net::SocketAddr, sync::LazyLock};

use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{ConnectInfo, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
    routing::{delete, get, patch, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    body,
    drive::Account,
    error::S3Error,
    limit::client_ip,
    state::AppState,
    storage::NewObject,
    util::{
        constant_eq, hash_password, hash_password_async, hmac_sha256, now, random_access_key,
        random_token, valid_email, verify_password_async,
    },
};

const SESSION_TTL: i64 = 7 * 24 * 3600;
const OAUTH_COOKIE: &str = "gds3_oauth";
const LOGIN_WINDOW: i64 = 15 * 60;

// Verified against when the email is unknown, so a miss costs as much time as a wrong password.
static DUMMY_HASH: LazyLock<String> =
    LazyLock::new(|| hash_password("not-a-real-password").unwrap_or_default());

#[derive(Clone, Debug, sqlx::FromRow, Serialize)]
pub struct User {
    pub id: String,
    pub email: String,
    pub name: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: String,
    pub disabled: bool,
    pub created_at: i64,
    #[serde(skip_serializing)]
    pub session_epoch: i64,
}

pub struct ApiError(StatusCode, String);

type ApiResult<T> = Result<T, ApiError>;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<S3Error> for ApiError {
    fn from(e: S3Error) -> Self {
        ApiError(e.status, e.message)
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        tracing::error!("database error: {e}");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::BAD_GATEWAY, format!("{e:#}"))
    }
}

fn bad_request(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}

fn forbidden(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::FORBIDDEN, msg.into())
}

fn sign(state: &AppState, payload: &str) -> String {
    hex::encode(hmac_sha256(
        state.cfg.app_secret.as_bytes(),
        payload.as_bytes(),
    ))
}

fn issue_token(state: &AppState, purpose: &str, user_id: &str, ttl: i64) -> String {
    let payload = format!("{purpose}.{user_id}.{}.{}", now() + ttl, random_token(12));
    format!("{payload}.{}", sign(state, &payload))
}

// Epoch 0 keeps the plain "session" purpose so tokens issued before epochs existed stay valid.
fn session_purpose(epoch: i64) -> String {
    if epoch == 0 {
        "session".into()
    } else {
        format!("session-{epoch}")
    }
}

fn issue_session(state: &AppState, user: &User) -> String {
    issue_token(state, &session_purpose(user.session_epoch), &user.id, SESSION_TTL)
}

fn check_token(state: &AppState, purpose: &str, token: &str) -> Option<String> {
    verify_token(state, token)
        .filter(|(p, _)| p == purpose)
        .map(|(_, user_id)| user_id)
}

/// Returns the purpose and user of a correctly signed, unexpired token.
fn verify_token(state: &AppState, token: &str) -> Option<(String, String)> {
    let (payload, sig) = token.rsplit_once('.')?;
    let mut fields = payload.split('.');
    let p = fields.next()?;
    let user_id = fields.next()?;
    let exp = fields.next()?.parse::<i64>().ok()?;
    let _nonce = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    if !user_id.is_empty()
        && exp > now()
        && constant_eq(sign(state, payload).as_bytes(), sig.as_bytes())
    {
        Some((p.to_string(), user_id.to_string()))
    } else {
        None
    }
}

pub async fn require_session(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let from_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    let Some((purpose, user_id)) = from_header
        .and_then(|t| verify_token(&state, &t))
        .filter(|(p, _)| p.starts_with("session"))
    else {
        return ApiError(StatusCode::UNAUTHORIZED, "login required".into()).into_response();
    };
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = ?")
        .bind(&user_id)
        .fetch_optional(&state.storage.db)
        .await;
    match user {
        Ok(Some(u)) if u.disabled => {
            ApiError(StatusCode::FORBIDDEN, "Your account has been disabled.".into()).into_response()
        }
        Ok(Some(u)) if purpose != session_purpose(u.session_epoch) => {
            ApiError(StatusCode::UNAUTHORIZED, "login required".into()).into_response()
        }
        Ok(Some(u)) => {
            req.extensions_mut().insert(u);
            next.run(req).await
        }
        Ok(None) => ApiError(StatusCode::UNAUTHORIZED, "login required".into()).into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

pub async fn require_admin(req: Request, next: Next) -> Response {
    match req.extensions().get::<User>() {
        Some(u) if u.role == "admin" => next.run(req).await,
        _ => forbidden("Admin access required").into_response(),
    }
}

pub fn router(state: AppState) -> Router<AppState> {
    let admin_routes = Router::new()
        .route("/admin/stats", get(admin_stats))
        .route("/admin/users", get(admin_list_users).post(admin_create_user))
        .route("/admin/limits", get(admin_get_limits).put(admin_put_limits))
        .route("/admin/users/{id}", patch(admin_update_user).delete(admin_delete_user))
        .route_layer(axum::middleware::from_fn(require_admin));

    let protected = Router::new()
        .route("/auth/me", get(me))
        .route("/auth/password", patch(change_password))
        .route("/stats", get(stats))
        .route("/accounts", get(list_accounts))
        .route("/accounts/oauth", post(start_oauth))
        .route("/accounts/local", post(add_local_account))
        .route(
            "/accounts/{id}",
            patch(update_account).delete(delete_account),
        )
        .route("/accounts/{id}/refresh", post(refresh_account))
        .route("/settings", get(get_settings).put(put_settings))
        .route("/buckets", get(list_buckets).post(create_bucket))
        .route("/buckets/{bucket}", delete(delete_bucket))
        .route(
            "/buckets/{bucket}/objects",
            get(list_objects).post(upload_object).delete(delete_object),
        )
        .route("/buckets/{bucket}/move", post(move_object))
        .route("/buckets/{bucket}/download-link", post(download_link))
        .route("/buckets/{bucket}/preview-link", post(preview_link))
        .route("/keys", get(list_keys).post(create_key))
        .route("/keys/{key}", delete(delete_key))
        .merge(admin_routes)
        .route_layer(axum::middleware::from_fn_with_state(state, require_session));

    Router::new()
        .route("/auth/login", post(login))
        .route("/auth/register", post(register))
        .route("/auth/google/start", get(start_google_login))
        .route("/oauth/callback", get(oauth_callback))
        .route("/buckets/{bucket}/download", get(download_object))
        .route("/buckets/{bucket}/preview", get(preview_object))
        .merge(protected)
}

#[derive(Deserialize)]
struct LoginBody {
    email: String,
    password: String,
}

fn too_many_attempts() -> ApiError {
    ApiError(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many attempts. Wait a few minutes and try again.".into(),
    )
}

async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> ApiResult<Json<Value>> {
    let email = body.email.trim().to_ascii_lowercase();
    if email.is_empty() || body.password.is_empty() || body.password.len() > 1024 {
        return Err(bad_request("Email and password are required"));
    }
    let ip = client_ip(&headers, peer);
    // The per-account cap holds even if an attacker rotates addresses.
    let keys = [
        (format!("login:{ip}:{email}"), 10),
        (format!("login-ip:{ip}"), 50),
        (format!("login-email:{email}"), 30),
    ];
    if keys.iter().any(|(k, max)| state.limiter.blocked(k, *max)) {
        return Err(too_many_attempts());
    }
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&state.storage.db)
        .await?;
    let hash = user
        .as_ref()
        .map(|u| u.password_hash.clone())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| DUMMY_HASH.clone());
    let valid = verify_password_async(body.password, hash).await && user.is_some();
    let Some(user) = user.filter(|_| valid) else {
        for (k, _) in &keys {
            state.limiter.hit(k, LOGIN_WINDOW);
        }
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "Invalid email or password".into(),
        ));
    };
    state.limiter.clear(&keys[0].0);
    if user.disabled {
        return Err(forbidden("Your account has been disabled."));
    }
    Ok(Json(json!({
        "token": issue_session(&state, &user),
        "expires_in": SESSION_TTL,
        "user": user,
    })))
}

#[derive(Deserialize)]
struct RegisterBody {
    email: String,
    password: String,
    name: Option<String>,
}

async fn register(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<RegisterBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if !state.cfg.allow_registration {
        return Err(forbidden("Registration is closed on this server"));
    }
    let limit_key = format!("register:{}", client_ip(&headers, peer));
    if state.limiter.blocked(&limit_key, 5) {
        return Err(too_many_attempts());
    }
    let email = body.email.trim().to_ascii_lowercase();
    if !valid_email(&email) {
        return Err(bad_request("Enter a valid email address"));
    }
    if body.password.len() < 8 || body.password.len() > 128 {
        return Err(bad_request("Password must be between 8 and 128 characters"));
    }
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| email.split('@').next().unwrap_or("User").to_string());
    if name.len() > 80 {
        return Err(bad_request("Name is too long"));
    }

    let existing: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&state.storage.db)
        .await?;
    if existing.is_some() {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "An account with this email already exists".into(),
        ));
    }

    let id = uuid::Uuid::new_v4().simple().to_string();
    let password_hash = hash_password_async(body.password)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let created_at = now();
    let inserted = sqlx::query(
        "INSERT INTO users (id, email, name, password_hash, role, disabled, created_at)
         VALUES (?, ?, ?, ?, 'user', 0, ?) ON CONFLICT (email) DO NOTHING",
    )
    .bind(&id)
    .bind(&email)
    .bind(&name)
    .bind(&password_hash)
    .bind(created_at)
    .execute(&state.storage.db)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "An account with this email already exists".into(),
        ));
    }
    state.limiter.hit(&limit_key, 3600);

    let user = User {
        id: id.clone(),
        email,
        name,
        password_hash,
        role: "user".into(),
        disabled: false,
        created_at,
        session_epoch: 0,
    };
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "token": issue_session(&state, &user),
            "expires_in": SESSION_TTL,
            "user": user,
        })),
    ))
}

async fn me(Extension(user): Extension<User>) -> Json<User> {
    Json(user)
}

#[derive(Deserialize)]
struct ChangePasswordBody {
    current_password: String,
    new_password: String,
}

async fn change_password(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Json(body): Json<ChangePasswordBody>,
) -> ApiResult<Json<Value>> {
    if user.id == "admin" {
        return Err(bad_request(
            "Admin password is managed by ADMIN_PASSWORD on the server",
        ));
    }
    let limit_key = format!("password:{}", user.id);
    if state.limiter.blocked(&limit_key, 10) {
        return Err(too_many_attempts());
    }
    if body.current_password.len() > 1024
        || !verify_password_async(body.current_password, user.password_hash.clone()).await
    {
        state.limiter.hit(&limit_key, LOGIN_WINDOW);
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "Current password is incorrect".into(),
        ));
    }
    if body.new_password.len() < 8 || body.new_password.len() > 128 {
        return Err(bad_request(
            "New password must be between 8 and 128 characters",
        ));
    }
    let new_hash = hash_password_async(body.new_password)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let (session_epoch,): (i64,) = sqlx::query_as(
        "UPDATE users SET password_hash = ?, session_epoch = session_epoch + 1 WHERE id = ? RETURNING session_epoch",
    )
    .bind(&new_hash)
    .bind(&user.id)
    .fetch_one(&state.storage.db)
    .await?;
    state.limiter.clear(&limit_key);
    let user = User {
        session_epoch,
        ..user
    };
    Ok(Json(json!({
        "token": issue_session(&state, &user),
        "expires_in": SESSION_TTL,
    })))
}

async fn stats(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
) -> ApiResult<Json<Value>> {
    let db = &state.storage.db;
    let (buckets,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM buckets WHERE user_id = ?")
        .bind(&user.id)
        .fetch_one(db)
        .await?;
    let (objects, bytes): (i64, Option<i64>) = sqlx::query_as(
        "SELECT COUNT(*), SUM(o.size)
         FROM objects o
         JOIN buckets b ON b.name = o.bucket
         WHERE b.user_id = ?",
    )
    .bind(&user.id)
    .fetch_one(db)
    .await?;
    let accounts = state.storage.user_accounts(&user.id).await?;
    let total: i64 = accounts.iter().filter_map(|a| a.quota_total).sum();
    let used: i64 = accounts.iter().map(|a| a.quota_used).sum();
    let unlimited = accounts.iter().any(|a| a.quota_total.is_none());
    Ok(Json(json!({
        "buckets": buckets,
        "objects": objects,
        "stored_bytes": bytes.unwrap_or(0),
        "accounts": accounts.len(),
        "accounts_enabled": accounts.iter().filter(|a| a.enabled).count(),
        "accounts_with_errors": accounts.iter().filter(|a| a.last_error.is_some()).count(),
        "capacity_bytes": total,
        "used_bytes": used,
        "unlimited": unlimited,
    })))
}

async fn account_json(state: &AppState, a: &Account) -> ApiResult<Value> {
    let (chunks, stored) = state.storage.stored_on_account(&a.id).await?;
    Ok(json!({
        "id": a.id,
        "kind": a.kind,
        "email": a.email,
        "quota_total": a.quota_total,
        "quota_used": a.quota_used,
        "enabled": a.enabled,
        "last_error": a.last_error,
        "quota_checked_at": a.quota_checked_at,
        "created_at": a.created_at,
        "stored_bytes": stored,
        "stored_chunks": chunks,
    }))
}

async fn list_accounts(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
) -> ApiResult<Json<Value>> {
    let mut out = Vec::new();
    for a in state.storage.user_accounts(&user.id).await? {
        out.push(account_json(&state, &a).await?);
    }
    Ok(Json(Value::Array(out)))
}

fn oauth_cookie(state: &AppState, value: &str, max_age: i64) -> HeaderValue {
    let secure = if state.cfg.secure_cookies() { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{OAUTH_COOKIE}={value}; Path=/api/oauth; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}"
    ))
    .expect("cookie value is ascii")
}

async fn start_oauth(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
) -> ApiResult<Response> {
    let creds = state.oauth_creds().await;
    if creds.is_none() {
        return Err(bad_request(if user.role == "admin" {
            "Set the Google OAuth client ID and secret in Settings first"
        } else {
            "Google Drive integration has not been configured by the platform administrator yet"
        }));
    }
    state.storage.drive.set_creds(creds).await;
    let oauth_state = issue_token(&state, "oauth", &user.id, 15 * 60);
    let url = state
        .storage
        .drive
        .auth_url(&state.cfg.oauth_redirect_uri(), &oauth_state)
        .await?;
    // Ties the callback to the browser that started the flow, so a consent link crafted by
    // someone else can't attach the victim's Drive to the attacker's account.
    let mut resp = Json(json!({ "url": url })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        oauth_cookie(&state, &crate::util::sha256_hex(oauth_state.as_bytes()), 15 * 60),
    );
    Ok(resp)
}

async fn start_google_login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip = client_ip(&headers, peer);
    let limit_key = format!("google-login:{ip}");
    if state.limiter.blocked(&limit_key, 30) {
        return Redirect::to(&format!(
            "/login?error={}",
            urlencoding::encode("Too many attempts. Wait a few minutes and try again.")
        ))
        .into_response();
    }
    state.limiter.hit(&limit_key, LOGIN_WINDOW);
    let creds = state.oauth_creds().await;
    if creds.is_none() {
        return Redirect::to(&format!(
            "/login?error={}",
            urlencoding::encode("Google sign-in has not been configured on this server")
        ))
        .into_response();
    }
    state.storage.drive.set_creds(creds).await;
    let login_state = issue_token(&state, "login", "anon", 15 * 60);
    let url = match state
        .storage
        .drive
        .auth_url(&state.cfg.oauth_redirect_uri(), &login_state)
        .await
    {
        Ok(u) => u,
        Err(e) => {
            tracing::error!("google login start failed: {e:#}");
            return Redirect::to(&format!(
                "/login?error={}",
                urlencoding::encode("Could not start Google sign-in, try again")
            ))
            .into_response();
        }
    };
    let mut resp = Redirect::to(&url).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        oauth_cookie(
            &state,
            &crate::util::sha256_hex(login_state.as_bytes()),
            15 * 60,
        ),
    );
    resp
}

/// Invite-only gate for Google sign-in: the Google identity must map to an
/// existing, enabled user row. Nothing is auto-provisioned here.
async fn resolve_sso_user(state: &AppState, email: &str, email_verified: bool) -> ApiResult<User> {
    if !email_verified {
        return Err(forbidden("Google did not verify this email address"));
    }
    let email = email.trim().to_ascii_lowercase();
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&state.storage.db)
        .await?
        .ok_or_else(|| forbidden("This Google account has not been invited to this server"))?;
    if user.disabled {
        return Err(forbidden("Your account has been disabled."));
    }
    Ok(user)
}

async fn google_login_callback(state: &AppState, code: &str, st: &str, bound: bool) -> Response {
    let fail = |msg: String| {
        Redirect::to(&format!("/login?error={}", urlencoding::encode(&msg))).into_response()
    };
    if check_token(state, "login", st).is_none() || !bound {
        return fail(
            "the sign-in link expired or was opened in another browser, try again".into(),
        );
    }
    let result: anyhow::Result<String> = async {
        state.storage.drive.set_creds(state.oauth_creds().await).await;
        let identity = state
            .storage
            .drive
            .exchange_code_login(code, &state.cfg.oauth_redirect_uri())
            .await?;
        let user = resolve_sso_user(state, &identity.email, identity.email_verified)
            .await
            .map_err(|e| anyhow::anyhow!(e.1))?;
        Ok(issue_session(state, &user))
    }
    .await;
    match result {
        Ok(token) => Redirect::to(&format!(
            "/auth/callback#token={}",
            urlencoding::encode(&token)
        ))
        .into_response(),
        Err(e) => {
            tracing::error!("google login failed: {e:#}");
            fail(format!("{e:#}"))
        }
    }
}


fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

#[derive(Deserialize)]
struct OAuthCallback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn oauth_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<OAuthCallback>,
) -> Response {
    let mut resp = oauth_callback_inner(&state, &headers, q).await;
    resp.headers_mut()
        .insert(header::SET_COOKIE, oauth_cookie(&state, "", 0));
    resp
}

async fn oauth_callback_inner(state: &AppState, headers: &HeaderMap, q: OAuthCallback) -> Response {
    let purpose = q
        .state
        .as_deref()
        .and_then(|st| verify_token(state, st))
        .map(|(p, _)| p);
    let fail_prefix = if purpose.as_deref() == Some("login") {
        "/login?error="
    } else {
        "/accounts?error="
    };
    let fail = |msg: String| {
        Redirect::to(&format!("{fail_prefix}{}", urlencoding::encode(&msg))).into_response()
    };
    if let Some(err) = q.error {
        return fail(err);
    }
    let (Some(code), Some(st)) = (q.code, q.state) else {
        return fail("missing code".into());
    };
    let bound = cookie(headers, OAUTH_COOKIE).is_some_and(|c| {
        constant_eq(
            c.as_bytes(),
            crate::util::sha256_hex(st.as_bytes()).as_bytes(),
        )
    });
    if purpose.as_deref() == Some("login") {
        return google_login_callback(state, &code, &st, bound).await;
    }
    let Some(user_id) = check_token(state, "oauth", &st).filter(|_| bound) else {
        return fail("the sign-in link expired or was opened in another browser, try again".into());
    };
    let result: anyhow::Result<String> = async {
        let user_row: Option<(bool, String)> =
            sqlx::query_as("SELECT disabled, role FROM users WHERE id = ?")
                .bind(&user_id)
                .fetch_optional(&state.storage.db)
                .await?;
        let user_role = match user_row {
            Some((false, role)) => role,
            _ => anyhow::bail!("user account is missing or disabled"),
        };

        let drive = &state.storage.drive;
        let granted = drive
            .exchange_code(&code, &state.cfg.oauth_redirect_uri())
            .await?;
        let existing: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM accounts WHERE user_id = ? AND kind = 'google' AND email = ?",
        )
        .bind(&user_id)
        .bind(&granted.email)
        .fetch_optional(&state.storage.db)
        .await?;
        if let Some((id,)) = existing {
            sqlx::query("UPDATE accounts SET refresh_token = ?, last_error = NULL WHERE id = ?")
                .bind(&granted.refresh_token)
                .bind(&id)
                .execute(&state.storage.db)
                .await?;
            return Ok(granted.email);
        }
        check_tenant_limit(state, &user_id, &user_role, "accounts")
            .await
            .map_err(|e| anyhow::anyhow!(e.1))?;
        let mut account = Account {
            id: uuid::Uuid::new_v4().simple().to_string(),
            user_id: user_id.clone(),
            kind: "google".into(),
            email: granted.email.clone(),
            refresh_token: granted.refresh_token,
            folder_id: String::new(),
            quota_total: None,
            quota_used: 0,
            enabled: true,
            last_error: None,
            quota_checked_at: 0,
            created_at: now(),
        };
        account.folder_id = drive.create_root_folder(&account).await?;
        let quota = drive.quota(&account).await?;
        sqlx::query(
            "INSERT INTO accounts (id, user_id, kind, email, refresh_token, folder_id, quota_total, quota_used, enabled, quota_checked_at, created_at)
             VALUES (?, ?, 'google', ?, ?, ?, ?, ?, 1, ?, ?)",
        )
        .bind(&account.id)
        .bind(&account.user_id)
        .bind(&account.email)
        .bind(&account.refresh_token)
        .bind(&account.folder_id)
        .bind(quota.total)
        .bind(quota.used)
        .bind(now())
        .bind(account.created_at)
        .execute(&state.storage.db)
        .await?;
        Ok(granted.email)
    }
    .await;
    match result {
        Ok(email) => Redirect::to(&format!(
            "/accounts?connected={}",
            urlencoding::encode(&email)
        ))
        .into_response(),
        Err(e) => {
            tracing::error!("oauth callback failed: {e:#}");
            fail(format!("{e:#}"))
        }
    }
}

#[derive(Deserialize)]
struct LocalAccountBody {
    name: String,
    quota_bytes: i64,
}

async fn add_local_account(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Json(body): Json<LocalAccountBody>,
) -> ApiResult<Json<Value>> {
    // They live on the server's own disk, so only the operator may create them.
    if user.role != "admin" {
        return Err(forbidden("Only the platform administrator can add local test accounts"));
    }
    if !state.storage.drive.local_enabled() {
        return Err(bad_request(
            "Local test accounts need LOCAL_STORE_DIR to be set",
        ));
    }
    if body.quota_bytes <= 0 {
        return Err(bad_request("quota must be positive"));
    }
    let mut account = Account {
        id: uuid::Uuid::new_v4().simple().to_string(),
        user_id: user.id.clone(),
        kind: "local".into(),
        email: body.name.trim().to_string(),
        refresh_token: String::new(),
        folder_id: String::new(),
        quota_total: Some(body.quota_bytes),
        quota_used: 0,
        enabled: true,
        last_error: None,
        quota_checked_at: now(),
        created_at: now(),
    };
    account.folder_id = state.storage.drive.create_root_folder(&account).await?;
    sqlx::query(
        "INSERT INTO accounts (id, user_id, kind, email, folder_id, quota_total, quota_used, enabled, quota_checked_at, created_at)
         VALUES (?, ?, 'local', ?, ?, ?, 0, 1, ?, ?)",
    )
    .bind(&account.id)
    .bind(&account.user_id)
    .bind(&account.email)
    .bind(&account.folder_id)
    .bind(account.quota_total)
    .bind(account.quota_checked_at)
    .bind(account.created_at)
    .execute(&state.storage.db)
    .await?;
    Ok(Json(account_json(&state, &account).await?))
}

async fn find_account(state: &AppState, user_id: &str, id: &str) -> ApiResult<Account> {
    sqlx::query_as::<_, Account>("SELECT * FROM accounts WHERE id = ? AND user_id = ?")
        .bind(id)
        .bind(user_id)
        .fetch_optional(&state.storage.db)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "account not found".into()))
}

#[derive(Deserialize)]
struct AccountPatch {
    enabled: Option<bool>,
}

async fn update_account(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Path(id): Path<String>,
    Json(body): Json<AccountPatch>,
) -> ApiResult<Json<Value>> {
    find_account(&state, &user.id, &id).await?;
    if let Some(enabled) = body.enabled {
        sqlx::query("UPDATE accounts SET enabled = ? WHERE id = ? AND user_id = ?")
            .bind(enabled)
            .bind(&id)
            .bind(&user.id)
            .execute(&state.storage.db)
            .await?;
    }
    let account = find_account(&state, &user.id, &id).await?;
    Ok(Json(account_json(&state, &account).await?))
}

async fn refresh_account(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let account = find_account(&state, &user.id, &id).await?;
    state.storage.refresh_quota(&account).await;
    let account = find_account(&state, &user.id, &id).await?;
    Ok(Json(account_json(&state, &account).await?))
}

async fn delete_account(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    find_account(&state, &user.id, &id).await?;
    let (chunks, stored) = state.storage.stored_on_account(&id).await?;
    if chunks > 0 || stored > 0 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "This account still holds object data. Disable it and delete those objects first."
                .into(),
        ));
    }
    sqlx::query("DELETE FROM accounts WHERE id = ? AND user_id = ?")
        .bind(&id)
        .bind(&user.id)
        .execute(&state.storage.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_settings(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
) -> ApiResult<Json<Value>> {
    let oauth_configured = state.oauth_creds().await.is_some();
    if user.role == "admin" {
        let client_id = match &state.cfg.google_client_id {
            Some(v) => Some(v.clone()),
            None => state.setting("google_client_id").await,
        };
        let secret_set = state.cfg.google_client_secret.is_some()
            || state.setting("google_client_secret").await.is_some();
        Ok(Json(json!({
            "oauth_configured": oauth_configured,
            "google_client_id": client_id,
            "google_client_secret_set": secret_set,
            "managed_by_env": state.cfg.google_client_id.is_some(),
            "redirect_uri": state.cfg.oauth_redirect_uri(),
            "s3_endpoint": state.cfg.s3_public_url,
            "region": state.cfg.region,
            "local_store_enabled": state.storage.drive.local_enabled(),
        })))
    } else {
        Ok(Json(json!({
            "oauth_configured": oauth_configured,
            "google_client_id": Value::Null,
            "google_client_secret_set": false,
            "managed_by_env": false,
            "redirect_uri": Value::Null,
            "s3_endpoint": state.cfg.s3_public_url,
            "region": state.cfg.region,
            "local_store_enabled": false,
        })))
    }
}

#[derive(Deserialize)]
struct SettingsBody {
    google_client_id: Option<String>,
    google_client_secret: Option<String>,
}

async fn put_settings(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Json(body): Json<SettingsBody>,
) -> ApiResult<Json<Value>> {
    if user.role != "admin" {
        return Err(forbidden(
            "Only the platform administrator can update OAuth settings",
        ));
    }
    if state.cfg.google_client_id.is_some() {
        return Err(bad_request(
            "OAuth credentials are managed by environment variables",
        ));
    }
    for (key, value) in [
        ("google_client_id", body.google_client_id),
        ("google_client_secret", body.google_client_secret),
    ] {
        if let Some(v) = value
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
        {
            sqlx::query("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value")
                .bind(key)
                .bind(v)
                .execute(&state.storage.db)
                .await?;
        }
    }
    state
        .storage
        .drive
        .set_creds(state.oauth_creds().await)
        .await;
    get_settings(State(state), Extension(user)).await
}

async fn list_buckets(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
) -> ApiResult<Json<Value>> {
    let rows: Vec<(String, i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT b.name, b.created_at, COUNT(o.id), SUM(o.size)
         FROM buckets b
         LEFT JOIN objects o ON o.bucket = b.name
         WHERE b.user_id = ?
         GROUP BY b.name
         ORDER BY b.name",
    )
    .bind(&user.id)
    .fetch_all(&state.storage.db)
    .await?;
    Ok(Json(Value::Array(
        rows.into_iter()
            .map(|(name, created_at, objects, size)| {
                json!({ "name": name, "created_at": created_at, "objects": objects, "size": size.unwrap_or(0) })
            })
            .collect(),
    )))
}

#[derive(Deserialize)]
struct BucketBody {
    name: String,
}

async fn create_bucket(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Json(body): Json<BucketBody>,
) -> ApiResult<StatusCode> {
    check_tenant_limit(&state, &user.id, &user.role, "buckets").await?;
    state
        .storage
        .create_bucket(&user.id, body.name.trim())
        .await?;
    Ok(StatusCode::CREATED)
}

async fn delete_bucket(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Path(bucket): Path<String>,
) -> ApiResult<StatusCode> {
    state.storage.delete_bucket(&user.id, &bucket).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ListQuery {
    prefix: Option<String>,
    after: Option<String>,
    limit: Option<usize>,
}

async fn list_objects(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Path(bucket): Path<String>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    let prefix = q.prefix.unwrap_or_default();
    let listing = state
        .storage
        .list_objects(
            &user.id,
            &bucket,
            &prefix,
            Some("/"),
            q.after.as_deref(),
            q.limit.unwrap_or(500).min(1000),
        )
        .await?;
    let objects: Vec<Value> = listing
        .objects
        .iter()
        .map(|o| {
            json!({
                "key": o.key,
                "size": o.size,
                "etag": o.etag,
                "content_type": o.content_type,
                "last_modified": o.last_modified,
                "metadata": o.metadata_map(),
            })
        })
        .collect();
    Ok(Json(json!({
        "prefixes": listing.prefixes,
        "objects": objects,
        "truncated": listing.truncated,
        "next": listing.next_marker,
    })))
}

#[derive(Deserialize)]
struct KeyQuery {
    key: String,
}

async fn upload_object(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Path(bucket): Path<String>,
    Query(q): Query<KeyQuery>,
    req: Request,
) -> ApiResult<Json<Value>> {
    let len: u64 = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            ApiError(
                StatusCode::LENGTH_REQUIRED,
                "Content-Length is required".into(),
            )
        })?;
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .unwrap_or("application/octet-stream")
        .to_string();
    let stream = body::from_axum(req.into_body());
    let meta = state
        .storage
        .put_object(
            &user.id,
            &bucket,
            &q.key,
            len,
            stream,
            None,
            NewObject {
                content_type,
                metadata: BTreeMap::new(),
            },
        )
        .await?;
    Ok(Json(
        json!({ "key": meta.key, "size": meta.size, "etag": meta.etag }),
    ))
}

async fn delete_object(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Path(bucket): Path<String>,
    Query(q): Query<KeyQuery>,
) -> ApiResult<StatusCode> {
    state.storage.require_bucket(&user.id, &bucket).await?;
    if q.key.ends_with('/') {
        loop {
            let listing = state
                .storage
                .list_objects(&user.id, &bucket, &q.key, None, None, 1000)
                .await?;
            for o in &listing.objects {
                state
                    .storage
                    .delete_object(&user.id, &bucket, &o.key)
                    .await?;
            }
            if !listing.truncated {
                break;
            }
        }
    } else {
        state
            .storage
            .delete_object(&user.id, &bucket, &q.key)
            .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}


#[derive(Deserialize)]
struct MoveBody { from: String, to: String, #[serde(default)] overwrite: bool }

async fn move_object(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Path(bucket): Path<String>,
    Json(body): Json<MoveBody>,
) -> ApiResult<Json<Value>> {
    let moved = state.storage.move_objects(&user.id,&bucket,&body.from,&body.to,body.overwrite).await?;
    Ok(Json(json!({ "moved": moved, "from": body.from, "to": body.to })))
}

fn download_purpose(bucket: &str, key: &str) -> String {
    format!(
        "dl-{}",
        &crate::util::sha256_hex(format!("{bucket}/{key}").as_bytes())[..32]
    )
}

async fn download_link(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Path(bucket): Path<String>,
    Json(q): Json<KeyQuery>,
) -> ApiResult<Json<Value>> {
    state.storage.require_bucket(&user.id, &bucket).await?;
    state.storage.head_object(&bucket, &q.key).await?;
    let token = issue_token(&state, &download_purpose(&bucket, &q.key), &user.id, 300);
    let url = format!(
        "/api/buckets/{}/download?key={}&token={}",
        urlencoding::encode(&bucket),
        urlencoding::encode(&q.key),
        urlencoding::encode(&token)
    );
    Ok(Json(json!({ "url": url })))
}

#[derive(Deserialize)]
struct DownloadQuery {
    key: String,
    token: String,
}

async fn download_object(
    State(state): State<AppState>,
    Path(bucket): Path<String>,
    Query(q): Query<DownloadQuery>,
) -> ApiResult<Response> {
    let Some(user_id) = check_token(&state, &download_purpose(&bucket, &q.key), &q.token) else {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "download link expired".into(),
        ));
    };
    state.storage.require_bucket(&user_id, &bucket).await?;
    let meta = state.storage.head_object(&bucket, &q.key).await?;
    let size = meta.size as u64;
    let stream = if size == 0 {
        Box::pin(futures::stream::empty()) as crate::drive::ByteStream
    } else {
        state.storage.open(&meta, 0, size - 1).await?
    };
    let filename = q.key.rsplit('/').next().unwrap_or(&q.key);
    let disposition = format!(
        "attachment; filename*=UTF-8''{}",
        urlencoding::encode(filename)
    );
    let mut resp = Body::from_stream(stream).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
    if let Ok(v) = HeaderValue::from_str(&meta.content_type) {
        h.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    // Uploaded files share the console's origin; never let one run as a page here.
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    Ok(resp)
}

fn preview_purpose(bucket: &str, key: &str) -> String {
    format!(
        "pv-{}",
        &crate::util::sha256_hex(format!("{bucket}/{key}").as_bytes())[..32]
    )
}

/// The content type to serve for an inline preview, or `None` when a browser
/// cannot render the file. The key's extension wins over the stored type
/// (uploads often carry a generic one); only types browsers render without
/// executing page script are ever returned, so `text/html` is never served.
fn preview_content_type(key: &str, stored: &str) -> Option<String> {
    if let Some(t) = extension_content_type(key) {
        return Some(t.to_string());
    }
    let base = stored
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "image/jpeg" | "image/png" | "image/gif" | "image/webp" | "image/svg+xml"
        | "image/avif" | "image/bmp" | "image/x-icon" | "video/mp4" | "video/webm"
        | "video/quicktime" | "audio/mpeg" | "audio/ogg" | "audio/wav" | "audio/mp4"
        | "audio/flac" | "application/pdf" | "text/plain" => Some(base),
        _ => None,
    }
}

fn extension_content_type(key: &str) -> Option<&'static str> {
    let name = key.rsplit('/').next().unwrap_or(key);
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    Some(match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "avif" => "image/avif",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "ogg" | "opus" => "audio/ogg",
        "wav" => "audio/wav",
        "m4a" => "audio/mp4",
        "flac" => "audio/flac",
        "pdf" => "application/pdf",
        "txt" => "text/plain; charset=utf-8",
        _ => return None,
    })
}

async fn preview_link(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Path(bucket): Path<String>,
    Json(q): Json<KeyQuery>,
) -> ApiResult<Json<Value>> {
    state.storage.require_bucket(&user.id, &bucket).await?;
    let meta = state.storage.head_object(&bucket, &q.key).await?;
    if preview_content_type(&q.key, &meta.content_type).is_none() {
        return Err(ApiError(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "This file type cannot be previewed".into(),
        ));
    }
    // A viewing session re-requests ranges while it stays open (video
    // seeks), so preview tokens live longer than download-link tokens.
    let token = issue_token(&state, &preview_purpose(&bucket, &q.key), &user.id, 3600);
    let url = format!(
        "/api/buckets/{}/preview?key={}&token={}",
        urlencoding::encode(&bucket),
        urlencoding::encode(&q.key),
        urlencoding::encode(&token)
    );
    Ok(Json(json!({ "url": url })))
}

async fn preview_object(
    State(state): State<AppState>,
    Path(bucket): Path<String>,
    Query(q): Query<DownloadQuery>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let Some(user_id) = check_token(&state, &preview_purpose(&bucket, &q.key), &q.token) else {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "preview link expired".into(),
        ));
    };
    state.storage.require_bucket(&user_id, &bucket).await?;
    let meta = state.storage.head_object(&bucket, &q.key).await?;
    let Some(content_type) = preview_content_type(&q.key, &meta.content_type) else {
        return Err(ApiError(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "This file type cannot be previewed".into(),
        ));
    };
    let size = meta.size as u64;
    // Range parsing matches the S3 GET path, and the body streams through
    // storage::open, so previews are bandwidth-counted and capped exactly
    // like downloads.
    let range = match headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(r) if size > 0 => crate::s3::parse_range(r, size)?,
        _ => None,
    };
    let (status, start, end) = match range {
        Some((s, e)) => (StatusCode::PARTIAL_CONTENT, s, e),
        None => (StatusCode::OK, 0, size.saturating_sub(1)),
    };
    let len = if size == 0 { 0 } else { end - start + 1 };
    let stream = if len == 0 {
        Box::pin(futures::stream::empty()) as crate::drive::ByteStream
    } else {
        state.storage.open(&meta, start, end).await?
    };
    let filename = q.key.rsplit('/').next().unwrap_or(&q.key);
    let disposition = format!(
        "inline; filename*=UTF-8''{}",
        urlencoding::encode(filename)
    );
    let mut resp = (status, Body::from_stream(stream)).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    if let Ok(v) = HeaderValue::from_str(&content_type) {
        h.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if status == StatusCode::PARTIAL_CONTENT {
        h.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {start}-{end}/{size}")).unwrap(),
        );
    }
    // The console frames its own previews (the PDF viewer); other sites may
    // not frame them at all.
    h.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("SAMEORIGIN"),
    );
    if content_type.starts_with("image/svg") || content_type.starts_with("text/plain") {
        // Script-capable inline types get the same sandbox downloads get.
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox; default-src 'none'"),
        );
    }
    Ok(resp)
}

async fn list_keys(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
) -> ApiResult<Json<Value>> {
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT access_key, name, created_at FROM access_keys WHERE user_id = ? ORDER BY created_at",
    )
    .bind(&user.id)
    .fetch_all(&state.storage.db)
    .await?;
    Ok(Json(Value::Array(
        rows.into_iter()
            .map(|(access_key, name, created_at)| {
                json!({ "access_key": access_key, "name": name, "created_at": created_at })
            })
            .collect(),
    )))
}

#[derive(Deserialize)]
struct KeyBody {
    name: String,
}

async fn create_key(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Json(body): Json<KeyBody>,
) -> ApiResult<Json<Value>> {
    check_tenant_limit(&state, &user.id, &user.role, "keys").await?;
    let access_key = random_access_key();
    let secret_key = random_token(40);
    let name = if body.name.trim().is_empty() {
        "unnamed".to_string()
    } else {
        body.name.trim().to_string()
    };
    sqlx::query(
        "INSERT INTO access_keys (access_key, secret_key, name, user_id, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&access_key)
    .bind(&secret_key)
    .bind(&name)
    .bind(&user.id)
    .bind(now())
    .execute(&state.storage.db)
    .await?;
    Ok(Json(
        json!({ "access_key": access_key, "secret_key": secret_key, "name": name }),
    ))
}

async fn delete_key(
    State(state): State<AppState>,
    Extension(user): Extension<User>,
    Path(key): Path<String>,
) -> ApiResult<StatusCode> {
    let res = sqlx::query("DELETE FROM access_keys WHERE access_key = ? AND user_id = ?")
        .bind(&key)
        .bind(&user.id)
        .execute(&state.storage.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError(StatusCode::NOT_FOUND, "access key not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_stats(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let db = &state.storage.db;
    let (users, active_users): (i64, i64) =
        sqlx::query_as("SELECT COUNT(*), COALESCE(SUM(CASE WHEN disabled = 0 THEN 1 ELSE 0 END), 0) FROM users")
            .fetch_one(db)
            .await?;
    let (buckets,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM buckets")
        .fetch_one(db)
        .await?;
    let (objects, stored_bytes): (i64, Option<i64>) =
        sqlx::query_as("SELECT COUNT(*), SUM(size) FROM objects")
            .fetch_one(db)
            .await?;
    let accounts = state.storage.accounts().await?;
    let capacity_bytes: i64 = accounts.iter().filter_map(|a| a.quota_total).sum();
    let used_bytes: i64 = accounts.iter().map(|a| a.quota_used).sum();
    Ok(Json(json!({
        "users": users,
        "active_users": active_users,
        "buckets": buckets,
        "objects": objects,
        "stored_bytes": stored_bytes.unwrap_or(0),
        "accounts": accounts.len(),
        "capacity_bytes": capacity_bytes,
        "used_bytes": used_bytes,
    })))
}

async fn admin_list_users(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let rows: Vec<(String, String, String, String, bool, i64, i64, i64, i64, Option<i64>)> =
        sqlx::query_as(
            "SELECT
                u.id,
                u.email,
                u.name,
                u.role,
                u.disabled,
                u.created_at,
                (SELECT COUNT(*) FROM buckets b WHERE b.user_id = u.id) AS bucket_count,
                (SELECT COUNT(*) FROM accounts a WHERE a.user_id = u.id) AS account_count,
                (SELECT COUNT(*) FROM access_keys k WHERE k.user_id = u.id) AS key_count,
                (SELECT SUM(o.size) FROM objects o JOIN buckets b ON b.name = o.bucket WHERE b.user_id = u.id) AS stored_bytes
             FROM users u
             ORDER BY u.created_at ASC",
        )
        .fetch_all(&state.storage.db)
        .await?;
    Ok(Json(Value::Array(
        rows.into_iter()
            .map(
                |(
                    id,
                    email,
                    name,
                    role,
                    disabled,
                    created_at,
                    buckets,
                    accounts,
                    access_keys,
                    stored_bytes,
                )| {
                    json!({
                        "id": id,
                        "email": email,
                        "name": name,
                        "role": role,
                        "disabled": disabled,
                        "created_at": created_at,
                        "buckets": buckets,
                        "accounts": accounts,
                        "access_keys": access_keys,
                        "stored_bytes": stored_bytes.unwrap_or(0),
                    })
                },
            )
            .collect(),
    )))
}

#[derive(Deserialize)]
struct AdminUserPatch {
    disabled: Option<bool>,
    role: Option<String>,
}

async fn admin_update_user(
    State(state): State<AppState>,
    Extension(admin_user): Extension<User>,
    Path(id): Path<String>,
    Json(body): Json<AdminUserPatch>,
) -> ApiResult<Json<Value>> {
    if id == admin_user.id {
        return Err(bad_request("You cannot modify your own account status"));
    }
    if id == "admin" {
        return Err(bad_request("The root platform admin cannot be modified"));
    }
    let target = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.storage.db)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "user not found".into()))?;

    if let Some(disabled) = body.disabled {
        sqlx::query("UPDATE users SET disabled = ? WHERE id = ?")
            .bind(disabled)
            .bind(&id)
            .execute(&state.storage.db)
            .await?;
    }
    if let Some(role) = body.role {
        if role != "admin" && role != "user" {
            return Err(bad_request("Role must be 'admin' or 'user'"));
        }
        sqlx::query("UPDATE users SET role = ? WHERE id = ?")
            .bind(&role)
            .bind(&id)
            .execute(&state.storage.db)
            .await?;
    }
    let updated = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = ?")
        .bind(&target.id)
        .fetch_one(&state.storage.db)
        .await?;
    Ok(Json(json!(updated)))
}

/// Remove a tenant account entirely. Safe by design: removal is refused
/// while the tenant still owns stored objects (or chunk data / pending
/// chunk GC on their Drive accounts), so Drive chunk files are never
/// silently orphaned or deleted. Disable the user and delete their
/// buckets/objects first, then remove. With no stored data, the user's
/// access keys, empty buckets, Drive account links, multipart uploads,
/// bandwidth rows and the user row are deleted in one transaction.
async fn admin_delete_user(
    State(state): State<AppState>,
    Extension(admin_user): Extension<User>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    if id == admin_user.id {
        return Err(bad_request("You cannot remove your own account"));
    }
    if id == "admin" {
        return Err(bad_request("The root platform admin cannot be removed"));
    }
    let target = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.storage.db)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "user not found".into()))?;

    let (objects, buckets): (i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT COUNT(*) FROM objects o JOIN buckets b ON b.name = o.bucket WHERE b.user_id = ?),
            (SELECT COUNT(*) FROM buckets WHERE user_id = ?)",
    )
    .bind(&id)
    .bind(&id)
    .fetch_one(&state.storage.db)
    .await?;
    if objects > 0 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!(
                "{} still owns {objects} stored object(s) in {buckets} bucket(s).                  Disable the user and delete their buckets/objects first;                  removing a user never deletes Drive files.",
                target.email
            ),
        ));
    }
    let (chunks, pending_gc): (i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT COUNT(*) FROM chunks c JOIN accounts a ON a.id = c.account_id WHERE a.user_id = ?),
            (SELECT COUNT(*) FROM chunk_gc g JOIN accounts a ON a.id = g.account_id WHERE a.user_id = ?)",
    )
    .bind(&id)
    .bind(&id)
    .fetch_one(&state.storage.db)
    .await?;
    if chunks > 0 || pending_gc > 0 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!(
                "{} still has Drive chunk data or pending chunk cleanup.                  Disable the user, delete their objects, and wait for cleanup to finish before removing.",
                target.email
            ),
        ));
    }

    let mut tx = state.storage.db.begin().await?;
    for sql in [
        "DELETE FROM multipart_uploads WHERE user_id = ?",
        "DELETE FROM access_keys WHERE user_id = ?",
        "DELETE FROM buckets WHERE user_id = ?",
        "DELETE FROM accounts WHERE user_id = ?",
        "DELETE FROM bandwidth_usage WHERE user_id = ?",
        "DELETE FROM users WHERE id = ?",
    ] {
        sqlx::query(sql).bind(&id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn insert_user(
    state: &AppState,
    email: &str,
    name: &str,
    role: &str,
    password_hash: &str,
) -> ApiResult<User> {
    let user = User {
        id: uuid::Uuid::new_v4().simple().to_string(),
        email: email.to_string(),
        name: name.to_string(),
        password_hash: password_hash.to_string(),
        role: role.to_string(),
        disabled: false,
        created_at: now(),
        session_epoch: 0,
    };
    let inserted = sqlx::query(
        "INSERT INTO users (id, email, name, password_hash, role, disabled, created_at)
         VALUES (?, ?, ?, ?, ?, 0, ?) ON CONFLICT (email) DO NOTHING",
    )
    .bind(&user.id)
    .bind(&user.email)
    .bind(&user.name)
    .bind(&user.password_hash)
    .bind(&user.role)
    .bind(user.created_at)
    .execute(&state.storage.db)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "An account with this email already exists".into(),
        ));
    }
    Ok(user)
}

#[derive(Deserialize)]
struct AdminCreateUserBody {
    email: String,
    name: Option<String>,
    role: Option<String>,
    password: Option<String>,
}

async fn admin_create_user(
    State(state): State<AppState>,
    Json(body): Json<AdminCreateUserBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let email = body.email.trim().to_ascii_lowercase();
    if !valid_email(&email) {
        return Err(bad_request("Enter a valid email address"));
    }
    let role = body.role.as_deref().map(str::trim).unwrap_or("user");
    if role != "user" && role != "admin" {
        return Err(bad_request("Role must be 'admin' or 'user'"));
    }
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| email.split('@').next().unwrap_or("User").to_string());
    if name.len() > 80 {
        return Err(bad_request("Name is too long"));
    }
    let password_hash = match body.password.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => {
            if p.len() < 8 || p.len() > 128 {
                return Err(bad_request(
                    "Password must be between 8 and 128 characters",
                ));
            }
            hash_password_async(p.to_string())
                .await
                .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        }
        None => String::new(),
    };
    let user = insert_user(&state, &email, &name, role, &password_hash).await?;
    Ok((StatusCode::CREATED, Json(json!(user))))
}

/// Per-tenant caps for non-admin users, stored as platform settings
/// (`tenant_max_accounts` / `tenant_max_buckets` / `tenant_max_keys`).
/// Absent or non-positive values mean "no limit".
async fn tenant_limit(state: &AppState, key: &str) -> Option<i64> {
    state
        .setting(key)
        .await
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| *v > 0)
}

async fn check_tenant_limit(
    state: &AppState,
    user_id: &str,
    role: &str,
    kind: &str,
) -> ApiResult<()> {
    if role == "admin" {
        return Ok(());
    }
    let (key, sql) = match kind {
        "accounts" => (
            "tenant_max_accounts",
            "SELECT COUNT(*) FROM accounts WHERE user_id = ?",
        ),
        "buckets" => (
            "tenant_max_buckets",
            "SELECT COUNT(*) FROM buckets WHERE user_id = ?",
        ),
        "keys" => (
            "tenant_max_keys",
            "SELECT COUNT(*) FROM access_keys WHERE user_id = ?",
        ),
        _ => return Ok(()),
    };
    let Some(max) = tenant_limit(state, key).await else {
        return Ok(());
    };
    let (count,): (i64,) = sqlx::query_as(sql)
        .bind(user_id)
        .fetch_one(&state.storage.db)
        .await?;
    if count >= max {
        return Err(forbidden(format!(
            "You have reached the platform limit of {max} {kind}. Contact the administrator to raise it."
        )));
    }
    Ok(())
}

#[derive(Deserialize)]
struct AdminLimitsBody {
    max_accounts: Option<i64>,
    max_buckets: Option<i64>,
    max_keys: Option<i64>,
    bandwidth_monthly_bytes: Option<i64>,
}

async fn admin_limits_json(state: &AppState) -> Value {
    json!({
        "max_accounts": tenant_limit(state, "tenant_max_accounts").await,
        "max_buckets": tenant_limit(state, "tenant_max_buckets").await,
        "max_keys": tenant_limit(state, "tenant_max_keys").await,
        "bandwidth_monthly_bytes": tenant_limit(state, "tenant_bandwidth_monthly_bytes").await,
    })
}

async fn admin_get_limits(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    Ok(Json(admin_limits_json(&state).await))
}

async fn admin_put_limits(
    State(state): State<AppState>,
    Json(body): Json<AdminLimitsBody>,
) -> ApiResult<Json<Value>> {
    for (key, value) in [
        ("tenant_max_accounts", body.max_accounts),
        ("tenant_max_buckets", body.max_buckets),
        ("tenant_max_keys", body.max_keys),
        ("tenant_bandwidth_monthly_bytes", body.bandwidth_monthly_bytes),
    ] {
        let Some(v) = value else { continue };
        if v > 0 {
            sqlx::query(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            )
            .bind(key)
            .bind(v.to_string())
            .execute(&state.storage.db)
            .await?;
        } else {
            sqlx::query("DELETE FROM settings WHERE key = ?")
                .bind(key)
                .execute(&state.storage.db)
                .await?;
        }
    }
    Ok(Json(admin_limits_json(&state).await))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use std::str::FromStr;

    async fn test_state() -> AppState {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")
            .unwrap()
            .foreign_keys(true);
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let cfg = Config {
            s3_listen: "127.0.0.1:0".into(),
            admin_listen: "127.0.0.1:0".into(),
            database_url: "sqlite::memory:".into(),
            admin_email: "admin@example.com".into(),
            admin_password: "admin-password".into(),
            app_secret: "test-secret".into(),
            public_url: "http://localhost:9001".into(),
            region: "us-east-1".into(),
            s3_domain: None,
            frontend_dir: std::path::PathBuf::from("../frontend/build"),
            google_client_id: None,
            google_client_secret: None,
            local_store_dir: None,
            s3_public_url: "http://localhost:9000".into(),
            root_access_key: None,
            root_secret_key: None,
            allow_registration: false,
            public_buckets: Vec::new(),
        };
        let drive = std::sync::Arc::new(crate::drive::Drive::new(None, None));
        AppState {
            cfg: std::sync::Arc::new(cfg),
            storage: std::sync::Arc::new(crate::storage::Storage::new(db, drive)),
            limiter: std::sync::Arc::new(crate::limit::Limiter::default()),
        }
    }

    async fn create_tenant(state: &AppState, email: &str) -> User {
        insert_user(state, email, "Tenant", "user", "")
            .await
            .map_err(|e| e.0)
            .expect("insert tenant")
    }

    #[test]
    fn preview_type_comes_from_extension_first() {
        assert_eq!(
            preview_content_type("photos/IMG_1.JPG", "application/octet-stream").as_deref(),
            Some("image/jpeg")
        );
        assert_eq!(
            preview_content_type("clip.webm", "video/mp4").as_deref(),
            Some("video/webm")
        );
        assert_eq!(
            preview_content_type("song.m4a", "").as_deref(),
            Some("audio/mp4")
        );
        assert_eq!(
            preview_content_type("docs/report.pdf", "").as_deref(),
            Some("application/pdf")
        );
        assert_eq!(
            preview_content_type("notes.txt", "").as_deref(),
            Some("text/plain; charset=utf-8")
        );
    }

    #[test]
    fn preview_type_falls_back_to_stored_type() {
        assert_eq!(
            preview_content_type("noext", "image/png").as_deref(),
            Some("image/png")
        );
        assert_eq!(
            preview_content_type("noext", "video/mp4; codecs=avc1").as_deref(),
            Some("video/mp4")
        );
        assert_eq!(
            preview_content_type("folder.name/file", "audio/mpeg").as_deref(),
            Some("audio/mpeg")
        );
    }

    #[test]
    fn preview_type_rejects_unrenderable() {
        assert_eq!(preview_content_type("a.zip", "application/zip"), None);
        assert_eq!(preview_content_type("a.bin", "application/octet-stream"), None);
        assert_eq!(preview_content_type("page.html", "text/html"), None);
        assert_eq!(preview_content_type("noext", ""), None);
    }

    async fn test_state_with_store() -> (AppState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "gdrive-s3-admin-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")
            .unwrap()
            .foreign_keys(true);
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let cfg = Config {
            s3_listen: "127.0.0.1:0".into(),
            admin_listen: "127.0.0.1:0".into(),
            database_url: "sqlite::memory:".into(),
            admin_email: "admin@example.com".into(),
            admin_password: "test-admin-password".into(),
            app_secret: "test-app-secret".into(),
            public_url: "http://localhost:9001".into(),
            region: "us-east-1".into(),
            s3_domain: None,
            frontend_dir: std::path::PathBuf::from("../frontend/build"),
            google_client_id: None,
            google_client_secret: None,
            local_store_dir: Some(dir.clone()),
            s3_public_url: "http://localhost:9000".into(),
            root_access_key: None,
            root_secret_key: None,
            allow_registration: false,
            public_buckets: Vec::new(),
        };
        let drive = std::sync::Arc::new(crate::drive::Drive::new(None, Some(dir.clone())));
        (
            AppState {
                cfg: std::sync::Arc::new(cfg),
                storage: std::sync::Arc::new(crate::storage::Storage::new(db, drive)),
                limiter: std::sync::Arc::new(crate::limit::Limiter::default()),
            },
            dir,
        )
    }

    async fn seed_local_account(state: &AppState, user_id: &str) {
        let ts = now();
        let mut acc = Account {
            id: format!("acc-{user_id}"),
            user_id: user_id.into(),
            kind: "local".into(),
            email: format!("drive-{user_id}"),
            refresh_token: String::new(),
            folder_id: String::new(),
            quota_total: Some(100 * 1024 * 1024),
            quota_used: 0,
            enabled: true,
            last_error: None,
            quota_checked_at: ts,
            created_at: ts,
        };
        acc.folder_id = state
            .storage
            .drive
            .create_root_folder(&acc)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO accounts (id, user_id, kind, email, folder_id, quota_total, quota_used, enabled, quota_checked_at, created_at)
             VALUES (?, ?, 'local', ?, ?, ?, 0, 1, ?, ?)",
        )
        .bind(&acc.id)
        .bind(&acc.user_id)
        .bind(&acc.email)
        .bind(&acc.folder_id)
        .bind(acc.quota_total)
        .bind(acc.quota_checked_at)
        .bind(acc.created_at)
        .execute(&state.storage.db)
        .await
        .unwrap();
    }

    fn byte_body(data: &'static [u8]) -> crate::drive::ByteStream {
        Box::pin(futures::stream::once(async move {
            Ok(bytes::Bytes::from_static(data))
        }))
    }

    #[tokio::test]
    async fn preview_serves_inline_ranges_and_counts_bandwidth() {
        let (state, _dir) = test_state_with_store().await;
        let tenant = create_tenant(&state, "viewer@example.com").await;
        seed_local_account(&state, &tenant.id).await;
        state.storage.create_bucket(&tenant.id, "media").await.unwrap();
        // 8-byte PNG magic + 10 digits = 18 bytes, stored with a generic type.
        let data: &'static [u8] = b"\x89PNG\r\n\x1a\n0123456789";
        state
            .storage
            .put_object(
                &tenant.id,
                "media",
                "pic.png",
                data.len() as u64,
                byte_body(data),
                None,
                NewObject {
                    content_type: "application/octet-stream".into(),
                    metadata: BTreeMap::new(),
                },
            )
            .await
            .unwrap();

        let token = issue_token(&state, &preview_purpose("media", "pic.png"), &tenant.id, 3600);
        let query = || {
            Query(DownloadQuery {
                key: "pic.png".into(),
                token: token.clone(),
            })
        };

        // Full preview: 200, the extension-derived type, inline disposition.
        let resp = preview_object(
            State(state.clone()),
            Path("media".to_string()),
            query(),
            HeaderMap::new(),
        )
        .await
        .unwrap_or_else(|e| panic!("api error {}: {}", e.0, e.1));
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "image/png");
        assert_eq!(resp.headers()[header::ACCEPT_RANGES], "bytes");
        assert!(
            resp.headers()[header::CONTENT_DISPOSITION]
                .to_str()
                .unwrap()
                .starts_with("inline"),
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], data);

        // Range preview: 206 with the exact requested slice.
        let mut range_headers = HeaderMap::new();
        range_headers.insert(header::RANGE, HeaderValue::from_static("bytes=8-11"));
        let resp = preview_object(
            State(state.clone()),
            Path("media".to_string()),
            query(),
            range_headers,
        )
        .await
        .unwrap_or_else(|e| panic!("api error {}: {}", e.0, e.1));
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(resp.headers()[header::CONTENT_RANGE], "bytes 8-11/18");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"0123");

        // Unsatisfiable range: 416, like the S3 path.
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(header::RANGE, HeaderValue::from_static("bytes=99-100"));
        let err = preview_object(
            State(state.clone()),
            Path("media".to_string()),
            query(),
            bad_headers,
        )
        .await
        .err()
        .expect("range past the end must fail");
        assert_eq!(err.0, StatusCode::RANGE_NOT_SATISFIABLE);

        // Downloads counted: full 18 + ranged 4 (the failed range counts 0).
        let (up, down) = state
            .storage
            .bandwidth_usage(&tenant.id, &crate::storage::current_month())
            .await;
        assert_eq!(up, 18);
        assert_eq!(down, 22);
    }

    #[tokio::test]
    async fn preview_link_and_cap_enforcement() {
        let (state, _dir) = test_state_with_store().await;
        let tenant = create_tenant(&state, "capped@example.com").await;
        seed_local_account(&state, &tenant.id).await;
        state.storage.create_bucket(&tenant.id, "media").await.unwrap();
        for (key, data) in [("note.txt", &b"hello"[..]), ("a.zip", &b"PK\x03\x04"[..])] {
            state
                .storage
                .put_object(
                    &tenant.id,
                    "media",
                    key,
                    data.len() as u64,
                    byte_body(data),
                    None,
                    NewObject {
                        content_type: "application/octet-stream".into(),
                        metadata: BTreeMap::new(),
                    },
                )
                .await
                .unwrap();
        }

        // A preview link is issued for a renderable type...
        let ok = preview_link(
            State(state.clone()),
            Extension(tenant.clone()),
            Path("media".to_string()),
            Json(KeyQuery { key: "note.txt".into() }),
        )
        .await
        .unwrap_or_else(|e| panic!("api error {}: {}", e.0, e.1));
        assert!(ok.0["url"].as_str().unwrap().contains("/preview?"));

        // ...and refused for one a browser cannot render.
        let err = preview_link(
            State(state.clone()),
            Extension(tenant.clone()),
            Path("media".to_string()),
            Json(KeyQuery { key: "a.zip".into() }),
        )
        .await
        .err()
        .expect("zip must not be previewable");
        assert_eq!(err.0, StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // 9 bytes up so far; a 9-byte cap puts the tenant at the limit, and
        // the preview route refuses like any other transfer.
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES (?, ?)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        )
        .bind(crate::storage::BANDWIDTH_CAP_KEY)
        .bind("9")
        .execute(&state.storage.db)
        .await
        .unwrap();
        let token = issue_token(&state, &preview_purpose("media", "note.txt"), &tenant.id, 3600);
        let err = preview_object(
            State(state.clone()),
            Path("media".to_string()),
            Query(DownloadQuery {
                key: "note.txt".into(),
                token,
            }),
            HeaderMap::new(),
        )
        .await
        .err()
        .expect("preview over the cap must fail");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert!(err.1.contains("test phase"), "message: {}", err.1);
    }

    #[tokio::test]
    async fn sso_invited_user_resolves_and_session_works() {
        let state = test_state().await;
        let tenant = create_tenant(&state, "tenant@example.com").await;
        let resolved = resolve_sso_user(&state, "  Tenant@Example.COM ", true)
            .await
            .map_err(|e| e.0)
            .expect("invited user resolves");
        assert_eq!(resolved.id, tenant.id);
        let token = issue_session(&state, &resolved);
        let (purpose, user_id) = verify_token(&state, &token).expect("session token verifies");
        assert!(purpose.starts_with("session"), "purpose: {purpose}");
        assert_eq!(user_id, tenant.id);
    }

    #[tokio::test]
    async fn sso_uninvited_email_rejected() {
        let state = test_state().await;
        let err = resolve_sso_user(&state, "stranger@example.com", true)
            .await
            .err()
            .expect("uninvited email must be rejected");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn sso_disabled_user_rejected() {
        let state = test_state().await;
        let tenant = create_tenant(&state, "tenant@example.com").await;
        sqlx::query("UPDATE users SET disabled = 1 WHERE id = ?")
            .bind(&tenant.id)
            .execute(&state.storage.db)
            .await
            .unwrap();
        let err = resolve_sso_user(&state, "tenant@example.com", true)
            .await
            .err()
            .expect("disabled user must be rejected");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn sso_unverified_email_rejected() {
        let state = test_state().await;
        create_tenant(&state, "tenant@example.com").await;
        let err = resolve_sso_user(&state, "tenant@example.com", false)
            .await
            .err()
            .expect("unverified email must be rejected");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn login_state_token_is_not_a_session() {
        let state = test_state().await;
        let token = issue_token(&state, "login", "anon", 900);
        assert_eq!(
            check_token(&state, "login", &token).as_deref(),
            Some("anon")
        );
        assert!(check_token(&state, "oauth", &token).is_none());
        let (purpose, _) = verify_token(&state, &token).expect("token verifies");
        assert_eq!(purpose, "login");
        assert!(!purpose.starts_with("session"));
    }

    #[tokio::test]
    async fn oauth_connect_token_still_works() {
        // Regression: the Drive connect flow's state tokens are untouched.
        let state = test_state().await;
        let tenant = create_tenant(&state, "tenant@example.com").await;
        let token = issue_token(&state, "oauth", &tenant.id, 900);
        assert_eq!(
            check_token(&state, "oauth", &token).as_deref(),
            Some(tenant.id.as_str())
        );
        assert!(check_token(&state, "login", &token).is_none());
    }

    #[tokio::test]
    async fn admin_create_user_sso_only_and_duplicate_conflict() {
        let state = test_state().await;
        let body = AdminCreateUserBody {
            email: "New@Example.com".into(),
            name: Some("New User".into()),
            role: None,
            password: None,
        };
        let (status, Json(value)) = admin_create_user(State(state.clone()), Json(body))
            .await
            .map_err(|e| e.0)
            .expect("create user succeeds");
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(value["email"], "new@example.com");
        assert_eq!(value["role"], "user");
        // SSO-only accounts have an empty (unmatchable) password hash.
        let (hash,): (String,) =
            sqlx::query_as("SELECT password_hash FROM users WHERE email = 'new@example.com'")
                .fetch_one(&state.storage.db)
                .await
                .unwrap();
        assert!(hash.is_empty());
        // And the new account can sign in via SSO.
        resolve_sso_user(&state, "new@example.com", true)
            .await
            .map_err(|e| e.0)
            .expect("created user resolves via SSO");
        // Duplicate email conflicts.
        let dup = AdminCreateUserBody {
            email: "new@example.com".into(),
            name: None,
            role: None,
            password: None,
        };
        let err = admin_create_user(State(state.clone()), Json(dup))
            .await
            .err()
            .expect("duplicate must conflict");
        assert_eq!(err.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn admin_create_user_with_password_can_password_login() {
        let state = test_state().await;
        let body = AdminCreateUserBody {
            email: "pw@example.com".into(),
            name: None,
            role: None,
            password: Some("correct horse battery".into()),
        };
        admin_create_user(State(state.clone()), Json(body))
            .await
            .map_err(|e| e.0)
            .expect("create user succeeds");
        let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE email = 'pw@example.com'")
            .fetch_one(&state.storage.db)
            .await
            .unwrap();
        assert!(crate::util::verify_password("correct horse battery", &user.password_hash));
        assert!(!crate::util::verify_password("wrong password", &user.password_hash));
    }

    #[tokio::test]
    async fn tenant_caps_enforced_for_users_not_admins() {
        let state = test_state().await;
        let tenant = create_tenant(&state, "tenant@example.com").await;
        // No setting -> no limit.
        check_tenant_limit(&state, &tenant.id, "user", "buckets")
            .await
            .map_err(|e| e.0)
            .expect("no limit configured");
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES ('tenant_max_buckets', '1')
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        )
        .execute(&state.storage.db)
        .await
        .unwrap();
        check_tenant_limit(&state, &tenant.id, "user", "buckets")
            .await
            .map_err(|e| e.0)
            .expect("under the cap");
        sqlx::query("INSERT INTO buckets (name, user_id, created_at) VALUES ('b1', ?, ?)")
            .bind(&tenant.id)
            .bind(now())
            .execute(&state.storage.db)
            .await
            .unwrap();
        let err = check_tenant_limit(&state, &tenant.id, "user", "buckets")
            .await
            .err()
            .expect("at the cap must be rejected");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        // Admins are exempt.
        check_tenant_limit(&state, &tenant.id, "admin", "buckets")
            .await
            .map_err(|e| e.0)
            .expect("admins exempt");
    }

    fn admin_actor() -> User {
        User {
            id: "admin".into(),
            email: "admin@gdrive-s3.local".into(),
            name: "Platform Admin".into(),
            password_hash: String::new(),
            role: "admin".into(),
            disabled: false,
            created_at: 0,
            session_epoch: 0,
        }
    }

    #[tokio::test]
    async fn admin_remove_empty_tenant_deletes_user_and_links() {
        let state = test_state().await;
        let tenant = create_tenant(&state, "gone@example.com").await;
        sqlx::query("INSERT INTO buckets (name, created_at, user_id) VALUES ('empty-b', 0, ?)")
            .bind(&tenant.id).execute(&state.storage.db).await.unwrap();
        sqlx::query("INSERT INTO access_keys (access_key, secret_key, name, created_at, user_id) VALUES ('AK1', 's', 'k', 0, ?)")
            .bind(&tenant.id).execute(&state.storage.db).await.unwrap();
        sqlx::query("INSERT INTO accounts (id, user_id, kind, email, created_at) VALUES ('acc1', ?, 'google', 'd@example.com', 0)")
            .bind(&tenant.id).execute(&state.storage.db).await.unwrap();

        let status = admin_delete_user(
            State(state.clone()),
            Extension(admin_actor()),
            Path(tenant.id.clone()),
        ).await.unwrap_or_else(|e| panic!("remove failed {}: {}", e.0, e.1));
        assert_eq!(status, StatusCode::NO_CONTENT);
        for sql in [
            "SELECT COUNT(*) FROM users WHERE id = ?",
            "SELECT COUNT(*) FROM buckets WHERE user_id = ?",
            "SELECT COUNT(*) FROM access_keys WHERE user_id = ?",
            "SELECT COUNT(*) FROM accounts WHERE user_id = ?",
        ] {
            let (n,): (i64,) = sqlx::query_as(sql).bind(&tenant.id)
                .fetch_one(&state.storage.db).await.unwrap();
            assert_eq!(n, 0, "{sql}");
        }
    }

    #[tokio::test]
    async fn admin_remove_tenant_with_objects_is_blocked() {
        let state = test_state().await;
        let tenant = create_tenant(&state, "keeper@example.com").await;
        sqlx::query("INSERT INTO buckets (name, created_at, user_id) VALUES ('data-b', 0, ?)")
            .bind(&tenant.id).execute(&state.storage.db).await.unwrap();
        sqlx::query("INSERT INTO objects (id, bucket, key, size, etag, content_type, last_modified) VALUES ('o1', 'data-b', 'f.txt', 3, 'e', 'text/plain', 0)")
            .execute(&state.storage.db).await.unwrap();

        let err = admin_delete_user(
            State(state.clone()),
            Extension(admin_actor()),
            Path(tenant.id.clone()),
        ).await.err().expect("remove with objects must fail");
        assert_eq!(err.0, StatusCode::CONFLICT);
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users WHERE id = ?")
            .bind(&tenant.id).fetch_one(&state.storage.db).await.unwrap();
        assert_eq!(n, 1, "user must remain after blocked remove");
    }

    #[tokio::test]
    async fn admin_remove_root_and_self_are_blocked() {
        let state = test_state().await;
        let err = admin_delete_user(
            State(state.clone()),
            Extension(admin_actor()),
            Path("admin".to_string()),
        ).await.err().expect("root remove must fail");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn duplicate_email_add_is_rejected() {
        let state = test_state().await;
        create_tenant(&state, "dup@example.com").await;
        let err = insert_user(&state, "dup@example.com", "Again", "user", "")
            .await.err().expect("duplicate email must fail");
        assert_eq!(err.0, StatusCode::CONFLICT);
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users WHERE email = 'dup@example.com'")
            .fetch_one(&state.storage.db).await.unwrap();
        assert_eq!(n, 1);
    }
}
