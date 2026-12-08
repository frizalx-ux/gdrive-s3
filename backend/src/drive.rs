use std::{
    collections::HashMap,
    io::SeekFrom,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, anyhow, bail};
use bytes::Bytes;
use futures::{Stream, StreamExt, TryStreamExt};
use serde::Deserialize;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    sync::{Mutex, RwLock},
};
use tokio_util::io::ReaderStream;

pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>;

const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v3/userinfo";
const FILES_URL: &str = "https://www.googleapis.com/drive/v3/files";
const UPLOAD_URL: &str = "https://www.googleapis.com/upload/drive/v3/files";
const ABOUT_URL: &str = "https://www.googleapis.com/drive/v3/about";
const SCOPES: &str = "openid email https://www.googleapis.com/auth/drive.file";
pub const ROOT_FOLDER_NAME: &str = "gdrive-s3";

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Account {
    pub id: String,
    pub user_id: String,
    pub kind: String,
    pub email: String,
    pub refresh_token: String,
    pub folder_id: String,
    pub quota_total: Option<i64>,
    pub quota_used: i64,
    pub enabled: bool,
    pub last_error: Option<String>,
    pub quota_checked_at: i64,
    pub created_at: i64,
}

impl Account {
    pub fn free(&self) -> i64 {
        match self.quota_total {
            Some(total) => (total - self.quota_used).max(0),
            None => i64::MAX,
        }
    }
}

#[derive(Clone, Debug)]
pub struct OAuthCreds {
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Debug)]
pub struct StoredFile {
    pub id: String,
    pub size: i64,
}

#[derive(Debug)]
pub struct Quota {
    pub total: Option<i64>,
    pub used: i64,
}

pub struct GrantedAccount {
    pub email: String,
    pub refresh_token: String,
}

#[derive(Debug, Clone)]
pub struct LoginIdentity {
    pub email: String,
    pub email_verified: bool,
}


pub struct Drive {
    http: reqwest::Client,
    creds: RwLock<Option<OAuthCreds>>,
    tokens: Mutex<HashMap<String, (String, Instant)>>,
    refresh_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    local_dir: Option<PathBuf>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileResponse {
    id: String,
    size: Option<String>,
}

async fn check(resp: reqwest::Response) -> anyhow::Result<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    Err(DriveError {
        status: status.as_u16(),
        body,
    }
    .into())
}

#[derive(Debug, thiserror::Error)]
#[error("google drive returned {status}: {body}")]
pub struct DriveError {
    pub status: u16,
    pub body: String,
}

fn is_retryable(err: &anyhow::Error) -> bool {
    match err.downcast_ref::<DriveError>() {
        Some(e) => {
            e.status == 429
                || e.status >= 500
                || (e.status == 403 && e.body.contains("RateLimitExceeded"))
        }
        None => err.downcast_ref::<reqwest::Error>().is_some(),
    }
}

fn is_unauthorized(err: &anyhow::Error) -> bool {
    err.downcast_ref::<DriveError>()
        .is_some_and(|e| e.status == 401)
}

pub fn is_not_found(err: &anyhow::Error) -> bool {
    err.downcast_ref::<DriveError>()
        .is_some_and(|e| e.status == 404)
}

impl Drive {
    pub fn new(creds: Option<OAuthCreds>, local_dir: Option<PathBuf>) -> Self {
        Self {
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(20))
                .build()
                .expect("http client"),
            creds: RwLock::new(creds),
            tokens: Mutex::new(HashMap::new()),
            refresh_locks: Mutex::new(HashMap::new()),
            local_dir,
        }
    }

    pub fn local_enabled(&self) -> bool {
        self.local_dir.is_some()
    }

    pub async fn set_creds(&self, creds: Option<OAuthCreds>) {
        *self.creds.write().await = creds;
        self.tokens.lock().await.clear();
    }

    async fn creds(&self) -> anyhow::Result<OAuthCreds> {
        self.creds
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("Google OAuth client is not configured"))
    }

    pub async fn auth_url(&self, redirect_uri: &str, state: &str) -> anyhow::Result<String> {
        let creds = self.creds().await?;
        let url = reqwest::Url::parse_with_params(
            AUTH_URL,
            &[
                ("client_id", creds.client_id.as_str()),
                ("redirect_uri", redirect_uri),
                ("response_type", "code"),
                ("scope", SCOPES),
                ("access_type", "offline"),
                ("prompt", "consent select_account"),
                ("include_granted_scopes", "true"),
                ("state", state),
            ],
        )?;
        Ok(url.to_string())
    }

    pub async fn exchange_code(
        &self,
        code: &str,
        redirect_uri: &str,
    ) -> anyhow::Result<GrantedAccount> {
        let creds = self.creds().await?;
        let resp = self
            .http
            .post(TOKEN_URL)
            .form(&[
                ("client_id", creds.client_id.as_str()),
                ("client_secret", creds.client_secret.as_str()),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("grant_type", "authorization_code"),
            ])
            .send()
            .await?;
        let token: TokenResponse = check(resp).await?.json().await?;
        let refresh_token = token.refresh_token.ok_or_else(|| {
            anyhow!("Google did not return a refresh token; revoke the app access and try again")
        })?;

        #[derive(Deserialize)]
        struct UserInfo {
            email: String,
        }
        let resp = self
            .http
            .get(USERINFO_URL)
            .bearer_auth(&token.access_token)
            .send()
            .await?;
        let info: UserInfo = check(resp).await?.json().await?;
        Ok(GrantedAccount {
            email: info.email,
            refresh_token,
        })
    }

    pub async fn exchange_code_login(
        &self,
        code: &str,
        redirect_uri: &str,
    ) -> anyhow::Result<LoginIdentity> {
        let creds = self.creds().await?;
        let resp = self
            .http
            .post(TOKEN_URL)
            .form(&[
                ("client_id", creds.client_id.as_str()),
                ("client_secret", creds.client_secret.as_str()),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("grant_type", "authorization_code"),
            ])
            .send()
            .await?;
        let token: TokenResponse = check(resp).await?.json().await?;

        #[derive(Deserialize)]
        struct UserInfo {
            email: String,
            #[serde(default)]
            email_verified: bool,
        }
        let resp = self
            .http
            .get(USERINFO_URL)
            .bearer_auth(&token.access_token)
            .send()
            .await?;
        let info: UserInfo = check(resp).await?.json().await?;
        Ok(LoginIdentity {
            email: info.email,
            email_verified: info.email_verified,
        })
    }

    async fn access_token(&self, account: &Account) -> anyhow::Result<String> {
        if let Some((token, exp)) = self.tokens.lock().await.get(&account.id)
            && *exp > Instant::now()
        {
            return Ok(token.clone());
        }
        let lock = self
            .refresh_locks
            .lock()
            .await
            .entry(account.id.clone())
            .or_default()
            .clone();
        let _guard = lock.lock().await;
        if let Some((token, exp)) = self.tokens.lock().await.get(&account.id)
            && *exp > Instant::now()
        {
            return Ok(token.clone());
        }

        let creds = self.creds().await?;
        let resp = self
            .http
            .post(TOKEN_URL)
            .form(&[
                ("client_id", creds.client_id.as_str()),
                ("client_secret", creds.client_secret.as_str()),
                ("refresh_token", account.refresh_token.as_str()),
                ("grant_type", "refresh_token"),
            ])
            .send()
            .await?;
        let token: TokenResponse = check(resp)
            .await
            .context("refreshing access token")?
            .json()
            .await?;
        let ttl = token.expires_in.unwrap_or(3600).saturating_sub(120);
        self.tokens.lock().await.insert(
            account.id.clone(),
            (
                token.access_token.clone(),
                Instant::now() + Duration::from_secs(ttl),
            ),
        );
        Ok(token.access_token)
    }

    async fn forget_token(&self, account: &Account) {
        self.tokens.lock().await.remove(&account.id);
    }

    /// Runs a request that can be safely repeated, refreshing the token on 401 and backing off on rate limits.
    async fn with_retry<F, Fut, T>(&self, account: &Account, f: F) -> anyhow::Result<T>
    where
        F: Fn(String) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<T>>,
    {
        let mut delay = Duration::from_millis(500);
        let mut attempt = 0;
        loop {
            let token = self.access_token(account).await?;
            match f(token).await {
                Ok(v) => return Ok(v),
                Err(e) if attempt < 5 && is_unauthorized(&e) => self.forget_token(account).await,
                Err(e) if attempt < 5 && is_retryable(&e) => {
                    tracing::warn!(account = %account.email, "retrying drive call: {e:#}");
                    tokio::time::sleep(delay).await;
                    delay *= 2;
                }
                Err(e) => return Err(e),
            }
            attempt += 1;
        }
    }

    fn local_path(&self, account: &Account, file_id: &str) -> anyhow::Result<PathBuf> {
        let dir = self
            .local_dir
            .as_ref()
            .ok_or_else(|| anyhow!("local store is disabled"))?;
        if file_id.contains(['/', '\\']) || file_id.contains("..") {
            bail!("invalid file id");
        }
        Ok(dir.join(&account.id).join(file_id))
    }

    pub async fn create_root_folder(&self, account: &Account) -> anyhow::Result<String> {
        if account.kind == "local" {
            let dir = self
                .local_dir
                .as_ref()
                .ok_or_else(|| anyhow!("local store is disabled"))?;
            tokio::fs::create_dir_all(dir.join(&account.id)).await?;
            return Ok(account.id.clone());
        }
        self.with_retry(account, |token| async move {
            let resp = self
                .http
                .post(FILES_URL)
                .bearer_auth(token)
                .query(&[("fields", "id")])
                .json(&json!({ "name": ROOT_FOLDER_NAME, "mimeType": "application/vnd.google-apps.folder" }))
                .send()
                .await?;
            let file: FileResponse = check(resp).await?.json().await?;
            Ok(file.id)
        })
        .await
    }

    pub async fn quota(&self, account: &Account) -> anyhow::Result<Quota> {
        if account.kind == "local" {
            let dir = self
                .local_path(account, "x")?
                .parent()
                .unwrap()
                .to_path_buf();
            let mut used = 0i64;
            if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
                while let Some(entry) = rd.next_entry().await? {
                    used += entry.metadata().await.map(|m| m.len() as i64).unwrap_or(0);
                }
            }
            return Ok(Quota {
                total: account.quota_total,
                used,
            });
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct About {
            storage_quota: StorageQuota,
        }
        #[derive(Deserialize)]
        struct StorageQuota {
            limit: Option<String>,
            usage: Option<String>,
        }
        let about: About = self
            .with_retry(account, |token| async move {
                let resp = self
                    .http
                    .get(ABOUT_URL)
                    .bearer_auth(token)
                    .query(&[("fields", "storageQuota")])
                    .send()
                    .await?;
                Ok(check(resp).await?.json().await?)
            })
            .await?;
        Ok(Quota {
            total: about.storage_quota.limit.and_then(|v| v.parse().ok()),
            used: about
                .storage_quota
                .usage
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
        })
    }

    pub async fn upload(
        &self,
        account: &Account,
        name: &str,
        size: u64,
        body: ByteStream,
    ) -> anyhow::Result<StoredFile> {
        if account.kind == "local" {
            let id = uuid::Uuid::new_v4().simple().to_string();
            let path = self.local_path(account, &id)?;
            tokio::fs::create_dir_all(path.parent().unwrap()).await?;
            let tmp = path.with_extension("part");
            let mut file = tokio::fs::File::create(&tmp).await?;
            let mut body = body;
            let mut written = 0u64;
            let result: anyhow::Result<()> = async {
                while let Some(chunk) = body.next().await {
                    let chunk = chunk?;
                    written += chunk.len() as u64;
                    file.write_all(&chunk).await?;
                }
                file.flush().await?;
                if written != size {
                    bail!("body length {written} does not match declared size {size}");
                }
                Ok(())
            }
            .await;
            drop(file);
            if let Err(e) = result {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(e);
            }
            tokio::fs::rename(&tmp, &path).await?;
            return Ok(StoredFile {
                id,
                size: size as i64,
            });
        }

        let folder = account.folder_id.clone();
        let session_url: String = self
            .with_retry(account, |token| {
                let folder = folder.clone();
                async move {
                    let resp = self
                        .http
                        .post(UPLOAD_URL)
                        .bearer_auth(token)
                        .query(&[("uploadType", "resumable"), ("fields", "id,size")])
                        .header("X-Upload-Content-Type", "application/octet-stream")
                        .header("X-Upload-Content-Length", size.to_string())
                        .json(&json!({ "name": name, "parents": [folder] }))
                        .send()
                        .await?;
                    let resp = check(resp).await?;
                    resp.headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string)
                        .ok_or_else(|| anyhow!("resumable upload session has no Location header"))
                }
            })
            .await?;

        // The body stream can only be consumed once, so the data transfer itself is not retried.
        let resp = self
            .http
            .put(&session_url)
            .header(reqwest::header::CONTENT_LENGTH, size)
            .body(reqwest::Body::wrap_stream(body))
            .send()
            .await
            .context("uploading to google drive")?;
        let file: FileResponse = check(resp).await?.json().await?;
        let stored = file
            .size
            .and_then(|s| s.parse().ok())
            .unwrap_or(size as i64);
        if stored != size as i64 {
            let _ = self.delete(account, &file.id).await;
            bail!("google drive stored {stored} bytes, expected {size}");
        }
        Ok(StoredFile {
            id: file.id,
            size: stored,
        })
    }

    pub async fn download(
        &self,
        account: &Account,
        file_id: &str,
        range: Option<(u64, u64)>,
    ) -> anyhow::Result<ByteStream> {
        if account.kind == "local" {
            let path = self.local_path(account, file_id)?;
            let mut file = tokio::fs::File::open(&path)
                .await
                .with_context(|| format!("opening {file_id}"))?;
            return Ok(match range {
                Some((start, end)) => {
                    file.seek(SeekFrom::Start(start)).await?;
                    Box::pin(ReaderStream::new(file.take(end - start + 1)))
                }
                None => Box::pin(ReaderStream::new(file)),
            });
        }
        let resp = self
            .with_retry(account, |token| async move {
                let mut req = self
                    .http
                    .get(format!("{FILES_URL}/{file_id}"))
                    .bearer_auth(token)
                    .query(&[("alt", "media"), ("acknowledgeAbuse", "true")]);
                if let Some((start, end)) = range {
                    req = req.header(reqwest::header::RANGE, format!("bytes={start}-{end}"));
                }
                check(req.send().await?).await
            })
            .await?;
        Ok(Box::pin(resp.bytes_stream().map_err(std::io::Error::other)))
    }

    pub async fn delete(&self, account: &Account, file_id: &str) -> anyhow::Result<()> {
        if account.kind == "local" {
            let path = self.local_path(account, file_id)?;
            return match tokio::fs::remove_file(path).await {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            };
        }
        let result = self
            .with_retry(account, |token| async move {
                let resp = self
                    .http
                    .delete(format!("{FILES_URL}/{file_id}"))
                    .bearer_auth(token)
                    .send()
                    .await?;
                check(resp).await.map(|_| ())
            })
            .await;
        match result {
            Err(e) if is_not_found(&e) => Ok(()),
            other => other,
        }
    }

    pub async fn copy(
        &self,
        account: &Account,
        file_id: &str,
        new_name: &str,
    ) -> anyhow::Result<StoredFile> {
        if account.kind == "local" {
            let id = uuid::Uuid::new_v4().simple().to_string();
            let src = self.local_path(account, file_id)?;
            let dst = self.local_path(account, &id)?;
            let size = tokio::fs::copy(src, dst).await?;
            return Ok(StoredFile {
                id,
                size: size as i64,
            });
        }
        let folder = account.folder_id.clone();
        self.with_retry(account, |token| {
            let folder = folder.clone();
            async move {
                let resp = self
                    .http
                    .post(format!("{FILES_URL}/{file_id}/copy"))
                    .bearer_auth(token)
                    .query(&[("fields", "id,size")])
                    .json(&json!({ "name": new_name, "parents": [folder] }))
                    .send()
                    .await?;
                let file: FileResponse = check(resp).await?.json().await?;
                Ok(StoredFile {
                    size: file.size.and_then(|s| s.parse().ok()).unwrap_or(0),
                    id: file.id,
                })
            }
        })
        .await
    }
}
