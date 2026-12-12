use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use bytes::Bytes;
use futures::StreamExt;
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::{
    body,
    drive::{Account, ByteStream, Drive},
    error::{S3Error, S3Result},
    util::{now, valid_bucket_name},
};

/// Headroom left on every account so Drive's own usage accounting lag doesn't make uploads fail midway.
const ACCOUNT_MARGIN: i64 = 16 * 1024 * 1024;

const GC_GRACE_SECS: i64 = 3600;
const GC_RETRY_SECS: i64 = 600;

#[derive(Clone, Debug, sqlx::FromRow, Serialize)]
pub struct ObjectMeta {
    pub id: String,
    pub bucket: String,
    pub key: String,
    pub size: i64,
    pub etag: String,
    pub content_type: String,
    pub metadata: String,
    pub last_modified: i64,
}

impl ObjectMeta {
    pub fn metadata_map(&self) -> BTreeMap<String, String> {
        serde_json::from_str(&self.metadata).unwrap_or_default()
    }
}

#[derive(Clone, Debug, sqlx::FromRow, Serialize, Deserialize)]
pub struct Chunk {
    pub size: i64,
    pub account_id: String,
    pub file_id: String,
}

#[derive(Clone, Debug, sqlx::FromRow, Serialize)]
pub struct Bucket {
    pub name: String,
    pub user_id: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Upload {
    pub upload_id: String,
    pub user_id: String,
    pub bucket: String,
    pub key: String,
    pub content_type: String,
    pub metadata: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Part {
    pub part_number: i64,
    pub size: i64,
    pub etag: String,
    pub chunks: String,
    pub created_at: i64,
}

impl Part {
    fn chunk_list(&self) -> Vec<Chunk> {
        serde_json::from_str(&self.chunks).unwrap_or_default()
    }
}

#[derive(Default, Debug)]
pub struct Listing {
    pub objects: Vec<ObjectMeta>,
    pub prefixes: Vec<String>,
    pub truncated: bool,
    pub next_marker: Option<String>,
}

pub struct NewObject {
    pub content_type: String,
    pub metadata: BTreeMap<String, String>,
}

pub struct Storage {
    pub db: SqlitePool,
    pub drive: Arc<Drive>,
    reserved: Mutex<HashMap<String, i64>>,
}

struct Reservation<'a> {
    storage: &'a Storage,
    items: Vec<(String, i64)>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut reserved = self.storage.reserved.lock().unwrap();
        for (id, n) in &self.items {
            if let Some(v) = reserved.get_mut(id) {
                *v -= n;
            }
        }
    }
}

/// Hands out consecutive fixed-size slices of one body stream, so a single upload can span accounts.
struct Splitter {
    inner: ByteStream,
    leftover: Option<Bytes>,
}

fn take_part(splitter: Arc<tokio::sync::Mutex<Splitter>>, n: u64) -> ByteStream {
    Box::pin(async_stream::try_stream! {
        let mut s = splitter.lock().await;
        let mut remaining = n;
        while remaining > 0 {
            let mut chunk = match s.leftover.take() {
                Some(b) => b,
                None => match s.inner.next().await {
                    Some(c) => c?,
                    None => Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "body ended early"))?,
                },
            };
            if chunk.len() as u64 > remaining {
                let rest = chunk.split_off(remaining as usize);
                s.leftover = Some(rest);
            }
            remaining -= chunk.len() as u64;
            yield chunk;
        }
    })
}

fn map_body_error(err: anyhow::Error) -> S3Error {
    let text = format!("{err:#}");
    if text.contains("SignatureDoesNotMatch") {
        S3Error::signature_mismatch()
    } else if text.contains("XAmzContentSHA256Mismatch") {
        S3Error::new(
            StatusCode::BAD_REQUEST,
            "XAmzContentSHA256Mismatch",
            "The provided 'x-amz-content-sha256' header does not match what was computed.",
        )
    } else if text.contains("Content-Length")
        || text.contains("aws-chunked")
        || text.contains("body ended")
    {
        S3Error::new(StatusCode::BAD_REQUEST, "IncompleteBody", text)
    } else {
        S3Error::internal(text)
    }
}

/// Settings key holding the per-user monthly data-transfer cap in bytes
/// (`tenant_bandwidth_monthly_bytes`). Absent or non-positive means no cap.
pub const BANDWIDTH_CAP_KEY: &str = "tenant_bandwidth_monthly_bytes";

/// Current UTC month bucket (`YYYY-MM`) used to key monthly bandwidth usage.
pub fn current_month() -> String {
    chrono::Utc::now().format("%Y-%m").to_string()
}

fn human_bytes(n: i64) -> String {
    const TB: i64 = 1 << 40;
    const GB: i64 = 1 << 30;
    const MB: i64 = 1 << 20;
    if n >= TB && n % TB == 0 {
        format!("{} TB", n / TB)
    } else if n >= GB && n % GB == 0 {
        format!("{} GB", n / GB)
    } else if n >= MB && n % MB == 0 {
        format!("{} MB", n / MB)
    } else {
        format!("{n} bytes")
    }
}

fn bandwidth_limit_error(cap: i64) -> S3Error {
    S3Error::new(
        StatusCode::FORBIDDEN,
        "BandwidthLimitExceeded",
        format!(
            "Monthly data transfer limit reached. This app is still in test phase: each account is limited to {} of data transfer per month. Please try again next month or contact the administrator.",
            human_bytes(cap)
        ),
    )
}

impl Storage {
    pub fn new(db: SqlitePool, drive: Arc<Drive>) -> Self {
        Self {
            db,
            drive,
            reserved: Mutex::new(HashMap::new()),
        }
    }

    pub async fn accounts(&self) -> S3Result<Vec<Account>> {
        Ok(
            sqlx::query_as::<_, Account>("SELECT * FROM accounts ORDER BY created_at")
                .fetch_all(&self.db)
                .await?,
        )
    }

    pub async fn user_accounts(&self, user_id: &str) -> S3Result<Vec<Account>> {
        Ok(
            sqlx::query_as::<_, Account>(
                "SELECT * FROM accounts WHERE user_id = ? ORDER BY created_at",
            )
            .bind(user_id)
            .fetch_all(&self.db)
            .await?,
        )
    }

    async fn account_map(&self) -> S3Result<HashMap<String, Account>> {
        Ok(self
            .accounts()
            .await?
            .into_iter()
            .map(|a| (a.id.clone(), a))
            .collect())
    }

    fn allocate(
        &self,
        accounts: Vec<Account>,
        size: i64,
    ) -> S3Result<(Reservation<'_>, Vec<(Account, i64)>)> {
        let mut reserved = self.reserved.lock().unwrap();
        let mut candidates: Vec<(Account, i64)> = accounts
            .into_iter()
            .filter(|a| a.enabled)
            .map(|a| {
                let avail = a
                    .free()
                    .saturating_sub(ACCOUNT_MARGIN)
                    .saturating_sub(*reserved.get(&a.id).unwrap_or(&0));
                (a, avail)
            })
            .filter(|(_, avail)| *avail > 0)
            .collect();
        candidates.sort_by_key(|c| std::cmp::Reverse(c.1));

        let mut plan = Vec::new();
        let mut remaining = size;
        for (account, avail) in candidates {
            if remaining == 0 {
                break;
            }
            let n = remaining.min(avail);
            remaining -= n;
            plan.push((account, n));
        }
        if remaining > 0 || plan.is_empty() {
            return Err(S3Error::insufficient_storage());
        }
        for (account, n) in &plan {
            *reserved.entry(account.id.clone()).or_default() += n;
        }
        let items = plan.iter().map(|(a, n)| (a.id.clone(), *n)).collect();
        Ok((
            Reservation {
                storage: self,
                items,
            },
            plan,
        ))
    }

    /// The configured monthly transfer cap in bytes, if any.
    async fn bandwidth_cap(&self) -> Option<i64> {
        let row: Option<(String,)> = sqlx::query_as("SELECT value FROM settings WHERE key = ?")
            .bind(BANDWIDTH_CAP_KEY)
            .fetch_optional(&self.db)
            .await
            .ok()
            .flatten();
        row.and_then(|(v,)| v.trim().parse::<i64>().ok())
            .filter(|v| *v > 0)
    }

    async fn user_role(&self, user_id: &str) -> Option<String> {
        sqlx::query_as::<_, (String,)>("SELECT role FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&self.db)
            .await
            .ok()
            .flatten()
            .map(|(r,)| r)
    }

    /// `(bytes_up, bytes_down)` recorded for a user in one `YYYY-MM` month.
    pub async fn bandwidth_usage(&self, user_id: &str, month: &str) -> (i64, i64) {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT bytes_up, bytes_down FROM bandwidth_usage WHERE user_id = ? AND year_month = ?",
        )
        .bind(user_id)
        .bind(month)
        .fetch_optional(&self.db)
        .await
        .ok()
        .flatten()
        .unwrap_or((0, 0))
    }

    /// Rejects with 403 when a non-admin user has already reached the monthly
    /// transfer cap. Admins and an unset cap are never blocked.
    async fn bandwidth_check(&self, user_id: &str) -> S3Result<()> {
        let Some(cap) = self.bandwidth_cap().await else {
            return Ok(());
        };
        if self.user_role(user_id).await.as_deref() == Some("admin") {
            return Ok(());
        }
        let (up, down) = self.bandwidth_usage(user_id, &current_month()).await;
        if up + down >= cap {
            return Err(bandwidth_limit_error(cap));
        }
        Ok(())
    }

    /// Adds transferred bytes to the user's current-month counters. Best
    /// effort: accounting failures never fail the transfer itself.
    async fn bandwidth_record(&self, user_id: &str, up: i64, down: i64) {
        if up <= 0 && down <= 0 {
            return;
        }
        let _ = sqlx::query(
            "INSERT INTO bandwidth_usage (user_id, year_month, bytes_up, bytes_down) VALUES (?, ?, ?, ?)
             ON CONFLICT (user_id, year_month) DO UPDATE SET
                 bytes_up = bytes_up + excluded.bytes_up,
                 bytes_down = bytes_down + excluded.bytes_down",
        )
        .bind(user_id)
        .bind(current_month())
        .bind(up)
        .bind(down)
        .execute(&self.db)
        .await;
    }

    async fn bucket_owner(&self, bucket: &str) -> Option<String> {
        sqlx::query_as::<_, (String,)>("SELECT user_id FROM buckets WHERE name = ?")
            .bind(bucket)
            .fetch_optional(&self.db)
            .await
            .ok()
            .flatten()
            .map(|(u,)| u)
    }

    /// Streams a body into Drive, spreading it over as many of the user's accounts as needed. Returns the chunks and MD5.
    pub async fn write_chunks(
        &self,
        user_id: &str,
        label: &str,
        size: u64,
        body: ByteStream,
        expected_sha256: Option<String>,
    ) -> S3Result<(Vec<Chunk>, String)> {
        self.bandwidth_check(user_id).await?;
        let (stream, digests) = body::hashing(body, size, expected_sha256);
        if size == 0 {
            let _: Vec<_> = stream.collect().await;
            let md5 = digests.lock().unwrap().md5.clone();
            return Ok((Vec::new(), md5));
        }
        let accounts = self.user_accounts(user_id).await?;
        if accounts.is_empty() {
            return Err(S3Error::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailable",
                "No Google Drive account is connected yet.",
            ));
        }
        let (_reservation, plan) = self.allocate(accounts, size as i64)?;
        let splitter = Arc::new(tokio::sync::Mutex::new(Splitter {
            inner: stream,
            leftover: None,
        }));
        let mut chunks: Vec<Chunk> = Vec::new();
        let total = plan.len();
        for (i, (account, n)) in plan.into_iter().enumerate() {
            let name = if total > 1 {
                format!("{label}.{i}")
            } else {
                label.to_string()
            };
            match self
                .drive
                .upload(
                    &account,
                    &name,
                    n as u64,
                    take_part(splitter.clone(), n as u64),
                )
                .await
            {
                Ok(file) => {
                    sqlx::query("UPDATE accounts SET quota_used = quota_used + ? WHERE id = ?")
                        .bind(file.size)
                        .bind(&account.id)
                        .execute(&self.db)
                        .await?;
                    chunks.push(Chunk {
                        size: file.size,
                        account_id: account.id.clone(),
                        file_id: file.id,
                    });
                }
                Err(err) => {
                    self.delete_chunks_now(&chunks).await;
                    return Err(map_body_error(err));
                }
            }
        }
        let md5 = digests.lock().unwrap().md5.clone();
        let written: i64 = chunks.iter().map(|c| c.size).sum();
        self.bandwidth_record(user_id, written, 0).await;
        Ok((chunks, md5))
    }

    async fn delete_chunk(&self, account: &Account, chunk: &Chunk) -> bool {
        match self.drive.delete(account, &chunk.file_id).await {
            Ok(()) => {
                let _ = sqlx::query(
                    "UPDATE accounts SET quota_used = MAX(0, quota_used - ?) WHERE id = ?",
                )
                .bind(chunk.size)
                .bind(&account.id)
                .execute(&self.db)
                .await;
                true
            }
            Err(e) => {
                tracing::warn!(file = %chunk.file_id, "failed to delete drive file: {e:#}");
                false
            }
        }
    }

    async fn delete_chunks_now(&self, chunks: &[Chunk]) {
        let Ok(accounts) = self.account_map().await else {
            return;
        };
        for chunk in chunks {
            if let Some(account) = accounts.get(&chunk.account_id) {
                self.delete_chunk(account, chunk).await;
            }
        }
    }

    /// For chunks nobody can be reading yet (failed or superseded uploads).
    pub fn delete_chunks_later(self: &Arc<Self>, chunks: Vec<Chunk>) {
        if chunks.is_empty() {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move { this.delete_chunks_now(&chunks).await });
    }

    /// Queues chunks of a replaced or deleted object; a download that started before the change may
    /// still be streaming them, so they're only removed after a grace period.
    async fn schedule_gc(conn: &mut sqlx::SqliteConnection, chunks: &[Chunk]) -> S3Result<()> {
        let due = now() + GC_GRACE_SECS;
        for chunk in chunks {
            sqlx::query(
                "INSERT INTO chunk_gc (account_id, file_id, size, delete_after) VALUES (?, ?, ?, ?)",
            )
            .bind(&chunk.account_id)
            .bind(&chunk.file_id)
            .bind(chunk.size)
            .bind(due)
            .execute(&mut *conn)
            .await?;
        }
        Ok(())
    }

    pub async fn run_gc(&self) {
        let due: Vec<(i64, String, String, i64)> = match sqlx::query_as(
            "SELECT id, account_id, file_id, size FROM chunk_gc WHERE delete_after <= ? ORDER BY delete_after LIMIT 500",
        )
        .bind(now())
        .fetch_all(&self.db)
        .await
        {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!("chunk gc query failed: {e:#}");
                return;
            }
        };
        if due.is_empty() {
            return;
        }
        let Ok(accounts) = self.account_map().await else {
            return;
        };
        for (id, account_id, file_id, size) in due {
            let done = match accounts.get(&account_id) {
                None => true,
                Some(account) => {
                    let chunk = Chunk {
                        size,
                        account_id,
                        file_id,
                    };
                    self.delete_chunk(account, &chunk).await
                }
            };
            let res = if done {
                sqlx::query("DELETE FROM chunk_gc WHERE id = ?")
                    .bind(id)
                    .execute(&self.db)
                    .await
            } else {
                sqlx::query("UPDATE chunk_gc SET delete_after = ? WHERE id = ?")
                    .bind(now() + GC_RETRY_SECS)
                    .bind(id)
                    .execute(&self.db)
                    .await
            };
            if let Err(e) = res {
                tracing::warn!("chunk gc update failed: {e:#}");
            }
        }
    }

    pub async fn list_buckets(&self, user_id: &str) -> S3Result<Vec<Bucket>> {
        Ok(
            sqlx::query_as::<_, Bucket>("SELECT * FROM buckets WHERE user_id = ? ORDER BY name")
                .bind(user_id)
                .fetch_all(&self.db)
                .await?,
        )
    }

    pub async fn require_bucket(&self, user_id: &str, name: &str) -> S3Result<()> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT user_id FROM buckets WHERE name = ?")
                .bind(name)
                .fetch_optional(&self.db)
                .await?;
        match row {
            None => Err(S3Error::no_such_bucket()),
            Some((owner,)) if owner == user_id => Ok(()),
            Some(_) => Err(S3Error::access_denied("Access Denied")),
        }
    }

    pub async fn create_bucket(&self, user_id: &str, name: &str) -> S3Result<()> {
        if !valid_bucket_name(name) {
            return Err(S3Error::new(
                StatusCode::BAD_REQUEST,
                "InvalidBucketName",
                "The specified bucket is not valid.",
            ));
        }
        let res = sqlx::query(
            "INSERT INTO buckets (name, user_id, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(name)
        .bind(user_id)
        .bind(now())
        .execute(&self.db)
        .await?;
        if res.rows_affected() == 0 {
            let owner: Option<(String,)> =
                sqlx::query_as("SELECT user_id FROM buckets WHERE name = ?")
                    .bind(name)
                    .fetch_optional(&self.db)
                    .await?;
            if owner.is_some_and(|(o,)| o == user_id) {
                return Err(S3Error::new(
                    StatusCode::CONFLICT,
                    "BucketAlreadyOwnedByYou",
                    "Your previous request to create the named bucket succeeded and you already own it.",
                ));
            }
            return Err(S3Error::new(
                StatusCode::CONFLICT,
                "BucketAlreadyExists",
                "The requested bucket name is not available. The bucket namespace is shared by all users.",
            ));
        }
        Ok(())
    }

    pub async fn delete_bucket(&self, user_id: &str, name: &str) -> S3Result<()> {
        self.require_bucket(user_id, name).await?;
        // One transaction, so an upload committed between the emptiness check and the delete
        // can't leave objects or multipart parts behind in a bucket that no longer exists.
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let (objects,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM objects WHERE bucket = ?")
            .bind(name)
            .fetch_one(&mut *tx)
            .await?;
        if objects > 0 {
            return Err(S3Error::new(
                StatusCode::CONFLICT,
                "BucketNotEmpty",
                "The bucket you tried to delete is not empty.",
            ));
        }
        let parts = sqlx::query_as::<_, Part>(
            "SELECT p.part_number, p.size, p.etag, p.chunks, p.created_at
             FROM multipart_parts p JOIN multipart_uploads u ON u.upload_id = p.upload_id
             WHERE u.bucket = ?",
        )
        .bind(name)
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM multipart_uploads WHERE bucket = ?")
            .bind(name)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM buckets WHERE name = ? AND user_id = ?")
            .bind(name)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let chunks: Vec<Chunk> = parts.iter().flat_map(|p| p.chunk_list()).collect();
        self.delete_chunks_now(&chunks).await;
        Ok(())
    }

    pub async fn head_object(&self, bucket: &str, key: &str) -> S3Result<ObjectMeta> {
        sqlx::query_as::<_, ObjectMeta>("SELECT * FROM objects WHERE bucket = ? AND key = ?")
            .bind(bucket)
            .bind(key)
            .fetch_optional(&self.db)
            .await?
            .ok_or_else(S3Error::no_such_key)
    }

    pub async fn chunks(&self, object_id: &str) -> S3Result<Vec<Chunk>> {
        Ok(sqlx::query_as::<_, Chunk>(
            "SELECT size, account_id, file_id FROM chunks WHERE object_id = ? ORDER BY idx",
        )
        .bind(object_id)
        .fetch_all(&self.db)
        .await?)
    }

    /// Opens a lazily-chained download over the chunks covering `[start, end]` (inclusive).
    pub async fn open(&self, object: &ObjectMeta, start: u64, end: u64) -> S3Result<ByteStream> {
        let owner = self.bucket_owner(&object.bucket).await;
        if let Some(owner_id) = &owner {
            self.bandwidth_check(owner_id).await?;
        }
        let chunks = self.chunks(&object.id).await?;
        let accounts = self.account_map().await?;
        let mut plan = Vec::new();
        let mut offset = 0u64;
        let mut served = 0u64;
        for chunk in chunks {
            let len = chunk.size as u64;
            let (c_start, c_end) = (offset, offset + len.saturating_sub(1));
            offset += len;
            if len == 0 || c_end < start || c_start > end {
                continue;
            }
            let from = start.max(c_start) - c_start;
            let to = end.min(c_end) - c_start;
            let account = accounts.get(&chunk.account_id).cloned().ok_or_else(|| {
                S3Error::internal(format!("account {} for chunk is missing", chunk.account_id))
            })?;
            let range = if from == 0 && to == len - 1 {
                None
            } else {
                Some((from, to))
            };
            served += to - from + 1;
            plan.push((account, chunk.file_id, range));
        }
        if plan.is_empty() {
            return Ok(Box::pin(futures::stream::empty()));
        }
        // Open the first chunk eagerly so Drive errors surface as a proper status code, not a cut stream.
        let mut plan = plan.into_iter();
        let (account, file_id, range) = plan.next().unwrap();
        let first = self.drive.download(&account, &file_id, range).await?;
        if let Some(owner_id) = &owner {
            self.bandwidth_record(owner_id, 0, served as i64).await;
        }
        let drive = self.drive.clone();
        let rest = futures::stream::iter(plan).then(move |(account, file_id, range)| {
            let drive = drive.clone();
            async move {
                drive
                    .download(&account, &file_id, range)
                    .await
                    .map_err(std::io::Error::other)
            }
        });
        Ok(body::concat(
            futures::stream::once(async { Ok(first) }).chain(rest),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_object(
        self: &Arc<Self>,
        user_id: &str,
        bucket: &str,
        key: &str,
        size: i64,
        etag: &str,
        new: &NewObject,
        chunks: &[Chunk],
    ) -> S3Result<ObjectMeta> {
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let meta =
            Self::insert_object(&mut tx, user_id, bucket, key, size, etag, new, chunks).await?;
        tx.commit().await?;
        Ok(meta)
    }

    /// Writes the object row, replacing any previous version and queueing its chunks for GC.
    #[allow(clippy::too_many_arguments)]
    async fn insert_object(
        tx: &mut sqlx::SqliteConnection,
        user_id: &str,
        bucket: &str,
        key: &str,
        size: i64,
        etag: &str,
        new: &NewObject,
        chunks: &[Chunk],
    ) -> S3Result<ObjectMeta> {
        // Uploads can take minutes; the bucket may have been deleted and re-created by someone else.
        let owner: Option<(String,)> = sqlx::query_as("SELECT user_id FROM buckets WHERE name = ?")
            .bind(bucket)
            .fetch_optional(&mut *tx)
            .await?;
        if owner.is_none_or(|(o,)| o != user_id) {
            return Err(S3Error::no_such_bucket());
        }
        let id = uuid::Uuid::new_v4().simple().to_string();
        let old: Option<(String,)> =
            sqlx::query_as("SELECT id FROM objects WHERE bucket = ? AND key = ?")
                .bind(bucket)
                .bind(key)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some((old_id,)) = &old {
            let old_chunks = sqlx::query_as::<_, Chunk>(
                "SELECT size, account_id, file_id FROM chunks WHERE object_id = ?",
            )
            .bind(old_id)
            .fetch_all(&mut *tx)
            .await?;
            Self::schedule_gc(&mut *tx, &old_chunks).await?;
            sqlx::query("DELETE FROM objects WHERE id = ?")
                .bind(old_id)
                .execute(&mut *tx)
                .await?;
        }
        let ts = now();
        sqlx::query(
            "INSERT INTO objects (id, bucket, key, size, etag, content_type, metadata, last_modified) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(bucket)
        .bind(key)
        .bind(size)
        .bind(etag)
        .bind(&new.content_type)
        .bind(serde_json::to_string(&new.metadata).unwrap())
        .bind(ts)
        .execute(&mut *tx)
        .await?;
        for (idx, chunk) in chunks.iter().enumerate() {
            sqlx::query("INSERT INTO chunks (object_id, idx, size, account_id, file_id) VALUES (?, ?, ?, ?, ?)")
                .bind(&id)
                .bind(idx as i64)
                .bind(chunk.size)
                .bind(&chunk.account_id)
                .bind(&chunk.file_id)
                .execute(&mut *tx)
                .await?;
        }
        Ok(ObjectMeta {
            id,
            bucket: bucket.into(),
            key: key.into(),
            size,
            etag: etag.into(),
            content_type: new.content_type.clone(),
            metadata: serde_json::to_string(&new.metadata).unwrap(),
            last_modified: ts,
        })
    }

    pub async fn put_object(
        self: &Arc<Self>,
        user_id: &str,
        bucket: &str,
        key: &str,
        size: u64,
        body: ByteStream,
        expected_sha256: Option<String>,
        new: NewObject,
    ) -> S3Result<ObjectMeta> {
        self.require_bucket(user_id, bucket).await?;
        validate_key(key)?;
        let label = format!("{bucket}/{key}");
        let (chunks, md5) = self
            .write_chunks(user_id, &label, size, body, expected_sha256)
            .await?;
        match self
            .commit_object(user_id, bucket, key, size as i64, &md5, &new, &chunks)
            .await
        {
            Ok(meta) => Ok(meta),
            Err(e) => {
                self.delete_chunks_later(chunks);
                Err(e)
            }
        }
    }

    pub async fn delete_object(
        self: &Arc<Self>,
        user_id: &str,
        bucket: &str,
        key: &str,
    ) -> S3Result<()> {
        self.require_bucket(user_id, bucket).await?;
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let row: Option<(String,)> =
            sqlx::query_as("SELECT id FROM objects WHERE bucket = ? AND key = ?")
                .bind(bucket)
                .bind(key)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((id,)) = row else { return Ok(()) };
        let chunks = sqlx::query_as::<_, Chunk>(
            "SELECT size, account_id, file_id FROM chunks WHERE object_id = ?",
        )
        .bind(&id)
        .fetch_all(&mut *tx)
        .await?;
        Self::schedule_gc(&mut tx, &chunks).await?;
        sqlx::query("DELETE FROM objects WHERE id = ?")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }


    /// Move/rename an object or a whole prefix within a bucket. Catalog-only:
    /// chunks reference object id, so Drive files are untouched. One transaction.
    pub async fn move_objects(
        self: &Arc<Self>,
        user_id: &str,
        bucket: &str,
        from: &str,
        to: &str,
        overwrite: bool,
    ) -> S3Result<usize> {
        self.require_bucket(user_id, bucket).await?;
        validate_key(from)?; validate_key(to)?;
        if from == to { return Err(S3Error::new(StatusCode::BAD_REQUEST,"InvalidMove","Source and destination are the same.")); }
        let folder = from.ends_with('/');
        if folder && to.starts_with(from) {
            return Err(S3Error::new(StatusCode::BAD_REQUEST,"InvalidMove","Cannot move a folder into itself."));
        }
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let rows: Vec<(String,String)> = if folder {
            sqlx::query_as("SELECT id, key FROM objects WHERE bucket=? AND substr(key,1,?)=? ORDER BY key")
              .bind(bucket).bind(from.len() as i64).bind(from).fetch_all(&mut *tx).await?
        } else {
            sqlx::query_as("SELECT id, key FROM objects WHERE bucket=? AND key=?")
              .bind(bucket).bind(from).fetch_all(&mut *tx).await?
        };
        if rows.is_empty() { return Err(S3Error::no_such_key()); }
        let dest = |key:&str| -> String {
            if folder { format!("{}{}", to.trim_end_matches('/').to_string()+"/", &key[from.len()..]) }
            else { to.to_string() }
        };
        // Conflict check
        for (_,key) in &rows {
            let d = dest(key); validate_key(&d)?;
            let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM objects WHERE bucket=? AND key=?")
                .bind(bucket).bind(&d).fetch_optional(&mut *tx).await?;
            if let Some((eid,)) = exists {
                if rows.iter().any(|(id,_)| *id==eid) { continue; }
                if !overwrite {
                    return Err(S3Error::new(StatusCode::CONFLICT,"DestinationExists",
                        format!("Destination already exists: {d}")));
                }
                let chunks = sqlx::query_as::<_, Chunk>("SELECT size, account_id, file_id FROM chunks WHERE object_id=?")
                    .bind(&eid).fetch_all(&mut *tx).await?;
                Self::schedule_gc(&mut tx, &chunks).await?;
                sqlx::query("DELETE FROM objects WHERE id=?").bind(&eid).execute(&mut *tx).await?;
            }
        }
        // Two-phase rename via temp keys to avoid unique collisions within the set.
        for (id,_) in &rows {
            sqlx::query("UPDATE objects SET key=? WHERE id=?")
                .bind(format!("\u{1}move-{id}")).bind(id).execute(&mut *tx).await?;
        }
        for (id,key) in &rows {
            sqlx::query("UPDATE objects SET key=?, last_modified=? WHERE id=?")
                .bind(dest(key)).bind(now()).bind(id).execute(&mut *tx).await?;
        }
        let n = rows.len();
        tx.commit().await?;
        Ok(n)
    }

    pub async fn copy_object(
        self: &Arc<Self>,
        user_id: &str,
        src: &ObjectMeta,
        bucket: &str,
        key: &str,
        new: NewObject,
    ) -> S3Result<ObjectMeta> {
        self.require_bucket(user_id, bucket).await?;
        validate_key(key)?;
        let accounts = self.account_map().await?;
        let mut copied = Vec::new();
        for (i, chunk) in self.chunks(&src.id).await?.into_iter().enumerate() {
            let account = accounts
                .get(&chunk.account_id)
                .ok_or_else(|| S3Error::internal("account for chunk is missing"))?;
            match self
                .drive
                .copy(account, &chunk.file_id, &format!("{bucket}/{key}.{i}"))
                .await
            {
                Ok(file) => {
                    sqlx::query("UPDATE accounts SET quota_used = quota_used + ? WHERE id = ?")
                        .bind(chunk.size)
                        .bind(&account.id)
                        .execute(&self.db)
                        .await?;
                    copied.push(Chunk {
                        size: chunk.size,
                        account_id: account.id.clone(),
                        file_id: file.id,
                    });
                }
                Err(e) => {
                    self.delete_chunks_now(&copied).await;
                    return Err(e.into());
                }
            }
        }
        match self
            .commit_object(user_id, bucket, key, src.size, &src.etag, &new, &copied)
            .await
        {
            Ok(meta) => Ok(meta),
            Err(e) => {
                self.delete_chunks_later(copied);
                Err(e)
            }
        }
    }

    pub async fn list_objects(
        &self,
        user_id: &str,
        bucket: &str,
        prefix: &str,
        delimiter: Option<&str>,
        after: Option<&str>,
        max_keys: usize,
    ) -> S3Result<Listing> {
        self.require_bucket(user_id, bucket).await?;
        let mut listing = Listing::default();
        let mut cursor = after.unwrap_or("").to_string();
        if cursor.as_str() < prefix {
            cursor = String::new();
        }
        // A marker that is itself a common prefix must skip everything beneath it.
        if let Some(d) = delimiter.filter(|d| !d.is_empty())
            && cursor.len() > prefix.len()
            && cursor.starts_with(prefix)
            && cursor.ends_with(d)
        {
            cursor.push('\u{10FFFF}');
        }
        let prefix_len = prefix.chars().count() as i64;
        let delimiter = delimiter.filter(|d| !d.is_empty());
        let mut count = 0usize;
        let mut last_returned: Option<String> = None;
        if max_keys == 0 {
            return Ok(listing);
        }

        'outer: loop {
            let rows = sqlx::query_as::<_, ObjectMeta>(
                "SELECT * FROM objects WHERE bucket = ?1 AND key >= ?2 AND substr(key, 1, ?3) = ?2 AND key > ?4 ORDER BY key LIMIT 1000",
            )
            .bind(bucket)
            .bind(prefix)
            .bind(prefix_len)
            .bind(&cursor)
            .fetch_all(&self.db)
            .await?;
            if rows.is_empty() {
                break;
            }
            let mut skip_until: Option<String> = None;
            for obj in rows {
                if let Some(skip) = &skip_until {
                    if obj.key.starts_with(skip.as_str()) {
                        continue;
                    }
                    skip_until = None;
                }
                if count >= max_keys {
                    listing.truncated = true;
                    break 'outer;
                }
                let rest = &obj.key[prefix.len()..];
                if let Some(pos) = delimiter.and_then(|d| rest.find(d).map(|p| p + d.len())) {
                    let common = format!("{prefix}{}", &rest[..pos]);
                    // Jump the cursor past every key sharing this prefix.
                    cursor = format!("{common}\u{10FFFF}");
                    skip_until = Some(common.clone());
                    last_returned = Some(common.clone());
                    listing.prefixes.push(common);
                    count += 1;
                    continue;
                }
                cursor = obj.key.clone();
                last_returned = Some(obj.key.clone());
                listing.objects.push(obj);
                count += 1;
            }
        }
        if listing.truncated {
            listing.next_marker = last_returned;
        }
        Ok(listing)
    }

    pub async fn create_upload(
        &self,
        user_id: &str,
        bucket: &str,
        key: &str,
        new: NewObject,
    ) -> S3Result<String> {
        self.require_bucket(user_id, bucket).await?;
        validate_key(key)?;
        let id = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        sqlx::query(
            "INSERT INTO multipart_uploads (upload_id, user_id, bucket, key, content_type, metadata, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(user_id)
        .bind(bucket)
        .bind(key)
        .bind(&new.content_type)
        .bind(serde_json::to_string(&new.metadata).unwrap())
        .bind(now())
        .execute(&self.db)
        .await?;
        Ok(id)
    }

    pub async fn get_upload(
        &self,
        user_id: &str,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> S3Result<Upload> {
        self.require_bucket(user_id, bucket).await?;
        sqlx::query_as::<_, Upload>(
            "SELECT * FROM multipart_uploads WHERE upload_id = ? AND bucket = ? AND key = ? AND user_id = ?",
        )
        .bind(upload_id)
        .bind(bucket)
        .bind(key)
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?
        .ok_or_else(S3Error::no_such_upload)
    }

    pub async fn upload_part(
        self: &Arc<Self>,
        upload: &Upload,
        part_number: i64,
        size: u64,
        body: ByteStream,
        expected_sha256: Option<String>,
    ) -> S3Result<String> {
        if !(1..=10000).contains(&part_number) {
            return Err(S3Error::invalid_argument(
                "Part number must be an integer between 1 and 10000",
            ));
        }
        let label = format!("{}/{}.part{part_number}", upload.bucket, upload.key);
        let (chunks, md5) = self
            .write_chunks(&upload.user_id, &label, size, body, expected_sha256)
            .await?;
        let res: S3Result<Option<(String,)>> = async {
            let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
            let old: Option<(String,)> = sqlx::query_as(
                "SELECT chunks FROM multipart_parts WHERE upload_id = ? AND part_number = ?",
            )
            .bind(&upload.upload_id)
            .bind(part_number)
            .fetch_optional(&mut *tx)
            .await?;
            // Fails on the foreign key once the upload has been completed or aborted.
            sqlx::query(
                "INSERT INTO multipart_parts (upload_id, part_number, size, etag, chunks, created_at) VALUES (?, ?, ?, ?, ?, ?)
                 ON CONFLICT (upload_id, part_number) DO UPDATE SET size = excluded.size, etag = excluded.etag, chunks = excluded.chunks, created_at = excluded.created_at",
            )
            .bind(&upload.upload_id)
            .bind(part_number)
            .bind(size as i64)
            .bind(&md5)
            .bind(serde_json::to_string(&chunks).unwrap())
            .bind(now())
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(old)
        }
        .await;
        match res {
            Ok(old) => {
                if let Some((old,)) = old {
                    self.delete_chunks_later(serde_json::from_str(&old).unwrap_or_default());
                }
                Ok(md5)
            }
            Err(e) => {
                self.delete_chunks_later(chunks);
                Err(e)
            }
        }
    }

    pub async fn list_parts(&self, upload_id: &str) -> S3Result<Vec<Part>> {
        Ok(sqlx::query_as::<_, Part>(
            "SELECT part_number, size, etag, chunks, created_at FROM multipart_parts WHERE upload_id = ? ORDER BY part_number",
        )
        .bind(upload_id)
        .fetch_all(&self.db)
        .await?)
    }

    pub async fn list_uploads(&self, user_id: &str, bucket: &str) -> S3Result<Vec<Upload>> {
        self.require_bucket(user_id, bucket).await?;
        Ok(sqlx::query_as::<_, Upload>(
            "SELECT * FROM multipart_uploads WHERE bucket = ? AND user_id = ? ORDER BY key, created_at",
        )
        .bind(bucket)
        .bind(user_id)
        .fetch_all(&self.db)
        .await?)
    }

    pub async fn complete_upload(
        self: &Arc<Self>,
        upload: &Upload,
        requested: &[(i64, String)],
    ) -> S3Result<ObjectMeta> {
        if requested.is_empty() {
            return Err(S3Error::new(
                StatusCode::BAD_REQUEST,
                "MalformedXML",
                "You must specify at least one part",
            ));
        }
        // Parts are read, the object committed and the upload removed in one transaction, so a
        // concurrent part re-upload or abort can't delete chunks the new object points at.
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let (exists,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM multipart_uploads WHERE upload_id = ?")
                .bind(&upload.upload_id)
                .fetch_one(&mut *tx)
                .await?;
        if exists == 0 {
            return Err(S3Error::no_such_upload());
        }
        let parts: HashMap<i64, Part> = sqlx::query_as::<_, Part>(
            "SELECT part_number, size, etag, chunks, created_at FROM multipart_parts WHERE upload_id = ?",
        )
        .bind(&upload.upload_id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|p| (p.part_number, p))
        .collect();
        let mut chunks = Vec::new();
        let mut size = 0i64;
        let mut prev = 0i64;
        for (number, etag) in requested {
            if *number <= prev {
                return Err(S3Error::new(
                    StatusCode::BAD_REQUEST,
                    "InvalidPartOrder",
                    "The list of parts was not in ascending order.",
                ));
            }
            prev = *number;
            let part = parts
                .get(number)
                .filter(|p| p.etag == etag.trim_matches('"'))
                .ok_or_else(|| {
                    S3Error::new(
                        StatusCode::BAD_REQUEST,
                        "InvalidPart",
                        "One or more of the specified parts could not be found.",
                    )
                })?;
            size += part.size;
            chunks.extend(part.chunk_list());
        }
        let etag = multipart_etag(requested);
        let new = NewObject {
            content_type: upload.content_type.clone(),
            metadata: serde_json::from_str(&upload.metadata).unwrap_or_default(),
        };
        sqlx::query("DELETE FROM multipart_uploads WHERE upload_id = ?")
            .bind(&upload.upload_id)
            .execute(&mut *tx)
            .await?;
        let meta =
            Self::insert_object(
                &mut tx,
                &upload.user_id,
                &upload.bucket,
                &upload.key,
                size,
                &etag,
                &new,
                &chunks,
            )
            .await?;
        tx.commit().await?;

        let used: std::collections::HashSet<i64> = requested.iter().map(|(n, _)| *n).collect();
        let unused: Vec<Chunk> = parts
            .values()
            .filter(|p| !used.contains(&p.part_number))
            .flat_map(|p| p.chunk_list())
            .collect();
        self.delete_chunks_later(unused);
        Ok(meta)
    }

    pub async fn abort_upload(&self, user_id: &str, bucket: &str, upload_id: &str) -> S3Result<()> {
        self.require_bucket(user_id, bucket).await?;
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let parts = sqlx::query_as::<_, Part>(
            "SELECT part_number, size, etag, chunks, created_at FROM multipart_parts WHERE upload_id = ?",
        )
        .bind(upload_id)
        .fetch_all(&mut *tx)
        .await?;
        let res = sqlx::query(
            "DELETE FROM multipart_uploads WHERE upload_id = ? AND bucket = ? AND user_id = ?",
        )
        .bind(upload_id)
        .bind(bucket)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            return Err(S3Error::no_such_upload());
        }
        tx.commit().await?;
        let chunks: Vec<Chunk> = parts.iter().flat_map(|p| p.chunk_list()).collect();
        self.delete_chunks_now(&chunks).await;
        Ok(())
    }

    pub async fn refresh_quota(&self, account: &Account) {
        match self.drive.quota(account).await {
            Ok(q) => {
                let _ = sqlx::query(
                    "UPDATE accounts SET quota_total = COALESCE(?, CASE WHEN kind = 'local' THEN quota_total END), quota_used = ?, quota_checked_at = ?, last_error = NULL WHERE id = ?",
                )
                .bind(q.total)
                .bind(q.used)
                .bind(now())
                .bind(&account.id)
                .execute(&self.db)
                .await;
            }
            Err(e) => {
                tracing::warn!(account = %account.email, "quota refresh failed: {e:#}");
                let _ = sqlx::query(
                    "UPDATE accounts SET last_error = ?, quota_checked_at = ? WHERE id = ?",
                )
                .bind(format!("{e:#}"))
                .bind(now())
                .bind(&account.id)
                .execute(&self.db)
                .await;
            }
        }
    }

    pub async fn refresh_all_quotas(&self) {
        if let Ok(accounts) = self.accounts().await {
            for account in accounts {
                self.refresh_quota(&account).await;
            }
        }
    }

    /// Bytes this service has stored on the account, including parts of unfinished multipart uploads.
    pub async fn stored_on_account(&self, account_id: &str) -> S3Result<(i64, i64)> {
        let (objects, bytes): (i64, Option<i64>) =
            sqlx::query_as("SELECT COUNT(*), SUM(size) FROM chunks WHERE account_id = ?")
                .bind(account_id)
                .fetch_one(&self.db)
                .await?;
        let (part_bytes,): (Option<i64>,) = sqlx::query_as(
            "SELECT SUM(json_extract(c.value, '$.size')) FROM multipart_parts p, json_each(p.chunks) c WHERE json_extract(c.value, '$.account_id') = ?",
        )
        .bind(account_id)
        .fetch_one(&self.db)
        .await?;
        Ok((objects, bytes.unwrap_or(0) + part_bytes.unwrap_or(0)))
    }
}

/// S3's multipart ETag: MD5 over the concatenated binary part MD5s, suffixed with the part count.
pub fn multipart_etag(parts: &[(i64, String)]) -> String {
    let mut md5s = Md5::new();
    for (_, etag) in parts {
        md5s.update(hex::decode(etag.trim_matches('"')).unwrap_or_default());
    }
    format!("{}-{}", hex::encode(md5s.finalize()), parts.len())
}

pub fn validate_key(key: &str) -> S3Result<()> {
    if key.is_empty() || key.len() > 1024 {
        return Err(S3Error::new(
            StatusCode::BAD_REQUEST,
            "KeyTooLongError",
            "Your key is too long or empty.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{TryStreamExt, stream};
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use std::str::FromStr;

    async fn setup_test_storage() -> (Arc<Storage>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("gdrive-s3-test-{}", uuid::Uuid::new_v4().simple()));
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
        let drive = Arc::new(Drive::new(None, Some(dir.clone())));
        (Arc::new(Storage::new(db, drive)), dir)
    }

    async fn seed_user_with_local_account(storage: &Storage, user_id: &str, email: &str) {
        let ts = now();
        sqlx::query(
            "INSERT INTO users (id, email, name, password_hash, role, disabled, created_at)
             VALUES (?, ?, ?, 'hash', 'user', 0, ?)",
        )
        .bind(user_id)
        .bind(email)
        .bind(user_id)
        .bind(ts)
        .execute(&storage.db)
        .await
        .unwrap();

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
        acc.folder_id = storage.drive.create_root_folder(&acc).await.unwrap();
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
        .execute(&storage.db)
        .await
        .unwrap();
    }

    fn body(data: &'static [u8]) -> ByteStream {
        Box::pin(stream::once(async move { Ok(Bytes::from_static(data)) }))
    }

    fn plain() -> NewObject {
        NewObject {
            content_type: "text/plain".into(),
            metadata: BTreeMap::new(),
        }
    }

    async fn set_bandwidth_cap(storage: &Storage, bytes: i64) {
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        )
        .bind(BANDWIDTH_CAP_KEY)
        .bind(bytes.to_string())
        .execute(&storage.db)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bandwidth_counts_up_and_down() {
        let (storage, _dir) = setup_test_storage().await;
        seed_user_with_local_account(&storage, "alice", "alice@example.com").await;
        storage.create_bucket("alice", "bkt").await.unwrap();
        let meta = storage
            .put_object("alice", "bkt", "k", 5, body(b"hello"), None, plain())
            .await
            .unwrap();
        let (up, down) = storage.bandwidth_usage("alice", &current_month()).await;
        assert_eq!((up, down), (5, 0));
        let stream = storage.open(&meta, 0, 4).await.unwrap();
        let got: Vec<Bytes> = stream.try_collect().await.unwrap();
        assert_eq!(got.concat(), b"hello");
        let (up, down) = storage.bandwidth_usage("alice", &current_month()).await;
        assert_eq!((up, down), (5, 5));
        // A partial range counts only the bytes in the range.
        let stream = storage.open(&meta, 1, 2).await.unwrap();
        let _: Vec<Bytes> = stream.try_collect().await.unwrap();
        let (_, down) = storage.bandwidth_usage("alice", &current_month()).await;
        assert_eq!(down, 7);
    }

    #[tokio::test]
    async fn bandwidth_cap_blocks_transfers_when_reached() {
        let (storage, _dir) = setup_test_storage().await;
        seed_user_with_local_account(&storage, "alice", "alice@example.com").await;
        storage.create_bucket("alice", "bkt").await.unwrap();
        set_bandwidth_cap(&storage, 10).await;
        let meta = storage
            .put_object("alice", "bkt", "k", 6, body(b"123456"), None, plain())
            .await
            .unwrap();
        // 6 up + 4 down = 10 = cap: further transfers are rejected.
        let stream = storage.open(&meta, 0, 3).await.unwrap();
        let _: Vec<Bytes> = stream.try_collect().await.unwrap();
        let err = storage
            .put_object("alice", "bkt", "k2", 1, body(b"x"), None, plain())
            .await
            .expect_err("upload over the cap must fail");
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert!(err.message.contains("test phase"), "message: {}", err.message);
        let err = match storage.open(&meta, 0, 0).await {
            Ok(_) => panic!("download over the cap must fail"),
            Err(e) => e,
        };
        assert_eq!(err.status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn bandwidth_cap_exempts_admins() {
        let (storage, _dir) = setup_test_storage().await;
        seed_user_with_local_account(&storage, "alice", "alice@example.com").await;
        sqlx::query("UPDATE users SET role = 'admin' WHERE id = 'alice'")
            .execute(&storage.db)
            .await
            .unwrap();
        storage.create_bucket("alice", "bkt").await.unwrap();
        set_bandwidth_cap(&storage, 1).await;
        // Far over the 1-byte cap, but admins are exempt.
        storage
            .put_object("alice", "bkt", "k", 5, body(b"hello"), None, plain())
            .await
            .unwrap();
        let meta = storage.head_object("bkt", "k").await.unwrap();
        let stream = storage.open(&meta, 0, 4).await.unwrap();
        let got: Vec<Bytes> = stream.try_collect().await.unwrap();
        assert_eq!(got.concat(), b"hello");
    }

    #[tokio::test]
    async fn bandwidth_usage_is_keyed_by_month() {
        let (storage, _dir) = setup_test_storage().await;
        seed_user_with_local_account(&storage, "alice", "alice@example.com").await;
        storage.create_bucket("alice", "bkt").await.unwrap();
        storage
            .put_object("alice", "bkt", "k", 4, body(b"data"), None, plain())
            .await
            .unwrap();
        // Current month holds the bytes; any other month reads zero, so a new
        // month starts every user from a clean slate.
        let (up, _) = storage.bandwidth_usage("alice", &current_month()).await;
        assert_eq!(up, 4);
        assert_eq!(storage.bandwidth_usage("alice", "1999-01").await, (0, 0));
        assert_eq!(storage.bandwidth_usage("alice", "2999-12").await, (0, 0));
    }


    #[tokio::test]
    async fn replaced_chunks_wait_for_gc() {
        let (storage, dir) = setup_test_storage().await;
        seed_user_with_local_account(&storage, "alice", "alice@example.com").await;
        storage.create_bucket("alice", "bkt").await.unwrap();
        let first = storage
            .put_object("alice", "bkt", "k", 3, body(b"one"), None, plain())
            .await
            .unwrap();
        let download = storage.open(&first, 0, 2).await.unwrap();
        storage
            .put_object("alice", "bkt", "k", 3, body(b"two"), None, plain())
            .await
            .unwrap();
        storage.run_gc().await;

        // The download opened before the overwrite still reads the old version.
        let old: Vec<Bytes> = download.try_collect().await.unwrap();
        assert_eq!(old.concat(), b"one");

        let (queued, file_id): (i64, String) =
            sqlx::query_as("SELECT COUNT(*), MAX(file_id) FROM chunk_gc")
                .fetch_one(&storage.db)
                .await
                .unwrap();
        assert_eq!(queued, 1);
        let account = storage.accounts().await.unwrap().remove(0);

        sqlx::query("UPDATE chunk_gc SET delete_after = 0")
            .execute(&storage.db)
            .await
            .unwrap();
        storage.run_gc().await;
        let (queued,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM chunk_gc")
            .fetch_one(&storage.db)
            .await
            .unwrap();
        assert_eq!(queued, 0);
        assert!(storage.drive.download(&account, &file_id, None).await.is_err());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn completed_upload_rejects_late_parts_and_second_complete() {
        let (storage, dir) = setup_test_storage().await;
        seed_user_with_local_account(&storage, "alice", "alice@example.com").await;
        storage.create_bucket("alice", "bkt").await.unwrap();
        let id = storage.create_upload("alice", "bkt", "k", plain()).await.unwrap();
        let upload = storage.get_upload("alice", "bkt", "k", &id).await.unwrap();
        let e1 = storage.upload_part(&upload, 1, 3, body(b"abc"), None).await.unwrap();
        let e2 = storage.upload_part(&upload, 2, 3, body(b"def"), None).await.unwrap();
        let parts = vec![(1, e1), (2, e2)];
        let meta = storage.complete_upload(&upload, &parts).await.unwrap();
        assert_eq!(meta.etag, multipart_etag(&parts));
        assert_eq!(meta.size, 6);

        let again = storage.complete_upload(&upload, &parts).await.unwrap_err();
        assert_eq!(again.code, "NoSuchUpload");
        assert!(storage.upload_part(&upload, 3, 3, body(b"ghi"), None).await.is_err());
        assert_eq!(
            storage.abort_upload("alice", "bkt", &id).await.unwrap_err().code,
            "NoSuchUpload"
        );

        let data: Vec<Bytes> = storage
            .open(&meta, 0, 5)
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        assert_eq!(data.concat(), b"abcdef");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn upload_never_lands_in_a_recreated_bucket_of_another_user() {
        let (storage, dir) = setup_test_storage().await;
        seed_user_with_local_account(&storage, "alice", "alice@example.com").await;
        seed_user_with_local_account(&storage, "bob", "bob@example.com").await;
        storage.create_bucket("alice", "bkt").await.unwrap();
        let id = storage.create_upload("alice", "bkt", "k", plain()).await.unwrap();
        let upload = storage.get_upload("alice", "bkt", "k", &id).await.unwrap();
        let e1 = storage.upload_part(&upload, 1, 3, body(b"abc"), None).await.unwrap();

        // Simulates the bucket disappearing while the upload is still in flight.
        sqlx::query("DELETE FROM buckets WHERE name = 'bkt'")
            .execute(&storage.db)
            .await
            .unwrap();
        storage.create_bucket("bob", "bkt").await.unwrap();

        let err = storage.complete_upload(&upload, &[(1, e1)]).await.unwrap_err();
        assert_eq!(err.code, "NoSuchBucket");
        let listing = storage.list_objects("bob", "bkt", "", None, None, 10).await.unwrap();
        assert!(listing.objects.is_empty());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn multi_tenant_bucket_and_drive_isolation() {
        let (storage, dir) = setup_test_storage().await;
        seed_user_with_local_account(&storage, "alice", "alice@example.com").await;
        seed_user_with_local_account(&storage, "bob", "bob@example.com").await;

        storage.create_bucket("alice", "shared-name").await.unwrap();
        // Same user creating same bucket -> BucketAlreadyOwnedByYou
        let own_err = storage.create_bucket("alice", "shared-name").await.unwrap_err();
        assert_eq!(own_err.code, "BucketAlreadyOwnedByYou");

        // Different user creating same bucket -> BucketAlreadyExists
        let taken_err = storage.create_bucket("bob", "shared-name").await.unwrap_err();
        assert_eq!(taken_err.code, "BucketAlreadyExists");

        // Bob cannot list or access Alice's bucket
        assert!(storage.list_buckets("bob").await.unwrap().is_empty());
        let deny_err = storage
            .list_objects("bob", "shared-name", "", None, None, 100)
            .await
            .unwrap_err();
        assert_eq!(deny_err.code, "AccessDenied");

        // Alice uploads an object -> stored strictly on Alice's account, not Bob's
        let payload = Bytes::from_static(b"hello multi-tenant saas");
        let stream: ByteStream = Box::pin(stream::once(async move { Ok(payload) }));
        storage
            .put_object(
                "alice",
                "shared-name",
                "notes.txt",
                23,
                stream,
                None,
                NewObject {
                    content_type: "text/plain".into(),
                    metadata: BTreeMap::new(),
                },
            )
            .await
            .unwrap();

        let (_, alice_bytes) = storage.stored_on_account("acc-alice").await.unwrap();
        let (_, bob_bytes) = storage.stored_on_account("acc-bob").await.unwrap();
        assert_eq!(alice_bytes, 23);
        assert_eq!(bob_bytes, 0);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn move_file_folder_conflict_subtree_and_cross_tenant() {
        let (storage,_dir)=setup_test_storage().await;
        seed_user_with_local_account(&storage,"alice","alice@example.com").await;
        seed_user_with_local_account(&storage,"bob","bob@example.com").await;
        storage.create_bucket("alice","bkt").await.unwrap();
        storage.put_object("alice","bkt","a/f.txt",3,body(b"abc"),None,plain()).await.unwrap();
        storage.put_object("alice","bkt","a/g.txt",3,body(b"def"),None,plain()).await.unwrap();
        storage.put_object("alice","bkt","exists.txt",1,body(b"x"),None,plain()).await.unwrap();
        // folder prefix move
        assert_eq!(storage.move_objects("alice","bkt","a/","projects/a/",false).await.unwrap(),2);
        assert!(storage.head_object("bkt","projects/a/f.txt").await.is_ok());
        // conflict 409
        let e=storage.move_objects("alice","bkt","projects/a/f.txt","exists.txt",false).await.unwrap_err();
        assert_eq!(e.status,StatusCode::CONFLICT);
        // overwrite ok
        storage.move_objects("alice","bkt","projects/a/f.txt","exists.txt",true).await.unwrap();
        // subtree refuse
        let e=storage.move_objects("alice","bkt","projects/","projects/inner/",false).await.unwrap_err();
        assert_eq!(e.status,StatusCode::BAD_REQUEST);
        // cross-tenant denied
        assert!(storage.move_objects("bob","bkt","exists.txt","y.txt",false).await.is_err());
        // missing source
        assert!(storage.move_objects("alice","bkt","nope.txt","y.txt",false).await.is_err());
    }
}
