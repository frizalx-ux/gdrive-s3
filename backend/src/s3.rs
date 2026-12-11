use std::{collections::BTreeMap, fmt::Write as _};

use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::Engine;
use futures::StreamExt;
use serde::Deserialize;

use crate::{
    body,
    drive::ByteStream,
    error::{S3Error, S3Result},
    sigv4::{self, Payload, RequestParts},
    state::AppState,
    storage::{self, NewObject, ObjectMeta},
    util::{http_date, iso8601, now, xml_escape},
};

const NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";
const MAX_XML_BODY: usize = 4 * 1024 * 1024;

/// Headers that are persisted with an object and replayed on GET/HEAD.
const STORED_HEADERS: [&str; 5] = [
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "expires",
];

struct Ctx {
    user_id: String,
    user_email: String,
    method: Method,
    bucket: Option<String>,
    key: Option<String>,
    query: Vec<(String, String)>,
    headers: HeaderMap,
    payload: Payload,
    chunk_signer: Option<sigv4::ChunkSigner>,
    /// True only for an anonymous read of an object in a PUBLIC_BUCKETS
    /// bucket (see `is_anonymous_public_read`). Skips the owner check in
    /// `get_object`; every other operation still requires authentication.
    public: bool,
    // Body isn't Sync; the mutex lets &Ctx be held across awaits.
    body: std::sync::Mutex<Option<Body>>,
}

impl Ctx {
    fn q(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    fn has(&self, name: &str) -> bool {
        self.query.iter().any(|(k, _)| k == name)
    }
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    fn body_len(&self) -> S3Result<u64> {
        let (name, msg) = match self.payload {
            Payload::Chunked => (
                "x-amz-decoded-content-length",
                "x-amz-decoded-content-length is required",
            ),
            _ => (
                "content-length",
                "You must provide the Content-Length HTTP header.",
            ),
        };
        self.header(name)
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| S3Error::new(StatusCode::LENGTH_REQUIRED, "MissingContentLength", msg))
    }

    fn raw_body(&mut self) -> ByteStream {
        let raw = body::from_axum(self.body.lock().unwrap().take().unwrap_or_default());
        match &self.payload {
            Payload::Chunked => body::decode_aws_chunked(raw, self.chunk_signer.take()),
            _ => raw,
        }
    }

    /// Returns the decoded body stream, its exact length and the hash to verify it against.
    fn take_body(&mut self) -> S3Result<(ByteStream, u64, Option<String>)> {
        let len = self.body_len()?;
        let sha = match &self.payload {
            Payload::Sha256(h) => Some(h.clone()),
            _ => None,
        };
        Ok((self.raw_body(), len, sha))
    }

    async fn read_small_body(&mut self) -> S3Result<Vec<u8>> {
        let len = self.body_len().ok();
        if len.is_some_and(|len| len as usize > MAX_XML_BODY) {
            return Err(S3Error::invalid_request("Request body is too large"));
        }
        let mut stream = match len {
            Some(len) => {
                let sha = match &self.payload {
                    Payload::Sha256(h) => Some(h.clone()),
                    _ => None,
                };
                body::hashing(self.raw_body(), len, sha).0
            }
            None => self.raw_body(),
        };
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| S3Error::invalid_request(e.to_string()))?;
            buf.extend_from_slice(&chunk);
            if buf.len() > MAX_XML_BODY {
                return Err(S3Error::invalid_request("Request body is too large"));
            }
        }
        Ok(buf)
    }

    fn new_object(&self) -> NewObject {
        let content_type = self
            .header("content-type")
            .filter(|v| !v.is_empty())
            .unwrap_or("application/octet-stream")
            .to_string();
        let mut metadata = BTreeMap::new();
        for (name, value) in &self.headers {
            let name = name.as_str();
            if name.starts_with("x-amz-meta-") || STORED_HEADERS.contains(&name) {
                if name == "content-encoding" {
                    // aws-chunked is transport framing, not part of the stored object.
                    let v: Vec<&str> = value
                        .to_str()
                        .unwrap_or("")
                        .split(',')
                        .map(str::trim)
                        .filter(|v| !v.is_empty() && *v != "aws-chunked")
                        .collect();
                    if !v.is_empty() {
                        metadata.insert(name.to_string(), v.join(","));
                    }
                    continue;
                }
                if let Ok(v) = value.to_str() {
                    metadata.insert(name.to_string(), v.to_string());
                }
            }
        }
        NewObject {
            content_type,
            metadata,
        }
    }
}

fn xml(status: StatusCode, body: String) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/xml")],
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{body}"),
    )
        .into_response()
}

fn etag(e: &str) -> String {
    format!("\"{e}\"")
}

fn split_target(
    state: &AppState,
    headers: &HeaderMap,
    path: &str,
) -> (Option<String>, Option<String>) {
    let path = path.trim_start_matches('/');
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(|h| h.split(':').next().unwrap_or(h).to_ascii_lowercase());
    if let (Some(domain), Some(host)) = (&state.cfg.s3_domain, host)
        && let Some(bucket) = host.strip_suffix(&format!(".{domain}"))
    {
        let key = sigv4::decode(path);
        return (Some(bucket.to_string()), (!key.is_empty()).then_some(key));
    }
    let (bucket, key) = match path.split_once('/') {
        Some((b, k)) => (b, Some(k)),
        None => (path, None),
    };
    let bucket = sigv4::decode(bucket);
    let key = key.map(sigv4::decode).filter(|k| !k.is_empty());
    ((!bucket.is_empty()).then_some(bucket), key)
}

async fn authenticate(
    state: &AppState,
    req: &axum::http::request::Parts,
) -> S3Result<(String, String, Payload, Option<sigv4::ChunkSigner>)> {
    let parts = RequestParts {
        method: req.method.as_str(),
        raw_path: req.uri.path(),
        raw_query: req.uri.query().unwrap_or(""),
        headers: &req.headers,
    };
    let auth = sigv4::parse(&parts, now())?;
    let row: Option<(String, String, String, bool)> = sqlx::query_as(
        "SELECT k.secret_key, u.id, u.email, u.disabled
         FROM access_keys k
         JOIN users u ON u.id = k.user_id
         WHERE k.access_key = ?",
    )
    .bind(&auth.access_key)
    .fetch_optional(&state.storage.db)
    .await?;
    let Some((secret, user_id, user_email, disabled)) = row else {
        return Err(S3Error::new(
            StatusCode::FORBIDDEN,
            "InvalidAccessKeyId",
            "The AWS Access Key Id you provided does not exist in our records.",
        ));
    };
    sigv4::verify(&auth, &secret, &parts)?;
    if disabled {
        return Err(S3Error::access_denied("Your account has been disabled."));
    }
    let signer = sigv4::ChunkSigner::new(&auth, &secret);
    Ok((user_id, user_email, auth.payload(), signer))
}

/// Query parameters an anonymous public read may carry: the S3
/// `response-*` header overrides only. Anything else (tagging, uploadId,
/// list params, presigned-auth params, ...) requires authentication.
const PUBLIC_QUERY_PARAMS: [&str; 6] = [
    "response-content-type",
    "response-content-disposition",
    "response-content-encoding",
    "response-content-language",
    "response-cache-control",
    "response-expires",
];

/// Decides whether a request may proceed without SigV4 authentication as
/// an anonymous read of a public bucket object. Deliberately narrow:
/// GET/HEAD only, an object key must be present (no bucket listing or
/// bucket HEAD), the bucket name must match a `PUBLIC_BUCKETS` entry
/// exactly (case-sensitive, already URL-decoded by `split_target`, so
/// `music%2f..%2fdocuments` decodes to a non-matching name and
/// `music/../documents` resolves to bucket `music` with a literal key
/// that simply does not exist), and the request must carry no
/// Authorization header and no non-allowlisted query parameter.
fn is_anonymous_public_read(
    public_buckets: &[String],
    method: &Method,
    bucket: Option<&str>,
    key: Option<&str>,
    has_authorization: bool,
    query: &[(String, String)],
) -> bool {
    if public_buckets.is_empty() || has_authorization {
        return false;
    }
    if *method != Method::GET && *method != Method::HEAD {
        return false;
    }
    let (Some(bucket), Some(_key)) = (bucket, key) else {
        return false;
    };
    if !public_buckets.iter().any(|b| b == bucket) {
        return false;
    }
    query
        .iter()
        .all(|(k, _)| PUBLIC_QUERY_PARAMS.contains(&k.as_str()))
}

pub async fn handle(State(state): State<AppState>, req: Request) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let result = async {
        let (parts, body) = req.into_parts();
        let (bucket, key) = split_target(&state, &parts.headers, &path);
        let query = sigv4::parse_query(parts.uri.query().unwrap_or(""));
        let public = is_anonymous_public_read(
            &state.cfg.public_buckets,
            &parts.method,
            bucket.as_deref(),
            key.as_deref(),
            parts.headers.contains_key(header::AUTHORIZATION),
            &query,
        );
        let (user_id, user_email, payload, chunk_signer) = if public {
            (
                "anonymous".to_string(),
                String::new(),
                Payload::Unsigned,
                None,
            )
        } else {
            authenticate(&state, &parts).await?
        };
        let ctx = Ctx {
            user_id,
            user_email,
            method: parts.method,
            bucket,
            key,
            query,
            headers: parts.headers,
            payload,
            chunk_signer,
            public,
            body: std::sync::Mutex::new(Some(body)),
        };
        dispatch(&state, ctx).await
    }
    .await;
    match result {
        Ok(resp) => resp,
        Err(err) => {
            if err.status.is_server_error() {
                tracing::error!(%method, %path, "{err}");
            } else {
                tracing::debug!(%method, %path, "{err}");
            }
            if method == Method::HEAD {
                return err.status.into_response();
            }
            err.into_response()
        }
    }
}

async fn dispatch(state: &AppState, mut ctx: Ctx) -> S3Result<Response> {
    let Some(bucket) = ctx.bucket.clone() else {
        return match ctx.method {
            Method::GET => list_buckets(state, &ctx).await,
            _ => Err(S3Error::not_implemented()),
        };
    };
    let Some(key) = ctx.key.clone() else {
        return bucket_op(state, &mut ctx, &bucket).await;
    };
    let storage = &state.storage;

    match ctx.method.clone() {
        Method::PUT if ctx.has("uploadId") => {
            if ctx.header("x-amz-copy-source").is_some() {
                return Err(S3Error::not_implemented());
            }
            let upload = storage
                .get_upload(&ctx.user_id, &bucket, &key, ctx.q("uploadId").unwrap())
                .await?;
            let part: i64 = ctx
                .q("partNumber")
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| S3Error::invalid_argument("partNumber is required"))?;
            let (stream, len, sha) = ctx.take_body()?;
            let tag = storage.upload_part(&upload, part, len, stream, sha).await?;
            Ok((StatusCode::OK, [(header::ETAG, etag(&tag))]).into_response())
        }
        Method::PUT if ctx.header("x-amz-copy-source").is_some() => {
            copy_object(state, &ctx, &bucket, &key).await
        }
        Method::PUT if ctx.has("tagging") || ctx.has("acl") => {
            storage.require_bucket(&ctx.user_id, &bucket).await?;
            Ok(StatusCode::OK.into_response())
        }
        Method::PUT => {
            let new = ctx.new_object();
            let (stream, len, sha) = ctx.take_body()?;
            let meta = storage
                .put_object(&ctx.user_id, &bucket, &key, len, stream, sha, new)
                .await?;
            Ok((StatusCode::OK, [(header::ETAG, etag(&meta.etag))]).into_response())
        }
        Method::GET if ctx.has("uploadId") => list_parts(state, &ctx, &bucket, &key).await,
        Method::GET if ctx.has("tagging") => {
            storage.require_bucket(&ctx.user_id, &bucket).await?;
            storage.head_object(&bucket, &key).await?;
            Ok(xml(
                StatusCode::OK,
                format!("<Tagging xmlns=\"{NS}\"><TagSet></TagSet></Tagging>"),
            ))
        }
        Method::GET | Method::HEAD => get_object(state, &ctx, &bucket, &key).await,
        Method::DELETE if ctx.has("uploadId") => {
            storage
                .abort_upload(&ctx.user_id, &bucket, ctx.q("uploadId").unwrap())
                .await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Method::DELETE => {
            storage.delete_object(&ctx.user_id, &bucket, &key).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Method::POST if ctx.has("uploads") => {
            let id = storage
                .create_upload(&ctx.user_id, &bucket, &key, ctx.new_object())
                .await?;
            Ok(xml(
                StatusCode::OK,
                format!(
                    "<InitiateMultipartUploadResult xmlns=\"{NS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{id}</UploadId></InitiateMultipartUploadResult>",
                    xml_escape(&bucket),
                    xml_escape(&key)
                ),
            ))
        }
        Method::POST if ctx.has("uploadId") => {
            complete_upload(state, &mut ctx, &bucket, &key).await
        }
        _ => Err(S3Error::not_implemented()),
    }
}

async fn list_buckets(state: &AppState, ctx: &Ctx) -> S3Result<Response> {
    let mut out = format!(
        "<ListAllMyBucketsResult xmlns=\"{NS}\"><Owner><ID>{}</ID><DisplayName>{}</DisplayName></Owner><Buckets>",
        xml_escape(&ctx.user_id),
        xml_escape(&ctx.user_email)
    );
    for b in state.storage.list_buckets(&ctx.user_id).await? {
        let _ = write!(
            out,
            "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
            xml_escape(&b.name),
            iso8601(b.created_at)
        );
    }
    out.push_str("</Buckets></ListAllMyBucketsResult>");
    Ok(xml(StatusCode::OK, out))
}

async fn bucket_op(state: &AppState, ctx: &mut Ctx, bucket: &str) -> S3Result<Response> {
    let storage = &state.storage;
    match ctx.method.clone() {
        Method::PUT if ctx.query.is_empty() => {
            storage.create_bucket(&ctx.user_id, bucket).await?;
            Ok((StatusCode::OK, [(header::LOCATION, format!("/{bucket}"))]).into_response())
        }
        Method::PUT => Err(S3Error::not_implemented()),
        Method::DELETE if ctx.query.is_empty() => {
            storage.delete_bucket(&ctx.user_id, bucket).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Method::HEAD => {
            storage.require_bucket(&ctx.user_id, bucket).await?;
            Ok((
                StatusCode::OK,
                [("x-amz-bucket-region", state.cfg.region.clone())],
            )
                .into_response())
        }
        Method::POST if ctx.has("delete") => delete_objects(state, ctx, bucket).await,
        Method::GET => {
            storage.require_bucket(&ctx.user_id, bucket).await?;
            if ctx.has("location") {
                let region = if state.cfg.region == "us-east-1" {
                    String::new()
                } else {
                    state.cfg.region.clone()
                };
                return Ok(xml(
                    StatusCode::OK,
                    format!("<LocationConstraint xmlns=\"{NS}\">{region}</LocationConstraint>"),
                ));
            }
            if ctx.has("versioning") {
                return Ok(xml(
                    StatusCode::OK,
                    format!("<VersioningConfiguration xmlns=\"{NS}\"/>"),
                ));
            }
            if ctx.has("uploads") {
                return list_uploads(state, &ctx.user_id, bucket).await;
            }
            const LIST_PARAMS: [&str; 9] = [
                "list-type",
                "prefix",
                "delimiter",
                "max-keys",
                "continuation-token",
                "start-after",
                "marker",
                "encoding-type",
                "fetch-owner",
            ];
            if let Some((k, _)) = ctx
                .query
                .iter()
                .find(|(k, _)| !LIST_PARAMS.contains(&k.as_str()))
            {
                tracing::debug!("unsupported bucket subresource {k}");
                return Err(S3Error::not_implemented());
            }
            list_objects(state, ctx, bucket).await
        }
        _ => Err(S3Error::not_implemented()),
    }
}

async fn list_objects(state: &AppState, ctx: &Ctx, bucket: &str) -> S3Result<Response> {
    let v2 = ctx.q("list-type") == Some("2");
    let prefix = ctx.q("prefix").unwrap_or("");
    let delimiter = ctx.q("delimiter").filter(|d| !d.is_empty());
    let max_keys = ctx
        .q("max-keys")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1000)
        .min(1000);
    let url_encode = ctx.q("encoding-type") == Some("url");
    let enc = |s: &str| {
        if url_encode {
            sigv4::uri_encode(s, true)
        } else {
            xml_escape(s)
        }
    };
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let after = if v2 {
        match ctx.q("continuation-token") {
            Some(token) => Some(
                b64.decode(token)
                    .ok()
                    .and_then(|v| String::from_utf8(v).ok())
                    .ok_or_else(|| {
                        S3Error::invalid_argument("The continuation token provided is incorrect")
                    })?,
            ),
            None => ctx.q("start-after").map(str::to_string),
        }
    } else {
        ctx.q("marker").map(str::to_string)
    };
    let listing = state
        .storage
        .list_objects(&ctx.user_id, bucket, prefix, delimiter, after.as_deref(), max_keys)
        .await?;

    let mut out = format!(
        "<ListBucketResult xmlns=\"{NS}\"><Name>{}</Name><Prefix>{}</Prefix>",
        xml_escape(bucket),
        enc(prefix)
    );
    if let Some(d) = delimiter {
        let _ = write!(out, "<Delimiter>{}</Delimiter>", enc(d));
    }
    let _ = write!(
        out,
        "<MaxKeys>{max_keys}</MaxKeys><IsTruncated>{}</IsTruncated>",
        listing.truncated
    );
    if url_encode {
        out.push_str("<EncodingType>url</EncodingType>");
    }
    if v2 {
        let _ = write!(
            out,
            "<KeyCount>{}</KeyCount>",
            listing.objects.len() + listing.prefixes.len()
        );
        if let Some(t) = ctx.q("continuation-token") {
            let _ = write!(
                out,
                "<ContinuationToken>{}</ContinuationToken>",
                xml_escape(t)
            );
        }
        if let Some(s) = ctx.q("start-after") {
            let _ = write!(out, "<StartAfter>{}</StartAfter>", enc(s));
        }
        if let Some(next) = &listing.next_marker {
            let _ = write!(
                out,
                "<NextContinuationToken>{}</NextContinuationToken>",
                b64.encode(next)
            );
        }
    } else {
        let _ = write!(
            out,
            "<Marker>{}</Marker>",
            enc(ctx.q("marker").unwrap_or(""))
        );
        if let (Some(next), Some(_)) = (&listing.next_marker, delimiter) {
            let _ = write!(out, "<NextMarker>{}</NextMarker>", enc(next));
        }
    }
    for o in &listing.objects {
        let _ = write!(
            out,
            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass>",
            enc(&o.key),
            iso8601(o.last_modified),
            o.etag,
            o.size
        );
        if !v2 || ctx.q("fetch-owner") == Some("true") {
            let _ = write!(
                out,
                "<Owner><ID>{}</ID><DisplayName>{}</DisplayName></Owner>",
                xml_escape(&ctx.user_id),
                xml_escape(&ctx.user_email)
            );
        }
        out.push_str("</Contents>");
    }
    for p in &listing.prefixes {
        let _ = write!(
            out,
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            enc(p)
        );
    }
    out.push_str("</ListBucketResult>");
    Ok(xml(StatusCode::OK, out))
}

pub(crate) fn parse_range(header: &str, size: u64) -> S3Result<Option<(u64, u64)>> {
    let invalid = || {
        S3Error::new(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "InvalidRange",
            "The requested range is not satisfiable",
        )
    };
    let Some(spec) = header.trim().strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') {
        return Ok(None);
    }
    let (a, b) = spec.split_once('-').ok_or_else(invalid)?;
    let (start, end) = match (a.trim(), b.trim()) {
        ("", n) => {
            let n: u64 = n.parse().map_err(|_| invalid())?;
            if n == 0 {
                return Err(invalid());
            }
            (size.saturating_sub(n), size.saturating_sub(1))
        }
        (s, "") => (s.parse().map_err(|_| invalid())?, size.saturating_sub(1)),
        (s, e) => {
            let s: u64 = s.parse().map_err(|_| invalid())?;
            let e: u64 = e.parse().map_err(|_| invalid())?;
            if e < s {
                return Ok(None);
            }
            (s, e.min(size.saturating_sub(1)))
        }
    };
    if size == 0 || start >= size {
        return Err(invalid());
    }
    Ok(Some((start, end)))
}

fn object_headers(meta: &ObjectMeta, ctx: &Ctx) -> HeaderMap {
    let mut h = HeaderMap::new();
    let mut set = |name: &str, value: &str| {
        if let (Ok(n), Ok(v)) = (
            header::HeaderName::try_from(name),
            HeaderValue::from_str(value),
        ) {
            h.insert(n, v);
        }
    };
    set("content-type", &meta.content_type);
    set("etag", &etag(&meta.etag));
    set("last-modified", &http_date(meta.last_modified));
    set("accept-ranges", "bytes");
    for (k, v) in meta.metadata_map() {
        set(&k, &v);
    }
    for (param, name) in [
        ("response-content-type", "content-type"),
        ("response-content-disposition", "content-disposition"),
        ("response-content-encoding", "content-encoding"),
        ("response-content-language", "content-language"),
        ("response-cache-control", "cache-control"),
        ("response-expires", "expires"),
    ] {
        if let Some(v) = ctx.q(param) {
            set(name, v);
        }
    }
    h
}

fn parse_http_date(s: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc2822(s)
        .ok()
        .map(|d| d.timestamp())
}

fn check_conditions(meta: &ObjectMeta, ctx: &Ctx) -> S3Result<Option<Response>> {
    let tag = etag(&meta.etag);
    let matches = |v: &str| {
        v.split(',')
            .any(|t| t.trim() == "*" || t.trim() == tag || t.trim() == meta.etag)
    };
    if let Some(v) = ctx.header("if-match") {
        if !matches(v) {
            return Err(S3Error::new(
                StatusCode::PRECONDITION_FAILED,
                "PreconditionFailed",
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
    } else if let Some(ts) = ctx.header("if-unmodified-since").and_then(parse_http_date)
        && meta.last_modified > ts
    {
        return Err(S3Error::new(
            StatusCode::PRECONDITION_FAILED,
            "PreconditionFailed",
            "At least one of the pre-conditions you specified did not hold",
        ));
    }
    if let Some(v) = ctx.header("if-none-match") {
        if matches(v) {
            return Ok(Some(
                (StatusCode::NOT_MODIFIED, [(header::ETAG, tag)]).into_response(),
            ));
        }
    } else if let Some(ts) = ctx.header("if-modified-since").and_then(parse_http_date)
        && meta.last_modified <= ts
    {
        return Ok(Some(
            (StatusCode::NOT_MODIFIED, [(header::ETAG, tag)]).into_response(),
        ));
    }
    Ok(None)
}

async fn get_object(state: &AppState, ctx: &Ctx, bucket: &str, key: &str) -> S3Result<Response> {
    let storage = &state.storage;
    // Anonymous public reads were already gated to a PUBLIC_BUCKETS bucket
    // in `handle`; there is no owner to check. Authenticated reads keep
    // the exact owner check as before.
    if !ctx.public {
        storage.require_bucket(&ctx.user_id, bucket).await?;
    }
    let meta = storage.head_object(bucket, key).await?;
    if let Some(resp) = check_conditions(&meta, ctx)? {
        return Ok(resp);
    }
    let size = meta.size as u64;
    let range = match (ctx.header("range"), ctx.q("partNumber")) {
        (Some(r), _) => parse_range(r, size)?,
        _ => None,
    };
    let mut headers = object_headers(&meta, ctx);
    let (status, start, end) = match range {
        Some((s, e)) => {
            headers.insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {s}-{e}/{size}")).unwrap(),
            );
            (StatusCode::PARTIAL_CONTENT, s, e)
        }
        None => (StatusCode::OK, 0, size.saturating_sub(1)),
    };
    let len = if size == 0 { 0 } else { end - start + 1 };
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    if ctx.method == Method::HEAD {
        return Ok((status, headers).into_response());
    }
    let stream = if len == 0 {
        Box::pin(futures::stream::empty()) as ByteStream
    } else {
        storage.open(&meta, start, end).await?
    };
    Ok((status, headers, Body::from_stream(stream)).into_response())
}

async fn copy_object(state: &AppState, ctx: &Ctx, bucket: &str, key: &str) -> S3Result<Response> {
    let storage = &state.storage;
    let source = ctx.header("x-amz-copy-source").unwrap_or("");
    let source = source.split('?').next().unwrap_or("");
    let source = sigv4::decode(source.trim_start_matches('/'));
    let (src_bucket, src_key) = source.split_once('/').ok_or_else(|| {
        S3Error::invalid_argument("Copy Source must mention the source bucket and key")
    })?;
    storage.require_bucket(&ctx.user_id, src_bucket).await?;
    let src = storage.head_object(src_bucket, src_key).await?;
    if let Some(v) = ctx.header("x-amz-copy-source-if-match")
        && v.trim_matches('"') != src.etag
    {
        return Err(S3Error::new(
            StatusCode::PRECONDITION_FAILED,
            "PreconditionFailed",
            "At least one of the pre-conditions you specified did not hold",
        ));
    }
    let replace = ctx
        .header("x-amz-metadata-directive")
        .is_some_and(|v| v.eq_ignore_ascii_case("REPLACE"));
    if !replace && src_bucket == bucket && src_key == key {
        return Err(S3Error::invalid_request(
            "This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata.",
        ));
    }
    let new = if replace {
        ctx.new_object()
    } else {
        NewObject {
            content_type: src.content_type.clone(),
            metadata: src.metadata_map(),
        }
    };
    let meta = storage.copy_object(&ctx.user_id, &src, bucket, key, new).await?;
    Ok(xml(
        StatusCode::OK,
        format!(
            "<CopyObjectResult xmlns=\"{NS}\"><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag></CopyObjectResult>",
            iso8601(meta.last_modified),
            meta.etag
        ),
    ))
}

#[derive(Deserialize)]
struct DeleteRequest {
    #[serde(rename = "Object", default)]
    objects: Vec<DeleteEntry>,
    #[serde(rename = "Quiet", default)]
    quiet: bool,
}

#[derive(Deserialize)]
struct DeleteEntry {
    #[serde(rename = "Key")]
    key: String,
}

async fn delete_objects(state: &AppState, ctx: &mut Ctx, bucket: &str) -> S3Result<Response> {
    state.storage.require_bucket(&ctx.user_id, bucket).await?;
    let raw = ctx.read_small_body().await?;
    let req: DeleteRequest = quick_xml::de::from_reader(raw.as_slice())
        .map_err(|e| S3Error::new(StatusCode::BAD_REQUEST, "MalformedXML", e.to_string()))?;
    if req.objects.len() > 1000 {
        return Err(S3Error::new(
            StatusCode::BAD_REQUEST,
            "MalformedXML",
            "At most 1000 keys can be deleted at once",
        ));
    }
    let mut out = format!("<DeleteResult xmlns=\"{NS}\">");
    for entry in req.objects {
        match state.storage.delete_object(&ctx.user_id, bucket, &entry.key).await {
            Ok(()) if !req.quiet => {
                let _ = write!(
                    out,
                    "<Deleted><Key>{}</Key></Deleted>",
                    xml_escape(&entry.key)
                );
            }
            Ok(()) => {}
            Err(e) => {
                let _ = write!(
                    out,
                    "<Error><Key>{}</Key><Code>{}</Code><Message>{}</Message></Error>",
                    xml_escape(&entry.key),
                    e.code,
                    xml_escape(&e.message)
                );
            }
        }
    }
    out.push_str("</DeleteResult>");
    Ok(xml(StatusCode::OK, out))
}

#[derive(Deserialize)]
struct CompleteRequest {
    #[serde(rename = "Part", default)]
    parts: Vec<CompletePart>,
}

#[derive(Deserialize)]
struct CompletePart {
    #[serde(rename = "PartNumber")]
    number: i64,
    #[serde(rename = "ETag")]
    etag: String,
}

async fn complete_upload(
    state: &AppState,
    ctx: &mut Ctx,
    bucket: &str,
    key: &str,
) -> S3Result<Response> {
    let upload = state
        .storage
        .get_upload(&ctx.user_id, bucket, key, ctx.q("uploadId").unwrap())
        .await;
    let raw = ctx.read_small_body().await?;
    let req: CompleteRequest = quick_xml::de::from_reader(raw.as_slice())
        .map_err(|e| S3Error::new(StatusCode::BAD_REQUEST, "MalformedXML", e.to_string()))?;
    let parts: Vec<(i64, String)> = req.parts.into_iter().map(|p| (p.number, p.etag)).collect();
    let result = match upload {
        Ok(upload) => state.storage.complete_upload(&upload, &parts).await,
        Err(e) => Err(e),
    };
    let meta = match result {
        Ok(meta) => meta,
        // A client retrying after a lost response finds the upload gone; if the object it
        // produced is there, answer as the first attempt would have.
        Err(e) if e.code == "NoSuchUpload" && !parts.is_empty() => {
            match state.storage.head_object(bucket, key).await {
                Ok(meta) if meta.etag == storage::multipart_etag(&parts) => meta,
                _ => return Err(e),
            }
        }
        Err(e) => return Err(e),
    };
    Ok(xml(
        StatusCode::OK,
        format!(
            "<CompleteMultipartUploadResult xmlns=\"{NS}\"><Location>/{}/{}</Location><Bucket>{}</Bucket><Key>{}</Key><ETag>&quot;{}&quot;</ETag></CompleteMultipartUploadResult>",
            xml_escape(bucket),
            xml_escape(&sigv4::uri_encode(key, true)),
            xml_escape(bucket),
            xml_escape(key),
            meta.etag
        ),
    ))
}

async fn list_parts(state: &AppState, ctx: &Ctx, bucket: &str, key: &str) -> S3Result<Response> {
    let upload = state
        .storage
        .get_upload(&ctx.user_id, bucket, key, ctx.q("uploadId").unwrap())
        .await?;
    let marker: i64 = ctx
        .q("part-number-marker")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let max: usize = ctx
        .q("max-parts")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000)
        .min(1000);
    let parts: Vec<_> = state
        .storage
        .list_parts(&upload.upload_id)
        .await?
        .into_iter()
        .filter(|p| p.part_number > marker)
        .collect();
    let truncated = parts.len() > max;
    let mut out = format!(
        "<ListPartsResult xmlns=\"{NS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId><PartNumberMarker>{marker}</PartNumberMarker><MaxParts>{max}</MaxParts><IsTruncated>{truncated}</IsTruncated><StorageClass>STANDARD</StorageClass>",
        xml_escape(bucket),
        xml_escape(key),
        upload.upload_id
    );
    let shown = &parts[..parts.len().min(max)];
    if let (true, Some(last)) = (truncated, shown.last()) {
        let _ = write!(
            out,
            "<NextPartNumberMarker>{}</NextPartNumberMarker>",
            last.part_number
        );
    }
    for p in shown {
        let _ = write!(
            out,
            "<Part><PartNumber>{}</PartNumber><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size></Part>",
            p.part_number,
            iso8601(p.created_at),
            p.etag,
            p.size
        );
    }
    out.push_str("</ListPartsResult>");
    Ok(xml(StatusCode::OK, out))
}

async fn list_uploads(state: &AppState, user_id: &str, bucket: &str) -> S3Result<Response> {
    let mut out = format!(
        "<ListMultipartUploadsResult xmlns=\"{NS}\"><Bucket>{}</Bucket><KeyMarker></KeyMarker><UploadIdMarker></UploadIdMarker><MaxUploads>1000</MaxUploads><IsTruncated>false</IsTruncated>",
        xml_escape(bucket)
    );
    for u in state.storage.list_uploads(user_id, bucket).await? {
        let _ = write!(
            out,
            "<Upload><Key>{}</Key><UploadId>{}</UploadId><StorageClass>STANDARD</StorageClass><Initiated>{}</Initiated></Upload>",
            xml_escape(&u.key),
            u.upload_id,
            iso8601(u.created_at)
        );
    }
    out.push_str("</ListMultipartUploadsResult>");
    Ok(xml(StatusCode::OK, out))
}

#[cfg(test)]
mod tests {
    use super::{is_anonymous_public_read, parse_range};
    use axum::http::Method;

    fn q(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn anonymous_public_read_gate() {
        let buckets = vec!["music".to_string()];
        let ok = |m: &Method, b: Option<&str>, k: Option<&str>, auth: bool, query: &[(String, String)]| {
            is_anonymous_public_read(&buckets, m, b, k, auth, query)
        };
        // Allowed: plain anonymous GET/HEAD of a public object.
        assert!(ok(&Method::GET, Some("music"), Some("manifest.json"), false, &[]));
        assert!(ok(&Method::HEAD, Some("music"), Some("track.mp3"), false, &[]));
        assert!(ok(
            &Method::GET,
            Some("music"),
            Some("track.mp3"),
            false,
            &q(&[("response-content-type", "audio/mpeg")])
        ));
        // Writes and other methods never anonymous.
        for m in [Method::PUT, Method::DELETE, Method::POST, Method::PATCH] {
            assert!(!ok(&m, Some("music"), Some("track.mp3"), false, &[]), "{m}");
        }
        // Other buckets, case variants, traversal-shaped names: no match.
        assert!(!ok(&Method::GET, Some("documents"), Some("x"), false, &[]));
        assert!(!ok(&Method::GET, Some("MUSIC"), Some("x"), false, &[]));
        assert!(!ok(&Method::GET, Some("music/../documents"), Some("x"), false, &[]));
        assert!(!ok(&Method::GET, Some("music%2f..%2fdocuments"), Some("x"), false, &[]));
        // No key = bucket listing / bucket HEAD: denied.
        assert!(!ok(&Method::GET, Some("music"), None, false, &[]));
        assert!(!ok(&Method::HEAD, Some("music"), None, false, &[]));
        assert!(!ok(&Method::GET, None, None, false, &[]));
        // Authenticated requests always take the SigV4 path.
        assert!(!ok(&Method::GET, Some("music"), Some("x"), true, &[]));
        // Subresources / presign params are not anonymous.
        for param in ["tagging", "uploadId", "list-type", "X-Amz-Signature", "acl"] {
            assert!(
                !ok(&Method::GET, Some("music"), Some("x"), false, &q(&[(param, "1")])),
                "{param}"
            );
        }
        // Empty allowlist (default) = current behavior, nothing anonymous.
        assert!(!is_anonymous_public_read(
            &[],
            &Method::GET,
            Some("music"),
            Some("x"),
            false,
            &[]
        ));
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100).unwrap(), Some((0, 9)));
        assert_eq!(parse_range("bytes=90-", 100).unwrap(), Some((90, 99)));
        assert_eq!(parse_range("bytes=-10", 100).unwrap(), Some((90, 99)));
        assert_eq!(parse_range("bytes=50-500", 100).unwrap(), Some((50, 99)));
        assert!(parse_range("bytes=100-", 100).is_err());
    }
}
