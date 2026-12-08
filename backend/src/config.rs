use std::{env, path::PathBuf};

#[derive(Clone, Debug)]
pub struct Config {
    pub s3_listen: String,
    pub admin_listen: String,
    pub database_url: String,
    pub admin_email: String,
    pub admin_password: String,
    pub app_secret: String,
    pub public_url: String,
    pub region: String,
    pub s3_domain: Option<String>,
    pub frontend_dir: PathBuf,
    pub google_client_id: Option<String>,
    pub google_client_secret: Option<String>,
    pub local_store_dir: Option<PathBuf>,
    pub s3_public_url: String,
    pub root_access_key: Option<String>,
    pub root_secret_key: Option<String>,
    pub allow_registration: bool,
}

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.trim().is_empty())
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let admin_password =
            var("ADMIN_PASSWORD").ok_or_else(|| anyhow::anyhow!("ADMIN_PASSWORD must be set"))?;
        let app_secret = var("APP_SECRET").unwrap_or_else(|| {
            tracing::warn!("APP_SECRET not set, sessions will not survive a restart");
            format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            )
        });
        let admin_listen = var("ADMIN_LISTEN").unwrap_or_else(|| "0.0.0.0:9001".into());
        let port = admin_listen
            .rsplit(':')
            .next()
            .unwrap_or("9001")
            .to_string();
        Ok(Self {
            s3_listen: var("S3_LISTEN").unwrap_or_else(|| "0.0.0.0:9000".into()),
            public_url: var("PUBLIC_URL")
                .unwrap_or_else(|| format!("http://localhost:{port}"))
                .trim_end_matches('/')
                .to_string(),
            admin_listen,
            database_url: var("DATABASE_URL")
                .unwrap_or_else(|| "sqlite://data/gdrive-s3.db".into()),
            admin_email: var("ADMIN_EMAIL")
                .unwrap_or_else(|| "admin@gdrive-s3.local".into())
                .trim()
                .to_ascii_lowercase(),
            admin_password,
            app_secret,
            region: var("S3_REGION").unwrap_or_else(|| "us-east-1".into()),
            s3_domain: var("S3_DOMAIN"),
            frontend_dir: var("FRONTEND_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("../frontend/build")),
            google_client_id: var("GOOGLE_CLIENT_ID"),
            google_client_secret: var("GOOGLE_CLIENT_SECRET"),
            local_store_dir: var("LOCAL_STORE_DIR").map(PathBuf::from),
            s3_public_url: var("S3_PUBLIC_URL").unwrap_or_else(|| "http://localhost:9000".into()),
            root_access_key: var("S3_ACCESS_KEY"),
            root_secret_key: var("S3_SECRET_KEY"),
            allow_registration: var("ALLOW_REGISTRATION")
                .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on")),
        })
    }

    pub fn secure_cookies(&self) -> bool {
        self.public_url.starts_with("https://")
    }

    pub fn oauth_redirect_uri(&self) -> String {
        format!("{}/api/oauth/callback", self.public_url)
    }
}
