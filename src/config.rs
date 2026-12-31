use std::env;
use std::path::{Path, PathBuf};

pub const SESSION_IDLE_MS: i64 = 30 * 60 * 1000;
pub const SESSION_ABSOLUTE_MS: i64 = 12 * 60 * 60 * 1000;
pub const MFA_PENDING_MS: i64 = 5 * 60 * 1000;
pub const LOGIN_MAX_FAILURES: i64 = 5;
pub const LOGIN_LOCK_MS: i64 = 15 * 60 * 1000;
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_EDITABLE_FILE_BYTES: u64 = 1024 * 1024;
/// Limit for a file uploaded or downloaded through the file manager. Larger files go over SFTP.
pub const MAX_UPLOAD_BYTES: usize = 32 * 1024 * 1024;
pub const PHP_VERSIONS: [&str; 4] = ["8.1", "8.2", "8.3", "8.4"];
pub const DEFAULT_PHP: &str = "8.4";
/// Largest upload a site accepts, and PHP's memory limit, in MB. The agent accepts exactly these (agent/main.go).
pub const UPLOAD_MB: [i64; 5] = [8, 32, 64, 128, 256];
pub const PHP_MEMORY_MB: [i64; 4] = [128, 256, 512, 1024];
/// How long a PHP request may run, in seconds. 30 is PHP's own default and leaves the vhost as it was.
pub const PHP_SECONDS: [i64; 4] = [30, 60, 120, 300];

pub struct Config {
    pub host: String,
    pub port: u16,
    /// Only trust X-Forwarded-* when a reverse proxy we control sits in front.
    pub trust_proxy: bool,
    /// Canonical origin, e.g. https://panel.example.com. Used for the host and CSRF origin checks.
    pub origin: String,
    pub data_dir: PathBuf,
    pub db_file: PathBuf,
    pub key_file: PathBuf,
    pub vhosts_root: PathBuf,
    pub generated_dir: PathBuf,
    /// Where the agent reports what it did. The panel only reads here.
    pub status_dir: PathBuf,
    pub server_ip: String,
    /// Derive the encryption key from this instead of secret.key.
    pub secret: Option<String>,
    pub login_ip_limit: u32,
    pub access_log: bool,
}

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

fn absolute(p: PathBuf) -> PathBuf {
    std::path::absolute(&p).unwrap_or(p)
}

impl Config {
    pub fn from_env() -> Config {
        let mut c = Config::for_dir(Path::new(&var("PANEL_DATA_DIR").unwrap_or_else(|| "data".into())));
        c.host = var("PANEL_HOST").unwrap_or(c.host);
        c.port = var("PANEL_PORT").and_then(|p| p.parse().ok()).unwrap_or(c.port);
        c.trust_proxy = var("PANEL_TRUST_PROXY").as_deref() == Some("1");
        c.origin = var("PANEL_ORIGIN").unwrap_or_default().trim_end_matches('/').to_string();
        if let Some(v) = var("PANEL_VHOSTS_ROOT") {
            c.vhosts_root = absolute(v.into());
        }
        if let Some(v) = var("PANEL_GENERATED_DIR") {
            c.generated_dir = absolute(v.into());
        }
        if let Some(v) = var("PANEL_STATUS_DIR") {
            c.status_dir = absolute(v.into());
        }
        c.server_ip = var("PANEL_SERVER_IP").unwrap_or(c.server_ip);
        c.secret = var("PANEL_SECRET");
        c.login_ip_limit = var("PANEL_LOGIN_IP_LIMIT").and_then(|p| p.parse().ok()).unwrap_or(c.login_ip_limit);
        c.access_log = true;
        c
    }

    /// Defaults with everything under one data directory. Tests use this directly.
    pub fn for_dir(data_dir: &Path) -> Config {
        let data_dir = absolute(data_dir.to_path_buf());
        Config {
            host: "127.0.0.1".into(),
            port: 8443,
            trust_proxy: false,
            origin: String::new(),
            db_file: data_dir.join("panel.db"),
            key_file: data_dir.join("secret.key"),
            vhosts_root: data_dir.join("vhosts"),
            generated_dir: data_dir.join("generated"),
            status_dir: data_dir.join("status"),
            data_dir,
            server_ip: "203.0.113.10".into(),
            secret: None,
            login_ip_limit: 20,
            access_log: false,
        }
    }
}
