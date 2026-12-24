use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use rand_core::OsRng;
use russh::keys::ssh_key::{self, Algorithm, LineEnding, PrivateKey, PublicKey};
use url::Url;

pub const DEFAULT_ORG_ID: &str = "00000000-0000-0000-0000-000000000002";
pub const DEFAULT_KOKO_PORT: u16 = 2222;
pub const DEFAULT_SFTP_EXEC_CMD: &str = "for p in /usr/libexec/openssh/sftp-server /usr/lib/openssh/sftp-server /usr/libexec/sftp-server /usr/lib/sftp-server /usr/lib/ssh/sftp-server; do [ -x \"$p\" ] && exec \"$p\"; done; exec sftp-server";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SftpMode {
    /// Launch the target host's native `sftp-server` over KoKo's `exec` channel.
    /// Avoids KoKo's single-packet SFTP proxy and `/tmp` chroot while speaking standard SFTP.
    Exec,
    /// Forward the `sftp` subsystem directly to KoKo's built-in SFTP handler.
    Koko,
}

impl SftpMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "exec" | "native" | "direct" => Ok(Self::Exec),
            "koko" | "subsystem" => Ok(Self::Koko),
            other => anyhow::bail!("invalid JMS_SFTP_MODE {other:?} (expected \"exec\" or \"koko\")"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Koko => "koko",
        }
    }
}

#[derive(Debug, Clone)]
pub enum AuthConfig {
    AccessKey { id: String, secret: String },
    PrivateToken(String),
    BearerToken(String),
    None,
}

impl AuthConfig {
    pub fn mode_name(&self) -> &'static str {
        match self {
            Self::AccessKey { .. } => "access_key",
            Self::PrivateToken(_) => "private_token",
            Self::BearerToken(_) => "bearer_token",
            Self::None => "none",
        }
    }

    pub fn is_configured(&self) -> bool {
        !matches!(self, Self::None)
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub base_url: String,
    pub koko_host: String,
    pub koko_port: u16,
    pub socks_proxy: Option<String>,
    pub org_id: String,
    pub default_account: String,
    pub auth: AuthConfig,
    pub verify_ssl: bool,
    pub listen_host: String,
    pub listen_port: u16,
    pub known_hosts: Option<PathBuf>,
    pub authorized_keys: Vec<PathBuf>,
    pub allow_no_client_auth: bool,
    pub asset_cache_ttl: Duration,
    pub connect_timeout: Duration,
    pub sftp_mode: SftpMode,
    pub sftp_exec_cmd: String,
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_env_path() -> PathBuf {
    home_dir().join(".jms.env")
}

pub fn default_host_key_path() -> PathBuf {
    home_dir()
        .join(".local")
        .join("share")
        .join("jms-ssh-proxy")
        .join("host_ed25519")
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home_dir().join(rest)
    } else if raw == "~" {
        home_dir()
    } else {
        PathBuf::from(raw)
    }
}

pub fn parse_env_file(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return map;
    };
    for raw in text.lines() {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim();
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        let mut val = v.trim().to_string();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = val[1..val.len() - 1].to_string();
        }
        map.insert(key, val);
    }
    map
}

fn parse_bool(raw: &str, default: bool) -> bool {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => default,
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => default,
    }
}

impl Config {
    pub fn load(env_path: &Path) -> Result<Self> {
        let file_env = parse_env_file(env_path);
        let get = |name: &str, default: &str| -> String {
            if let Ok(v) = std::env::var(name) {
                return v;
            }
            file_env
                .get(name)
                .cloned()
                .unwrap_or_else(|| default.to_string())
        };

        let base_url = get("JMS_BASE_URL", &get("JMS_URL", ""))
            .trim()
            .trim_end_matches('/')
            .to_string();
        let default_koko_host = Url::parse(&base_url)
            .ok()
            .and_then(|u| u.host_str().map(ToString::to_string))
            .unwrap_or_default();

        let koko_host = get("JMS_KOKO_HOST", &get("JMS_HOST", &default_koko_host))
            .trim()
            .to_string();
        let koko_port: u16 = get(
            "JMS_KOKO_PORT",
            &get("JMS_PORT", &DEFAULT_KOKO_PORT.to_string()),
        )
        .parse()
        .context("invalid JMS_KOKO_PORT")?;

        let raw_socks = get("JMS_SOCKS_PROXY", "");
        let socks_proxy = if raw_socks.trim().is_empty() {
            None
        } else {
            Some(raw_socks.trim().to_string())
        };

        let ak_id = get("JMS_ACCESS_KEY_ID", "");
        let ak_secret = get("JMS_ACCESS_KEY_SECRET", "");
        let private_tok = get("JMS_PRIVATE_TOKEN", "");
        let bearer_tok = get("JMS_BEARER_TOKEN", &get("JMS_TOKEN", ""));

        let auth = if !ak_id.is_empty() && !ak_secret.is_empty() {
            AuthConfig::AccessKey {
                id: ak_id,
                secret: ak_secret,
            }
        } else if !private_tok.is_empty() {
            AuthConfig::PrivateToken(private_tok)
        } else if !bearer_tok.is_empty() {
            AuthConfig::BearerToken(bearer_tok)
        } else {
            AuthConfig::None
        };

        let raw_auth_keys = get("JMS_AUTHORIZED_KEYS", "");
        let authorized_keys = if !raw_auth_keys.trim().is_empty() {
            raw_auth_keys
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(expand_tilde)
                .collect()
        } else {
            let ssh_dir = home_dir().join(".ssh");
            ["id_ed25519.pub", "id_rsa.pub", "authorized_keys"]
                .into_iter()
                .map(|f| ssh_dir.join(f))
                .filter(|p| p.is_file())
                .collect()
        };

        let raw_kh = get("JMS_KNOWN_HOSTS", "");
        let known_hosts =
            if raw_kh.eq_ignore_ascii_case("none") || raw_kh.eq_ignore_ascii_case("off") {
                None
            } else if !raw_kh.trim().is_empty() {
                Some(expand_tilde(raw_kh.trim()))
            } else {
                let default_kh = home_dir().join(".ssh").join("known_hosts");
                if default_kh.is_file() {
                    Some(default_kh)
                } else {
                    None
                }
            };

        let listen_port: u16 = get("JMS_LISTEN_PORT", "22220")
            .parse()
            .context("invalid JMS_LISTEN_PORT")?;
        let cache_ttl_secs: u64 = get("JMS_ASSET_CACHE_TTL", "300")
            .parse()
            .unwrap_or(300);
        let timeout_secs: u64 = get("JMS_CONNECT_TIMEOUT", "15")
            .parse()
            .unwrap_or(15);
        let sftp_mode = SftpMode::parse(&get("JMS_SFTP_MODE", "exec"))?;
        let raw_sftp_cmd = get("JMS_SFTP_EXEC_CMD", "");
        let sftp_exec_cmd = if raw_sftp_cmd.trim().is_empty() {
            DEFAULT_SFTP_EXEC_CMD.to_string()
        } else {
            raw_sftp_cmd.trim().to_string()
        };

        Ok(Self {
            base_url,
            koko_host,
            koko_port,
            socks_proxy,
            org_id: get("JMS_ORG_ID", DEFAULT_ORG_ID),
            default_account: get("JMS_DEFAULT_ACCOUNT", &get("JMS_SYSTEM_USERNAME", "root")),
            auth,
            verify_ssl: parse_bool(&get("JMS_VERIFY_SSL", "true"), true),
            listen_host: get("JMS_LISTEN_HOST", "127.0.0.1"),
            listen_port,
            known_hosts,
            authorized_keys,
            allow_no_client_auth: parse_bool(&get("JMS_ALLOW_NO_CLIENT_AUTH", "false"), false),
            asset_cache_ttl: Duration::from_secs(cache_ttl_secs),
            connect_timeout: Duration::from_secs(timeout_secs),
            sftp_mode,
            sftp_exec_cmd,
        })
    }

    pub fn validate_ready(&self, env_path: &Path) -> Result<()> {
        if self.base_url.is_empty() {
            anyhow::bail!(
                "JMS_BASE_URL is not set. Configure it in {} or via environment.",
                env_path.display()
            );
        }
        if self.koko_host.is_empty() {
            anyhow::bail!(
                "JMS_KOKO_HOST could not be inferred from JMS_BASE_URL ({:?}).",
                self.base_url
            );
        }
        if !self.auth.is_configured() {
            anyhow::bail!(
                "No JumpServer API credentials found. Set JMS_ACCESS_KEY_ID + JMS_ACCESS_KEY_SECRET (or JMS_PRIVATE_TOKEN / JMS_BEARER_TOKEN) in {}.",
                env_path.display()
            );
        }
        Ok(())
    }
}

/// Parse local SSH username into `(account, target)`.
///
/// Supported forms:
/// - `root@192.0.2.10` -> `("root", "192.0.2.10")`
/// - `alice@root@192.0.2.10` -> `("root", "192.0.2.10")`
/// - `192.0.2.10` -> `(default_account, "192.0.2.10")`
/// - `ops#192.0.2.10` -> `("ops", "192.0.2.10")`
pub fn parse_ssh_target(username: &str, default_account: &str) -> (String, String) {
    let sep = if username.contains('@') {
        Some('@')
    } else if username.contains('#') {
        Some('#')
    } else {
        None
    };

    let Some(sep) = sep else {
        return (default_account.to_string(), username.trim().to_string());
    };

    let parts: Vec<&str> = username.split(sep).filter(|p| !p.is_empty()).collect();
    match parts.as_slice() {
        [] => (default_account.to_string(), String::new()),
        [target] => (default_account.to_string(), (*target).to_string()),
        [account, target] => ((*account).to_string(), (*target).to_string()),
        [.., account, target] => ((*account).to_string(), (*target).to_string()),
    }
}

pub fn ensure_host_key(path: &Path) -> Result<PrivateKey> {
    if path.is_file() {
        return russh::keys::load_secret_key(path, None)
            .with_context(|| format!("failed to load host key {}", path.display()));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
        .context("failed to generate Ed25519 host key")?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .context("failed to encode Ed25519 host key")?;
    fs::write(path, pem.as_bytes())
        .with_context(|| format!("failed to write host key {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;

    let pub_path = path.with_extension("pub");
    let pub_str = key.public_key().to_openssh()?;
    fs::write(&pub_path, format!("{pub_str}\n"))?;
    fs::set_permissions(&pub_path, fs::Permissions::from_mode(0o644))?;
    Ok(key)
}

pub fn load_authorized_keys(paths: &[PathBuf]) -> Vec<PublicKey> {
    let mut keys = Vec::new();
    for path in paths {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Ok(pk) = ssh_key::PublicKey::from_openssh(trimmed) {
                keys.push(pk);
            }
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::{SftpMode, parse_ssh_target};

    #[test]
    fn target_parsing_variants() {
        assert_eq!(
            parse_ssh_target("root@192.0.2.10", "root"),
            ("root".into(), "192.0.2.10".into())
        );
        assert_eq!(
            parse_ssh_target("alice@root@192.0.2.10", "root"),
            ("root".into(), "192.0.2.10".into())
        );
        assert_eq!(
            parse_ssh_target("192.0.2.10", "ubuntu"),
            ("ubuntu".into(), "192.0.2.10".into())
        );
        assert_eq!(
            parse_ssh_target("ops#192.0.2.10", "root"),
            ("ops".into(), "192.0.2.10".into())
        );
    }

    #[test]
    fn sftp_mode_parsing() {
        assert_eq!(SftpMode::parse("").unwrap(), SftpMode::Exec);
        assert_eq!(SftpMode::parse("exec").unwrap(), SftpMode::Exec);
        assert_eq!(SftpMode::parse("NATIVE").unwrap(), SftpMode::Exec);
        assert_eq!(SftpMode::parse("koko").unwrap(), SftpMode::Koko);
        assert_eq!(SftpMode::parse("subsystem").unwrap(), SftpMode::Koko);
        assert!(SftpMode::parse("invalid").is_err());
    }
}
