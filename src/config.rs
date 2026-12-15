use std::fs;
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub listen_addr: String,
    pub host_key_paths: Vec<String>,
    pub administrators_authorized_keys: String,
    pub default_shell: String,
    pub sftp_server: String,
    pub log_dir: String,
    pub state_dir: String,
    pub deny_sids: Vec<String>,
    pub deny_users: Vec<String>,
    pub allow_groups: Vec<String>,
    pub max_password_failures_per_window: usize,
    pub lockout_window_secs: u64,
    pub max_password_attempts_per_conn: usize,
    pub max_unauth_connections: usize,
    pub max_connections_per_ip: usize,
    pub allow_port_forwarding: bool,
    pub banner: Option<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:22".to_string(),
            host_key_paths: vec![
                r"C:\ProgramData\ssh\ssh_host_ed25519_key".to_string(),
                r"C:\ProgramData\ssh\ssh_host_ecdsa_key".to_string(),
                r"C:\ProgramData\ssh\ssh_host_rsa_key".to_string(),
            ],
            administrators_authorized_keys: r"C:\ProgramData\ssh\administrators_authorized_keys"
                .to_string(),
            default_shell: r"C:\Windows\System32\cmd.exe".to_string(),
            sftp_server: r"C:\Program Files\OpenSSH\sftp-server.exe".to_string(),
            log_dir: r"C:\ProgramData\rsshd\logs".to_string(),
            state_dir: r"C:\ProgramData\rsshd".to_string(),
            deny_sids: vec![
                // BUILTIN\Guests
                "S-1-5-32-546".to_string(),
            ],
            deny_users: vec!["guest".to_string()],
            allow_groups: Vec::new(),
            max_password_failures_per_window: 2,
            lockout_window_secs: 1800,
            max_password_attempts_per_conn: 1,
            max_unauth_connections: 32,
            max_connections_per_ip: 16,
            allow_port_forwarding: true,
            banner: None,
        }
    }
}

impl AppConfig {
    pub const DEFAULT_PATH: &'static str = r"C:\ProgramData\rsshd\rsshd.toml";

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg: AppConfig = toml::from_str(&raw)
            .with_context(|| format!("parsing TOML config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.listen_addr.trim().is_empty() {
            return Err(anyhow!("listen_addr must not be empty"));
        }
        if self.host_key_paths.is_empty() {
            return Err(anyhow!("host_key_paths must contain at least one key path"));
        }
        if self.default_shell.trim().is_empty() {
            return Err(anyhow!("default_shell must not be empty"));
        }
        if self.max_unauth_connections == 0 {
            return Err(anyhow!("max_unauth_connections must be >= 1"));
        }
        if self.max_connections_per_ip == 0 {
            return Err(anyhow!("max_connections_per_ip must be >= 1"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn default_config_is_valid() {
        let cfg = AppConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.listen_addr, "0.0.0.0:22");
        assert_eq!(cfg.max_password_failures_per_window, 2);
        assert_eq!(cfg.max_password_attempts_per_conn, 1);
        assert!(cfg.deny_sids.contains(&"S-1-5-32-546".to_string()));
    }

    #[test]
    fn missing_file_returns_default() {
        let dir = tempdir().unwrap();
        let cfg = AppConfig::load(&dir.path().join("nonexistent.toml")).unwrap();
        assert_eq!(cfg, AppConfig::default());
    }

    #[test]
    fn partial_toml_merges_with_defaults() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("rsshd.toml");
        fs::write(
            &path,
            r#"
listen_addr = "127.0.0.1:2221"
max_password_failures_per_window = 3
allow_port_forwarding = false
banner = "Welcome\r\n"
"#,
        )
        .unwrap();
        let cfg = AppConfig::load(&path).unwrap();
        assert_eq!(cfg.listen_addr, "127.0.0.1:2221");
        assert_eq!(cfg.max_password_failures_per_window, 3);
        assert!(!cfg.allow_port_forwarding);
        assert_eq!(cfg.banner.as_deref(), Some("Welcome\r\n"));
        assert_eq!(cfg.lockout_window_secs, 1800);
    }

    #[test]
    fn invalid_toml_fails_load() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.toml");
        fs::write(&path, "listen_addr = [not a string").unwrap();
        assert!(AppConfig::load(&path).is_err());
    }

    #[test]
    fn validation_catches_invalid_fields() {
        let mut cfg = AppConfig {
            listen_addr: "  ".into(),
            ..AppConfig::default()
        };
        assert!(cfg.validate().is_err());

        cfg = AppConfig {
            host_key_paths: vec![],
            ..AppConfig::default()
        };
        assert!(cfg.validate().is_err());

        cfg = AppConfig {
            default_shell: "".into(),
            ..AppConfig::default()
        };
        assert!(cfg.validate().is_err());

        cfg = AppConfig {
            max_unauth_connections: 0,
            ..AppConfig::default()
        };
        assert!(cfg.validate().is_err());

        cfg = AppConfig {
            max_connections_per_ip: 0,
            ..AppConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn example_config_parses_cleanly() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("rsshd.toml.example");
        let cfg = AppConfig::load(&path).unwrap();
        assert_eq!(cfg.listen_addr, "0.0.0.0:22");
    }
}
