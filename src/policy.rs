use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use russh::keys::{load_secret_key, PrivateKey, PublicKey};
use russh::server::Config as RusshConfig;
use russh::{MethodKind, MethodSet, SshId};

use crate::config::AppConfig;
use crate::{log_info, log_warn};
use serde::{Deserialize, Serialize};

pub const BUILTIN_ADMIN_SID: &str = "S-1-5-32-544";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUser {
    pub lookup_name: String,
    pub sam_user: String,
    pub upn: Option<String>,
}

/// Parses an SSH username (`user`, `DOMAIN\user`, `.\user`, or `user@domain.fqdn`)
/// into the canonical lookup name, SAM username, and optional UPN.
pub fn parse_ssh_username(raw: &str) -> Option<ParsedUser> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.contains('\0') {
        return None;
    }
    if let Some((u, d)) = trimmed.split_once('@') {
        if u.is_empty() || d.is_empty() || u.contains('@') || d.contains('@') || d.contains('\\') {
            return None;
        }
        return Some(ParsedUser {
            lookup_name: trimmed.to_string(),
            sam_user: u.to_string(),
            upn: Some(trimmed.to_string()),
        });
    }
    if let Some((dom, u)) = trimmed.split_once('\\') {
        if u.is_empty() || u.contains('\\') || dom.is_empty() {
            return None;
        }
        let lookup_name = if dom == "." {
            u.to_string()
        } else {
            trimmed.to_string()
        };
        return Some(ParsedUser {
            lookup_name,
            sam_user: u.to_string(),
            upn: None,
        });
    }
    Some(ParsedUser {
        lookup_name: trimmed.to_string(),
        sam_user: trimmed.to_string(),
        upn: None,
    })
}

/// Fast pre-LSA deny check against configured `deny_users` and `deny_sids`.
pub fn is_pre_auth_denied(
    cfg: &AppConfig,
    ssh_user: &str,
    sam_user: Option<&str>,
    sid: Option<&str>,
) -> bool {
    let lower = ssh_user.trim().to_ascii_lowercase();
    for denied in &cfg.deny_users {
        let d = denied.to_ascii_lowercase();
        if lower == d || lower.ends_with(&format!("\\{d}")) || lower.starts_with(&format!("{d}@")) {
            return true;
        }
    }
    if let Some(sam) = sam_user {
        let sam_lower = sam.to_ascii_lowercase();
        if cfg
            .deny_users
            .iter()
            .any(|d| sam_lower == d.to_ascii_lowercase())
        {
            return true;
        }
    }
    if let Some(s) = sid {
        if cfg.deny_sids.iter().any(|d| s.eq_ignore_ascii_case(d)) {
            return true;
        }
    }
    false
}

/// Evaluates post-logon token groups against `deny_sids` and `allow_groups`.
/// Returns `Ok(is_admin)` if permitted, or `Err` explaining the policy denial.
pub fn evaluate_token_groups(
    cfg: &AppConfig,
    account_sid: &str,
    group_sids: &[String],
) -> Result<bool> {
    for dsid in &cfg.deny_sids {
        if account_sid.eq_ignore_ascii_case(dsid)
            || group_sids.iter().any(|g| g.eq_ignore_ascii_case(dsid))
        {
            return Err(anyhow!("matched deny SID {dsid}"));
        }
    }
    if !cfg.allow_groups.is_empty() {
        let allowed = cfg.allow_groups.iter().any(|ag| {
            account_sid.eq_ignore_ascii_case(ag)
                || group_sids.iter().any(|g| g.eq_ignore_ascii_case(ag))
        });
        if !allowed {
            return Err(anyhow!("not a member of any configured allow_groups"));
        }
    }
    let is_admin = group_sids
        .iter()
        .any(|g| g.eq_ignore_ascii_case(BUILTIN_ADMIN_SID));
    Ok(is_admin)
}

/// Parses OpenSSH `authorized_keys` text and checks whether `target` matches any
/// unrestricted public key entry (lines with options are skipped rather than silently ignored).
pub fn authorized_keys_str_contains(content: &str, target: &PublicKey) -> bool {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Ok(parsed) = PublicKey::from_openssh(trimmed) {
            if parsed.key_data() == target.key_data() {
                return true;
            }
        }
    }
    false
}

pub fn authorized_keys_file_contains(path: &Path, target: &PublicKey) -> bool {
    match fs::read_to_string(path) {
        Ok(raw) => authorized_keys_str_contains(&raw, target),
        Err(_) => false,
    }
}

/// Match Windows OpenSSH's central administrator key policy after token resolution.
pub fn account_key_allowed(
    cfg: &AppConfig,
    administrator: bool,
    profile: &Path,
    key: &PublicKey,
) -> bool {
    if administrator {
        authorized_keys_file_contains(Path::new(&cfg.administrators_authorized_keys), key)
    } else {
        authorized_keys_file_contains(&profile.join(".ssh").join("authorized_keys"), key)
    }
}

pub fn allowed_env_name(name: &str) -> bool {
    matches!(name, "TERM" | "LANG" | "COLORTERM" | "EDITOR" | "VISUAL")
        || name.starts_with("LC_")
        || name.starts_with("GIT_")
}

/// Builds `(application_path, command_line)` for an SSH `exec` request.
/// Uses `cmd.exe /s /c "..."` so inner quotes are preserved verbatim per Microsoft docs.
pub fn build_exec_cmdline(shell: &str, cmd: &str) -> (String, String) {
    let lower = shell.to_ascii_lowercase();
    if lower.ends_with("cmd.exe") {
        (shell.to_string(), format!("\"{shell}\" /s /c \"{cmd}\""))
    } else {
        (shell.to_string(), format!("\"{shell}\" -Command {cmd}"))
    }
}

/// Normalizes PTY dimensions: defaults 0 to standard 80x24 and clamps to Win32 `SHORT` range.
pub fn normalize_pty_size(cols: u32, rows: u32) -> (i16, i16) {
    let c = if cols == 0 { 80 } else { cols };
    let r = if rows == 0 { 24 } else { rows };
    (
        c.clamp(1, i16::MAX as u32) as i16,
        r.clamp(1, i16::MAX as u32) as i16,
    )
}

/// Raw inherited pipe handle values passed from the SYSTEM daemon to the
/// user-token `--pty-helper` child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtyHelperHandles {
    pub in_r: usize,
    pub out_w: usize,
    pub ctrl_r: usize,
}

/// Startup specification written as a single JSON line from the daemon to the
/// user-token `--pty-helper` process over its inherited control pipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtyHelperInit {
    pub app: String,
    pub cmdline: String,
    pub cols: u32,
    pub rows: u32,
}

/// Control messages sent from the daemon to the running `--pty-helper` process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PtyHelperCtrl {
    Resize { cols: u32, rows: u32 },
}

/// Formats the command line for launching `rsshd.exe --pty-helper <in_r> <out_w> <ctrl_r>`.
pub fn format_pty_helper_cmdline(exe_path: &str, handles: PtyHelperHandles) -> String {
    format!(
        "\"{exe_path}\" --pty-helper {} {} {}",
        handles.in_r, handles.out_w, handles.ctrl_r
    )
}

/// Parses `--pty-helper <in_r> <out_w> <ctrl_r>` CLI arguments if present.
pub fn parse_pty_helper_args(args: &[String]) -> Option<PtyHelperHandles> {
    if args.len() == 4 && args[0] == "--pty-helper" {
        let in_r = args[1].parse::<usize>().ok()?;
        let out_w = args[2].parse::<usize>().ok()?;
        let ctrl_r = args[3].parse::<usize>().ok()?;
        if in_r == 0 || out_w == 0 || ctrl_r == 0 {
            return None;
        }
        return Some(PtyHelperHandles {
            in_r,
            out_w,
            ctrl_r,
        });
    }
    None
}

/// Encodes a `PtyHelperInit` message as a newline-terminated JSON byte vector.
pub fn encode_pty_init(init: &PtyHelperInit) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(init)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Decodes a newline-terminated JSON `PtyHelperInit` line.
pub fn decode_pty_init(line: &[u8]) -> Result<PtyHelperInit> {
    let trimmed = std::str::from_utf8(line)?.trim();
    Ok(serde_json::from_str(trimmed)?)
}

/// Encodes a PTY resize control message as a newline-terminated JSON byte vector.
pub fn encode_pty_resize(cols: u32, rows: u32) -> Vec<u8> {
    let msg = PtyHelperCtrl::Resize { cols, rows };
    let mut bytes = serde_json::to_vec(&msg).unwrap_or_default();
    bytes.push(b'\n');
    bytes
}

/// Decodes a newline-terminated JSON `PtyHelperCtrl` control message.
pub fn decode_pty_ctrl(line: &[u8]) -> Result<PtyHelperCtrl> {
    let trimmed = std::str::from_utf8(line)?.trim();
    Ok(serde_json::from_str(trimmed)?)
}

/// Merges base environment pairs with SSH overrides, ensures `openssh_dir` is in `PATH`,
/// deduplicates case-insensitively (Windows semantics), and encodes as a sorted
/// double-NUL-terminated UTF-16 environment block.
pub fn encode_env_block(
    base_entries: &[(String, String)],
    extra_env: &[(String, String)],
    openssh_dir: Option<&str>,
) -> Vec<u16> {
    let mut map: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (k, v) in base_entries {
        if !k.is_empty() {
            map.insert(k.to_ascii_uppercase(), (k.clone(), v.clone()));
        }
    }
    if let Some(dir) = openssh_dir {
        if let Some((_, path_val)) = map.get_mut("PATH") {
            if !path_val
                .to_ascii_lowercase()
                .contains(&dir.to_ascii_lowercase())
            {
                if !path_val.ends_with(';') && !path_val.is_empty() {
                    path_val.push(';');
                }
                path_val.push_str(dir);
            }
        }
    }
    for (k, v) in extra_env {
        if !k.is_empty() {
            map.insert(k.to_ascii_uppercase(), (k.clone(), v.clone()));
        }
    }
    let mut out = Vec::new();
    for (_, (k, v)) in map {
        out.extend(k.encode_utf16());
        out.push(b'=' as u16);
        out.extend(v.encode_utf16());
        out.push(0);
    }
    out.push(0);
    if out.len() == 1 {
        out.push(0);
    }
    out
}

/// Connection concurrency and unauthenticated-slot limiter.
#[derive(Debug)]
pub struct ConnLimiter {
    max_per_ip: usize,
    max_unauth: usize,
    per_ip: HashMap<IpAddr, usize>,
    unauth_count: usize,
}

impl ConnLimiter {
    pub fn new(max_per_ip: usize, max_unauth: usize) -> Self {
        Self {
            max_per_ip,
            max_unauth,
            per_ip: HashMap::new(),
            unauth_count: 0,
        }
    }

    pub fn try_admit(&mut self, ip: IpAddr) -> bool {
        let ip_count = self.per_ip.get(&ip).copied().unwrap_or(0);
        if ip_count >= self.max_per_ip || self.unauth_count >= self.max_unauth {
            return false;
        }
        *self.per_ip.entry(ip).or_insert(0) += 1;
        self.unauth_count += 1;
        true
    }

    pub fn mark_authenticated(&mut self) {
        self.unauth_count = self.unauth_count.saturating_sub(1);
    }

    pub fn release(&mut self, ip: IpAddr, was_authed: bool) {
        if let Some(c) = self.per_ip.get_mut(&ip) {
            if *c <= 1 {
                self.per_ip.remove(&ip);
            } else {
                *c -= 1;
            }
        }
        if !was_authed {
            self.unauth_count = self.unauth_count.saturating_sub(1);
        }
    }

    pub fn active_unauth(&self) -> usize {
        self.unauth_count
    }

    pub fn active_for_ip(&self, ip: IpAddr) -> usize {
        self.per_ip.get(&ip).copied().unwrap_or(0)
    }
}

pub fn load_host_keys(cfg: &AppConfig) -> Result<Vec<PrivateKey>> {
    let mut keys = Vec::new();
    for p in &cfg.host_key_paths {
        let path = Path::new(p);
        if !path.exists() {
            log_warn!("host key not found (skipping): {p}");
            continue;
        }
        match load_secret_key(path, None) {
            Ok(k) => {
                log_info!("loaded host key {} ({:?})", p, k.algorithm());
                keys.push(k);
            }
            Err(e) => {
                log_warn!("failed to load host key {p}: {e}");
            }
        }
    }
    if keys.is_empty() {
        return Err(anyhow!(
            "no host keys could be loaded from {:?}",
            cfg.host_key_paths
        ));
    }
    Ok(keys)
}

pub fn build_russh_config(cfg: &AppConfig) -> Result<Arc<RusshConfig>> {
    let keys = load_host_keys(cfg)?;
    let methods = if cfg.max_password_attempts_per_conn == 0 {
        MethodSet::from(&[MethodKind::PublicKey][..])
    } else {
        MethodSet::from(&[MethodKind::PublicKey, MethodKind::Password][..])
    };
    let rcfg = RusshConfig {
        server_id: SshId::Standard(Cow::Borrowed(concat!(
            "SSH-2.0-rsshd_",
            env!("CARGO_PKG_VERSION")
        ))),
        methods,
        keys,
        auth_rejection_time: Duration::from_millis(250),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        max_auth_attempts: 8,
        inactivity_timeout: Some(Duration::from_secs(3600)),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 6,
        nodelay: true,
        ..Default::default()
    };
    Ok(Arc::new(rcfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tempfile::tempdir;

    #[test]
    fn parses_bare_domain_local_and_upn_usernames() {
        assert_eq!(
            parse_ssh_username("alice"),
            Some(ParsedUser {
                lookup_name: "alice".into(),
                sam_user: "alice".into(),
                upn: None,
            })
        );
        assert_eq!(
            parse_ssh_username(r"CORP\alice"),
            Some(ParsedUser {
                lookup_name: r"CORP\alice".into(),
                sam_user: "alice".into(),
                upn: None,
            })
        );
        assert_eq!(
            parse_ssh_username(r".\localadmin"),
            Some(ParsedUser {
                lookup_name: "localadmin".into(),
                sam_user: "localadmin".into(),
                upn: None,
            })
        );
        assert_eq!(
            parse_ssh_username("alice@corp.example.com"),
            Some(ParsedUser {
                lookup_name: "alice@corp.example.com".into(),
                sam_user: "alice".into(),
                upn: Some("alice@corp.example.com".into()),
            })
        );
    }

    #[test]
    fn rejects_malformed_usernames() {
        assert!(parse_ssh_username("").is_none());
        assert!(parse_ssh_username("   ").is_none());
        assert!(parse_ssh_username("alice\0bob").is_none());
        assert!(parse_ssh_username("@example.com").is_none());
        assert!(parse_ssh_username("alice@").is_none());
        assert!(parse_ssh_username("a@b@c").is_none());
        assert!(parse_ssh_username(r"\alice").is_none());
        assert!(parse_ssh_username(r"CORP\").is_none());
        assert!(parse_ssh_username(r"CORP\a\b").is_none());
        assert!(parse_ssh_username(&"a".repeat(257)).is_none());
    }

    #[test]
    fn pre_auth_deny_matches_users_domains_upns_and_sids() {
        let mut cfg = AppConfig::default();
        cfg.deny_users.push("scanner".into());
        cfg.deny_sids.push("S-1-5-21-1-2-3-9999".into());

        assert!(is_pre_auth_denied(&cfg, "guest", None, None));
        assert!(is_pre_auth_denied(&cfg, r"CORP\GUEST", None, None));
        assert!(is_pre_auth_denied(&cfg, "scanner@corp.example", None, None));
        assert!(is_pre_auth_denied(&cfg, "alias", Some("scanner"), None));
        assert!(is_pre_auth_denied(
            &cfg,
            "alice",
            Some("alice"),
            Some("S-1-5-21-1-2-3-9999")
        ));
        assert!(!is_pre_auth_denied(
            &cfg,
            "alice",
            Some("alice"),
            Some("S-1-5-21-1-2-3-1001")
        ));
    }

    #[test]
    fn token_group_evaluation_enforces_deny_allow_and_admin_detection() {
        let mut cfg = AppConfig::default();
        cfg.deny_sids.push("S-1-5-21-9-9-9-5000".into());

        let admin_groups = vec![
            "S-1-1-0".to_string(),
            BUILTIN_ADMIN_SID.to_string(),
            "S-1-5-32-545".to_string(),
        ];
        assert!(evaluate_token_groups(&cfg, "S-1-5-21-1-1-1-1000", &admin_groups).unwrap());

        let user_groups = vec!["S-1-1-0".to_string(), "S-1-5-32-545".to_string()];
        assert!(!evaluate_token_groups(&cfg, "S-1-5-21-1-1-1-1001", &user_groups).unwrap());

        let denied_groups = vec!["S-1-5-21-9-9-9-5000".to_string()];
        assert!(evaluate_token_groups(&cfg, "S-1-5-21-1-1-1-1002", &denied_groups).is_err());

        cfg.allow_groups = vec!["S-1-5-21-1-1-1-2000".into()];
        assert!(evaluate_token_groups(&cfg, "S-1-5-21-1-1-1-1001", &user_groups).is_err());
        let allowed_groups = vec!["S-1-5-21-1-1-1-2000".to_string()];
        assert!(!evaluate_token_groups(&cfg, "S-1-5-21-1-1-1-1001", &allowed_groups).unwrap());
    }

    #[test]
    fn authorized_keys_parsing_matches_unrestricted_and_skips_options() {
        let key1_priv = PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[0x11u8; 32],
        ));
        let key2_priv = PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[0x22u8; 32],
        ));
        let key1_pub = key1_priv.public_key().clone();
        let key2_pub = key2_priv.public_key().clone();

        let line1 = key1_pub.to_openssh().unwrap();
        let line2 = key2_pub.to_openssh().unwrap();
        let content =
            format!("# comment\n\n{line1} user@host\ncommand=\"/bin/false\" {line2} restricted\n");

        assert!(authorized_keys_str_contains(&content, &key1_pub));
        // Restricted key with command= option must NOT be accepted silently
        assert!(!authorized_keys_str_contains(&content, &key2_pub));

        let dir = tempdir().unwrap();
        let ak_path = dir.path().join("authorized_keys");
        fs::write(&ak_path, &content).unwrap();
        assert!(authorized_keys_file_contains(&ak_path, &key1_pub));
        assert!(!authorized_keys_file_contains(
            &dir.path().join("missing"),
            &key1_pub
        ));
    }

    #[test]
    fn central_and_profile_key_authority_are_disjoint() {
        let dir = tempdir().unwrap();
        let profile = dir.path();
        let admin = PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[0x41; 32],
        ));
        let local = PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[0x42; 32],
        ));
        let central = profile.join("administrators_authorized_keys");
        fs::create_dir(profile.join(".ssh")).unwrap();
        fs::write(&central, admin.public_key().to_openssh().unwrap()).unwrap();
        fs::write(
            profile.join(".ssh/authorized_keys"),
            local.public_key().to_openssh().unwrap(),
        )
        .unwrap();
        let cfg = AppConfig {
            administrators_authorized_keys: central.to_string_lossy().into(),
            ..Default::default()
        };
        for is_admin in [true, false] {
            assert_eq!(
                account_key_allowed(&cfg, is_admin, profile, admin.public_key()),
                is_admin
            );
            assert_eq!(
                account_key_allowed(&cfg, is_admin, profile, local.public_key()),
                !is_admin
            );
        }
        fs::remove_file(central).unwrap();
        assert!(!account_key_allowed(
            &cfg,
            true,
            profile,
            local.public_key()
        ));
    }

    #[test]
    fn exec_cmdline_preserves_quotes_for_cmd_and_powershell() {
        let (app, cmd) = build_exec_cmdline(
            r"C:\Windows\System32\cmd.exe",
            r#"powershell -Command "Write-Output 'hi'""#,
        );
        assert_eq!(app, r"C:\Windows\System32\cmd.exe");
        assert_eq!(
            cmd,
            r#""C:\Windows\System32\cmd.exe" /s /c "powershell -Command "Write-Output 'hi'"""#
        );

        let (app2, cmd2) = build_exec_cmdline(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "Get-Date",
        );
        assert_eq!(
            app2,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        );
        assert!(cmd2.ends_with("-Command Get-Date"));
    }

    #[test]
    fn env_allowlist_and_pty_normalization() {
        assert!(allowed_env_name("TERM"));
        assert!(allowed_env_name("LC_ALL"));
        assert!(allowed_env_name("GIT_AUTHOR_NAME"));
        assert!(!allowed_env_name("PATH"));
        assert!(!allowed_env_name("LD_PRELOAD"));
        assert!(!allowed_env_name("COMSPEC"));

        assert_eq!(normalize_pty_size(0, 0), (80, 24));
        assert_eq!(normalize_pty_size(120, 40), (120, 40));
        assert_eq!(normalize_pty_size(999_999, 999_999), (i16::MAX, i16::MAX));
    }

    #[test]
    fn env_block_deduplicates_appends_openssh_and_sorts() {
        let base = vec![
            ("Path".to_string(), r"C:\Windows\System32".to_string()),
            ("USERNAME".to_string(), "alice".to_string()),
        ];
        let extra = vec![
            ("term".to_string(), "xterm-256color".to_string()),
            ("username".to_string(), "alice_override".to_string()),
        ];
        let encoded = encode_env_block(&base, &extra, Some(r"C:\Program Files\OpenSSH"));
        assert!(encoded.ends_with(&[0, 0]));
        let decoded = String::from_utf16_lossy(&encoded);
        let entries: Vec<&str> = decoded.split('\0').filter(|s| !s.is_empty()).collect();
        assert_eq!(
            entries,
            vec![
                r"Path=C:\Windows\System32;C:\Program Files\OpenSSH",
                "term=xterm-256color",
                "username=alice_override",
            ]
        );
    }

    #[test]
    fn conn_limiter_enforces_ip_and_unauth_caps() {
        let mut lim = ConnLimiter::new(2, 3);
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        assert!(lim.try_admit(ip1));
        assert!(lim.try_admit(ip1));
        assert!(!lim.try_admit(ip1)); // hits per-IP cap (2)
        assert!(lim.try_admit(ip2));
        assert!(!lim.try_admit(ip2)); // hits unauth cap (3)

        lim.mark_authenticated();
        assert_eq!(lim.active_unauth(), 2);
        assert!(lim.try_admit(ip2)); // now admitted!

        lim.release(ip1, true);
        assert_eq!(lim.active_for_ip(ip1), 1);
        lim.release(ip1, false);
        assert_eq!(lim.active_for_ip(ip1), 0);
    }

    #[test]
    fn build_russh_config_loads_host_key_and_rejects_empty() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("ssh_host_ed25519_key");
        let priv_key = PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[0x33u8; 32],
        ));
        fs::write(
            &key_path,
            priv_key
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap(),
        )
        .unwrap();

        let mut cfg = AppConfig {
            host_key_paths: vec![
                dir.path().join("missing_key").to_string_lossy().into(),
                key_path.to_string_lossy().into(),
            ],
            ..Default::default()
        };
        let rcfg = build_russh_config(&cfg).unwrap();
        assert_eq!(rcfg.keys.len(), 1);
        assert!(rcfg.nodelay);
        assert!(rcfg.methods.contains(&MethodKind::Password));
        cfg.max_password_attempts_per_conn = 0;
        let key_only = build_russh_config(&cfg).unwrap();
        assert!(key_only.methods.contains(&MethodKind::PublicKey));
        assert!(!key_only.methods.contains(&MethodKind::Password));

        cfg.host_key_paths = vec![dir.path().join("missing_key").to_string_lossy().into()];
        assert!(build_russh_config(&cfg).is_err());
    }

    #[test]
    fn pty_helper_args_and_protocol_roundtrip() {
        let handles = PtyHelperHandles {
            in_r: 120,
            out_w: 124,
            ctrl_r: 128,
        };
        let cmdline = format_pty_helper_cmdline(r"C:\Program Files\rsshd\rsshd.exe", handles);
        assert_eq!(
            cmdline,
            r#""C:\Program Files\rsshd\rsshd.exe" --pty-helper 120 124 128"#
        );

        let args: Vec<String> = vec![
            "--pty-helper".into(),
            "120".into(),
            "124".into(),
            "128".into(),
        ];
        assert_eq!(parse_pty_helper_args(&args), Some(handles));
        assert_eq!(parse_pty_helper_args(&["--console".into()]), None);
        assert_eq!(
            parse_pty_helper_args(&[
                "--pty-helper".into(),
                "0".into(),
                "124".into(),
                "128".into(),
            ]),
            None
        );
        assert_eq!(
            parse_pty_helper_args(&[
                "--pty-helper".into(),
                "bad".into(),
                "124".into(),
                "128".into(),
            ]),
            None
        );

        let init = PtyHelperInit {
            app: r"C:\Windows\System32\cmd.exe".into(),
            cmdline: r#""C:\Windows\System32\cmd.exe""#.into(),
            cols: 120,
            rows: 36,
        };
        let raw_init = encode_pty_init(&init).unwrap();
        assert!(raw_init.ends_with(b"\n"));
        assert_eq!(decode_pty_init(&raw_init).unwrap(), init);
        assert!(decode_pty_init(b"not-json\n").is_err());

        let raw_resize = encode_pty_resize(132, 43);
        assert!(raw_resize.ends_with(b"\n"));
        assert_eq!(
            decode_pty_ctrl(&raw_resize).unwrap(),
            PtyHelperCtrl::Resize {
                cols: 132,
                rows: 43,
            }
        );
        assert!(decode_pty_ctrl(b"{}\n").is_err());
    }
}
