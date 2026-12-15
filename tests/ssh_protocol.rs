use std::fs;
use std::sync::Arc;

use rsshd::config::AppConfig;
use rsshd::lockout::LockoutGuard;
use rsshd::policy::{authorized_keys_str_contains, build_russh_config, is_pre_auth_denied};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::{Auth, Handler as ServerHandler, VerifiedPublicKey};
use tempfile::tempdir;
use tokio::net::TcpListener;

struct TestClient;

impl russh::client::Handler for TestClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

struct MockServerHandler {
    cfg: AppConfig,
    authorized_keys: String,
    lockout: Arc<LockoutGuard>,
}

impl ServerHandler for MockServerHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if is_pre_auth_denied(&self.cfg, user, Some(user), None) {
            return Ok(Auth::reject());
        }
        if authorized_keys_str_contains(&self.authorized_keys, key.public_key) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if is_pre_auth_denied(&self.cfg, user, Some(user), None) {
            return Ok(Auth::reject());
        }
        let sid = format!("S-1-5-21-TEST-{user}");
        if self.lockout.check_allowed(&sid).is_err() {
            return Ok(Auth::reject());
        }
        if password == "correct-horse-battery" {
            self.lockout.record_success(&sid);
            Ok(Auth::Accept)
        } else {
            self.lockout.record_failure(&sid);
            Ok(Auth::reject())
        }
    }
}

#[tokio::test]
async fn real_ssh_handshake_pubkey_and_lockout_over_tcp() {
    let dir = tempdir().unwrap();
    let host_key_path = dir.path().join("ssh_host_ed25519_key");
    let host_priv = PrivateKey::from(Ed25519Keypair::from_seed(&[0x44u8; 32]));
    let host_pub = host_priv.public_key().clone();
    fs::write(
        &host_key_path,
        host_priv
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap(),
    )
    .unwrap();

    let client_priv = PrivateKey::from(Ed25519Keypair::from_seed(&[0x55u8; 32]));
    let ak_str = client_priv.public_key().to_openssh().unwrap();

    let cfg = AppConfig {
        host_key_paths: vec![host_key_path.to_string_lossy().into()],
        state_dir: dir.path().to_string_lossy().into(),
        max_password_failures_per_window: 2,
        ..Default::default()
    };

    let rcfg = build_russh_config(&cfg).unwrap();
    let lockout = Arc::new(LockoutGuard::load(&cfg.state_dir, 2, 1800));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let cfg_s = cfg.clone();
    let ak_s = ak_str.clone();
    let lo_s = Arc::clone(&lockout);
    let rcfg_s = Arc::clone(&rcfg);
    let srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = MockServerHandler {
                cfg: cfg_s.clone(),
                authorized_keys: ak_s.clone(),
                lockout: Arc::clone(&lo_s),
            };
            let rc = Arc::clone(&rcfg_s);
            tokio::spawn(async move {
                if let Ok(sess) = russh::server::run_stream(rc, stream, h).await {
                    let _ = sess.await;
                }
            });
        }
    });

    // 1. Pubkey auth succeeds and presents exact configured host key
    let client_cfg = Arc::new(russh::client::Config::default());
    let mut handle = russh::client::connect(Arc::clone(&client_cfg), addr, TestClient)
        .await
        .unwrap();
    let res = handle
        .authenticate_publickey(
            "alice",
            PrivateKeyWithHashAlg::new(Arc::new(client_priv.clone()), None),
        )
        .await
        .unwrap();
    assert!(res.success());
    drop(handle);

    // 2. Denied user ("guest") rejected even with valid key
    let mut handle2 = russh::client::connect(Arc::clone(&client_cfg), addr, TestClient)
        .await
        .unwrap();
    let res2 = handle2
        .authenticate_publickey(
            "guest",
            PrivateKeyWithHashAlg::new(Arc::new(client_priv), None),
        )
        .await
        .unwrap();
    assert!(!res2.success());
    drop(handle2);

    // 3. Password lockout guard blocks after 2 failures even when 3rd attempt has the right password
    let mut handle3 = russh::client::connect(Arc::clone(&client_cfg), addr, TestClient)
        .await
        .unwrap();
    assert!(!handle3
        .authenticate_password("bob", "wrong-1")
        .await
        .unwrap()
        .success());
    assert!(!handle3
        .authenticate_password("bob", "wrong-2")
        .await
        .unwrap()
        .success());
    // Now locked out by LockoutGuard — even the real password must be refused before LSA!
    assert!(!handle3
        .authenticate_password("bob", "correct-horse-battery")
        .await
        .unwrap()
        .success());
    drop(handle3);

    // 4. Verify host key loaded matches what we wrote
    assert_eq!(rcfg.keys[0].public_key().key_data(), host_pub.key_data());
    srv.abort();
}
