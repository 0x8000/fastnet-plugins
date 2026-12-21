use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use crate::catalog::{CLASH_RULE_MODE_IPV4, ClashExitKind};

use super::{ClashEngine, ClashEngineConfig, ClashEngineState};

async fn spawn_banner_socks5_upstream(banner: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock socks5 upstream");
    let addr = listener.local_addr().expect("mock socks5 addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if sock.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; usize::from(head[1])];
                if sock.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if sock.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut req = [0u8; 4];
                if sock.read_exact(&mut req).await.is_err() {
                    return;
                }
                let skip_len = match req[3] {
                    0x01 => 6,
                    0x03 => {
                        let mut len = [0u8; 1];
                        if sock.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        usize::from(len[0]) + 2
                    }
                    0x04 => 18,
                    _ => return,
                };
                let mut tail = vec![0u8; skip_len];
                if sock.read_exact(&mut tail).await.is_err() {
                    return;
                }
                if sock
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = sock.write_all(banner).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

async fn read_banner_via_socks5(proxy_uri: &str) -> String {
    let parsed = url::Url::parse(proxy_uri).expect("parse socks5 proxy URI");
    assert_eq!(parsed.scheme(), "socks5");
    let user = parsed.username();
    let pass = parsed.password().expect("ephemeral socks5 password");
    assert_eq!(user, "fastnet");
    assert!(!pass.is_empty());
    let addr = format!(
        "{}:{}",
        parsed.host_str().expect("proxy host"),
        parsed.port().expect("proxy port")
    );

    // Unauthenticated NO AUTH greeting must be rejected even on loopback.
    let mut unauth = TcpStream::connect(&addr)
        .await
        .expect("connect Clash SOCKS5 listener for unauth check");
    unauth
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .expect("write unauth greeting");
    let mut reject = [0u8; 2];
    unauth
        .read_exact(&mut reject)
        .await
        .expect("read reject choice");
    assert_eq!(reject, [0x05, 0xff]);
    drop(unauth);

    let mut stream = TcpStream::connect(&addr)
        .await
        .expect("connect Clash SOCKS5 listener");
    stream
        .write_all(&[0x05, 0x01, 0x02])
        .await
        .expect("write userpass greeting");
    let mut choice = [0u8; 2];
    stream
        .read_exact(&mut choice)
        .await
        .expect("read auth choice");
    assert_eq!(choice, [0x05, 0x02]);

    let mut creds = Vec::with_capacity(3 + user.len() + pass.len());
    creds.push(0x01);
    creds.push(user.len() as u8);
    creds.extend_from_slice(user.as_bytes());
    creds.push(pass.len() as u8);
    creds.extend_from_slice(pass.as_bytes());
    stream.write_all(&creds).await.expect("write credentials");
    let mut auth_reply = [0u8; 2];
    stream
        .read_exact(&mut auth_reply)
        .await
        .expect("read auth reply");
    assert_eq!(auth_reply, [0x01, 0x00]);

    // Connect to TEST-NET-2 198.51.100.42:80 so loopback direct bypass does not trigger.
    stream
        .write_all(&[0x05, 0x01, 0x00, 0x01, 198, 51, 100, 42, 0x00, 0x50])
        .await
        .expect("write connect request");
    let mut reply = [0u8; 10];
    stream
        .read_exact(&mut reply)
        .await
        .expect("read connect reply");
    assert_eq!(reply[1], 0x00, "SOCKS5 connect should succeed");

    let mut payload = Vec::new();
    stream
        .read_to_end(&mut payload)
        .await
        .expect("read upstream banner");
    String::from_utf8(payload).expect("utf8 banner")
}

#[tokio::test]
async fn engine_starts_needs_login_and_rejects_empty_profile_cleanly() {
    let _serial = super::ENGINE_TEST_LOCK.lock().await;
    let temp = tempfile::tempdir().expect("temp state dir");
    let notify = Arc::new(Notify::new());
    let engine = ClashEngine::start(
        ClashEngineConfig {
            state_dir: temp.path().to_path_buf(),
            protect_path: None,
        },
        notify,
    )
    .await
    .expect("start empty engine");

    let initial = engine.snapshot();
    assert_eq!(initial.auth_state, ClashEngineState::NeedsLogin);
    assert!(initial.targets.is_empty());
    assert!(initial.upstream_proxy.is_none());

    let err = engine
        .import_profile("   ")
        .await
        .expect_err("empty profile must error");
    assert!(err.to_string().contains("must not be empty"));
    let after_err = engine.snapshot();
    assert_eq!(after_err.auth_state, ClashEngineState::Error);
    assert!(after_err.last_error.is_some());

    let rule_ip = IpAddr::V4(CLASH_RULE_MODE_IPV4);
    let selected = engine.set_exit_node(Some(rule_ip)).await;
    assert_eq!(selected.active_exit_ip, Some(rule_ip));
    assert!(selected.last_error.is_none());

    let logged_out = engine.logout().await.expect("logout engine");
    assert_eq!(logged_out.auth_state, ClashEngineState::NeedsLogin);
    assert!(logged_out.active_exit_ip.is_none());
    engine.shutdown().await;
}

#[tokio::test]
async fn engine_routes_traffic_switches_exit_nodes_and_restores_persisted_state() {
    let _serial = super::ENGINE_TEST_LOCK.lock().await;
    let alpha_addr = spawn_banner_socks5_upstream(b"NODE:ALPHA").await;
    let beta_addr = spawn_banner_socks5_upstream(b"NODE:BETA").await;

    let yaml = format!(
        "proxies:\n  \
         - name: hk-alpha\n    type: socks5\n    server: 127.0.0.1\n    port: {}\n  \
         - name: sg-beta\n    type: socks5\n    server: 127.0.0.1\n    port: {}\n\
         proxy-groups:\n  \
         - name: PrimaryGroup\n    type: select\n    proxies:\n      - hk-alpha\n      - sg-beta\n\
         rules:\n  \
         - MATCH,PrimaryGroup\n",
        alpha_addr.port(),
        beta_addr.port()
    );

    let temp = tempfile::tempdir().expect("temp state dir");
    let engine = ClashEngine::start(
        ClashEngineConfig {
            state_dir: temp.path().to_path_buf(),
            protect_path: None,
        },
        Arc::new(Notify::new()),
    )
    .await
    .expect("start clash engine");

    let snap = engine
        .import_profile(&yaml)
        .await
        .expect("import clash yaml");
    assert_eq!(snap.auth_state, ClashEngineState::Connected);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in ["profile.yaml", "metadata.json"] {
            let mode = std::fs::metadata(temp.path().join(file))
                .expect("persisted file metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{file} must be written with 0600 permissions");
        }
    }
    let proxy_uri = snap.upstream_proxy.as_deref().expect("SOCKS5 listener uri");

    // Default Rule mode routes MATCH -> PrimaryGroup -> first member hk-alpha.
    assert_eq!(read_banner_via_socks5(proxy_uri).await, "NODE:ALPHA");

    // Switch exit node directly to leaf proxy sg-beta (TunnelMode::Global + GLOBAL -> sg-beta).
    let beta_target = snap
        .targets
        .iter()
        .find(|t| {
            matches!(
                &t.kind,
                ClashExitKind::ProxyLeaf { proxy_name, .. } if proxy_name == "sg-beta"
            )
        })
        .expect("sg-beta leaf target");
    let beta_ip = IpAddr::V4(beta_target.virtual_ip);
    let switched = engine.set_exit_node(Some(beta_ip)).await;
    assert_eq!(switched.active_exit_ip, Some(beta_ip));
    assert_eq!(switched.active_target_label.as_deref(), Some("sg-beta"));
    assert!(switched.last_error.is_none());
    assert_eq!(read_banner_via_socks5(proxy_uri).await, "NODE:BETA");

    // Unknown exit IP must report last_error without clobbering the active exit selection.
    let unknown_ip: IpAddr = "198.19.255.254".parse().expect("parse unknown ip");
    let rejected = engine.set_exit_node(Some(unknown_ip)).await;
    assert_eq!(rejected.active_exit_ip, Some(beta_ip));
    assert_eq!(rejected.active_target_label.as_deref(), Some("sg-beta"));
    assert!(
        rejected
            .last_error
            .as_deref()
            .is_some_and(|msg| msg.contains("not present in active profile"))
    );

    // Switch back to Automatic (Clash Rules) virtual IP (198.19.0.1) clears last_error.
    let rule_ip = IpAddr::V4(CLASH_RULE_MODE_IPV4);
    let back_to_rules = engine.set_exit_node(Some(rule_ip)).await;
    assert_eq!(
        back_to_rules.active_target_label.as_deref(),
        Some("Automatic (Clash Rules)")
    );
    assert!(back_to_rules.last_error.is_none());
    assert_eq!(read_banner_via_socks5(proxy_uri).await, "NODE:ALPHA");

    // Pin sg-beta again, shut down, and verify a fresh ClashEngine restores persisted state.
    let pinned_again = engine.set_exit_node(Some(beta_ip)).await;
    assert_eq!(pinned_again.active_exit_ip, Some(beta_ip));
    assert_eq!(pinned_again.active_target_label.as_deref(), Some("sg-beta"));
    engine.shutdown().await;

    let restored = ClashEngine::start(
        ClashEngineConfig {
            state_dir: temp.path().to_path_buf(),
            protect_path: None,
        },
        Arc::new(Notify::new()),
    )
    .await
    .expect("restart clash engine from persisted state");
    let restored_snap = restored.snapshot();
    assert_eq!(restored_snap.auth_state, ClashEngineState::Connected);
    assert_eq!(restored_snap.active_exit_ip, Some(beta_ip));
    assert_eq!(
        restored_snap.active_target_label.as_deref(),
        Some("sg-beta")
    );
    let restored_uri = restored_snap
        .upstream_proxy
        .as_deref()
        .expect("restored SOCKS5 listener uri");
    assert_eq!(read_banner_via_socks5(restored_uri).await, "NODE:BETA");
    restored.shutdown().await;
}
