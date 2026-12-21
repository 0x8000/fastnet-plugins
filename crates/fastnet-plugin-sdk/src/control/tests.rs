use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use fastnet_plugin_api::connector_plugin::{
    ConnectorAuthCapabilities, ConnectorAuthKeyKind, ConnectorAuthState, ConnectorExitNodeRequest,
    ConnectorKeyLoginRequest, ConnectorNetworkCapabilities, ConnectorOauthLoginRequest,
    ConnectorPingRequest, ConnectorPingResult, ConnectorPluginControl, ConnectorPluginManifest,
    ConnectorPluginStatus, ConnectorRevokeSeatRequest, ConnectorSeat, ConnectorSetFeatureRequest,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use super::{ConnectorControlHelpers, ConnectorManifestJson, ControlServer, PluginControlAddr};
use crate::SUPPORTED_PLUGIN_API_VERSION;

struct StubControl;

impl StubControl {
    fn sample_manifest() -> ConnectorPluginManifest {
        ConnectorPluginManifest {
            plugin_id: "stub".to_string(),
            display_name: "Stub".to_string(),
            version: "0.1.0".to_string(),
            api_version: SUPPORTED_PLUGIN_API_VERSION,
            auth: ConnectorAuthCapabilities {
                supports_oauth_url: false,
                supports_auth_key: true,
                supports_custom_control_url: false,
                auth_key_kind: Some(ConnectorAuthKeyKind::AuthKey),
                supports_seat_management: Some(false),
                supports_config_file: Some(false),
            },
            network: ConnectorNetworkCapabilities {
                supports_magic_dns: false,
                supports_subnet_routes: false,
                supports_exit_nodes: false,
                supports_router_sharing: Some(false),
            },
            permissions: None,
            features: None,
            exit_filters: None,
        }
    }

    fn idle_status() -> ConnectorPluginStatus {
        ConnectorPluginStatus {
            auth_state: ConnectorAuthState::NeedsLogin,
            auth_url: None,
            account_name: None,
            network_name: None,
            self_ipv4: None,
            self_ipv6: None,
            magic_dns_suffix: None,
            control_url: None,
            key_expires_at_unix: None,
            seat_id: None,
            advertised_subnets: Vec::new(),
            last_error: None,
            features: None,
        }
    }
}

#[async_trait::async_trait]
impl ConnectorPluginControl for StubControl {
    async fn manifest(&self) -> xidl_rust_axum::Result<ConnectorPluginManifest> {
        Ok(Self::sample_manifest())
    }

    async fn status(&self) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        Ok(Self::idle_status())
    }

    async fn start_oauth_login(
        &self,
        _request: ConnectorOauthLoginRequest,
    ) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        Ok(Self::idle_status())
    }

    async fn login_with_key(
        &self,
        _request: ConnectorKeyLoginRequest,
    ) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        Ok(Self::idle_status())
    }

    async fn logout(&self) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        Ok(Self::idle_status())
    }

    async fn list_seats(&self) -> xidl_rust_axum::Result<Vec<ConnectorSeat>> {
        Ok(Vec::new())
    }

    async fn revoke_seat(
        &self,
        _request: ConnectorRevokeSeatRequest,
    ) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        Ok(Self::idle_status())
    }

    async fn set_exit_node(
        &self,
        _request: ConnectorExitNodeRequest,
    ) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        Ok(Self::idle_status())
    }

    async fn set_feature(
        &self,
        _request: ConnectorSetFeatureRequest,
    ) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        Ok(Self::idle_status())
    }

    async fn ping_peer(
        &self,
        _request: ConnectorPingRequest,
    ) -> xidl_rust_axum::Result<ConnectorPingResult> {
        Ok(ConnectorPingResult {
            channel: "direct".to_string(),
            latency_ms: None,
            error: None,
        })
    }
}

#[test]
fn control_helpers_parse_ips_format_errors_and_serialize_manifest_json() {
    assert_eq!(
        ConnectorControlHelpers::parse_optional_ip(None).expect("none"),
        None
    );
    assert_eq!(
        ConnectorControlHelpers::parse_optional_ip(Some("   ")).expect("blank"),
        None
    );
    assert_eq!(
        ConnectorControlHelpers::parse_optional_ip(Some(" 100.64.0.1 ")).expect("v4"),
        Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))
    );
    assert_eq!(
        ConnectorControlHelpers::parse_optional_ip(Some("::1")).expect("v6"),
        Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
    );

    let invalid = ConnectorControlHelpers::parse_optional_ip(Some("not-an-ip"))
        .expect_err("invalid non-empty IP must return 400");
    assert_eq!(invalid.code, 400);

    let missing = ConnectorControlHelpers::parse_required_ip("  ")
        .expect_err("empty required IP must return 400");
    assert_eq!(missing.code, 400);

    let unsupported = ConnectorControlHelpers::unsupported_capability("feature not supported");
    assert_eq!(unsupported.code, 501);
    assert!(unsupported.message.contains("feature not supported"));

    let json =
        ConnectorManifestJson::to_pretty_string(&StubControl::sample_manifest()).expect("json");
    let decoded: ConnectorPluginManifest = serde_json::from_str(&json).expect("decode json");
    assert_eq!(decoded.plugin_id, "stub");
}

#[tokio::test]
async fn control_server_rejects_missing_and_invalid_bearer_tokens_with_401() -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (_, router) = ControlServer::new(
        PluginControlAddr::Tcp(addr),
        Some("expected-secret".to_string()),
        StubControl,
        false,
    )
    .into_router();

    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                stop.cancelled().await;
            })
            .await;
    });

    let base_url = format!("http://{addr}");
    let http = reqwest::Client::new();

    let missing = http
        .get(format!("{base_url}/v1/plugin/status"))
        .send()
        .await?;
    assert_eq!(missing.status(), reqwest::StatusCode::UNAUTHORIZED);

    let wrong = http
        .get(format!("{base_url}/v1/plugin/status"))
        .header(reqwest::header::AUTHORIZATION, "Bearer wrong-secret")
        .send()
        .await?;
    assert_eq!(wrong.status(), reqwest::StatusCode::UNAUTHORIZED);

    let wrong_scheme = http
        .get(format!("{base_url}/v1/plugin/status"))
        .header(reqwest::header::AUTHORIZATION, "Basic expected-secret")
        .send()
        .await?;
    assert_eq!(wrong_scheme.status(), reqwest::StatusCode::UNAUTHORIZED);

    let valid = http
        .get(format!("{base_url}/v1/plugin/status"))
        .header(reqwest::header::AUTHORIZATION, "BEARER expected-secret")
        .send()
        .await?;
    assert_eq!(valid.status(), reqwest::StatusCode::OK);
    let body: ConnectorPluginStatus = valid.json().await?;
    assert_eq!(body.auth_state, ConnectorAuthState::NeedsLogin);

    shutdown.cancel();
    server.await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn control_server_unix_refuses_non_sockets_sets_0600_and_guards_inode_on_exit()
-> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;

    // Case 1: Refuses to overwrite a regular file.
    let regular_path = temp.path().join("regular.txt");
    std::fs::write(&regular_path, b"keep-regular")?;
    let err = ControlServer::new(
        PluginControlAddr::Unix(regular_path.clone()),
        Some("tok".to_string()),
        StubControl,
        true,
    )
    .serve(CancellationToken::new())
    .await
    .expect_err("regular file must not be overwritten");
    assert!(err.to_string().contains("non-socket"), "{err}");
    assert_eq!(std::fs::read(&regular_path)?, b"keep-regular");

    // Case 2: Refuses to overwrite a symlink pointing to an existing socket.
    let real_sock = temp.path().join("target.sock");
    let _stale = std::os::unix::net::UnixListener::bind(&real_sock)?;
    let link_path = temp.path().join("link.sock");
    std::os::unix::fs::symlink(&real_sock, &link_path)?;
    let link_err = ControlServer::new(
        PluginControlAddr::Unix(link_path.clone()),
        Some("tok".to_string()),
        StubControl,
        true,
    )
    .serve(CancellationToken::new())
    .await
    .expect_err("symlink must not be unlinked");
    assert!(link_err.to_string().contains("non-socket"), "{link_err}");
    assert!(
        std::fs::symlink_metadata(&link_path)?
            .file_type()
            .is_symlink()
    );

    // Case 3: Sets 0700 parent + 0600 socket and preserves a replaced socket inode on shutdown.
    let sock_dir = temp.path().join("private-control");
    let sock_path = sock_dir.join("control.sock");
    let shutdown = CancellationToken::new();
    let server = ControlServer::new(
        PluginControlAddr::Unix(sock_path.clone()),
        Some("secret-token".to_string()),
        StubControl,
        true,
    );
    let task = tokio::spawn(server.serve(shutdown.clone()));

    let body =
        wait_for_unix_control_ready(&sock_path, "secret-token", "/v1/plugin/manifest").await?;
    assert!(
        body.contains("plugin_id") && body.contains("stub"),
        "{body}"
    );

    let dir_mode = std::fs::symlink_metadata(&sock_dir)?.permissions().mode();
    assert_eq!(dir_mode & 0o7777, 0o700, "control parent dir must be 0700");
    let mode = std::fs::symlink_metadata(&sock_path)?.permissions().mode();
    assert_eq!(mode & 0o7777, 0o600, "control Unix socket must be 0600");

    // Replace the socket path with a newer listener (different inode) before stopping server 1.
    std::fs::remove_file(&sock_path)?;
    let replacement = std::os::unix::net::UnixListener::bind(&sock_path)?;

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(3), task).await???;
    assert!(
        sock_path.exists(),
        "stopping server must not unlink a newer server's socket inode"
    );
    drop(replacement);

    // Case 4: Normal shutdown unlinks its own socket file.
    let normal_path = temp.path().join("normal-control.sock");
    let normal_shutdown = CancellationToken::new();
    let normal_server = ControlServer::new(
        PluginControlAddr::Unix(normal_path.clone()),
        Some("secret-token".to_string()),
        StubControl,
        false,
    );
    let normal_task = tokio::spawn(normal_server.serve(normal_shutdown.clone()));
    let _ = wait_for_unix_control_ready(&normal_path, "secret-token", "/v1/plugin/status").await?;
    normal_shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(3), normal_task).await???;
    assert!(
        !normal_path.exists(),
        "normal shutdown must unlink its own control Unix socket"
    );
    Ok(())
}

#[cfg(unix)]
async fn wait_for_unix_control_ready(
    sock_path: &std::path::Path,
    token: &str,
    route: &str,
) -> anyhow::Result<String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match unix_control_get(sock_path, token, route).await {
            Ok(body) => return Ok(body),
            Err(error) => {
                anyhow::ensure!(
                    tokio::time::Instant::now() < deadline,
                    "unix control server never became ready at {}: {error}",
                    sock_path.display()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

#[cfg(unix)]
async fn unix_control_get(
    sock_path: &std::path::Path,
    token: &str,
    route: &str,
) -> anyhow::Result<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    let mut stream = UnixStream::connect(sock_path).await?;
    let request = format!(
        "GET {route} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await?;
    let text = String::from_utf8(body)?;
    anyhow::ensure!(
        text.starts_with("HTTP/1.1 200"),
        "unix control response must be HTTP 200: {text}"
    );
    Ok(text)
}
