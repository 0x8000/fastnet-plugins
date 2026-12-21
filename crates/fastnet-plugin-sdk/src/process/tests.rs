use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fastnet_plugin_api::connector_plugin::{
    ConnectorAuthCapabilities, ConnectorAuthKeyKind, ConnectorAuthState, ConnectorExitNodeRequest,
    ConnectorKeyLoginRequest, ConnectorNetworkCapabilities, ConnectorOauthLoginRequest,
    ConnectorPingRequest, ConnectorPingResult, ConnectorPluginControl, ConnectorPluginManifest,
    ConnectorPluginStatus, ConnectorRevokeSeatRequest, ConnectorSeat, ConnectorSetFeatureRequest,
};
use tokio::net::TcpListener;

use super::StandalonePlugin;
use crate::SUPPORTED_PLUGIN_API_VERSION;

struct StubControl;

impl StubControl {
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
        Ok(ConnectorPluginManifest {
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
        })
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
            error: Some("stub".to_string()),
        })
    }
}

#[tokio::test]
async fn standalone_plugin_aborts_sync_and_returns_error_when_control_bind_fails()
-> anyhow::Result<()> {
    let occupied = TcpListener::bind("127.0.0.1:0").await?;
    let addr = occupied.local_addr()?;
    let raw_addr = addr.to_string();

    let plugin = StandalonePlugin::with_control_addr(Some(&raw_addr), None, || StubControl, false)?;
    let sync_cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_flag = Arc::clone(&sync_cancelled);

    let err = tokio::time::timeout(
        Duration::from_secs(3),
        plugin.run(move |shutdown| async move {
            shutdown.cancelled().await;
            cancelled_flag.store(true, Ordering::SeqCst);
            Ok(())
        }),
    )
    .await?
    .expect_err("control bind failure must propagate out of StandalonePlugin::run");

    assert!(err.to_string().contains("bind plugin control TCP socket"));
    assert!(
        sync_cancelled.load(Ordering::SeqCst),
        "sync future must be cancelled when control server fails"
    );
    Ok(())
}

#[tokio::test]
async fn standalone_plugin_without_control_exits_promptly_when_sync_completes_or_fails()
-> anyhow::Result<()> {
    let plugin_ok = StandalonePlugin::with_control_addr(None, None, || StubControl, false)?;
    tokio::time::timeout(
        Duration::from_secs(2),
        plugin_ok.run(|_shutdown| async { Ok(()) }),
    )
    .await
    .expect("StandalonePlugin with control=None must not deadlock on Ok")?;

    let plugin_err = StandalonePlugin::with_control_addr(None, None, || StubControl, false)?;
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        plugin_err.run(|_shutdown| async { anyhow::bail!("sync terminated") }),
    )
    .await
    .expect("StandalonePlugin with control=None must not deadlock on Err")
    .expect_err("sync error must propagate");
    assert!(err.to_string().contains("sync terminated"));
    Ok(())
}
