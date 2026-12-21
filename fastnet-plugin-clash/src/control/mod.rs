#[cfg(test)]
mod tests;

use std::sync::Arc;

use fastnet_plugin_api::connector_plugin::{
    ConnectorExitNodeRequest, ConnectorKeyLoginRequest, ConnectorOauthLoginRequest,
    ConnectorPingRequest, ConnectorPingResult, ConnectorPluginControl, ConnectorPluginManifest,
    ConnectorPluginStatus, ConnectorRevokeSeatRequest, ConnectorSeat, ConnectorSetFeatureRequest,
};
use fastnet_plugin_sdk::ConnectorControlHelpers;
use tokio::sync::Notify;

use crate::engine::ClashEngine;
use crate::manifest::ClashPluginManifest;
use crate::status::ClashStatusView;

/// Implements [`ConnectorPluginControl`] backed by [`ClashEngine`].
pub struct ClashControlHandler {
    engine: Arc<ClashEngine>,
    resync_notify: Arc<Notify>,
}

impl ClashControlHandler {
    /// Creates a control handler sharing the active [`ClashEngine`] and sync wakeup handle.
    pub fn new(engine: Arc<ClashEngine>, resync_notify: Arc<Notify>) -> Self {
        Self {
            engine,
            resync_notify,
        }
    }
}

#[async_trait::async_trait]
impl ConnectorPluginControl for ClashControlHandler {
    async fn manifest(&self) -> xidl_rust_axum::Result<ConnectorPluginManifest> {
        Ok(ClashPluginManifest::build())
    }

    async fn status(&self) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        Ok(ClashStatusView::status_from_snapshot(
            &self.engine.snapshot(),
            None,
        ))
    }

    async fn start_oauth_login(
        &self,
        _request: ConnectorOauthLoginRequest,
    ) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        Err(ConnectorControlHelpers::unsupported_capability(
            "Clash imports a subscription URL or YAML profile rather than OAuth",
        ))
    }

    async fn login_with_key(
        &self,
        request: ConnectorKeyLoginRequest,
    ) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        if request.auth_key.trim().is_empty() {
            return Err(ConnectorControlHelpers::bad_request(
                "Clash subscription URL or YAML profile must not be empty",
            ));
        }
        match self.engine.import_profile(&request.auth_key).await {
            Ok(snapshot) => {
                self.resync_notify.notify_one();
                Ok(ClashStatusView::status_from_snapshot(&snapshot, None))
            }
            Err(error) => Ok(ClashStatusView::status_from_snapshot(
                &self.engine.snapshot(),
                Some(&error.to_string()),
            )),
        }
    }

    async fn logout(&self) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        match self.engine.logout().await {
            Ok(snapshot) => {
                self.resync_notify.notify_one();
                Ok(ClashStatusView::status_from_snapshot(&snapshot, None))
            }
            Err(error) => Ok(ClashStatusView::status_from_snapshot(
                &self.engine.snapshot(),
                Some(&error.to_string()),
            )),
        }
    }

    async fn list_seats(&self) -> xidl_rust_axum::Result<Vec<ConnectorSeat>> {
        Ok(Vec::new())
    }

    async fn revoke_seat(
        &self,
        _request: ConnectorRevokeSeatRequest,
    ) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        Err(ConnectorControlHelpers::unsupported_capability(
            "Clash connector does not use seat management",
        ))
    }

    async fn set_exit_node(
        &self,
        request: ConnectorExitNodeRequest,
    ) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        let parsed = ConnectorControlHelpers::parse_optional_ip(request.exit_node_ip.as_deref())?;
        let snapshot = self.engine.set_exit_node(parsed).await;
        self.resync_notify.notify_one();
        Ok(ClashStatusView::status_from_snapshot(&snapshot, None))
    }

    async fn set_feature(
        &self,
        _request: ConnectorSetFeatureRequest,
    ) -> xidl_rust_axum::Result<ConnectorPluginStatus> {
        Err(ConnectorControlHelpers::unsupported_capability(
            "Clash connector does not support configurable runtime features",
        ))
    }

    async fn ping_peer(
        &self,
        request: ConnectorPingRequest,
    ) -> xidl_rust_axum::Result<ConnectorPingResult> {
        let peer_ip = ConnectorControlHelpers::parse_required_ip(&request.peer_ip)?;
        let ms = self
            .engine
            .ping_target(peer_ip)
            .await
            .map_err(|error| xidl_rust_axum::Error::new(502, error.to_string()))?;
        Ok(ConnectorPingResult {
            channel: "clash".to_string(),
            latency_ms: Some(ms),
            error: None,
        })
    }
}
