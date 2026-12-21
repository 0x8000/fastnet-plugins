use std::sync::Arc;

use fastnet_plugin_api::target_gateway::TargetGateway;
use fastnet_plugin_sdk::{ConnectorSync, GatewaySnapshot, SnapshotSource};
use tokio::sync::Notify;

use super::ClashSyncRunner;
use crate::args::Args;
use crate::engine::{ClashEngine, ClashEngineState};
use crate::status::ClashStatusView;

/// Reads Clash rule, group, and proxy exit targets plus the loopback SOCKS5 listener URI
/// from [`ClashEngine`] for [`ConnectorSync`].
pub struct ClashSnapshotSource {
    engine: Arc<ClashEngine>,
    upstream_proxy: Option<String>,
}

impl ClashSnapshotSource {
    /// Creates a Clash snapshot source backed by `engine`.
    pub fn new(engine: Arc<ClashEngine>, upstream_proxy: Option<String>) -> Self {
        Self {
            engine,
            upstream_proxy,
        }
    }

    /// Creates a [`ClashSyncRunner`] targeting the HTTP Target API URL in `args`.
    pub fn build_sync_runner(
        args: &Args,
        engine: Arc<ClashEngine>,
        resync_notify: Arc<Notify>,
    ) -> anyhow::Result<ClashSyncRunner> {
        let source = Self::new(engine, args.normalized_upstream_proxy());
        ConnectorSync::from_common_args(&args.common, source, resync_notify)
    }

    /// Creates a [`ClashSyncRunner`] targeting an arbitrary [`TargetGateway`].
    pub fn build_sync_runner_with_gateway(
        args: &Args,
        gateway: Arc<dyn TargetGateway + Send + Sync>,
        engine: Arc<ClashEngine>,
        resync_notify: Arc<Notify>,
    ) -> anyhow::Result<ClashSyncRunner> {
        let source = Self::new(engine, args.normalized_upstream_proxy());
        ConnectorSync::from_common_args_with_gateway(&args.common, gateway, source, resync_notify)
    }
}

impl SnapshotSource for ClashSnapshotSource {
    const PLUGIN_ID: &'static str = "clash";

    async fn snapshot(&self) -> anyhow::Result<GatewaySnapshot> {
        let snap = self.engine.snapshot();
        let targets = ClashStatusView::targets_from_snapshot(&snap);
        let overlay = ClashStatusView::overlay_from_snapshot(&snap);
        let upstream_proxy = if matches!(snap.auth_state, ClashEngineState::Connected) {
            self.upstream_proxy.clone().or(snap.upstream_proxy)
        } else {
            None
        };
        Ok(GatewaySnapshot {
            targets,
            overlay,
            upstream_proxy,
        })
    }

    async fn shutdown(&self) {
        self.engine.shutdown().await;
    }
}
