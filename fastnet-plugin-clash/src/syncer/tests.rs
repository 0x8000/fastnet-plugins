use std::sync::Arc;

use clap::{CommandFactory, FromArgMatches};
use fastnet_plugin_api::target_gateway::{
    TargetGateway, TargetGatewayHealth, TargetHeartbeatRequest, TargetSnapshotRequest,
};
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::args::Args;
use crate::engine::{ClashEngine, ClashEngineConfig};

use super::ClashSnapshotSource;

#[derive(Default)]
struct RecordingGateway {
    snapshots: Mutex<Vec<TargetSnapshotRequest>>,
}

#[async_trait::async_trait]
impl TargetGateway for RecordingGateway {
    async fn put_targets(
        &self,
        snapshot: TargetSnapshotRequest,
    ) -> xidl_rust_axum::Result<TargetGatewayHealth> {
        let count = i64::try_from(snapshot.targets.len()).unwrap_or(0);
        let generation = snapshot.generation;
        let upstream_proxy = snapshot.upstream_proxy.clone();
        self.snapshots.lock().push(snapshot);
        Ok(TargetGatewayHealth {
            synced: true,
            generation,
            target_count: count,
            active_subscriptions: 0,
            active_sessions: 0,
            upstream_proxy,
        })
    }

    async fn heartbeat(
        &self,
        request: TargetHeartbeatRequest,
    ) -> xidl_rust_axum::Result<TargetGatewayHealth> {
        Ok(TargetGatewayHealth {
            synced: true,
            generation: request.generation,
            target_count: 0,
            active_subscriptions: 0,
            active_sessions: 0,
            upstream_proxy: None,
        })
    }

    async fn health(&self) -> xidl_rust_axum::Result<TargetGatewayHealth> {
        Ok(TargetGatewayHealth {
            synced: true,
            generation: 0,
            target_count: 0,
            active_subscriptions: 0,
            active_sessions: 0,
            upstream_proxy: None,
        })
    }
}

fn parse_clean_args<I, T>(argv: I) -> Args
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let matches = Args::command()
        .mut_args(|arg| arg.env(None))
        .try_get_matches_from(argv)
        .expect("parse clash args");
    Args::from_arg_matches(&matches).expect("decode clash args")
}

#[tokio::test]
async fn sync_runner_publishes_empty_then_connected_targets_and_supports_proxy_override() {
    let _serial = crate::engine::ENGINE_TEST_LOCK.lock().await;
    let temp = tempfile::tempdir().expect("temp dir");
    let notify = Arc::new(Notify::new());
    let engine = ClashEngine::start(
        ClashEngineConfig {
            state_dir: temp.path().to_path_buf(),
            protect_path: None,
        },
        Arc::clone(&notify),
    )
    .await
    .expect("start engine");

    let args = parse_clean_args(["fastnet-plugin-clash"]);
    let gateway = Arc::new(RecordingGateway::default());
    let mut runner = ClashSnapshotSource::build_sync_runner_with_gateway(
        &args,
        gateway.clone(),
        Arc::clone(&engine),
        notify,
    )
    .expect("build sync runner");

    assert!(runner.poll_and_push_once().await);
    {
        let recorded = gateway.snapshots.lock();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].targets.is_empty());
        assert!(recorded[0].upstream_proxy.is_none());
    }

    let sample_yaml = "proxies:\n  \
        - name: hk-edge\n    type: socks5\n    server: 203.0.113.55\n    port: 1080\n\
        rules:\n  - MATCH,hk-edge\n";
    let _ = engine
        .import_profile(sample_yaml)
        .await
        .expect("import clash profile");
    assert!(runner.poll_and_push_once().await);
    {
        let recorded = gateway.snapshots.lock();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[1].targets.len(), 2);
        assert!(
            recorded[1]
                .upstream_proxy
                .as_deref()
                .is_some_and(|uri| uri.starts_with("socks5://") && uri.contains("@127.0.0.1:"))
        );
    }

    let override_args = parse_clean_args([
        "fastnet-plugin-clash",
        "--upstream-proxy",
        "socks5://127.0.0.1:10809",
    ]);
    let override_gateway = Arc::new(RecordingGateway::default());
    let mut override_runner = ClashSnapshotSource::build_sync_runner_with_gateway(
        &override_args,
        override_gateway.clone(),
        Arc::clone(&engine),
        Arc::new(Notify::new()),
    )
    .expect("build override sync runner");
    assert!(override_runner.poll_and_push_once().await);
    {
        let recorded = override_gateway.snapshots.lock();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].upstream_proxy.as_deref(),
            Some("socks5://127.0.0.1:10809")
        );
    }

    engine.shutdown().await;
}
