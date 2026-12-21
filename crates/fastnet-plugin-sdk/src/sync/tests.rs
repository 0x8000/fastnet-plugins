use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastnet_plugin_api::target_gateway::{
    TargetGateway, TargetGatewayHealth, TargetHeartbeatRequest, TargetLabel, TargetOverlayMetadata,
    TargetRecord, TargetSnapshotRequest,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::{ConnectorSync, GatewaySnapshot, SnapshotSource, SyncIntervals};

struct MockSource {
    healthy: AtomicBool,
    reverse_order: AtomicBool,
    hang_snapshot: AtomicBool,
    snapshot_entered: Notify,
    shutdown_called: AtomicBool,
}

impl MockSource {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            healthy: AtomicBool::new(true),
            reverse_order: AtomicBool::new(false),
            hang_snapshot: AtomicBool::new(false),
            snapshot_entered: Notify::new(),
            shutdown_called: AtomicBool::new(false),
        })
    }

    fn sample_snapshot(reversed: bool) -> GatewaySnapshot {
        let mut targets = vec![
            TargetRecord {
                ip: "100.64.0.10".to_string(),
                labels: vec![
                    TargetLabel {
                        key: "hostname".to_string(),
                        value: "peer-1".to_string(),
                    },
                    TargetLabel {
                        key: "role".to_string(),
                        value: "exit".to_string(),
                    },
                ],
                dns_names: vec!["peer-1".to_string(), "alpha".to_string()],
                backends: Vec::new(),
            },
            TargetRecord {
                ip: "100.64.0.20".to_string(),
                labels: vec![TargetLabel {
                    key: "hostname".to_string(),
                    value: "peer-2".to_string(),
                }],
                dns_names: vec!["peer-2".to_string()],
                backends: Vec::new(),
            },
        ];
        let mut subnets = vec!["10.0.0.0/24".to_string(), "10.1.0.0/24".to_string()];
        if reversed {
            targets.reverse();
            for target in &mut targets {
                target.labels.reverse();
                target.dns_names.reverse();
            }
            subnets.reverse();
        }
        GatewaySnapshot {
            targets,
            overlay: TargetOverlayMetadata {
                plugin_id: Some("mock-plugin".to_string()),
                magic_dns_suffix: None,
                split_dns_zones: Vec::new(),
                advertised_subnets: subnets,
                bypass_endpoints: None,
            },
            upstream_proxy: Some("socks5://127.0.0.1:1080".to_string()),
        }
    }
}

impl SnapshotSource for Arc<MockSource> {
    const PLUGIN_ID: &'static str = "mock-plugin";

    async fn snapshot(&self) -> anyhow::Result<GatewaySnapshot> {
        if self.hang_snapshot.load(Ordering::SeqCst) {
            self.snapshot_entered.notify_waiters();
            std::future::pending::<()>().await;
        }
        if self.healthy.load(Ordering::SeqCst) {
            Ok(MockSource::sample_snapshot(
                self.reverse_order.load(Ordering::SeqCst),
            ))
        } else {
            anyhow::bail!("simulated connector state read failure")
        }
    }

    async fn shutdown(&self) {
        self.shutdown_called.store(true, Ordering::SeqCst);
    }
}

struct MockGateway {
    put_calls: AtomicUsize,
    heartbeat_calls: AtomicUsize,
    fail_heartbeat: AtomicBool,
    hang_health: AtomicBool,
    health_entered: Notify,
    always_conflict: AtomicBool,
    generation: Mutex<i64>,
}

impl MockGateway {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            put_calls: AtomicUsize::new(0),
            heartbeat_calls: AtomicUsize::new(0),
            fail_heartbeat: AtomicBool::new(false),
            hang_health: AtomicBool::new(false),
            health_entered: Notify::new(),
            always_conflict: AtomicBool::new(false),
            generation: Mutex::new(0),
        })
    }
}

#[async_trait::async_trait]
impl TargetGateway for MockGateway {
    async fn put_targets(
        &self,
        snapshot: TargetSnapshotRequest,
    ) -> xidl_rust_axum::Result<TargetGatewayHealth> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        let mut gen_guard = self.generation.lock().expect("lock generation");
        if self.always_conflict.load(Ordering::SeqCst) || snapshot.generation <= *gen_guard {
            return Err(xidl_rust_axum::Error::new(409, "stale generation"));
        }
        *gen_guard = snapshot.generation;
        Ok(TargetGatewayHealth {
            synced: true,
            generation: snapshot.generation,
            target_count: snapshot.targets.len() as i64,
            active_subscriptions: 0,
            active_sessions: 0,
            upstream_proxy: snapshot.upstream_proxy,
        })
    }

    async fn heartbeat(
        &self,
        request: TargetHeartbeatRequest,
    ) -> xidl_rust_axum::Result<TargetGatewayHealth> {
        self.heartbeat_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_heartbeat.load(Ordering::SeqCst) {
            return Err(xidl_rust_axum::Error::new(410, "lease expired on gateway"));
        }
        Ok(TargetGatewayHealth {
            synced: true,
            generation: request.generation,
            target_count: 1,
            active_subscriptions: 0,
            active_sessions: 0,
            upstream_proxy: None,
        })
    }

    async fn health(&self) -> xidl_rust_axum::Result<TargetGatewayHealth> {
        if self.hang_health.load(Ordering::SeqCst) {
            self.health_entered.notify_waiters();
            std::future::pending::<()>().await;
        }
        let generation = *self.generation.lock().expect("lock generation");
        Ok(TargetGatewayHealth {
            synced: generation > 0,
            generation,
            target_count: 0,
            active_subscriptions: 0,
            active_sessions: 0,
            upstream_proxy: None,
        })
    }
}

#[test]
fn sync_intervals_enforce_five_second_lease_margin_over_heartbeat() {
    let err =
        SyncIntervals::from_seconds(5, 2, 6).expect_err("lease_ttl < heartbeat + 5 must fail");
    assert!(
        err.to_string()
            .contains("must be smaller than --lease-ttl-secs"),
        "{err}"
    );
    assert!(SyncIntervals::from_seconds(5, 2, 7).is_ok());
    assert!(SyncIntervals::from_seconds(5, 15, 60).is_ok());
}

#[tokio::test(start_paused = true)]
async fn poll_and_push_once_canonicalizes_order_and_re_pushes_after_lease_ttl() -> anyhow::Result<()>
{
    let source = MockSource::new();
    let gateway = MockGateway::new();
    let intervals = SyncIntervals::from_seconds(5, 2, 7)?;
    let notify = Arc::new(Notify::new());
    let mut sync = ConnectorSync::new(Arc::clone(&source), gateway.clone(), intervals, notify);

    assert!(sync.poll_and_push_once().await);
    assert_eq!(gateway.put_calls.load(Ordering::SeqCst), 1);

    // Reversed target/label/subnet order represents the same snapshot and skips redundant PUT.
    source.reverse_order.store(true, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(sync.poll_and_push_once().await);
    assert_eq!(
        gateway.put_calls.load(Ordering::SeqCst),
        1,
        "reordered snapshot must canonicalize equal and avoid redundant put_targets"
    );

    // Source becomes unhealthy across the full lease TTL window, then recovers with the
    // exact same snapshot; `poll_and_push_once` must re-advertise via `put_targets`.
    source.healthy.store(false, Ordering::SeqCst);
    assert!(!sync.poll_and_push_once().await);
    tokio::time::advance(Duration::from_secs(8)).await;
    source.healthy.store(true, Ordering::SeqCst);
    assert!(sync.poll_and_push_once().await);
    assert_eq!(
        gateway.put_calls.load(Ordering::SeqCst),
        2,
        "identical snapshot after lease expiry must trigger a fresh put_targets"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn heartbeat_failure_wakes_resync_immediately_without_waiting_for_poll_interval()
-> anyhow::Result<()> {
    let source = MockSource::new();
    let gateway = MockGateway::new();
    let intervals = SyncIntervals::from_seconds(60, 2, 10)?;
    let notify = Arc::new(Notify::new());
    let sync = ConnectorSync::new(source, gateway.clone(), intervals, notify);

    let shutdown = CancellationToken::new();
    let runner = tokio::spawn(sync.run(shutdown.clone()));

    tokio::task::yield_now().await;
    assert_eq!(gateway.put_calls.load(Ordering::SeqCst), 1);

    gateway.fail_heartbeat.store(true, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(2)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    assert_eq!(
        gateway.put_calls.load(Ordering::SeqCst),
        2,
        "heartbeat failure must immediately wake resync_notify instead of waiting 60s for poll"
    );

    shutdown.cancel();
    runner.await??;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn conflict_409_triggers_immediate_resync_and_bounds_persistent_retries() -> anyhow::Result<()>
{
    let source = MockSource::new();
    let gateway = MockGateway::new();
    let intervals = SyncIntervals::from_seconds(60, 5, 15)?;
    let notify = Arc::new(Notify::new());
    let sync = ConnectorSync::new(Arc::clone(&source), gateway.clone(), intervals, notify);

    let shutdown = CancellationToken::new();
    let runner = tokio::spawn(sync.run(shutdown.clone()));
    tokio::task::yield_now().await;
    assert_eq!(gateway.put_calls.load(Ordering::SeqCst), 1);

    // Simulate external generation jump on gateway, then trigger a resync via heartbeat failure.
    *gateway.generation.lock().expect("lock generation") = 50;
    gateway.fail_heartbeat.store(true, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(5)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    // Heartbeat synced generation to 50 or put hit 409 and recovered immediately.
    assert!(
        *gateway.generation.lock().expect("lock generation") >= 51,
        "409 conflict must recover immediately without waiting 60s poll"
    );

    // Persistent 409 conflicts must not spin in an unbounded tight loop.
    gateway.always_conflict.store(true, Ordering::SeqCst);
    let before = gateway.put_calls.load(Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(60)).await;
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    let delta = gateway.put_calls.load(Ordering::SeqCst) - before;
    assert!(
        (1..=5).contains(&delta),
        "persistent 409 conflicts must be capped per poll window, saw {delta} calls"
    );

    shutdown.cancel();
    runner.await??;
    Ok(())
}

#[tokio::test]
async fn shutdown_cancels_hanging_health_and_snapshot_promptly() -> anyhow::Result<()> {
    // Case 1: Hanging initial health() is cancelled immediately on shutdown.
    let source_a = MockSource::new();
    let gateway_a = MockGateway::new();
    gateway_a.hang_health.store(true, Ordering::SeqCst);
    let health_wait = gateway_a.health_entered.notified();
    let sync_a = ConnectorSync::new(
        Arc::clone(&source_a),
        gateway_a.clone(),
        SyncIntervals::from_seconds(5, 2, 10)?,
        Arc::new(Notify::new()),
    );
    let shutdown_a = CancellationToken::new();
    let task_a = tokio::spawn(sync_a.run(shutdown_a.clone()));
    tokio::time::timeout(Duration::from_secs(2), health_wait).await?;
    shutdown_a.cancel();
    tokio::time::timeout(Duration::from_secs(2), task_a).await???;
    assert!(source_a.shutdown_called.load(Ordering::SeqCst));

    // Case 2: Hanging source.snapshot() is cancelled immediately on shutdown.
    let source_b = MockSource::new();
    source_b.hang_snapshot.store(true, Ordering::SeqCst);
    let snapshot_wait = source_b.snapshot_entered.notified();
    let gateway_b = MockGateway::new();
    let sync_b = ConnectorSync::new(
        Arc::clone(&source_b),
        gateway_b,
        SyncIntervals::from_seconds(5, 2, 10)?,
        Arc::new(Notify::new()),
    );
    let shutdown_b = CancellationToken::new();
    let task_b = tokio::spawn(sync_b.run(shutdown_b.clone()));
    tokio::time::timeout(Duration::from_secs(2), snapshot_wait).await?;
    shutdown_b.cancel();
    tokio::time::timeout(Duration::from_secs(2), task_b).await???;
    assert!(source_b.shutdown_called.load(Ordering::SeqCst));
    Ok(())
}

#[tokio::test]
async fn from_common_args_validates_gateway_and_intervals_and_pushes_snapshots()
-> anyhow::Result<()> {
    let mut args = crate::CommonPluginArgs::for_embedded(None, None);
    let source = MockSource::new();
    let gateway = MockGateway::new();

    let mut sync = ConnectorSync::from_common_args_with_gateway(
        &args,
        gateway.clone(),
        Arc::clone(&source),
        Arc::new(Notify::new()),
    )?;
    assert!(sync.poll_and_push_once().await);
    assert_eq!(gateway.put_calls.load(Ordering::SeqCst), 1);

    let _http_sync =
        ConnectorSync::from_common_args(&args, Arc::clone(&source), Arc::new(Notify::new()))?;

    args.gateway_url = "ftp://127.0.0.1:18200".to_string();
    assert!(
        ConnectorSync::from_common_args(&args, Arc::clone(&source), Arc::new(Notify::new()))
            .is_err()
    );

    args.gateway_url = "http://127.0.0.1:18200".to_string();
    args.upstream_proxy = Some("socks5://127.0.0.1:0".to_string());
    assert!(
        ConnectorSync::from_common_args_with_gateway(
            &args,
            gateway,
            source,
            Arc::new(Notify::new())
        )
        .is_err()
    );
    Ok(())
}
