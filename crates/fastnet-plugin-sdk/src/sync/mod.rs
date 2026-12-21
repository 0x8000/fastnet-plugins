mod intervals;
#[cfg(test)]
mod tests;

pub use intervals::*;

use std::cmp::Ordering;
use std::future::Future;
use std::sync::Arc;

use fastnet_plugin_api::target_gateway::{
    TargetGateway, TargetHeartbeatRequest, TargetOverlayMetadata, TargetRecord,
    TargetSnapshotRequest,
};
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::{CommonPluginArgs, HttpTargetGateway};

const MAX_IMMEDIATE_CONFLICT_RETRIES: u32 = 3;

/// Connector state advertised to the gateway, independent of its lease generation.
#[derive(PartialEq)]
pub struct GatewaySnapshot {
    /// Current connector targets.
    pub targets: Vec<TargetRecord>,
    /// Connector overlay metadata.
    pub overlay: TargetOverlayMetadata,
    /// Active upstream proxy URI, if present.
    pub upstream_proxy: Option<String>,
}

impl GatewaySnapshot {
    /// Sorts unordered collections in place so non-deterministic map iteration
    /// does not trigger redundant `PUT /v1/targets` uploads.
    pub fn canonicalize(&mut self) {
        fn cmp_target(left: &TargetRecord, right: &TargetRecord) -> Ordering {
            left.ip
                .cmp(&right.ip)
                .then_with(|| left.dns_names.cmp(&right.dns_names))
                .then_with(|| left.labels.len().cmp(&right.labels.len()))
                .then_with(|| {
                    for (a, b) in left.labels.iter().zip(&right.labels) {
                        let ord = a.key.cmp(&b.key).then_with(|| a.value.cmp(&b.value));
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    Ordering::Equal
                })
                .then_with(|| left.backends.len().cmp(&right.backends.len()))
                .then_with(|| {
                    for (a, b) in left.backends.iter().zip(&right.backends) {
                        let ord = a
                            .listen_port
                            .cmp(&b.listen_port)
                            .then_with(|| a.backends.len().cmp(&b.backends.len()));
                        if ord != Ordering::Equal {
                            return ord;
                        }
                        for (ba, bb) in a.backends.iter().zip(&b.backends) {
                            let b_ord = ba.ip.cmp(&bb.ip).then_with(|| ba.port.cmp(&bb.port));
                            if b_ord != Ordering::Equal {
                                return b_ord;
                            }
                        }
                    }
                    Ordering::Equal
                })
        }

        for target in &mut self.targets {
            target
                .labels
                .sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.value.cmp(&b.value)));
            target.dns_names.sort();
            for port_backends in &mut target.backends {
                port_backends
                    .backends
                    .sort_by(|a, b| a.ip.cmp(&b.ip).then_with(|| a.port.cmp(&b.port)));
            }
            target.backends.sort_by_key(|pb| pb.listen_port);
        }
        self.targets.sort_by(cmp_target);

        self.overlay
            .split_dns_zones
            .sort_by(|a, b| a.domain_suffix.cmp(&b.domain_suffix));
        self.overlay.advertised_subnets.sort();
        if let Some(ref mut bypass) = self.overlay.bypass_endpoints {
            bypass.sort();
        }
    }
}

/// Connector-specific source of gateway snapshots and lifecycle operations.
pub trait SnapshotSource: Send + Sync {
    /// Connector identifier for sync logs.
    const PLUGIN_ID: &'static str;

    /// Reads the current connector state.
    fn snapshot(&self) -> impl Future<Output = anyhow::Result<GatewaySnapshot>> + Send;

    /// Stops the source and drains any tasks it owns.
    fn shutdown(&self) -> impl Future<Output = ()> + Send;
}

/// Owns a connector's synchronization state and gateway lease.
pub struct ConnectorSync<S> {
    source: S,
    gateway: Arc<dyn TargetGateway + Send + Sync>,
    intervals: SyncIntervals,
    resync_notify: Arc<Notify>,
    generation: i64,
    synced: Option<(i64, GatewaySnapshot)>,
    last_lease_renewed_at: Option<Instant>,
    last_poll_healthy: bool,
    consecutive_conflict_retries: u32,
}

impl<S: SnapshotSource> ConnectorSync<S> {
    /// Constructs an unsynchronized connector with a validated schedule.
    pub fn new(
        source: S,
        gateway: Arc<dyn TargetGateway + Send + Sync>,
        intervals: SyncIntervals,
        resync_notify: Arc<Notify>,
    ) -> Self {
        Self {
            source,
            gateway,
            intervals,
            resync_notify,
            generation: 0,
            synced: None,
            last_lease_renewed_at: None,
            last_poll_healthy: false,
            consecutive_conflict_retries: 0,
        }
    }

    /// Constructs a connector sync runner targeting the HTTP Target API URL in `args`.
    pub fn from_common_args(
        args: &CommonPluginArgs,
        source: S,
        resync_notify: Arc<Notify>,
    ) -> anyhow::Result<Self> {
        let gateway = Arc::new(HttpTargetGateway::new(
            &args.gateway_url,
            args.normalized_target_api_token().as_deref(),
        )?);
        Self::from_common_args_with_gateway(args, gateway, source, resync_notify)
    }

    /// Constructs a connector sync runner using `gateway` and the validated schedule in `args`.
    pub fn from_common_args_with_gateway(
        args: &CommonPluginArgs,
        gateway: Arc<dyn TargetGateway + Send + Sync>,
        source: S,
        resync_notify: Arc<Notify>,
    ) -> anyhow::Result<Self> {
        let intervals = args.validated_sync_intervals()?;
        Ok(Self::new(source, gateway, intervals, resync_notify))
    }

    /// Polls for snapshots and renews the gateway lease until cancellation.
    pub async fn run(mut self, shutdown: CancellationToken) -> anyhow::Result<()> {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                self.source.shutdown().await;
                return Ok(());
            }
            _ = self.sync_generation_from_health() => {}
        }

        let mut poll = tokio::time::interval(self.intervals.poll);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut heartbeat = tokio::time::interval(self.intervals.heartbeat);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        tracing::info!(
            plugin = S::PLUGIN_ID,
            poll_interval_secs = self.intervals.poll.as_secs(),
            lease_ttl_secs = self.intervals.lease_ttl_secs,
            "Started connector synchronization"
        );

        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    self.source.shutdown().await;
                    return Ok(());
                }
                _ = self.resync_notify.notified() => {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => {
                            self.source.shutdown().await;
                            return Ok(());
                        }
                        _ = self.poll_and_push_once() => {}
                    }
                }
                _ = poll.tick() => {
                    self.consecutive_conflict_retries = 0;
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => {
                            self.source.shutdown().await;
                            return Ok(());
                        }
                        _ = self.poll_and_push_once() => {}
                    }
                }
                _ = heartbeat.tick() => {
                    if self.last_poll_healthy {
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => {
                                self.source.shutdown().await;
                                return Ok(());
                            }
                            _ = self.send_heartbeat_once() => {}
                        }
                    }
                }
            }
        }
    }

    /// Pushes the current snapshot if it changed or the gateway lease needs restoration.
    pub async fn poll_and_push_once(&mut self) -> bool {
        let was_healthy = self.last_poll_healthy;
        let mut snapshot = match self.source.snapshot().await {
            Ok(snapshot) => {
                self.last_poll_healthy = true;
                snapshot
            }
            Err(error) => {
                tracing::warn!(
                    plugin = S::PLUGIN_ID,
                    %error,
                    "Failed reading connector state; withholding lease renewal"
                );
                self.last_poll_healthy = false;
                if self.is_lease_expired() {
                    self.synced = None;
                    self.last_lease_renewed_at = None;
                }
                return false;
            }
        };
        snapshot.canonicalize();

        if self.is_lease_expired() {
            self.synced = None;
            self.last_lease_renewed_at = None;
        }

        if self
            .synced
            .as_ref()
            .is_some_and(|(_, last)| *last == snapshot)
        {
            if !was_healthy {
                // Verify and renew the existing lease immediately after recovering from an
                // unhealthy poll; if the gateway evicted or lost the lease, fall through to
                // re-push the full snapshot right away.
                if self.send_heartbeat_once_internal(false).await {
                    return true;
                }
            } else {
                return true;
            }
        }

        self.generation += 1;
        let request = TargetSnapshotRequest {
            generation: self.generation,
            lease_ttl_secs: self.intervals.lease_ttl_secs,
            targets: snapshot.targets.clone(),
            upstream_proxy: snapshot.upstream_proxy.clone(),
            overlay: Some(snapshot.overlay.clone()),
        };

        match self.gateway.put_targets(request).await {
            Ok(health) => {
                tracing::info!(
                    plugin = S::PLUGIN_ID,
                    generation = health.generation,
                    targets = health.target_count,
                    upstream_proxy = ?health.upstream_proxy,
                    "Synchronized connector snapshot with FastNet gateway"
                );
                self.synced = Some((self.generation, snapshot));
                self.last_lease_renewed_at = Some(Instant::now());
                self.consecutive_conflict_retries = 0;
                true
            }
            Err(error) => {
                tracing::warn!(
                    plugin = S::PLUGIN_ID,
                    %error,
                    generation = self.generation,
                    "Failed pushing connector snapshot to FastNet gateway"
                );
                if error.code == 409 {
                    self.sync_generation_from_health().await;
                    if self.consecutive_conflict_retries < MAX_IMMEDIATE_CONFLICT_RETRIES {
                        self.consecutive_conflict_retries += 1;
                        tokio::task::yield_now().await;
                        self.resync_notify.notify_one();
                    }
                }
                false
            }
        }
    }

    /// Renews the last synchronized generation and schedules an immediate resync if renewal fails.
    pub async fn send_heartbeat_once(&mut self) -> bool {
        self.send_heartbeat_once_internal(true).await
    }

    async fn send_heartbeat_once_internal(&mut self, notify_on_failure: bool) -> bool {
        let Some((generation, _)) = &self.synced else {
            return false;
        };
        let request = TargetHeartbeatRequest {
            generation: *generation,
            lease_ttl_secs: self.intervals.lease_ttl_secs,
        };
        match self.gateway.heartbeat(request).await {
            Ok(_) => {
                self.last_lease_renewed_at = Some(Instant::now());
                true
            }
            Err(error) => {
                tracing::warn!(
                    plugin = S::PLUGIN_ID,
                    %error,
                    generation,
                    "Gateway lease heartbeat failed; scheduling full connector resync"
                );
                self.synced = None;
                self.last_lease_renewed_at = None;
                if error.code == 409 {
                    self.sync_generation_from_health().await;
                }
                if notify_on_failure {
                    self.resync_notify.notify_one();
                }
                false
            }
        }
    }

    fn is_lease_expired(&self) -> bool {
        self.synced.is_some()
            && self
                .last_lease_renewed_at
                .is_none_or(|renewed_at| renewed_at.elapsed() >= self.intervals.lease_ttl())
    }

    async fn sync_generation_from_health(&mut self) {
        if let Ok(health) = self.gateway.health().await {
            self.generation = self.generation.max(health.generation);
        }
    }
}
