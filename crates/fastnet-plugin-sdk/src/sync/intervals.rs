use std::time::Duration;

const MIN_LEASE_HEARTBEAT_MARGIN_SECS: u64 = 5;

/// Scheduling and lease parameters for connector gateway synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncIntervals {
    pub(super) poll: Duration,
    pub(super) heartbeat: Duration,
    pub(super) lease_ttl_secs: i64,
}

impl SyncIntervals {
    /// Validates polling and heartbeat intervals and the gateway lease duration.
    pub fn from_seconds(poll: u64, heartbeat: u64, lease_ttl: u64) -> anyhow::Result<Self> {
        if poll == 0 {
            anyhow::bail!("--poll-interval-secs must be >= 1");
        }
        if !(1..=3600).contains(&lease_ttl) {
            anyhow::bail!("--lease-ttl-secs must be within 1..=3600");
        }
        if heartbeat == 0 {
            anyhow::bail!("--heartbeat-interval-secs must be >= 1");
        }
        if heartbeat.saturating_add(MIN_LEASE_HEARTBEAT_MARGIN_SECS) > lease_ttl {
            anyhow::bail!(
                "--heartbeat-interval-secs ({heartbeat}) must be smaller than \
                 --lease-ttl-secs ({lease_ttl}) by at least {MIN_LEASE_HEARTBEAT_MARGIN_SECS}s"
            );
        }
        Ok(Self {
            poll: Duration::from_secs(poll),
            heartbeat: Duration::from_secs(heartbeat),
            lease_ttl_secs: lease_ttl as i64,
        })
    }

    pub(super) fn lease_ttl(&self) -> Duration {
        Duration::from_secs(self.lease_ttl_secs as u64)
    }
}
