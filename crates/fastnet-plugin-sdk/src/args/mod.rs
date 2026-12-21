mod features;
#[cfg(test)]
mod tests;

pub use features::*;

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::protect::PROTECT_PATH_ENV;
use crate::upstream_proxy::UpstreamProxyAddr;

use crate::SyncIntervals;

/// Shared CLI and environment options flattened into standalone connector plugins.
#[derive(Debug, Clone, clap::Args)]
pub struct CommonPluginArgs {
    /// Prints the self-describing ConnectorPluginManifest JSON to stdout and exits.
    #[arg(long, default_value_t = false)]
    pub fastnet_plugin_manifest: bool,

    /// Base URL of the FastNet gateway HTTP Target API.
    #[arg(
        long,
        env = "FASTNET_GATEWAY_URL",
        default_value = concat!("http", "://127.0.0.1:18200")
    )]
    pub gateway_url: String,

    /// Optional Bearer token authenticating calls to the gateway HTTP Target API.
    #[arg(long, env = "FASTNET_TARGET_API_TOKEN")]
    pub target_api_token: Option<String>,

    /// Optional control endpoint (`unix:///path/to/sock` or `127.0.0.1:<port>`)
    /// serving `ConnectorPluginControl` RPCs to the host.
    #[arg(long, env = "FASTNET_PLUGIN_CONTROL_ADDR")]
    pub control_addr: Option<String>,

    /// Optional Bearer token authenticating `ConnectorPluginControl` requests.
    #[arg(long, env = "FASTNET_PLUGIN_CONTROL_TOKEN")]
    pub control_token: Option<String>,

    /// Optional isolated directory assigned by the host for persistent plugin state.
    #[arg(long, env = "FASTNET_PLUGIN_STATE_DIR")]
    pub state_dir: Option<PathBuf>,

    /// Optional upstream proxy URI overriding the plugin's embedded proxy listener.
    #[arg(long, env = "FASTNET_PLUGIN_UPSTREAM_PROXY")]
    pub upstream_proxy: Option<String>,

    /// Optional Unix socket path for `SCM_RIGHTS` `VpnService.protect(fd)` requests.
    #[arg(long, env = PROTECT_PATH_ENV)]
    pub protect_path: Option<PathBuf>,

    /// Poll interval in seconds for synchronizing connector target snapshots.
    #[arg(long, env = "FASTNET_PLUGIN_POLL_SECS", default_value_t = 5)]
    pub poll_interval_secs: u64,

    /// Snapshot lease TTL in seconds (gateway fails closed when expired).
    #[arg(long, env = "FASTNET_LEASE_TTL_SECS", default_value_t = 60)]
    pub lease_ttl_secs: u64,

    /// Lease heartbeat renewal interval in seconds.
    #[arg(long, env = "FASTNET_HEARTBEAT_INTERVAL_SECS", default_value_t = 15)]
    pub heartbeat_interval_secs: u64,
}

impl CommonPluginArgs {
    /// Constructs baseline plugin arguments for in-process embedded mode without
    /// reading ambient environment variables.
    pub fn for_embedded(state_dir: Option<PathBuf>, protect_path: Option<PathBuf>) -> Self {
        Self {
            fastnet_plugin_manifest: false,
            gateway_url: concat!("http", "://127.0.0.1:18200").to_string(),
            target_api_token: None,
            control_addr: None,
            control_token: None,
            state_dir,
            upstream_proxy: None,
            protect_path,
            poll_interval_secs: 5,
            lease_ttl_secs: 60,
            heartbeat_interval_secs: 15,
        }
    }

    /// Returns the trimmed control endpoint address when non-empty.
    pub fn normalized_control_addr(&self) -> Option<String> {
        Self::clean_opt(self.control_addr.as_deref())
    }

    /// Returns the trimmed upstream proxy URI when non-empty.
    pub fn normalized_upstream_proxy(&self) -> Option<String> {
        Self::clean_opt(self.upstream_proxy.as_deref())
    }

    /// Returns the trimmed Target API bearer token when non-empty.
    pub fn normalized_target_api_token(&self) -> Option<String> {
        Self::clean_opt(self.target_api_token.as_deref())
    }

    /// Returns the trimmed control API bearer token when non-empty.
    pub fn normalized_control_token(&self) -> Option<String> {
        Self::clean_opt(self.control_token.as_deref())
    }

    /// Validates polling/lease intervals and any configured `--upstream-proxy` URI.
    pub fn validated_sync_intervals(&self) -> anyhow::Result<SyncIntervals> {
        let intervals = SyncIntervals::from_seconds(
            self.poll_interval_secs,
            self.heartbeat_interval_secs,
            self.lease_ttl_secs,
        )?;
        if let Some(proxy) = self.normalized_upstream_proxy() {
            UpstreamProxyAddr::parse(&proxy)
                .map_err(|error| anyhow::anyhow!("invalid --upstream-proxy: {error}"))?;
        }
        Ok(intervals)
    }

    /// Parses initial connector feature toggles from `FASTNET_PLUGIN_FEATURES`.
    pub fn initial_features(&self) -> anyhow::Result<BTreeMap<String, bool>> {
        ConnectorFeatureEnv::from_env()
    }

    fn clean_opt(raw: Option<&str>) -> Option<String> {
        raw.map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    }
}
