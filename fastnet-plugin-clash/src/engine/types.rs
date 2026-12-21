use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use fastnet_plugin_sdk::TaskScope;
use meow_config::proxy_provider::ProxyProvider;
use meow_config::rule_provider::RuleProvider;
use meow_tunnel::Tunnel;
use serde::{Deserialize, Serialize};

use crate::catalog::{ClashExitCatalog, ClashExitTarget};

/// Runtime configuration for [`super::ClashEngine`].
#[derive(Debug, Clone)]
pub struct ClashEngineConfig {
    /// Directory storing persisted Clash YAML, metadata, and provider caches.
    pub state_dir: PathBuf,
    /// Optional Android/Unix `SCM_RIGHTS` socket protection path (`FASTNET_PROTECT_PATH`).
    pub protect_path: Option<PathBuf>,
}

/// High-level lifecycle state of [`super::ClashEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClashEngineState {
    /// Engine has been explicitly stopped.
    Stopped,
    /// No Clash subscription or YAML profile has been imported yet.
    NeedsLogin,
    /// Fetching or building a Clash profile.
    Authenticating,
    /// Loopback SOCKS5 listener and `meow-rs` tunnel are active.
    Connected,
    /// Last profile import or build failed.
    Error,
}

/// Point-in-time snapshot of [`super::ClashEngine`] consumed by control and gateway sync tasks.
#[derive(Debug, Clone)]
pub struct ClashSnapshot {
    /// Current authentication/profile lifecycle state.
    pub auth_state: ClashEngineState,
    /// Active profile or subscription title.
    pub profile_name: Option<String>,
    /// Original subscription URL when imported from a remote feed.
    pub source_url: Option<String>,
    /// Optional subscription expiration Unix timestamp.
    pub expires_at_unix: Option<i64>,
    /// Local SOCKS5 URI (`socks5://127.0.0.1:<port>`) accepting exit traffic from FastNet.
    pub upstream_proxy: Option<String>,
    /// Currently selected exit virtual IP, if any.
    pub active_exit_ip: Option<IpAddr>,
    /// Human-readable name of the active Clash routing mode or pinned target.
    pub active_target_label: Option<String>,
    /// Selectable rule, group, and leaf proxy exit targets.
    pub targets: Vec<ClashExitTarget>,
    /// Upstream server hostnames/IPs excluded from exit-route capture.
    pub bypass_endpoints: Vec<String>,
    /// Last human-readable error message, if any.
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct PersistedClashMetadata {
    pub(super) profile_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) expires_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) active_exit_ip: Option<IpAddr>,
}

pub(super) struct ActiveClashSession {
    pub(super) tunnel: Tunnel,
    pub(super) listener_scope: Arc<TaskScope>,
    pub(super) upstream_proxy: String,
    pub(super) catalog: ClashExitCatalog,
    pub(super) profile_name: String,
    pub(super) source_url: Option<String>,
    pub(super) expires_at_unix: Option<i64>,
    pub(super) _proxy_providers: HashMap<String, Arc<ProxyProvider>>,
    pub(super) _rule_providers: HashMap<String, Arc<RuleProvider>>,
}

impl Drop for ActiveClashSession {
    fn drop(&mut self) {
        self.listener_scope.cancel();
        self.tunnel.reconcile_health_checks(&[]);
        self.tunnel.close_all_udp_sessions();
    }
}

pub(super) struct EngineMutableState {
    pub(super) auth_state: ClashEngineState,
    pub(super) desired_exit_ip: Option<IpAddr>,
    pub(super) active_target_label: Option<String>,
    pub(super) last_error: Option<String>,
    pub(super) session: Option<Arc<ActiveClashSession>>,
}
