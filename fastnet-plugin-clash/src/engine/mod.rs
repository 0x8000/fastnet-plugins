mod runtime;
#[cfg(test)]
mod tests;
mod types;

pub use types::*;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use fastnet_plugin_sdk::{AsyncClose, TaskScope};
use parking_lot::RwLock;
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::profile::ClashProfileBundle;
use crate::protector::ClashSocketProtector;

use self::types::EngineMutableState;

#[cfg(test)]
pub(crate) static ENGINE_TEST_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());

const PROFILE_YAML_FILE: &str = "profile.yaml";
const METADATA_JSON_FILE: &str = "metadata.json";
const PING_TIMEOUT: Duration = Duration::from_secs(5);
const PING_PROBE_URL: &str = "http://cp.cloudflare.com/generate_204";
const PROVIDER_FETCH_DEADLINE: Duration = Duration::from_secs(5);

/// Manages an out-of-process `meow-rs` tunnel, loopback SOCKS5 listener, and profile lifecycle.
pub struct ClashEngine {
    config: ClashEngineConfig,
    resync_notify: Arc<Notify>,
    engine_scope: TaskScope,
    mutation_lock: AsyncMutex<()>,
    state: RwLock<EngineMutableState>,
}

impl Drop for ClashEngine {
    fn drop(&mut self) {
        self.engine_scope.cancel();
        if let Some(session) = self.state.read().session.as_ref() {
            session.listener_scope.cancel();
        }
    }
}

impl AsyncClose for ClashEngine {
    async fn close(&self) {
        self.shutdown().await;
    }
}

impl ClashEngine {
    /// Creates the Clash engine without blocking startup on persisted profile restoration.
    pub fn new(config: ClashEngineConfig, resync_notify: Arc<Notify>) -> Arc<Self> {
        let _ = ClashSocketProtector::install_global(config.protect_path.clone());
        meow_config::set_external_plugins_allowed(false);
        meow_common::set_home_dir(config.state_dir.clone());
        meow_config::set_provider_fetch_deadline(Some(PROVIDER_FETCH_DEADLINE));

        Arc::new(Self {
            config,
            resync_notify,
            engine_scope: TaskScope::new(),
            mutation_lock: AsyncMutex::new(()),
            state: RwLock::new(EngineMutableState {
                auth_state: ClashEngineState::NeedsLogin,
                desired_exit_ip: None,
                active_target_label: None,
                last_error: None,
                session: None,
            }),
        })
    }

    /// Starts the Clash engine, installing Android socket protection and restoring any saved profile.
    pub async fn start(
        config: ClashEngineConfig,
        resync_notify: Arc<Notify>,
    ) -> anyhow::Result<Arc<Self>> {
        let engine = Self::new(config, resync_notify);
        engine.restore_persisted_profile().await;
        Ok(engine)
    }

    /// Spawns persisted profile restoration in the background so the control API binds immediately.
    pub fn spawn_restore(self: &Arc<Self>) {
        let engine = Arc::clone(self);
        let cancel = self.engine_scope.token();
        self.engine_scope.spawn(async move {
            tokio::select! {
                () = cancel.cancelled() => {}
                () = engine.restore_persisted_profile() => {
                    engine.resync_notify.notify_one();
                }
            }
        });
    }

    /// Spawns an initial CLI `--subscription` import without blocking control-server startup.
    pub fn spawn_initial_import(self: &Arc<Self>, subscription: String) {
        let engine = Arc::clone(self);
        let cancel = self.engine_scope.token();
        self.engine_scope.spawn(async move {
            tokio::select! {
                () = cancel.cancelled() => {}
                res = engine.import_profile(&subscription) => {
                    match res {
                        Ok(status) => {
                            tracing::info!(
                                auth_state = ?status.auth_state,
                                targets = status.targets.len(),
                                profile_name = ?status.profile_name,
                                "Loaded initial Clash subscription profile"
                            );
                        }
                        Err(error) => {
                            tracing::warn!(%error, "Failed loading initial Clash subscription");
                        }
                    }
                }
            }
        });
    }

    /// Captures an atomic point-in-time [`ClashSnapshot`].
    pub fn snapshot(&self) -> ClashSnapshot {
        let guard = self.state.read();
        match guard.session.as_ref() {
            Some(session) => ClashSnapshot {
                auth_state: guard.auth_state,
                profile_name: Some(session.profile_name.clone()),
                source_url: session.source_url.clone(),
                expires_at_unix: session.expires_at_unix,
                upstream_proxy: Some(session.upstream_proxy.clone()),
                active_exit_ip: guard.desired_exit_ip,
                active_target_label: guard.active_target_label.clone(),
                targets: session.catalog.targets().to_vec(),
                bypass_endpoints: session.catalog.bypass_endpoints().to_vec(),
                last_error: guard.last_error.clone(),
            },
            None => ClashSnapshot {
                auth_state: guard.auth_state,
                profile_name: None,
                source_url: None,
                expires_at_unix: None,
                upstream_proxy: None,
                active_exit_ip: guard.desired_exit_ip,
                active_target_label: None,
                targets: Vec::new(),
                bypass_endpoints: Vec::new(),
                last_error: guard.last_error.clone(),
            },
        }
    }

    /// Imports a Clash subscription URL, file path, or inline/Base64 YAML document.
    pub async fn import_profile(&self, raw_input: &str) -> anyhow::Result<ClashSnapshot> {
        let _guard = self.mutation_lock.lock().await;
        let transitioned = {
            let mut state = self.state.write();
            state.last_error = None;
            if state.session.is_none() {
                state.auth_state = ClashEngineState::Authenticating;
                true
            } else {
                false
            }
        };
        if transitioned {
            self.resync_notify.notify_one();
        }

        let bundle = match ClashProfileBundle::load_with_protect(
            raw_input,
            self.config.protect_path.as_deref(),
        )
        .await
        {
            Ok(bundle) => bundle,
            Err(error) => {
                self.record_import_failure(&error.to_string());
                return Err(error);
            }
        };

        if let Err(error) = self.activate_bundle(bundle, true).await {
            self.record_import_failure(&error.to_string());
            return Err(error);
        }
        self.resync_notify.notify_one();
        Ok(self.snapshot())
    }

    /// Switches Clash between automatic rule routing (`198.19.0.1`) and a pinned proxy/group exit.
    pub async fn set_exit_node(&self, exit_ip: Option<IpAddr>) -> ClashSnapshot {
        let _guard = self.mutation_lock.lock().await;
        let session = self.state.read().session.clone();
        let mut persist = false;

        if let Some(ref active) = session {
            match Self::apply_exit_to_session(active, exit_ip).await {
                Ok(label) => {
                    let mut state = self.state.write();
                    state.desired_exit_ip = exit_ip;
                    state.active_target_label = label;
                    state.last_error = None;
                    persist = true;
                }
                Err(error) => {
                    let mut state = self.state.write();
                    state.last_error = Some(error.to_string());
                }
            }
        } else {
            let mut state = self.state.write();
            state.desired_exit_ip = exit_ip;
            state.active_target_label = None;
            state.last_error = None;
            persist = true;
        }

        if persist {
            let _ = self.persist_active_exit_selection(exit_ip).await;
        }
        self.resync_notify.notify_one();
        self.snapshot()
    }

    /// Stops the active Clash session, removes persisted profile files, and resets to `NeedsLogin`.
    pub async fn logout(&self) -> anyhow::Result<ClashSnapshot> {
        let _guard = self.mutation_lock.lock().await;
        let old_session = {
            let mut state = self.state.write();
            state.auth_state = ClashEngineState::NeedsLogin;
            state.desired_exit_ip = None;
            state.active_target_label = None;
            state.last_error = None;
            state.session.take()
        };
        meow_common::clear_host_resolver();
        if let Some(session) = old_session {
            Self::teardown_session(session).await;
        }
        let _ = tokio::fs::remove_file(self.profile_yaml_path()).await;
        let _ = tokio::fs::remove_file(self.metadata_json_path()).await;
        self.resync_notify.notify_one();
        Ok(self.snapshot())
    }

    /// Measures end-to-end HTTP 204 latency in milliseconds through a Clash exit target.
    pub async fn ping_target(&self, peer_ip: IpAddr) -> anyhow::Result<i64> {
        let session = self
            .state
            .read()
            .session
            .clone()
            .ok_or_else(|| anyhow::anyhow!("Clash connector has no active profile"))?;
        let target = session
            .catalog
            .target_by_ip(peer_ip)
            .ok_or_else(|| anyhow::anyhow!("unknown Clash exit virtual IP {peer_ip}"))?;
        let Some(name) = target.kind.global_target_name() else {
            return Ok(0);
        };
        let route = session.tunnel.route_snapshot();
        let proxy = route.proxies.get(name).cloned().ok_or_else(|| {
            anyhow::anyhow!("Clash target {name:?} is absent from live route table")
        })?;

        let delay_ms = meow_proxy::health::url_test(
            proxy.as_ref(),
            PING_PROBE_URL,
            Some("200-299"),
            PING_TIMEOUT,
        )
        .await
        .map_err(|error| anyhow::anyhow!("Clash latency probe to {name} failed: {error:?}"))?;
        Ok(i64::from(delay_ms.max(1)))
    }

    /// Stops background tasks and listeners cleanly on connector shutdown.
    pub async fn shutdown(&self) {
        self.engine_scope.close().await;
        let _guard = self.mutation_lock.lock().await;
        let old_session = {
            let mut state = self.state.write();
            state.auth_state = ClashEngineState::Stopped;
            state.session.take()
        };
        meow_common::clear_host_resolver();
        if let Some(session) = old_session {
            Self::teardown_session(session).await;
        }
    }

    pub(super) fn record_import_failure(&self, message: &str) {
        {
            let mut state = self.state.write();
            state.auth_state = if state.session.is_some() {
                ClashEngineState::Connected
            } else {
                ClashEngineState::Error
            };
            state.last_error = Some(message.to_string());
        }
        self.resync_notify.notify_one();
    }

    pub(super) fn profile_yaml_path(&self) -> PathBuf {
        self.config.state_dir.join(PROFILE_YAML_FILE)
    }

    pub(super) fn metadata_json_path(&self) -> PathBuf {
        self.config.state_dir.join(METADATA_JSON_FILE)
    }
}
