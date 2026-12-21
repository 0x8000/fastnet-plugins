use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use fastnet_plugin_sdk::LoopbackTunnelAuth;
use fastnet_plugin_sdk::utils::unique_temp_suffix;
use fastnet_plugin_sdk::{AsyncClose, TaskScope};
use meow_common::{AuthConfig, Credentials, TunnelMode};
use meow_listener::SnifferRuntime;
use meow_tunnel::Tunnel;
use tokio::net::TcpListener;
use url::Url;

use crate::catalog::{ClashExitCatalog, ClashExitKind};
use crate::profile::ClashProfileBundle;

use super::ClashEngine;
use super::types::{ActiveClashSession, ClashEngineState, PersistedClashMetadata};

impl ClashEngine {
    pub(super) async fn restore_persisted_profile(&self) {
        let _guard = self.mutation_lock.lock().await;
        {
            let state = self.state.read();
            if state.session.is_some() || state.auth_state == ClashEngineState::Stopped {
                return;
            }
        }

        let yaml_path = self.profile_yaml_path();
        let meta_path = self.metadata_json_path();
        let Ok(yaml_text) = tokio::fs::read_to_string(&yaml_path).await else {
            return;
        };
        let meta = tokio::fs::read_to_string(&meta_path)
            .await
            .ok()
            .and_then(|raw| serde_json::from_str::<PersistedClashMetadata>(&raw).ok())
            .unwrap_or_else(|| PersistedClashMetadata {
                profile_name: "Clash Profile".to_string(),
                ..PersistedClashMetadata::default()
            });

        if let Some(saved_exit) = meta.active_exit_ip {
            self.state.write().desired_exit_ip = Some(saved_exit);
        }
        let bundle = match ClashProfileBundle::from_persisted(
            meta.profile_name,
            meta.source_url,
            meta.expires_at_unix,
            yaml_text,
        ) {
            Ok(bundle) => bundle,
            Err(error) => {
                tracing::warn!(%error, "failed restoring persisted Clash profile");
                self.record_import_failure(&error.to_string());
                return;
            }
        };
        if let Err(error) = self.activate_bundle(bundle, false).await {
            tracing::warn!(%error, "failed activating restored Clash profile");
            self.record_import_failure(&error.to_string());
        }
    }

    pub(super) async fn activate_bundle(
        &self,
        bundle: ClashProfileBundle,
        persist_files: bool,
    ) -> anyhow::Result<()> {
        let cache_dir = self.config.state_dir.join("providers");
        tokio::fs::create_dir_all(&cache_dir)
            .await
            .map_err(|error| anyhow::anyhow!("create Clash provider cache dir: {error}"))?;

        let built = meow_config::build_config(bundle.raw_config.clone(), Some(&cache_dir))
            .await
            .map_err(|error| anyhow::anyhow!("build meow-rs Clash runtime: {error}"))?;

        let catalog = ClashExitCatalog::from_built_proxies(
            &bundle.raw_config,
            &built.proxies,
            bundle.subscription_host.as_deref(),
        );
        let desired_exit = self
            .state
            .read()
            .desired_exit_ip
            .filter(|ip| catalog.target_by_ip(*ip).is_some());

        let bind_addr: SocketAddr = "127.0.0.1:0"
            .parse()
            .map_err(|error| anyhow::anyhow!("parse loopback listener address: {error}"))?;
        let tcp_listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|error| anyhow::anyhow!("bind Clash loopback SOCKS5 listener: {error}"))?;
        let bound_addr = tcp_listener
            .local_addr()
            .map_err(|error| anyhow::anyhow!("read Clash SOCKS5 listener address: {error}"))?;
        let loopback_auth = LoopbackTunnelAuth::generate_ephemeral()?;
        let mut parsed_proxy = Url::parse(&format!("socks5://{bound_addr}"))
            .map_err(|error| anyhow::anyhow!("format Clash loopback SOCKS5 URI: {error}"))?;
        parsed_proxy
            .set_username(&loopback_auth.username)
            .map_err(|()| anyhow::anyhow!("encode Clash loopback SOCKS5 username"))?;
        parsed_proxy
            .set_password(Some(&loopback_auth.password))
            .map_err(|()| anyhow::anyhow!("encode Clash loopback SOCKS5 password"))?;
        let upstream_proxy: String = parsed_proxy.into();
        // Empty skip_prefixes enforces RFC 1929 authentication even for 127.0.0.1 clients.
        let socks5_auth = Arc::new(AuthConfig::new(
            Arc::new(Credentials::new(HashMap::from([(
                loopback_auth.username,
                loopback_auth.password,
            )]))),
            Vec::new(),
        ));

        // Persist profile state before spawning background tasks or updating process-wide hooks
        // so disk failures leave any currently active session completely untouched.
        if persist_files {
            Self::write_private_file(&self.profile_yaml_path(), bundle.yaml_text.as_bytes())
                .await?;
            let meta = PersistedClashMetadata {
                profile_name: bundle.profile_name.clone(),
                source_url: bundle.source_url.clone(),
                expires_at_unix: bundle.expires_at_unix,
                active_exit_ip: desired_exit,
            };
            let meta_bytes = serde_json::to_vec_pretty(&meta)
                .map_err(|error| anyhow::anyhow!("serialize Clash metadata: {error}"))?;
            Self::write_private_file(&self.metadata_json_path(), &meta_bytes).await?;
        }

        let tunnel = Tunnel::new_with_policy(
            Arc::clone(&built.dns.resolver_slot),
            Arc::clone(&built.direct_loopback_cell),
        );
        tunnel.set_selection_backing(Arc::clone(&built.selection));
        tunnel.statistics().set_headless();
        tunnel.set_dialer_registry(built.provider_dialer_registry.clone());
        tunnel.set_dns_outbound_cell(Arc::clone(&built.provider_dns_cell));
        tunnel.set_mode(TunnelMode::Rule);
        tunnel.set_connection_notes(false);
        tunnel.set_tcp_idle_timeout(built.general.tcp_idle_timeout);
        if let Some(cell) = &built.dns.respect_rules_cell {
            meow_tunnel::rules_dialer::publish(
                cell,
                &tunnel,
                built.dns.respect_rules_bootstrap.clone(),
            );
        }
        tunnel.update_routing(
            built.proxies,
            built.rules,
            built.sub_rules,
            built.dialer_registry,
        );
        tunnel.spawn_background_tasks();
        tunnel.reconcile_health_checks(&meow_config::extract_health_check_specs(
            built.raw.proxy_groups.as_deref().unwrap_or(&[]),
        ));

        let sniffer = Arc::new(SnifferRuntime::new(built.sniffer));
        let listener_scope = Arc::new(TaskScope::new());
        let accept_cancel = listener_scope.token();
        let accept_scope = Arc::clone(&listener_scope);
        let accept_tunnel = tunnel.clone();
        listener_scope.spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = accept_cancel.cancelled() => break,
                    res = tcp_listener.accept() => res,
                };
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::warn!(%error, "Clash loopback SOCKS5 listener accept failed");
                        continue;
                    }
                };
                let conn_cancel = accept_scope.token();
                let conn_tunnel = accept_tunnel.clone();
                let conn_sniffer = Arc::clone(&sniffer);
                let conn_auth = Arc::clone(&socks5_auth);
                accept_scope.spawn(async move {
                    tokio::select! {
                        () = conn_cancel.cancelled() => {}
                        () = meow_listener::socks5::handle_socks5(
                            &conn_tunnel,
                            stream,
                            peer_addr,
                            Some(conn_sniffer.as_ref()),
                            Some(conn_auth.as_ref()),
                            "fastnet-clash",
                            bound_addr.port(),
                            None,
                            None,
                        ) => {}
                    }
                });
            }
        });

        let session = Arc::new(ActiveClashSession {
            tunnel,
            listener_scope,
            upstream_proxy,
            catalog,
            profile_name: bundle.profile_name,
            source_url: bundle.source_url,
            expires_at_unix: bundle.expires_at_unix,
            _proxy_providers: built.proxy_providers,
            _rule_providers: built.rule_providers,
        });

        for provider in session._proxy_providers.values() {
            if provider.take_deferred_initial() {
                provider.spawn_initial_fetch();
            }
        }
        for provider in session._rule_providers.values() {
            let _ = provider.spawn_initial_fetch();
        }

        let active_label = Self::apply_exit_to_session(&session, desired_exit)
            .await
            .ok()
            .flatten();

        if built.dns.enabled {
            meow_common::set_host_resolver(Arc::new(
                meow_dns::ResolverHostHook::new_with_proxy_resolver(
                    Arc::clone(&built.dns.resolver),
                    built.dns.proxy_resolver.clone(),
                ),
            ));
        } else {
            meow_common::clear_host_resolver();
        }

        let old_session = {
            let mut state = self.state.write();
            state.auth_state = ClashEngineState::Connected;
            state.desired_exit_ip = desired_exit;
            state.active_target_label = active_label;
            state.last_error = None;
            state.session.replace(session)
        };
        if let Some(previous) = old_session {
            Self::teardown_session(previous).await;
        }
        Ok(())
    }

    pub(super) async fn teardown_session(session: Arc<ActiveClashSession>) {
        session.tunnel.reconcile_health_checks(&[]);
        session.tunnel.close_all_udp_sessions();
        session.listener_scope.close().await;
    }

    pub(super) async fn apply_exit_to_session(
        session: &ActiveClashSession,
        exit_ip: Option<IpAddr>,
    ) -> anyhow::Result<Option<String>> {
        async fn select_global_target(tunnel: &Tunnel, target_name: &str) -> anyhow::Result<()> {
            let global = tunnel
                .route_snapshot()
                .proxies
                .get("GLOBAL")
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!("meow-rs route table missing built-in GLOBAL group")
                })?;
            let selection = global
                .selection()
                .ok_or_else(|| anyhow::anyhow!("meow-rs GLOBAL group is not selectable"))?;
            selection.set(target_name).await.map_err(|error| {
                anyhow::anyhow!("select Clash GLOBAL target {target_name:?}: {error}")
            })
        }

        let Some(ip) = exit_ip else {
            session.tunnel.set_mode(TunnelMode::Rule);
            return Ok(None);
        };
        let Some(target) = session.catalog.target_by_ip(ip) else {
            anyhow::bail!("Clash exit IP {ip} is not present in active profile");
        };
        match &target.kind {
            ClashExitKind::RuleMode => {
                session.tunnel.set_mode(TunnelMode::Rule);
                Ok(Some(target.display_name.clone()))
            }
            ClashExitKind::ProxyGroup { group_name, .. } => {
                select_global_target(&session.tunnel, group_name).await?;
                session.tunnel.set_mode(TunnelMode::Global);
                Ok(Some(target.display_name.clone()))
            }
            ClashExitKind::ProxyLeaf { proxy_name, .. } => {
                select_global_target(&session.tunnel, proxy_name).await?;
                session.tunnel.set_mode(TunnelMode::Global);
                Ok(Some(target.display_name.clone()))
            }
        }
    }

    pub(super) async fn persist_active_exit_selection(
        &self,
        exit_ip: Option<IpAddr>,
    ) -> anyhow::Result<()> {
        let meta_path = self.metadata_json_path();
        let Ok(raw) = tokio::fs::read_to_string(&meta_path).await else {
            return Ok(());
        };
        let Ok(mut meta) = serde_json::from_str::<PersistedClashMetadata>(&raw) else {
            return Ok(());
        };
        meta.active_exit_ip = exit_ip;
        let bytes = serde_json::to_vec_pretty(&meta)
            .map_err(|error| anyhow::anyhow!("serialize Clash metadata: {error}"))?;
        Self::write_private_file(&meta_path, &bytes).await
    }

    pub(super) async fn write_private_file(path: &Path, content: &[u8]) -> anyhow::Result<()> {
        let path = path.to_path_buf();
        let data = content.to_vec();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            let parent = path.parent().ok_or_else(|| {
                anyhow::anyhow!("state file path {} has no parent", path.display())
            })?;
            std::fs::create_dir_all(parent).map_err(|error| {
                anyhow::anyhow!("create Clash state dir {}: {error}", parent.display())
            })?;
            let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("state");
            let temp_path = parent.join(format!(".{file_name}.tmp-{}", unique_temp_suffix()));

            let write_result = (|| -> anyhow::Result<()> {
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut file = opts.open(&temp_path).map_err(|error| {
                    anyhow::anyhow!(
                        "create Clash state temp file {}: {error}",
                        temp_path.display()
                    )
                })?;
                file.write_all(&data).map_err(|error| {
                    anyhow::anyhow!("write Clash state file {}: {error}", temp_path.display())
                })?;
                file.sync_all().map_err(|error| {
                    anyhow::anyhow!("sync Clash state file {}: {error}", temp_path.display())
                })?;
                drop(file);
                #[cfg(windows)]
                if path.exists() {
                    let _ = std::fs::remove_file(&path);
                }
                std::fs::rename(&temp_path, &path).map_err(|error| {
                    anyhow::anyhow!("replace Clash state file {}: {error}", path.display())
                })?;
                Ok(())
            })();

            if write_result.is_err() {
                let _ = std::fs::remove_file(&temp_path);
            }
            write_result
        })
        .await
        .map_err(|error| anyhow::anyhow!("write Clash state file task panicked: {error}"))?
    }
}
