#[cfg(test)]
mod tests;

use fastnet_plugin_api::connector_plugin::{ConnectorAuthState, ConnectorPluginStatus};
use fastnet_plugin_api::target_gateway::{TargetLabel, TargetOverlayMetadata, TargetRecord};
use fastnet_plugin_sdk::ConnectorTargetMeta;

use crate::catalog::ClashExitKind;
use crate::engine::{ClashEngineState, ClashSnapshot};

/// Domain view builder converting a [`ClashSnapshot`] into FastNet gateway
/// [`TargetRecord`] items, [`TargetOverlayMetadata`], and [`ConnectorPluginStatus`].
pub struct ClashStatusView;

impl ClashStatusView {
    /// Builds exit-only [`TargetRecord`] entries from `snapshot`.
    ///
    /// Fails closed (returns an empty list) whenever `auth_state` is not `Connected`.
    pub fn targets_from_snapshot(snapshot: &ClashSnapshot) -> Vec<TargetRecord> {
        if !matches!(snapshot.auth_state, ClashEngineState::Connected) {
            return Vec::new();
        }

        snapshot
            .targets
            .iter()
            .map(|target| {
                let kind_tag = match target.kind {
                    ClashExitKind::RuleMode => "rule",
                    ClashExitKind::ProxyGroup { .. } => "group",
                    ClashExitKind::ProxyLeaf { .. } => "proxy",
                };
                let meta = ConnectorTargetMeta {
                    kind: Some("clash".to_string()),
                    exit_only: true,
                    online: true,
                    exit_node_option: true,
                    hostname: Some(target.display_name.clone()),
                    group_name: Some(target.category.clone()),
                    relay: target.relay_hint.clone(),
                    tags: vec!["clash".to_string(), kind_tag.to_string()],
                    ..ConnectorTargetMeta::default()
                };

                TargetRecord {
                    ip: target.virtual_ip.to_string(),
                    labels: meta
                        .to_label_pairs()
                        .into_iter()
                        .map(|(key, value)| TargetLabel { key, value })
                        .collect(),
                    dns_names: vec![target.dns_slug.clone()],
                    backends: Vec::new(),
                }
            })
            .collect()
    }

    /// Builds [`TargetOverlayMetadata`] carrying physical-link `bypass_endpoints`
    /// for all upstream proxy servers and the subscription feed host.
    pub fn overlay_from_snapshot(snapshot: &ClashSnapshot) -> TargetOverlayMetadata {
        let bypass_endpoints = if matches!(snapshot.auth_state, ClashEngineState::Connected)
            && !snapshot.bypass_endpoints.is_empty()
        {
            Some(snapshot.bypass_endpoints.clone())
        } else {
            None
        };
        TargetOverlayMetadata {
            plugin_id: Some("clash".to_string()),
            magic_dns_suffix: None,
            split_dns_zones: Vec::new(),
            advertised_subnets: Vec::new(),
            bypass_endpoints,
        }
    }

    /// Converts `snapshot` into a UI-ready [`ConnectorPluginStatus`].
    pub fn status_from_snapshot(
        snapshot: &ClashSnapshot,
        override_error: Option<&str>,
    ) -> ConnectorPluginStatus {
        let auth_state = match snapshot.auth_state {
            ClashEngineState::Stopped => ConnectorAuthState::Stopped,
            ClashEngineState::NeedsLogin => ConnectorAuthState::NeedsLogin,
            ClashEngineState::Authenticating => ConnectorAuthState::Authenticating,
            ClashEngineState::Connected => ConnectorAuthState::Connected,
            ClashEngineState::Error => ConnectorAuthState::Error,
        };
        let last_error = override_error
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .map(str::to_string)
            .or_else(|| snapshot.last_error.clone());

        ConnectorPluginStatus {
            auth_state,
            auth_url: None,
            account_name: snapshot.profile_name.clone(),
            network_name: None,
            self_ipv4: None,
            self_ipv6: None,
            magic_dns_suffix: None,
            control_url: None,
            key_expires_at_unix: snapshot.expires_at_unix,
            seat_id: None,
            advertised_subnets: Vec::new(),
            last_error,
            features: None,
        }
    }
}
