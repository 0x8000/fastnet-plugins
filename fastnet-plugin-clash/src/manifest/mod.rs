#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use fastnet_plugin_api::connector_plugin::{
    ConnectorAuthCapabilities, ConnectorAuthKeyKind, ConnectorNetworkCapabilities,
    ConnectorPermission, ConnectorPluginManifest,
};
use fastnet_plugin_sdk::{
    ConnectorManifestJson, PluginBundleManifest, SUPPORTED_BUNDLE_FORMAT_VERSION,
    SUPPORTED_PLUGIN_API_VERSION,
};

const CLASH_DESCRIPTION: &str =
    "Pure-Rust Clash/Mihomo exit-node and rule-based proxy connector backed by meow-rs.";

/// Builds the self-describing [`PluginBundleManifest`] and [`ConnectorPluginManifest`]
/// for `fastnet-plugin-clash`.
pub struct ClashPluginManifest;

impl ClashPluginManifest {
    /// Returns the canonical bundle manifest shared across signed `.fnplugin` archives
    /// and Android companion APK static discovery (`assets/fastnet-plugin/manifest.json`).
    pub fn bundle_manifest() -> PluginBundleManifest {
        PluginBundleManifest {
            format_version: SUPPORTED_BUNDLE_FORMAT_VERSION,
            plugin_id: "clash".to_string(),
            display_name: "Clash".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            api_version: SUPPORTED_PLUGIN_API_VERSION,
            description: Some(CLASH_DESCRIPTION.to_string()),
            permissions: vec![
                ConnectorPermission::ExitNode,
                ConnectorPermission::BypassRoutes,
                ConnectorPermission::SocketProtect,
                ConnectorPermission::NetworkOutbound,
                ConnectorPermission::LocalSecrets,
            ],
            features: Vec::new(),
            exit_filters: Vec::new(),
            auth: ConnectorAuthCapabilities {
                supports_oauth_url: false,
                supports_auth_key: true,
                supports_custom_control_url: false,
                auth_key_kind: Some(ConnectorAuthKeyKind::SubscriptionUrl),
                supports_seat_management: Some(false),
                supports_config_file: Some(true),
            },
            network: ConnectorNetworkCapabilities {
                supports_magic_dns: false,
                supports_subnet_routes: false,
                supports_exit_nodes: true,
                supports_router_sharing: Some(false),
            },
            signer: None,
            entrypoints: BTreeMap::new(),
            icon_sha256: None,
            help_sha256: None,
        }
    }

    /// Returns the canonical runtime [`ConnectorPluginManifest`].
    pub fn build() -> ConnectorPluginManifest {
        let mut manifest = Self::bundle_manifest().to_connector_manifest();
        manifest.features = Some(Vec::new());
        manifest
    }

    /// Serializes the canonical runtime plugin manifest as pretty-printed JSON.
    pub fn to_pretty_json() -> anyhow::Result<String> {
        ConnectorManifestJson::to_pretty_string(&Self::build())
    }

    /// Returns the bundled GFM Markdown help document for the Clash connector.
    pub fn help_markdown() -> &'static str {
        include_str!("../../help.md")
    }
}
