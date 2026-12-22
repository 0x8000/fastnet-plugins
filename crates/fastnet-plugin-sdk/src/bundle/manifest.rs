use std::collections::{BTreeMap, BTreeSet};

use fastnet_plugin_api::connector_plugin::{
    ConnectorAuthCapabilities, ConnectorExitFilterSpec, ConnectorFeatureSpec,
    ConnectorNetworkCapabilities, ConnectorPermission, ConnectorPluginManifest,
};
use serde::{Deserialize, Serialize};

use super::{
    ORIGINAL_BUNDLE_FORMAT_VERSION, PluginBundleEntrypoint, PluginBundleSigner, PluginPublisher,
    SUPPORTED_BUNDLE_FORMAT_VERSION,
};
use crate::utils::is_valid_plugin_id;
use crate::utils::{is_valid_feature_id, is_valid_sha256_hex};

/// Supported connector plugin manifest protocol version.
pub const SUPPORTED_PLUGIN_API_VERSION: i32 = 1;

const MAX_BUNDLE_ENTRYPOINTS: usize = 32;

fn default_format_version() -> u32 {
    ORIGINAL_BUNDLE_FORMAT_VERSION
}

/// Canonical `manifest.json` schema shared between signed desktop `.fnplugin` bundles
/// and Android companion APKs (`assets/fastnet-plugin/manifest.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginBundleManifest {
    /// Desktop format version 2 identifies a publisher. Version 1 also covers Android assets.
    #[serde(default = "default_format_version")]
    pub format_version: u32,
    /// Stable lowercase alphanumeric plugin identifier (for example `"clash"`).
    pub plugin_id: String,
    /// Human-readable connector name displayed in `/settings/connectors`.
    pub display_name: String,
    /// Semantic version string of the plugin package.
    pub version: String,
    /// `ConnectorPluginControl` wire protocol version (`1`).
    pub api_version: i32,
    /// Optional one-line summary shown in the approval modal and detail page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Host capabilities requested by this connector plugin.
    #[serde(default)]
    pub permissions: Vec<ConnectorPermission>,
    /// Optional connector-specific toggleable feature specifications.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<ConnectorFeatureSpec>,
    /// Optional connector-specific exit-node filter tag specifications.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit_filters: Vec<ConnectorExitFilterSpec>,
    /// Authentication UI capabilities supported by this connector.
    pub auth: ConnectorAuthCapabilities,
    /// Network routing capabilities supported by this connector.
    pub network: ConnectorNetworkCapabilities,
    /// Ed25519 publisher identity (mandatory in desktop `.fnplugin` bundles; optional in Android APKs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<PluginBundleSigner>,
    /// Per-platform executable paths and SHA-256 digests inside desktop `.fnplugin` bundles.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entrypoints: BTreeMap<String, PluginBundleEntrypoint>,
    /// Optional SHA-256 digest of `icon.svg` when bundled at the archive root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_sha256: Option<String>,
    /// Optional SHA-256 digest of `help.md` when bundled at the archive root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help_sha256: Option<String>,
}

impl PluginBundleManifest {
    pub(super) fn from_signed_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        #[derive(Deserialize)]
        struct LegacyManifest {
            signer: LegacySigner,
        }
        #[derive(Deserialize)]
        struct LegacySigner {
            authority: Option<String>,
        }

        let mut manifest: Self = serde_json::from_slice(bytes)?;
        // Version 1 used publisher for display only. Never resolve it, even if it looks like a domain.
        if manifest.format_version == ORIGINAL_BUNDLE_FORMAT_VERSION
            && let Some(signer) = &mut manifest.signer
        {
            let legacy: LegacyManifest = serde_json::from_slice(bytes)?;
            signer.publisher = legacy
                .signer
                .authority
                .as_deref()
                .map(PluginPublisher::from_legacy_authority)
                .transpose()?
                .map(|publisher| publisher.canonical());
        }
        Ok(manifest)
    }

    /// Validates common fields shared by desktop `.fnplugin` manifests and Android APK asset manifests.
    pub fn validate_common(&self) -> anyhow::Result<()> {
        if !matches!(
            self.format_version,
            ORIGINAL_BUNDLE_FORMAT_VERSION | SUPPORTED_BUNDLE_FORMAT_VERSION
        ) {
            anyhow::bail!(
                "unsupported plugin bundle format_version {} (supported: 1, {})",
                self.format_version,
                SUPPORTED_BUNDLE_FORMAT_VERSION
            );
        }
        let id = self.plugin_id.trim();
        if id != self.plugin_id || !is_valid_plugin_id(id) {
            anyhow::bail!("invalid plugin_id {:?}", self.plugin_id);
        }
        if self.display_name.trim().is_empty() {
            anyhow::bail!("plugin display_name must not be empty");
        }
        if self.version.trim() != self.version || semver::Version::parse(&self.version).is_err() {
            anyhow::bail!(
                "invalid plugin semver version {:?} (expected valid SemVer such as 0.2.0)",
                self.version
            );
        }
        if self.api_version != SUPPORTED_PLUGIN_API_VERSION {
            anyhow::bail!(
                "unsupported plugin api_version {} (supported: {})",
                self.api_version,
                SUPPORTED_PLUGIN_API_VERSION
            );
        }
        let mut seen_features = BTreeSet::new();
        for feature in &self.features {
            if !is_valid_feature_id(&feature.id) {
                anyhow::bail!("invalid plugin feature id {:?}", feature.id);
            }
            if feature.display_name.trim().is_empty() {
                anyhow::bail!(
                    "plugin feature {:?} display_name must not be empty",
                    feature.id
                );
            }
            if !seen_features.insert(feature.id.as_str()) {
                anyhow::bail!("duplicate plugin feature id {:?}", feature.id);
            }
        }
        let mut seen_exit_filters = BTreeSet::new();
        for filter in &self.exit_filters {
            if filter.tag.trim().is_empty() {
                anyhow::bail!("plugin exit_filter tag must not be empty");
            }
            if filter.label.trim().is_empty() {
                anyhow::bail!(
                    "plugin exit_filter {:?} label must not be empty",
                    filter.tag
                );
            }
            if !seen_exit_filters.insert(filter.tag.as_str()) {
                anyhow::bail!("duplicate plugin exit_filter tag {:?}", filter.tag);
            }
        }
        if let Some(ref icon_hash) = self.icon_sha256
            && !is_valid_sha256_hex(icon_hash)
        {
            anyhow::bail!("invalid icon_sha256 {icon_hash:?}");
        }
        if let Some(ref help_hash) = self.help_sha256
            && !is_valid_sha256_hex(help_hash)
        {
            anyhow::bail!("invalid help_sha256 {help_hash:?}");
        }
        Ok(())
    }

    /// Validates a signed desktop `.fnplugin` manifest (requires `signer` and non-empty `entrypoints`).
    pub fn validate_for_bundle(&self) -> anyhow::Result<PluginBundleSigner> {
        self.validate_common()?;
        let signer = self
            .signer
            .clone()
            .ok_or_else(|| anyhow::anyhow!("plugin bundle manifest is missing signer metadata"))?;
        signer.parsed_publisher()?;
        signer.decode_public_key()?;
        if self.entrypoints.is_empty() {
            anyhow::bail!("plugin bundle manifest must declare at least one platform entrypoint");
        }
        if self.entrypoints.len() > MAX_BUNDLE_ENTRYPOINTS {
            anyhow::bail!(
                "plugin bundle manifest declares {} entrypoints (maximum: {MAX_BUNDLE_ENTRYPOINTS})",
                self.entrypoints.len()
            );
        }
        for (platform, entry) in &self.entrypoints {
            entry.validate(platform, &self.plugin_id)?;
        }
        Ok(signer)
    }

    /// Deduplicates `permissions` in canonical enum declaration order.
    pub fn normalized_permissions(&self) -> Vec<ConnectorPermission> {
        fn canonical_rank(perm: ConnectorPermission) -> u8 {
            match perm {
                ConnectorPermission::ExitNode => 0,
                ConnectorPermission::MeshPeers => 1,
                ConnectorPermission::SubnetRoutes => 2,
                ConnectorPermission::MagicDns => 3,
                ConnectorPermission::BypassRoutes => 4,
                ConnectorPermission::SocketProtect => 5,
                ConnectorPermission::NetworkOutbound => 6,
                ConnectorPermission::LocalSecrets => 7,
            }
        }

        let mut deduped = self.permissions.clone();
        deduped.sort_by_key(|perm| canonical_rank(*perm));
        deduped.dedup();
        deduped
    }

    /// Converts bundle metadata into the runtime [`ConnectorPluginManifest`] contract.
    pub fn to_connector_manifest(&self) -> ConnectorPluginManifest {
        ConnectorPluginManifest {
            plugin_id: self.plugin_id.clone(),
            display_name: self.display_name.clone(),
            version: self.version.clone(),
            api_version: self.api_version,
            auth: self.auth.clone(),
            network: self.network.clone(),
            permissions: Some(self.normalized_permissions()),
            features: (!self.features.is_empty()).then(|| self.features.clone()),
            exit_filters: (!self.exit_filters.is_empty()).then(|| self.exit_filters.clone()),
        }
    }
}
