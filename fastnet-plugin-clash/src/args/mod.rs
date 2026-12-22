#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::Parser;
use fastnet_plugin_sdk::{
    CommonPluginArgs, PluginBundleReader, PluginPublisher, current_platform_key,
    utils::default_plugin_state_dir,
};

use crate::engine::ClashEngineConfig;

/// Standalone CLI and environment configuration flags for `fastnet-plugin-clash`.
#[derive(Debug, Clone, Parser)]
#[command(name = "fastnet-plugin-clash")]
#[command(about = "Standalone Clash/Mihomo Rust exit-node connector for FastNet")]
pub struct Args {
    /// Shared gateway, control, state, proxy, and lease options.
    #[command(flatten)]
    pub common: CommonPluginArgs,

    /// Packages this executable into a signed fixed-layout FastNet `.fnplugin` bundle and exits.
    #[arg(long, conflicts_with_all = ["install", "uninstall"])]
    pub pack_bundle: Option<PathBuf>,

    /// Publisher domain or `github.com:owner/repo` for `--pack-bundle`. Omit for a self-signed bundle.
    #[arg(long, env = "FASTNET_PLUGIN_PUBLISHER")]
    pub publisher: Option<String>,

    /// Optional Ed25519 PKCS#8 base64 key file used (or created) when `--pack-bundle` signs a bundle.
    #[arg(long, env = "FASTNET_PLUGIN_SIGNING_KEY")]
    pub signing_key: Option<PathBuf>,

    /// Optional repeatable `<os>-<arch>=<path>` executable overrides for `--pack-bundle` cross-compiled or multi-platform bundles.
    #[arg(long = "binary", value_name = "PLATFORM=PATH")]
    pub pack_binaries: Vec<String>,

    /// Writes the static Android companion APK `assets/fastnet-plugin/manifest.json` file and exits.
    #[arg(long)]
    pub write_android_manifest: Option<PathBuf>,

    /// Atomically installs this binary into FastNet's update-safe external plugin directory and exits.
    #[arg(long, default_value_t = false, conflicts_with = "uninstall")]
    pub install: bool,

    /// Removes the installed `fastnet-plugin-clash` binary from FastNet's external plugin directory and exits.
    #[arg(long, default_value_t = false)]
    pub uninstall: bool,

    /// Prints the resolved update-safe FastNet user plugin binary directory and exits.
    #[arg(long, default_value_t = false)]
    pub print_install_dir: bool,

    /// Optional custom target directory overriding the default user plugin directory for `--install` / `--uninstall`.
    #[arg(long)]
    pub install_dir: Option<PathBuf>,

    /// Optional initial Clash subscription URL, file path, or inline YAML for headless runs.
    #[arg(long, env = "FASTNET_CLASH_SUBSCRIPTION")]
    pub subscription: Option<String>,
}

impl Args {
    /// Validates CLI flag invariants before opening engine listeners or Target API clients.
    pub fn validate(&self) -> anyhow::Result<()> {
        self.common.validated_sync_intervals().map(drop)
    }

    /// Builds [`ClashEngineConfig`] from parsed CLI and environment options.
    pub fn engine_config(&self) -> ClashEngineConfig {
        ClashEngineConfig {
            state_dir: self
                .common
                .state_dir
                .clone()
                .unwrap_or_else(|| default_plugin_state_dir("clash")),
            protect_path: self.common.protect_path.clone(),
        }
    }

    /// Returns the normalized initial subscription source when set.
    pub fn normalized_subscription(&self) -> Option<String> {
        self.subscription
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    }

    /// Returns the normalized upstream proxy string advertised to the gateway.
    pub fn normalized_upstream_proxy(&self) -> Option<String> {
        self.common.normalized_upstream_proxy()
    }

    /// Returns the normalized control endpoint string when configured.
    pub fn normalized_control_addr(&self) -> Option<String> {
        self.common.normalized_control_addr()
    }

    /// Validates `--pack-bundle` carries the canonical `.fnplugin` extension before touching disk.
    pub fn validated_pack_bundle(&self) -> anyhow::Result<Option<&Path>> {
        let Some(path) = self.pack_bundle.as_deref() else {
            return Ok(None);
        };
        PluginBundleReader::validate_bundle_path(path)?;
        Ok(Some(path))
    }

    /// Parses `--publisher` / `FASTNET_PLUGIN_PUBLISHER` when packaging a `.fnplugin` bundle.
    pub fn parsed_publisher(&self) -> anyhow::Result<Option<PluginPublisher>> {
        self.publisher
            .as_deref()
            .map(|raw| {
                PluginPublisher::parse(raw)
                    .map_err(|error| anyhow::anyhow!("invalid --publisher: {error}"))
            })
            .transpose()
    }

    /// Resolves platform executable mappings for `--pack-bundle`, defaulting to the running binary.
    pub fn resolved_pack_binaries(&self) -> anyhow::Result<BTreeMap<String, PathBuf>> {
        let mut map = BTreeMap::new();
        if self.pack_binaries.is_empty() {
            map.insert(current_platform_key(), std::env::current_exe()?);
            return Ok(map);
        }
        for spec in &self.pack_binaries {
            // Matches `<os>-<arch>=<path>` pairs such as `linux-x86_64=/tmp/clash`,
            // `macos-aarch64=./bin/clash`, or `windows-x86_64=C:\clash.exe`.
            let Some(caps) =
                lazy_regex::regex!(r"^((?-u:[a-z\d_]+-[a-z\d_]+))=(.+)$").captures(spec.trim())
            else {
                anyhow::bail!(
                    "invalid --binary specification {spec:?}: expected <os>-<arch>=<path>"
                );
            };
            let platform = caps
                .get(1)
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            let raw_path = caps.get(2).map(|m| m.as_str().trim()).unwrap_or_default();
            if raw_path.is_empty() {
                anyhow::bail!("invalid --binary specification {spec:?}: path must not be empty");
            }
            if map
                .insert(platform.clone(), PathBuf::from(raw_path))
                .is_some()
            {
                anyhow::bail!("duplicate --binary platform {platform:?}");
            }
        }
        Ok(map)
    }
}
