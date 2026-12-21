use serde::{Deserialize, Serialize};

use crate::utils::is_valid_plugin_id;
use crate::utils::is_valid_sha256_hex;

/// Platform-specific executable inventory record inside `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginBundleEntrypoint {
    /// Fixed relative path inside the archive (`bin/<os>-<arch>/fastnet-plugin-<id>[.exe]`).
    pub path: String,
    /// Expected lowercase hex-encoded SHA-256 digest of the executable bytes.
    pub sha256: String,
}

impl PluginBundleEntrypoint {
    /// Validates that `path` follows the fixed `bin/<platform>/fastnet-plugin-<id>[.exe]`
    /// layout with zero traversal components and a lowercase hex SHA-256 digest.
    pub fn validate(&self, platform_key: &str, plugin_id: &str) -> anyhow::Result<()> {
        if !is_valid_plugin_id(plugin_id) {
            anyhow::bail!("invalid bundle entrypoint plugin_id {plugin_id:?}");
        }
        // Matches ASCII `<os>-<arch>` platform keys such as `macos-aarch64` or `windows-x86_64`.
        if !lazy_regex::regex_is_match!(r"(?-u)^[a-z\d_]+-[a-z\d_]+$", platform_key) {
            anyhow::bail!("invalid bundle entrypoint platform key {platform_key:?}");
        }
        let suffix = if platform_key.starts_with("windows-") {
            ".exe"
        } else {
            ""
        };
        let expected = format!("bin/{platform_key}/fastnet-plugin-{plugin_id}{suffix}");
        if self.path != expected {
            anyhow::bail!(
                "invalid bundle entrypoint path {:?} for platform {platform_key:?}: expected {expected:?}",
                self.path
            );
        }
        if !is_valid_sha256_hex(&self.sha256) {
            anyhow::bail!(
                "invalid bundle entrypoint sha256 {:?} for platform {platform_key:?}",
                self.sha256
            );
        }
        Ok(())
    }
}
