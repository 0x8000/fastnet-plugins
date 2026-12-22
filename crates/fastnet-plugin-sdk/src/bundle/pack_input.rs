use std::collections::BTreeMap;
use std::path::PathBuf;

use super::{PluginBundleManifest, PluginPublisher};

/// Input specification consumed by [`super::PluginBundlePackager`] to build a signed
/// fixed-layout `.fnplugin` bundle.
#[derive(Debug, Clone)]
pub struct PluginBundlePackInput {
    /// Base plugin metadata (`plugin_id`, `display_name`, `version`, `permissions`, `auth`, `network`).
    pub manifest: PluginBundleManifest,
    /// Map from `<os>-<arch>` (for example `"macos-aarch64"`) to the compiled executable on disk.
    pub platform_binaries: BTreeMap<String, PathBuf>,
    /// Optional raw `icon.svg` bytes placed at the root of the archive.
    pub icon_svg: Option<Vec<u8>>,
    /// Optional raw UTF-8 `help.md` bytes placed at the root of the archive.
    pub help_markdown: Option<Vec<u8>>,
    /// Optional publisher identity embedded into `manifest.json`.
    pub publisher: Option<PluginPublisher>,
}
