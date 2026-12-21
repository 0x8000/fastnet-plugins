use fastnet_plugin_api::connector_plugin::ConnectorPluginManifest;

/// Pretty-prints a [`ConnectorPluginManifest`] for `--fastnet-plugin-manifest` output.
pub struct ConnectorManifestJson;

impl ConnectorManifestJson {
    /// Serializes `manifest` into pretty-printed JSON.
    pub fn to_pretty_string(manifest: &ConnectorPluginManifest) -> anyhow::Result<String> {
        serde_json::to_string_pretty(manifest).map_err(|error| {
            anyhow::anyhow!(
                "serialize connector plugin manifest {:?} JSON: {error}",
                manifest.plugin_id
            )
        })
    }
}
