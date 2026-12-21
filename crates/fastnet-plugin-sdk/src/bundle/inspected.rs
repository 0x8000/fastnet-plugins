use super::{PluginBundleEntrypoint, PluginBundleManifest, PluginBundleSigner};

/// Cryptographically verified metadata extracted in-memory from a `.zip` plugin bundle
/// prior to user installation approval.
#[derive(Debug, Clone)]
pub struct InspectedPluginBundle {
    /// Verified bundle manifest.
    pub manifest: PluginBundleManifest,
    /// Verified signer record from `manifest.json`.
    pub signer: PluginBundleSigner,
    /// Verified `"ed25519:<sha256-hex>"` public-key fingerprint.
    pub signer_fingerprint: String,
    /// Host `<os>-<arch>` key matched inside `manifest.entrypoints`.
    pub platform_key: String,
    /// Matched executable entrypoint for `platform_key`.
    pub entrypoint: PluginBundleEntrypoint,
    /// Verified SHA-256 digest of the executable entry for `platform_key`.
    pub binary_sha256: String,
}
