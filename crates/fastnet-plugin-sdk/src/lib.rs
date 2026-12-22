//! Plugin-side control, packaging, process, and gateway helpers for connector plugins.

mod args;
mod bundle;
pub mod concurrency;
mod control;
mod http_gateway;
mod install;
mod process;
pub mod protect;
mod sync;
mod target_metadata;
mod upstream_proxy;

pub mod utils;

pub use args::{CommonPluginArgs, ConnectorFeatureEnv, FASTNET_PLUGIN_FEATURES_ENV};
pub use bundle::{
    BUNDLE_FILE_EXTENSION, BUNDLE_HELP_FILE, BUNDLE_ICON_FILE, BUNDLE_MANIFEST_FILE,
    BUNDLE_SIGNATURE_FILE, HelpMarkdownValidator, InspectedPluginBundle, MAX_BUNDLE_HELP_BYTES,
    PluginBundleEntrypoint, PluginBundleManifest, PluginBundlePackInput, PluginBundlePackager,
    PluginBundleReader, PluginBundleSigner, PluginPublisher, PluginSignerKey,
    SUPPORTED_BUNDLE_FORMAT_VERSION, SUPPORTED_PLUGIN_API_VERSION,
};
pub use concurrency::{AsyncClose, TaskScope, shutdown_signal};
pub use control::{
    ConnectorControlHelpers, ConnectorManifestJson, ControlServer, PluginControlAddr,
};
pub use http_gateway::HttpTargetGateway;
pub use install::{FASTNET_APP_IDENTIFIER, PluginInstallPaths};
pub use process::StandalonePlugin;
pub use protect::{
    HttpOptions, HttpRequest, HttpResponse, LoopbackTunnelAuth, PROTECT_PATH_ENV, ProtectedDialer,
    ProtectedHttpClient, SocketProtectClient, VerifiedTls,
};
pub use sync::{ConnectorSync, GatewaySnapshot, SnapshotSource, SyncIntervals};
pub use target_metadata::ConnectorTargetMeta;
pub use upstream_proxy::{UpstreamProxyAddr, UpstreamProxyScheme};
pub use utils::{current_platform_key, sha256_hex_bytes, sha256_hex_file};
