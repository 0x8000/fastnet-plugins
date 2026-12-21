use std::collections::BTreeMap;

use fastnet_plugin_api::connector_plugin::{
    ConnectorAuthKeyKind, ConnectorPermission, ConnectorPluginManifest,
};
use fastnet_plugin_sdk::{
    PluginBundleEntrypoint, PluginBundleManifest, PluginBundlePackager, PluginSignerKey,
    SUPPORTED_BUNDLE_FORMAT_VERSION, SUPPORTED_PLUGIN_API_VERSION,
};

use super::ClashPluginManifest;

#[test]
fn manifest_declares_clash_subscription_exit_capabilities_and_permissions() {
    let bundle = ClashPluginManifest::bundle_manifest();
    assert_eq!(bundle.format_version, SUPPORTED_BUNDLE_FORMAT_VERSION);
    bundle.validate_common().expect("valid bundle manifest");
    assert_eq!(
        bundle.permissions,
        vec![
            ConnectorPermission::ExitNode,
            ConnectorPermission::BypassRoutes,
            ConnectorPermission::SocketProtect,
            ConnectorPermission::NetworkOutbound,
            ConnectorPermission::LocalSecrets,
        ]
    );
    assert_eq!(bundle.permissions, bundle.normalized_permissions());

    let manifest = ClashPluginManifest::build();
    assert_eq!(manifest.plugin_id, "clash");
    assert_eq!(manifest.display_name, "Clash");
    assert_eq!(manifest.api_version, SUPPORTED_PLUGIN_API_VERSION);
    assert!(!manifest.auth.supports_oauth_url);
    assert!(manifest.auth.supports_auth_key);
    assert!(!manifest.auth.supports_custom_control_url);
    assert_eq!(
        manifest.auth.auth_key_kind,
        Some(ConnectorAuthKeyKind::SubscriptionUrl)
    );
    assert_eq!(manifest.auth.supports_config_file, Some(true));
    assert!(manifest.network.supports_exit_nodes);
    assert!(!manifest.network.supports_magic_dns);
    assert!(!manifest.network.supports_subnet_routes);
    assert_eq!(manifest.permissions, Some(bundle.permissions.clone()));
    assert_eq!(manifest.features, Some(Vec::new()));
    assert!(manifest.exit_filters.is_none());
    assert!(bundle.exit_filters.is_empty());

    let encoded = ClashPluginManifest::to_pretty_json().expect("serialize manifest JSON");
    let decoded: ConnectorPluginManifest =
        serde_json::from_str(&encoded).expect("deserialize manifest JSON");
    assert_eq!(decoded, manifest);
}

#[test]
fn android_manifest_keeps_its_apk_format_when_desktop_bundles_change() -> anyhow::Result<()> {
    let android_raw = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("android/app/src/main/assets/fastnet-plugin/manifest.json"),
    )?;
    let android_bundle: PluginBundleManifest = serde_json::from_str(&android_raw)?;
    android_bundle.validate_common()?;
    assert!(android_bundle.features.is_empty());
    assert!(android_bundle.exit_filters.is_empty());
    assert_eq!(android_bundle.auth.supports_config_file, Some(true));

    let mut populated = ClashPluginManifest::bundle_manifest();
    let signer_key = PluginSignerKey::generate()?;
    populated.signer = Some(signer_key.to_bundle_signer(None));
    populated.entrypoints = BTreeMap::from([(
        "linux-x86_64".to_string(),
        PluginBundleEntrypoint {
            path: "bin/linux-x86_64/fastnet-plugin-clash".to_string(),
            sha256: "a".repeat(64),
        },
    )]);
    populated.icon_sha256 = Some("b".repeat(64));
    populated.help_sha256 = Some("c".repeat(64));

    let temp = tempfile::tempdir()?;
    let output = temp.path().join("manifest.json");
    PluginBundlePackager::write_android_manifest(populated, &output)?;
    let generated: PluginBundleManifest = serde_json::from_slice(&std::fs::read(output)?)?;
    assert_eq!(generated.format_version, 1);
    assert_eq!(generated.format_version, android_bundle.format_version);
    assert!(generated.signer.is_none());
    assert!(generated.entrypoints.is_empty());
    assert!(generated.icon_sha256.is_none());
    assert!(generated.help_sha256.is_none());
    assert_eq!(
        generated.to_connector_manifest(),
        android_bundle.to_connector_manifest()
    );

    let android_help = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("android/app/src/main/assets/fastnet-plugin/help.md"),
    )?;
    assert_eq!(android_help, ClashPluginManifest::help_markdown());
    fastnet_plugin_sdk::HelpMarkdownValidator::validate(android_help.as_bytes())?;
    Ok(())
}
