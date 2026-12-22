mod extension;
mod help;
mod manifest;
mod publisher;
mod security;
mod svg;
mod zip_bomb;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::Path;

use fastnet_plugin_api::connector_plugin::{
    ConnectorAuthCapabilities, ConnectorAuthKeyKind, ConnectorFeatureSpec,
    ConnectorNetworkCapabilities, ConnectorPermission,
};
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

use super::{
    BUNDLE_MANIFEST_FILE, BUNDLE_SIGNATURE_FILE, PluginBundleManifest, PluginBundlePackInput,
    PluginBundlePackager, PluginBundleReader, PluginSignerKey, SUPPORTED_BUNDLE_FORMAT_VERSION,
    SUPPORTED_PLUGIN_API_VERSION,
};
use crate::utils::{current_platform_key, is_valid_plugin_id, sha256_hex_bytes};

pub(super) fn sample_manifest() -> PluginBundleManifest {
    PluginBundleManifest {
        format_version: SUPPORTED_BUNDLE_FORMAT_VERSION,
        plugin_id: "clash".to_string(),
        display_name: "Clash".to_string(),
        version: "0.2.0".to_string(),
        api_version: SUPPORTED_PLUGIN_API_VERSION,
        description: Some("Pure-Rust Clash exit-node connector".to_string()),
        permissions: vec![
            ConnectorPermission::NetworkOutbound,
            ConnectorPermission::ExitNode,
            ConnectorPermission::SocketProtect,
            ConnectorPermission::BypassRoutes,
            ConnectorPermission::ExitNode,
        ],
        features: vec![ConnectorFeatureSpec {
            id: "rule_mode".to_string(),
            display_name: "Rule Mode".to_string(),
            fail_closed_exit: false,
        }],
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

pub(super) fn write_fake_binary(dir: &Path, contents: &[u8]) -> std::path::PathBuf {
    let path = dir.join("fake-clash-bin");
    std::fs::write(&path, contents).expect("write fake binary");
    path
}

#[test]
fn pack_and_inspect_signed_bundle_roundtrip() {
    let temp = tempfile::tempdir().expect("tempdir");
    let key_path = temp.path().join("signer.key");
    let signer_key = PluginSignerKey::load_or_generate(&key_path).expect("generate key");
    let reloaded_key = PluginSignerKey::load_or_generate(&key_path).expect("reload key");
    assert_eq!(signer_key.fingerprint(), reloaded_key.fingerprint());

    let bin_bytes = b"#!/bin/sh\necho clash-v1\n";
    let icon_bytes = b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>";
    let bin = write_fake_binary(temp.path(), bin_bytes);
    let platform = current_platform_key();
    let mut binaries = BTreeMap::new();
    binaries.insert(platform.clone(), bin);

    let bundle_path = temp.path().join("clash-plugin.fnplugin");
    let packed = PluginBundlePackager::pack_signed_bundle(
        PluginBundlePackInput {
            manifest: sample_manifest(),
            platform_binaries: binaries,
            icon_svg: Some(icon_bytes.to_vec()),
            help_markdown: None,
            publisher: None,
        },
        &signer_key,
        &bundle_path,
    )
    .expect("pack signed bundle");

    let inspected =
        PluginBundleReader::inspect_bundle_path(&bundle_path).expect("inspect signed bundle");
    let expected_suffix = if platform.starts_with("windows-") {
        ".exe"
    } else {
        ""
    };
    let expected_bin_sha = sha256_hex_bytes(bin_bytes);
    assert_eq!(inspected.manifest.plugin_id, "clash");
    assert_eq!(inspected.signer, signer_key.to_bundle_signer(None));
    assert_eq!(inspected.signer, packed.signer);
    assert_eq!(inspected.signer.publisher, None);
    assert_eq!(inspected.signer_fingerprint, signer_key.fingerprint());
    assert_eq!(inspected.platform_key, platform);
    assert_eq!(
        inspected.entrypoint.path,
        format!("bin/{platform}/fastnet-plugin-clash{expected_suffix}")
    );
    assert_eq!(inspected.entrypoint.sha256, expected_bin_sha);
    assert_eq!(inspected.binary_sha256, expected_bin_sha);
    assert_eq!(
        inspected.manifest.icon_sha256.as_deref(),
        Some(sha256_hex_bytes(icon_bytes).as_str())
    );
    assert_eq!(
        inspected.manifest.permissions,
        vec![
            ConnectorPermission::ExitNode,
            ConnectorPermission::BypassRoutes,
            ConnectorPermission::SocketProtect,
            ConnectorPermission::NetworkOutbound,
        ]
    );
    let runtime_manifest = inspected.manifest.to_connector_manifest();
    assert_eq!(
        runtime_manifest.permissions.as_deref(),
        Some(inspected.manifest.permissions.as_slice())
    );
    assert_eq!(
        runtime_manifest.features,
        Some(vec![ConnectorFeatureSpec {
            id: "rule_mode".to_string(),
            display_name: "Rule Mode".to_string(),
            fail_closed_exit: false,
        }])
    );
    assert!(runtime_manifest.exit_filters.is_none());
}

#[test]
fn reader_rejects_tampered_manifest_unlisted_files_and_wrong_binary_hash() {
    let temp = tempfile::tempdir().expect("tempdir");
    let key = PluginSignerKey::generate().expect("keygen");
    let platform = current_platform_key();
    let bin = write_fake_binary(temp.path(), b"original-binary-bytes");

    let mut binaries = BTreeMap::new();
    binaries.insert(platform.clone(), bin);
    let valid_bundle = temp.path().join("valid.fnplugin");
    let inspected = PluginBundlePackager::pack_signed_bundle(
        PluginBundlePackInput {
            manifest: sample_manifest(),
            platform_binaries: binaries,
            icon_svg: None,
            help_markdown: None,
            publisher: None,
        },
        &key,
        &valid_bundle,
    )
    .expect("pack valid bundle");

    let extra_bundle = temp.path().join("extra.fnplugin");
    {
        let mut src = zip::ZipArchive::new(File::open(&valid_bundle).expect("open")).expect("zip");
        let mut dst = zip::ZipWriter::new(File::create(&extra_bundle).expect("create"));
        for i in 0..src.len() {
            let entry = src.by_index(i).expect("entry");
            dst.raw_copy_file(entry).expect("copy");
        }
        dst.start_file(
            "sneaky.sh",
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .expect("start sneaky");
        dst.write_all(b"malicious").expect("write sneaky");
        dst.finish().expect("finish");
    }
    let err = PluginBundleReader::inspect_bundle_path(&extra_bundle)
        .expect_err("unlisted file must fail verification");
    assert!(
        err.to_string().contains("unlisted extra file") && err.to_string().contains("sneaky.sh"),
        "{err}"
    );

    let bad_bin_bundle = temp.path().join("bad-bin.fnplugin");
    {
        let mut src = zip::ZipArchive::new(File::open(&valid_bundle).expect("open")).expect("zip");
        let mut dst = zip::ZipWriter::new(File::create(&bad_bin_bundle).expect("create"));
        for name in [BUNDLE_MANIFEST_FILE, BUNDLE_SIGNATURE_FILE] {
            let entry = src.by_name(name).expect("meta entry");
            dst.raw_copy_file(entry).expect("copy meta");
        }
        dst.start_file(
            inspected.entrypoint.path.as_str(),
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .expect("start bin");
        dst.write_all(b"corrupted-binary-bytes")
            .expect("write corrupted bin");
        dst.finish().expect("finish");
    }
    let err = PluginBundleReader::inspect_bundle_path(&bad_bin_bundle)
        .expect_err("corrupted binary must fail SHA-256");
    assert!(
        err.to_string().contains("SHA-256 mismatch")
            && err.to_string().contains(inspected.entrypoint.path.as_str()),
        "{err}"
    );

    let bad_sig_bundle = temp.path().join("bad-sig.fnplugin");
    {
        let mut src = zip::ZipArchive::new(File::open(&valid_bundle).expect("open")).expect("zip");
        let mut dst = zip::ZipWriter::new(File::create(&bad_sig_bundle).expect("create"));
        let mut tampered_manifest = inspected.manifest.clone();
        tampered_manifest
            .permissions
            .push(ConnectorPermission::LocalSecrets);
        let tampered_bytes = serde_json::to_vec_pretty(&tampered_manifest).expect("json");
        dst.start_file(
            BUNDLE_MANIFEST_FILE,
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .expect("start manifest");
        dst.write_all(&tampered_bytes).expect("write manifest");
        for name in [BUNDLE_SIGNATURE_FILE, inspected.entrypoint.path.as_str()] {
            let entry = src.by_name(name).expect("entry");
            dst.raw_copy_file(entry).expect("copy");
        }
        dst.finish().expect("finish");
    }
    let err = PluginBundleReader::inspect_bundle_path(&bad_sig_bundle)
        .expect_err("tampered manifest must fail Ed25519 signature");
    assert!(
        err.to_string()
            .contains("Ed25519 signature verification failed"),
        "{err}"
    );
}

#[test]
fn plugin_ids_reject_reserved_traversal_and_uppercase() {
    assert!(is_valid_plugin_id("tailscale"));
    assert!(is_valid_plugin_id("zero_tier-2"));
    assert!(!is_valid_plugin_id("installed"));
    assert!(!is_valid_plugin_id("data"));
    assert!(!is_valid_plugin_id("state"));
    assert!(!is_valid_plugin_id("volatile"));
    assert!(!is_valid_plugin_id("bin"));
    assert!(!is_valid_plugin_id("../evil"));
    assert!(!is_valid_plugin_id("/etc/passwd"));
    assert!(!is_valid_plugin_id("Upper"));
    assert!(!is_valid_plugin_id(""));
}
