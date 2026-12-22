use std::collections::BTreeMap;
use std::path::Path;

use super::super::{
    PluginBundlePackInput, PluginBundlePackager, PluginBundleReader, PluginSignerKey,
};
use super::{sample_manifest, write_fake_binary};
use crate::utils::{current_platform_key, sha256_hex_bytes};

#[test]
fn has_bundle_extension_and_validate_accept_only_canonical_fnplugin_suffix() {
    for valid in [
        "clash-plugin.fnplugin",
        "clash-plugin.FNPLUGIN",
        "dir/clash-plugin.FnPlugin",
        "fastnet-plugin-clash-0.2.0.fnplugin",
    ] {
        assert!(
            PluginBundleReader::has_bundle_extension(Path::new(valid)),
            "expected {valid:?} to be accepted"
        );
        PluginBundleReader::validate_bundle_path(Path::new(valid))
            .expect("validate_bundle_path must accept canonical suffix");
    }

    for rejected in [
        "clash-plugin.zip",
        "clash-plugin.fnplugin.zip",
        "clash-plugin",
        ".fnplugin",
        "dir/.fnplugin",
        "dir.fnplugin/clash",
        "clash-plugin.fnplugin.",
        "clash-plugin.fnplugin ",
        "clash-plugin.fnplug\u{0131}n",
        "",
    ] {
        assert!(
            !PluginBundleReader::has_bundle_extension(Path::new(rejected)),
            "expected {rejected:?} to be rejected"
        );
        let err = PluginBundleReader::validate_bundle_path(Path::new(rejected))
            .expect_err("validate_bundle_path must reject non-.fnplugin path");
        assert!(
            err.to_string().contains("must have a .fnplugin extension"),
            "{rejected:?}: {err}"
        );
    }

    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let non_utf8 = Path::new(OsStr::from_bytes(b"clash.\xff"));
        assert!(!PluginBundleReader::has_bundle_extension(non_utf8));
    }
}

#[test]
fn pack_and_inspect_enforce_fnplugin_extension_without_clobbering_or_leaking_temp_files() {
    let temp = tempfile::tempdir().expect("tempdir");
    let key = PluginSignerKey::generate().expect("keygen");
    let bin_bytes = b"#!/bin/sh\necho extension-check\n";
    let bin = write_fake_binary(temp.path(), bin_bytes);
    let mut binaries = BTreeMap::new();
    binaries.insert(current_platform_key(), bin.clone());

    let existing_zip = temp.path().join("existing.zip");
    std::fs::write(&existing_zip, b"preserve-me").expect("write existing file");
    let nested_bad = temp.path().join("uncreated-dir").join("clash-plugin.zip");

    for bad_path in [
        temp.path().join("clash-plugin.zip"),
        temp.path().join("clash-plugin.fnplugin.zip"),
        temp.path().join("clash-plugin"),
        temp.path().join(".fnplugin"),
        existing_zip.clone(),
        nested_bad.clone(),
    ] {
        let pack_err = PluginBundlePackager::pack_signed_bundle(
            PluginBundlePackInput {
                manifest: sample_manifest(),
                platform_binaries: binaries.clone(),
                icon_svg: None,
                help_markdown: None,
                publisher: None,
            },
            &key,
            &bad_path,
        )
        .expect_err("packager must reject non-.fnplugin output paths");
        assert!(
            pack_err
                .to_string()
                .contains("must have a .fnplugin extension"),
            "{}: {pack_err}",
            bad_path.display()
        );
    }
    assert_eq!(
        std::fs::read(&existing_zip).expect("read preserved zip"),
        b"preserve-me"
    );
    assert!(
        !temp.path().join("uncreated-dir").exists(),
        "rejected pack path must not create parent directories"
    );
    assert!(!temp.path().join("clash-plugin.zip").exists());
    assert!(!temp.path().join(".fnplugin").exists());

    let win_bytes = b"MZ-fake-windows-binary";
    let win_bin = temp.path().join("fake-clash.exe");
    std::fs::write(&win_bin, win_bytes).expect("write fake windows binary");
    binaries.insert("windows-x86_64".to_string(), win_bin);

    let uppercase_bundle = temp.path().join("fastnet-plugin-clash-0.2.0.FNPLUGIN");
    let packed = PluginBundlePackager::pack_signed_bundle(
        PluginBundlePackInput {
            manifest: sample_manifest(),
            platform_binaries: binaries,
            icon_svg: None,
            help_markdown: None,
            publisher: None,
        },
        &key,
        &uppercase_bundle,
    )
    .expect("pack uppercase .FNPLUGIN bundle");
    let inspected = PluginBundleReader::inspect_bundle_path(&uppercase_bundle)
        .expect("inspect uppercase .FNPLUGIN bundle");
    assert_eq!(inspected.manifest.plugin_id, "clash");
    assert_eq!(inspected.signer, key.to_bundle_signer(None));
    assert_eq!(inspected.signer, packed.signer);
    assert_eq!(inspected.signer_fingerprint, key.fingerprint());
    assert_eq!(inspected.entrypoint.sha256, sha256_hex_bytes(bin_bytes));

    let win_inspected =
        PluginBundleReader::inspect_bundle_for_platform(&uppercase_bundle, "windows-x86_64")
            .expect("inspect bundle for windows-x86_64");
    assert_eq!(
        win_inspected.entrypoint.path,
        "bin/windows-x86_64/fastnet-plugin-clash.exe"
    );
    assert_eq!(win_inspected.binary_sha256, sha256_hex_bytes(win_bytes));

    let unsupported_err =
        PluginBundleReader::inspect_bundle_for_platform(&uppercase_bundle, "freebsd-riscv64")
            .expect_err("unsupported platform must fail");
    assert!(
        unsupported_err
            .to_string()
            .contains("does not include a binary for platform"),
        "{unsupported_err}"
    );

    let leftovers: Vec<_> = std::fs::read_dir(temp.path())
        .expect("read temp dir")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "leftover temp bundles: {leftovers:?}");

    for bad_name in [
        "clash-plugin.zip",
        "clash-plugin.fnplugin.zip",
        "clash-plugin",
        ".fnplugin",
    ] {
        let renamed = temp.path().join(bad_name);
        std::fs::copy(&uppercase_bundle, &renamed).expect("copy bundle to rejected filename");
        let err = PluginBundleReader::inspect_bundle_path(&renamed)
            .expect_err("reader must reject non-.fnplugin bundle paths");
        assert!(
            err.to_string().contains("must have a .fnplugin extension"),
            "{bad_name}: {err}"
        );
    }
}
