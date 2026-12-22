use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;

use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

use super::super::{
    BUNDLE_MANIFEST_FILE, BUNDLE_SIGNATURE_FILE, PluginBundlePackInput, PluginBundlePackager,
    PluginBundleReader, PluginPublisher, PluginSignerKey,
};
use super::{sample_manifest, write_fake_binary};
use crate::utils::current_platform_key;

#[test]
fn publisher_parser_accepts_canonical_domains_and_github_repos_and_rejects_unsafe_inputs() {
    let domain = PluginPublisher::parse("  Plugins.Example.COM  ").expect("domain");
    assert_eq!(domain.canonical(), "plugins.example.com");
    assert_eq!(
        domain.manifest_url(),
        "https://plugins.example.com/.well-known/fastnet-plugins.json"
    );

    let idn = PluginPublisher::parse("bücher.example").expect("parse idn");
    assert_eq!(idn.canonical(), "xn--bcher-kva.example");

    let pages = PluginPublisher::parse("0x8000.github.io").expect("parse github pages");
    assert_eq!(pages.canonical(), "0x8000.github.io");

    let repo = PluginPublisher::parse("GITHUB.COM:0x8000/FastNet-Release").expect("parse github");
    assert_eq!(repo.canonical(), "github.com:0x8000/fastnet-release");
    assert_eq!(
        repo.manifest_url(),
        "https://raw.githubusercontent.com/0x8000/fastnet-release/HEAD/.well-known/fastnet-plugins.json"
    );

    let single_char = PluginPublisher::parse("github.com:a/b").expect("single-char owner/repo");
    assert_eq!(single_char.canonical(), "github.com:a/b");

    let legacy_domain = PluginPublisher::from_legacy_authority("domain:plugins.example.com")
        .expect("legacy domain");
    assert_eq!(legacy_domain.canonical(), "plugins.example.com");
    let legacy_repo = PluginPublisher::from_legacy_authority("github:0x8000/fastnet-plugins")
        .expect("legacy github");
    assert_eq!(legacy_repo.canonical(), "github.com:0x8000/fastnet-plugins");

    for rejected in [
        "",
        "https://example.com/.well-known/fastnet-plugins.json",
        "domain:example.com",
        "github:owner/repo",
        "FastNet Community",
        "github.com/owner/repo",
        "github.com:owner/repo#ref",
        "example%2ecom",
        "localhost",
        "foo.localhost",
        "printer.local",
        "svc.internal",
        "host.lan",
        "1.0.0.127.in-addr.arpa",
        "127.0.0.1",
        "8.8.8.8",
        "[::1]",
        "example.com.",
        "-example.com",
        "example-.com",
        "example.com:443",
        "example.com:8443",
        "example.com/path",
        "user@example.com",
        "*.example.com",
        "singlelabel",
        "example.123",
        "github.com",
        "raw.githubusercontent.com",
        "gist.github.com",
        "gist.githubusercontent.com",
        "gitlab.com",
        "bitbucket.org",
        "github.io",
        "github.com:owner",
        "github.com:owner/repo/HEAD",
        "github.com:owner/..",
        "github.com:owner/.",
        "github.com:-bad/repo",
        "github.com:bad-/repo",
        "github.com:owner/repo?ref=pr",
        "gitlab:owner/repo",
    ] {
        assert!(
            PluginPublisher::parse(rejected).is_err(),
            "expected {rejected:?} to be rejected"
        );
    }

    let max_label = format!("{}.example.com", "a".repeat(63));
    let max_host_253 = format!(
        "{}.{}.{}.{}.com",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(57)
    );
    assert_eq!(max_host_253.len(), 253);
    let max_owner = format!("github.com:{}/repo", "a".repeat(39));
    let max_repo = format!("github.com:owner/{}", "r".repeat(100));
    for valid_max in [&max_label, &max_host_253, &max_owner, &max_repo] {
        PluginPublisher::parse(valid_max).expect("exact max length publisher must pass");
    }

    let overlong_label = format!("{}.example.com", "a".repeat(64));
    let overlong_host = format!(
        "{}.{}.{}.{}.com",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(58)
    );
    assert_eq!(overlong_host.len(), 254);
    let overlong_owner = format!("github.com:{}/repo", "a".repeat(40));
    let overlong_repo = format!("github.com:owner/{}", "r".repeat(101));
    for rejected in [
        &overlong_label,
        &overlong_host,
        &overlong_owner,
        &overlong_repo,
    ] {
        assert!(
            PluginPublisher::parse(rejected).is_err(),
            "expected overlong publisher to be rejected: {rejected}"
        );
    }

    for (invalid_legacy, expected_err) in [
        (
            "domain:Plugins.Example",
            "non-canonical legacy plugin authority",
        ),
        (
            "github:Alice/Plugins",
            "non-canonical legacy plugin authority",
        ),
        ("domain:localhost", "public DNS hostname"),
        ("domain:example.com:443", "invalid legacy plugin authority"),
        ("gitlab:alice/plugins", "invalid legacy plugin authority"),
        ("domain:", "invalid legacy plugin authority"),
        ("plugins.example.com", "invalid legacy plugin authority"),
    ] {
        let err = PluginPublisher::from_legacy_authority(invalid_legacy)
            .expect_err("invalid legacy authority must fail");
        assert!(
            err.to_string().contains(expected_err),
            "{invalid_legacy:?}: expected {expected_err:?}, got {err}"
        );
    }
}

#[test]
fn pack_binds_publisher_rejects_tampering_and_translates_legacy_v1_manifests() {
    let temp = tempfile::tempdir().expect("tempdir");
    let key = PluginSignerKey::generate().expect("keygen");
    let publisher = PluginPublisher::parse("plugins.example.com").expect("publisher");
    let mut bins = BTreeMap::new();
    bins.insert(
        current_platform_key(),
        write_fake_binary(temp.path(), b"#!/bin/sh\necho ok\n"),
    );

    let bundle_path = temp.path().join("clash-auth.fnplugin");
    let inspected = PluginBundlePackager::pack_signed_bundle(
        PluginBundlePackInput {
            manifest: sample_manifest(),
            platform_binaries: bins,
            icon_svg: None,
            help_markdown: None,
            publisher: Some(publisher),
        },
        &key,
        &bundle_path,
    )
    .expect("pack bundle with publisher");
    assert_eq!(
        inspected.signer.publisher.as_deref(),
        Some("plugins.example.com")
    );

    let manifest = serde_json::to_value(&inspected.manifest).expect("manifest JSON");
    assert_eq!(manifest["format_version"], 2);
    assert_eq!(
        manifest["signer"],
        serde_json::json!({
            "publisher": "plugins.example.com",
            "public_key": key.public_key_base64(),
            "algorithm": "ed25519",
        })
    );

    // Non-canonical publisher in manifest signer metadata must fail validation.
    let mut non_canonical = inspected.manifest.clone();
    non_canonical.signer.as_mut().expect("signer").publisher =
        Some("Plugins.Example.COM".to_string());
    let non_canonical_err = non_canonical
        .validate_for_bundle()
        .expect_err("non-canonical signer publisher must fail");
    assert!(
        non_canonical_err
            .to_string()
            .contains("not in canonical form"),
        "{non_canonical_err}"
    );

    // Modifying signer.publisher without re-signing must fail Ed25519 verification.
    let tampered_bundle = temp.path().join("tampered-publisher.fnplugin");
    {
        let mut src = zip::ZipArchive::new(File::open(&bundle_path).expect("open")).expect("zip");
        let mut dst = zip::ZipWriter::new(File::create(&tampered_bundle).expect("create"));
        let mut tampered_manifest = inspected.manifest.clone();
        tampered_manifest.signer.as_mut().expect("signer").publisher =
            Some("evil.example.com".to_string());
        let tampered_bytes = serde_json::to_vec_pretty(&tampered_manifest).expect("json");
        dst.start_file(
            BUNDLE_MANIFEST_FILE,
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .expect("start manifest");
        dst.write_all(&tampered_bytes).expect("write manifest");
        for name in [BUNDLE_SIGNATURE_FILE, inspected.entrypoint.path.as_str()] {
            dst.raw_copy_file(src.by_name(name).expect("entry"))
                .expect("copy");
        }
        dst.finish().expect("finish");
    }
    let tamper_err = PluginBundleReader::inspect_bundle_path(&tampered_bundle)
        .expect_err("tampered publisher must fail Ed25519 verification");
    assert!(
        tamper_err
            .to_string()
            .contains("Ed25519 signature verification failed"),
        "{tamper_err}"
    );

    // Legacy v1 manifest: display-only `publisher` is stripped even when it looks like a domain,
    // while `authority` is translated into canonical `signer.publisher`.
    let write_signed_v1 = |filename: &str, signer_json: serde_json::Value| {
        let mut v1 = serde_json::to_value(&inspected.manifest).expect("json");
        v1["format_version"] = serde_json::json!(1);
        v1["signer"] = signer_json;
        let bytes = serde_json::to_vec_pretty(&v1).expect("encode v1");
        let sig = format!("{}\n", key.sign_manifest(&bytes));
        let out = temp.path().join(filename);
        let mut src = zip::ZipArchive::new(File::open(&bundle_path).expect("open")).expect("zip");
        let mut dst = zip::ZipWriter::new(File::create(&out).expect("create"));
        dst.start_file(BUNDLE_MANIFEST_FILE, SimpleFileOptions::default())
            .expect("start v1 manifest");
        dst.write_all(&bytes).expect("write v1 manifest");
        dst.start_file(BUNDLE_SIGNATURE_FILE, SimpleFileOptions::default())
            .expect("start v1 sig");
        dst.write_all(sig.as_bytes()).expect("write v1 sig");
        dst.raw_copy_file(
            src.by_name(inspected.entrypoint.path.as_str())
                .expect("bin"),
        )
        .expect("copy bin");
        dst.finish().expect("finish");
        out
    };

    let v1_display_only = write_signed_v1(
        "v1-display-only.fnplugin",
        serde_json::json!({
            "publisher": "plugins.example.com",
            "public_key": key.public_key_base64(),
            "algorithm": "ed25519",
        }),
    );
    let inspected_v1_display =
        PluginBundleReader::inspect_bundle_path(&v1_display_only).expect("inspect v1 display-only");
    assert_eq!(inspected_v1_display.signer.publisher, None);

    let v1_with_authority = write_signed_v1(
        "v1-with-authority.fnplugin",
        serde_json::json!({
            "publisher": "Display Name",
            "authority": "github:0x8000/fastnet-plugins",
            "public_key": key.public_key_base64(),
            "algorithm": "ed25519",
        }),
    );
    let inspected_v1_auth =
        PluginBundleReader::inspect_bundle_path(&v1_with_authority).expect("inspect v1 authority");
    assert_eq!(
        inspected_v1_auth.signer.publisher.as_deref(),
        Some("github.com:0x8000/fastnet-plugins")
    );

    let v1_invalid_authority = write_signed_v1(
        "v1-invalid-authority.fnplugin",
        serde_json::json!({
            "publisher": "Display Name",
            "authority": "github:Alice/FastNet-Plugins",
            "public_key": key.public_key_base64(),
            "algorithm": "ed25519",
        }),
    );
    let invalid_v1_err = format!(
        "{:#}",
        PluginBundleReader::inspect_bundle_path(&v1_invalid_authority)
            .expect_err("non-canonical v1 authority must fail")
    );
    assert!(
        invalid_v1_err.contains("non-canonical legacy plugin authority"),
        "{invalid_v1_err}"
    );
}
