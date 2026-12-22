use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;

use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

use super::super::{
    BUNDLE_HELP_FILE, BUNDLE_MANIFEST_FILE, BUNDLE_SIGNATURE_FILE, HelpMarkdownValidator,
    MAX_BUNDLE_HELP_BYTES, PluginBundlePackInput, PluginBundlePackager, PluginBundleReader,
    PluginSignerKey,
};
use super::{sample_manifest, write_fake_binary};
use crate::utils::{current_platform_key, sha256_hex_bytes};

#[test]
fn help_validator_rejects_empty_oversized_nul_and_invalid_utf8() {
    let empty_err = HelpMarkdownValidator::validate(b"").expect_err("empty must fail");
    assert!(empty_err.to_string().contains("must not be empty"));

    let blank_err = HelpMarkdownValidator::validate(b"  \n\t ").expect_err("blank must fail");
    assert!(blank_err.to_string().contains("whitespace-only"));

    let nul_err = HelpMarkdownValidator::validate(b"# Title\0bad").expect_err("NUL must fail");
    assert!(nul_err.to_string().contains("NUL bytes"));

    let utf8_err =
        HelpMarkdownValidator::validate(&[0xff, 0xfe, 0xfd]).expect_err("invalid UTF-8 must fail");
    assert!(utf8_err.to_string().contains("valid UTF-8"));

    let exact_limit = vec![b'a'; MAX_BUNDLE_HELP_BYTES];
    assert_eq!(
        HelpMarkdownValidator::validate(&exact_limit)
            .expect("exact limit must pass")
            .len(),
        MAX_BUNDLE_HELP_BYTES
    );

    let oversized = vec![b'a'; MAX_BUNDLE_HELP_BYTES + 1];
    let size_err = HelpMarkdownValidator::validate(&oversized).expect_err("oversized must fail");
    assert!(size_err.to_string().contains("exceeds"));
}

#[test]
fn pack_read_and_verify_help_markdown_file() {
    let temp = tempfile::tempdir().expect("tempdir");
    let key = PluginSignerKey::generate().expect("keygen");
    let platform = current_platform_key();
    let mut bins = BTreeMap::new();
    bins.insert(
        platform,
        write_fake_binary(temp.path(), b"#!/bin/sh\necho ok\n"),
    );

    let markdown = "# Clash Connector\n\nImport a subscription URL or YAML file.\n";
    let expected_sha = sha256_hex_bytes(markdown.as_bytes());
    let bundle_path = temp.path().join("clash-with-help.fnplugin");
    let inspected = PluginBundlePackager::pack_signed_bundle(
        PluginBundlePackInput {
            manifest: sample_manifest(),
            platform_binaries: bins,
            icon_svg: None,
            help_markdown: Some(markdown.as_bytes().to_vec()),
            publisher: None,
        },
        &key,
        &bundle_path,
    )
    .expect("pack bundle with help.md");
    assert_eq!(
        inspected.manifest.help_sha256.as_deref(),
        Some(expected_sha.as_str())
    );

    // Exercise HelpMarkdownValidator::read_verified_file for valid, tampered, oversized,
    // and symlinked files on disk.
    let help_file = temp.path().join("help.md");
    std::fs::write(&help_file, markdown).expect("write help.md");
    let verified =
        HelpMarkdownValidator::read_verified_file(&help_file, &expected_sha).expect("verify help");
    assert_eq!(verified, markdown);

    #[cfg(unix)]
    {
        let help_link = temp.path().join("help-link.md");
        std::os::unix::fs::symlink(&help_file, &help_link).expect("symlink help.md");
        let link_err = format!(
            "{:#}",
            HelpMarkdownValidator::read_verified_file(&help_link, &expected_sha)
                .expect_err("symlinked help.md must fail")
        );
        assert!(
            link_err.contains("symlink") && link_err.contains("non-regular"),
            "{link_err}"
        );
    }

    std::fs::write(&help_file, "# Tampered\n").expect("tamper help.md");
    let tamper_err = HelpMarkdownValidator::read_verified_file(&help_file, &expected_sha)
        .expect_err("tampered help.md must fail");
    assert!(
        tamper_err.to_string().contains("SHA-256 mismatch"),
        "{tamper_err}"
    );

    std::fs::write(&help_file, vec![b'x'; MAX_BUNDLE_HELP_BYTES + 1]).expect("oversize help.md");
    let oversize_err = HelpMarkdownValidator::read_verified_file(&help_file, &expected_sha)
        .expect_err("oversized help.md file must fail");
    assert!(
        oversize_err.to_string().contains("exceeds"),
        "{oversize_err}"
    );
}

#[test]
fn reader_rejects_corrupt_missing_unlisted_and_oversized_help() {
    let temp = tempfile::tempdir().expect("tempdir");
    let key = PluginSignerKey::generate().expect("keygen");
    let platform = current_platform_key();

    let mut bad_manifest = sample_manifest();
    bad_manifest.help_sha256 = Some("not-a-sha256".to_string());
    let manifest_err = bad_manifest
        .validate_common()
        .expect_err("malformed help_sha256 must fail");
    assert!(manifest_err.to_string().contains("invalid help_sha256"));

    let mut bins = BTreeMap::new();
    bins.insert(
        platform,
        write_fake_binary(temp.path(), b"#!/bin/sh\necho ok\n"),
    );
    let bundle_with_help = temp.path().join("with-help.fnplugin");
    let inspected = PluginBundlePackager::pack_signed_bundle(
        PluginBundlePackInput {
            manifest: sample_manifest(),
            platform_binaries: bins.clone(),
            icon_svg: None,
            help_markdown: Some(b"# Help\n\nOriginal.\n".to_vec()),
            publisher: None,
        },
        &key,
        &bundle_with_help,
    )
    .expect("pack with help");

    let tampered_bundle = temp.path().join("tampered-help.fnplugin");
    {
        let mut src =
            zip::ZipArchive::new(File::open(&bundle_with_help).expect("open")).expect("zip");
        let mut dst = zip::ZipWriter::new(File::create(&tampered_bundle).expect("create"));
        for name in [
            BUNDLE_MANIFEST_FILE,
            BUNDLE_SIGNATURE_FILE,
            inspected.entrypoint.path.as_str(),
        ] {
            dst.raw_copy_file(src.by_name(name).expect("entry"))
                .expect("copy");
        }
        dst.start_file(
            BUNDLE_HELP_FILE,
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .expect("start help");
        dst.write_all(b"# Help\n\nTampered inside bundle.\n")
            .expect("write help");
        dst.finish().expect("finish");
    }
    let bundle_tamper_err = PluginBundleReader::inspect_bundle_path(&tampered_bundle)
        .expect_err("tampered help.md in bundle must fail");
    assert!(
        bundle_tamper_err.to_string().contains("SHA-256 mismatch")
            && bundle_tamper_err.to_string().contains(BUNDLE_HELP_FILE),
        "{bundle_tamper_err}"
    );

    let oversized_help_bundle = temp.path().join("oversized-help.fnplugin");
    {
        let mut src =
            zip::ZipArchive::new(File::open(&bundle_with_help).expect("open")).expect("zip");
        let mut dst = zip::ZipWriter::new(File::create(&oversized_help_bundle).expect("create"));
        for name in [
            BUNDLE_MANIFEST_FILE,
            BUNDLE_SIGNATURE_FILE,
            inspected.entrypoint.path.as_str(),
        ] {
            dst.raw_copy_file(src.by_name(name).expect("entry"))
                .expect("copy");
        }
        dst.start_file(
            BUNDLE_HELP_FILE,
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .expect("start oversized help");
        dst.write_all(&vec![b'a'; MAX_BUNDLE_HELP_BYTES + 1])
            .expect("write oversized help");
        dst.finish().expect("finish");
    }
    let oversized_err = PluginBundleReader::inspect_bundle_path(&oversized_help_bundle)
        .expect_err("oversized help.md in bundle must fail");
    assert!(
        oversized_err.to_string().contains("exceeds")
            && oversized_err.to_string().contains(BUNDLE_HELP_FILE),
        "{oversized_err}"
    );

    let missing_help_bundle = temp.path().join("missing-help.fnplugin");
    {
        let mut src =
            zip::ZipArchive::new(File::open(&bundle_with_help).expect("open")).expect("zip");
        let mut dst = zip::ZipWriter::new(File::create(&missing_help_bundle).expect("create"));
        for name in [
            BUNDLE_MANIFEST_FILE,
            BUNDLE_SIGNATURE_FILE,
            inspected.entrypoint.path.as_str(),
        ] {
            dst.raw_copy_file(src.by_name(name).expect("entry"))
                .expect("copy");
        }
        dst.finish().expect("finish");
    }
    let missing_err = PluginBundleReader::inspect_bundle_path(&missing_help_bundle)
        .expect_err("missing declared help.md must fail");
    assert!(
        missing_err.to_string().contains("missing declared file")
            && missing_err.to_string().contains(BUNDLE_HELP_FILE),
        "{missing_err}"
    );

    let bundle_no_help = temp.path().join("no-help.fnplugin");
    PluginBundlePackager::pack_signed_bundle(
        PluginBundlePackInput {
            manifest: sample_manifest(),
            platform_binaries: bins,
            icon_svg: None,
            help_markdown: None,
            publisher: None,
        },
        &key,
        &bundle_no_help,
    )
    .expect("pack without help");
    PluginBundleReader::inspect_bundle_path(&bundle_no_help)
        .expect("bundle without help must verify");

    let unlisted_help_bundle = temp.path().join("unlisted-help.fnplugin");
    {
        let mut src =
            zip::ZipArchive::new(File::open(&bundle_no_help).expect("open")).expect("zip");
        let mut dst = zip::ZipWriter::new(File::create(&unlisted_help_bundle).expect("create"));
        for i in 0..src.len() {
            dst.raw_copy_file(src.by_index(i).expect("entry"))
                .expect("copy");
        }
        dst.start_file(BUNDLE_HELP_FILE, SimpleFileOptions::default())
            .expect("start unlisted");
        dst.write_all(b"# Unlisted\n").expect("write unlisted");
        dst.finish().expect("finish");
    }
    let unlisted_err = PluginBundleReader::inspect_bundle_path(&unlisted_help_bundle)
        .expect_err("unlisted help.md must fail");
    assert!(
        unlisted_err.to_string().contains("unlisted extra file")
            && unlisted_err.to_string().contains(BUNDLE_HELP_FILE),
        "{unlisted_err}"
    );

    // Valid SHA-256 on disk and inside a signed bundle must still enforce HelpMarkdownValidator.
    let bad_help = b"# Help\0injected";
    let bad_help_sha = sha256_hex_bytes(bad_help);
    let bad_help_disk = temp.path().join("bad-help.md");
    std::fs::write(&bad_help_disk, bad_help).expect("write bad help.md");
    let disk_content_err = HelpMarkdownValidator::read_verified_file(&bad_help_disk, &bad_help_sha)
        .expect_err("invalid help.md content with matching SHA-256 must fail");
    assert!(
        disk_content_err.to_string().contains("NUL bytes"),
        "{disk_content_err}"
    );

    let signed_bad_help_bundle = temp.path().join("signed-bad-help.fnplugin");
    {
        let mut src =
            zip::ZipArchive::new(File::open(&bundle_with_help).expect("open")).expect("zip");
        let mut dst = zip::ZipWriter::new(File::create(&signed_bad_help_bundle).expect("create"));
        let mut manifest = inspected.manifest.clone();
        manifest.help_sha256 = Some(bad_help_sha);
        let mut manifest_bytes = serde_json::to_vec_pretty(&manifest).expect("encode manifest");
        manifest_bytes.push(b'\n');
        let sig = format!("{}\n", key.sign_manifest(&manifest_bytes));
        dst.start_file(BUNDLE_MANIFEST_FILE, SimpleFileOptions::default())
            .expect("start manifest");
        dst.write_all(&manifest_bytes).expect("write manifest");
        dst.start_file(BUNDLE_SIGNATURE_FILE, SimpleFileOptions::default())
            .expect("start sig");
        dst.write_all(sig.as_bytes()).expect("write sig");
        dst.raw_copy_file(
            src.by_name(inspected.entrypoint.path.as_str())
                .expect("bin"),
        )
        .expect("copy bin");
        dst.start_file(BUNDLE_HELP_FILE, SimpleFileOptions::default())
            .expect("start bad help");
        dst.write_all(bad_help).expect("write bad help");
        dst.finish().expect("finish");
    }
    let signed_bad_help_err = PluginBundleReader::inspect_bundle_path(&signed_bad_help_bundle)
        .expect_err("signed bundle with invalid help.md content must fail");
    assert!(
        signed_bad_help_err.to_string().contains("NUL bytes"),
        "{signed_bad_help_err}"
    );
}
