use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;

use zip::write::SimpleFileOptions;

use super::super::{
    BUNDLE_ICON_FILE, BUNDLE_MANIFEST_FILE, BUNDLE_SIGNATURE_FILE, PluginBundlePackInput,
    PluginBundlePackager, PluginBundleReader, PluginSignerKey, SvgIconValidator,
};
use super::{sample_manifest, write_fake_binary};
use crate::utils::{current_platform_key, sha256_hex_bytes};

#[test]
fn manifest_validates_semver_and_svg_validator_blocks_xss_and_ssrf() {
    let mut bad_ver = sample_manifest();
    bad_ver.version = "not-a-semver".to_string();
    assert!(
        bad_ver
            .validate_common()
            .expect_err("invalid semver must fail")
            .to_string()
            .contains("semver")
    );

    let mut padded_ver = sample_manifest();
    padded_ver.version = " 1.0.0 ".to_string();
    let padded_err = padded_ver
        .validate_common()
        .expect_err("whitespace-padded semver must fail");
    assert!(padded_err.to_string().contains("semver"), "{padded_err}");

    let mut prerelease = sample_manifest();
    prerelease.version = "1.2.3-rc.1+build.4".to_string();
    prerelease
        .validate_common()
        .expect("valid semver prerelease must pass");

    // Safe SVG icons with standard W3C namespace URIs pass validation.
    for safe_svg in [
        b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\"><path d=\"M0 0h24v24H0z\"/></svg>".as_slice(),
        b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\"><circle r=\"5\"/></svg>".as_slice(),
        b"<svg/>".as_slice(),
    ] {
        SvgIconValidator::validate(safe_svg).expect("safe SVG must pass");
    }

    // Active XSS / SSRF / XXE payloads must fail on their intended validation rule.
    for (evil_svg, expected_err) in [
        (
            b"<svg><script>alert(1)</script></svg>".as_slice(),
            "forbidden active or XML declaration tag",
        ),
        (
            b"<svg><!DOCTYPE svg></svg>".as_slice(),
            "forbidden active or XML declaration tag",
        ),
        (
            b"<svg><!ENTITY xxe \"x\"></svg>".as_slice(),
            "forbidden active or XML declaration tag",
        ),
        (
            b"<svg><foreignObject><body>hi</body></foreignObject></svg>".as_slice(),
            "forbidden active or XML declaration tag",
        ),
        (
            b"<svg onload=\"alert(1)\"/>".as_slice(),
            "forbidden inline event handler",
        ),
        (
            b"<svg><a href=\"javascript:alert(1)\"/></svg>".as_slice(),
            "forbidden URI scheme",
        ),
        (
            b"<svg><image href=\"https://evil.example/pixel.png\"/></svg>".as_slice(),
            "forbidden external HTTP/HTTPS resource reference",
        ),
        (
            b"<svg><image xlink:href=\"http://169.254.169.254/latest\"/></svg>".as_slice(),
            "forbidden external HTTP/HTTPS resource reference",
        ),
        (
            b"<svg><style>@import url('/local.css');</style></svg>".as_slice(),
            "forbidden external HTTP/HTTPS resource reference",
        ),
        (
            b"<svg><a href=\"&#106;avascript:alert(1)\"/></svg>".as_slice(),
            "character-reference obfuscated URI",
        ),
        (
            b"<!DOCTYPE svg [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><svg>&xxe;</svg>"
                .as_slice(),
            "<svg> root element",
        ),
        (b"not an svg at all".as_slice(), "<svg> root element"),
    ] {
        let err = SvgIconValidator::validate(evil_svg).expect_err("malicious SVG must be rejected");
        assert!(
            err.to_string().contains(expected_err),
            "expected {expected_err:?} for {:?}, got: {err}",
            String::from_utf8_lossy(evil_svg)
        );
    }
}

#[test]
fn reader_rejects_malicious_svg_icon_even_with_valid_signature_and_sha256() {
    let temp = tempfile::tempdir().expect("tempdir");
    let key = PluginSignerKey::generate().expect("keygen");
    let mut bins = BTreeMap::new();
    bins.insert(
        current_platform_key(),
        write_fake_binary(temp.path(), b"#!/bin/sh\necho ok\n"),
    );

    let base_bundle = temp.path().join("base.fnplugin");
    let inspected = PluginBundlePackager::pack_signed_bundle(
        PluginBundlePackInput {
            manifest: sample_manifest(),
            platform_binaries: bins,
            icon_svg: None,
            help_markdown: None,
            publisher: None,
        },
        &key,
        &base_bundle,
    )
    .expect("pack base bundle");

    let evil_svg = b"<svg><script>alert(1)</script></svg>";
    let signed_evil_svg_bundle = temp.path().join("signed-evil-svg.fnplugin");
    {
        let mut src = zip::ZipArchive::new(File::open(&base_bundle).expect("open")).expect("zip");
        let mut dst = zip::ZipWriter::new(File::create(&signed_evil_svg_bundle).expect("create"));
        let mut manifest = inspected.manifest.clone();
        manifest.icon_sha256 = Some(sha256_hex_bytes(evil_svg));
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
        dst.start_file(BUNDLE_ICON_FILE, SimpleFileOptions::default())
            .expect("start evil icon");
        dst.write_all(evil_svg).expect("write evil icon");
        dst.finish().expect("finish");
    }

    let err = PluginBundleReader::inspect_bundle_path(&signed_evil_svg_bundle)
        .expect_err("signed bundle with active XSS icon.svg must fail");
    assert!(
        err.to_string()
            .contains("forbidden active or XML declaration tag"),
        "{err}"
    );
}
