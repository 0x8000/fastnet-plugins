use clap::{CommandFactory, FromArgMatches};

use super::Args;

fn try_parse_clean<I, T>(argv: I) -> Result<Args, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let matches = Args::command()
        .mut_args(|arg| arg.env(None))
        .try_get_matches_from(argv)?;
    Args::from_arg_matches(&matches)
}

#[test]
fn validates_sync_intervals_and_upstream_proxy_uri_shapes() {
    let sample_url = concat!("https", "://127.0.0.1:8443/clash.yaml");
    let padded_url = format!("  {sample_url}  ");
    let valid = try_parse_clean([
        "fastnet-plugin-clash",
        "--upstream-proxy",
        "socks5://fastnet:secret@127.0.0.1:7890",
        "--subscription",
        &padded_url,
    ])
    .expect("parse valid args");
    valid.validate().expect("valid upstream proxy");
    assert_eq!(valid.normalized_subscription().as_deref(), Some(sample_url));

    let bad_scheme = concat!("ftp", "://127.0.0.1:7890");
    let invalid = try_parse_clean([
        "fastnet-plugin-clash",
        "--upstream-proxy",
        bad_scheme,
        "--poll-interval-secs",
        "5",
        "--heartbeat-interval-secs",
        "15",
        "--lease-ttl-secs",
        "60",
    ])
    .expect("parse invalid proxy args");
    let err = invalid
        .validate()
        .expect_err("reject unsupported scheme URI");
    assert!(err.to_string().contains("invalid --upstream-proxy"));

    let zero_port = try_parse_clean([
        "fastnet-plugin-clash",
        "--upstream-proxy",
        "socks5://127.0.0.1:0",
        "--poll-interval-secs",
        "5",
        "--heartbeat-interval-secs",
        "15",
        "--lease-ttl-secs",
        "60",
    ])
    .expect("parse zero-port proxy");
    assert!(
        zero_port
            .validate()
            .expect_err("reject port 0")
            .to_string()
            .contains("invalid --upstream-proxy")
    );

    let bad_poll = try_parse_clean([
        "fastnet-plugin-clash",
        "--poll-interval-secs",
        "0",
        "--heartbeat-interval-secs",
        "15",
        "--lease-ttl-secs",
        "60",
    ])
    .expect("parse bad poll");
    let poll_err = bad_poll.validate().expect_err("poll 0 must fail");
    assert!(
        poll_err.to_string().contains("--poll-interval-secs"),
        "{poll_err}"
    );

    let bad_ttl = try_parse_clean([
        "fastnet-plugin-clash",
        "--poll-interval-secs",
        "5",
        "--heartbeat-interval-secs",
        "60",
        "--lease-ttl-secs",
        "60",
    ])
    .expect("parse bad ttl");
    let ttl_err = bad_ttl.validate().expect_err("heartbeat == ttl must fail");
    assert!(
        ttl_err.to_string().contains("--lease-ttl-secs"),
        "{ttl_err}"
    );

    for conflicting_argv in [
        ["fastnet-plugin-clash", "--install", "--uninstall"].as_slice(),
        [
            "fastnet-plugin-clash",
            "--pack-bundle",
            "dist/clash.fnplugin",
            "--install",
        ]
        .as_slice(),
        [
            "fastnet-plugin-clash",
            "--pack-bundle",
            "dist/clash.fnplugin",
            "--uninstall",
        ]
        .as_slice(),
    ] {
        let conflict =
            try_parse_clean(conflicting_argv).expect_err("mutually exclusive flags must conflict");
        assert_eq!(
            conflict.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "{conflicting_argv:?}"
        );
    }
}

#[test]
fn pack_bundle_accepts_a_domain_or_github_repository_as_publisher() {
    for (raw, canonical) in [
        ("Plugins.Example.COM", "plugins.example.com"),
        (
            "github.com:0x8000/FastNet-Release",
            "github.com:0x8000/fastnet-release",
        ),
    ] {
        let parsed = try_parse_clean([
            "fastnet-plugin-clash",
            "--pack-bundle",
            "dist/clash.fnplugin",
            "--publisher",
            raw,
        ])
        .expect("parse publisher");
        assert_eq!(
            parsed
                .parsed_publisher()
                .expect("valid publisher")
                .expect("publisher")
                .canonical(),
            canonical
        );
    }
}

#[test]
fn pack_bundle_without_a_publisher_is_self_signed_and_validates_extension() {
    let parsed = try_parse_clean([
        "fastnet-plugin-clash",
        "--pack-bundle",
        "dist/clash.fnplugin",
    ])
    .expect("parse self-signed bundle");
    assert_eq!(
        parsed
            .validated_pack_bundle()
            .expect("valid .fnplugin path"),
        Some(std::path::Path::new("dist/clash.fnplugin"))
    );
    assert_eq!(parsed.parsed_publisher().expect("self-signed"), None);

    let default_bins = parsed
        .resolved_pack_binaries()
        .expect("default binary mapping");
    assert_eq!(default_bins.len(), 1);
    assert_eq!(
        default_bins.get(&fastnet_plugin_sdk::current_platform_key()),
        Some(&std::env::current_exe().expect("current exe"))
    );

    for rejected_path in ["dist/clash.zip", "dist/clash", "dist/.fnplugin"] {
        let bad = try_parse_clean(["fastnet-plugin-clash", "--pack-bundle", rejected_path])
            .expect("parse raw --pack-bundle path");
        let err = bad
            .validated_pack_bundle()
            .expect_err("non-.fnplugin pack path must fail validation");
        assert!(
            err.to_string().contains("must have a .fnplugin extension"),
            "{rejected_path}: {err}"
        );
    }
}

#[test]
fn pack_bundle_rejects_invalid_publisher_values_without_breaking_non_pack_modes() {
    let runtime_args =
        try_parse_clean(["fastnet-plugin-clash", "--publisher", "FastNet Community"])
            .expect("legacy publisher env/flag must not fail non-pack arg parsing");
    runtime_args
        .validate()
        .expect("non-pack validation must ignore unused --publisher");

    for invalid in ["   ", "Example Publisher", "https://example.com/keys.json"] {
        let parsed = try_parse_clean([
            "fastnet-plugin-clash",
            "--pack-bundle",
            "dist/clash.fnplugin",
            "--publisher",
            invalid,
        ])
        .expect("parse raw publisher arg");
        let err = parsed
            .parsed_publisher()
            .expect_err("invalid publisher must fail when packaging");
        assert!(err.to_string().contains("--publisher"), "{err}");
    }
}

#[test]
fn parses_pack_bundle_multi_platform_binary_overrides() {
    let parsed = try_parse_clean([
        "fastnet-plugin-clash",
        "--pack-bundle",
        "dist/clash.fnplugin",
        "--binary",
        "linux-x86_64=/tmp/dir=1/clash-linux",
        "--binary",
        "macos-aarch64=/tmp/clash-macos",
    ])
    .expect("parse pack args");
    let bins = parsed.resolved_pack_binaries().expect("resolve binaries");
    assert_eq!(bins.len(), 2);
    assert_eq!(
        bins.get("linux-x86_64").and_then(|p| p.to_str()),
        Some("/tmp/dir=1/clash-linux")
    );
    assert_eq!(
        bins.get("macos-aarch64").and_then(|p| p.to_str()),
        Some("/tmp/clash-macos")
    );

    for invalid_spec in [
        "missing-equals",
        "=/tmp/clash",
        "linux-x86_64=",
        "linux-x86_64=   ",
        "Linux-x86_64=/tmp/clash",
        "../evil=/tmp/clash",
    ] {
        let bad_bin = try_parse_clean([
            "fastnet-plugin-clash",
            "--pack-bundle",
            "dist/clash.fnplugin",
            "--binary",
            invalid_spec,
        ])
        .expect("parse args");
        let err = bad_bin
            .resolved_pack_binaries()
            .expect_err("invalid --binary must fail");
        assert!(
            err.to_string().contains("invalid --binary"),
            "unexpected error for {invalid_spec:?}: {err}"
        );
    }

    let dup_bin = try_parse_clean([
        "fastnet-plugin-clash",
        "--pack-bundle",
        "dist/clash.fnplugin",
        "--binary",
        "linux-x86_64=/a",
        "--binary",
        "linux-x86_64=/b",
    ])
    .expect("parse args");
    let dup_err = dup_bin
        .resolved_pack_binaries()
        .expect_err("duplicate platform must fail");
    assert!(
        dup_err.to_string().contains("duplicate --binary platform")
            && dup_err.to_string().contains("linux-x86_64"),
        "{dup_err}"
    );
}
