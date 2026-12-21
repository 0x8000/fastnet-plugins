use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{CommandFactory, FromArgMatches, Parser};

use super::{CommonPluginArgs, ConnectorFeatureEnv, FASTNET_PLUGIN_FEATURES_ENV};
use crate::{UpstreamProxyAddr, UpstreamProxyScheme};

#[derive(Debug, Parser)]
struct TestPluginCli {
    #[command(flatten)]
    common: CommonPluginArgs,
}

fn parse_clean<I, T>(argv: I) -> TestPluginCli
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let matches = TestPluginCli::command()
        .mut_args(|arg| arg.env(None))
        .try_get_matches_from(argv)
        .expect("parse common args");
    TestPluginCli::from_arg_matches(&matches).expect("decode common args")
}

#[test]
fn common_plugin_args_parses_defaults_normalizes_options_and_validates_intervals() {
    let parsed = parse_clean([
        "fastnet-plugin-test",
        "--control-addr",
        "  unix:///tmp/plugin.sock  ",
        "--control-token",
        "   ",
        "--target-api-token",
        "  secret-1  ",
        "--upstream-proxy",
        "  socks5://127.0.0.1:1080  ",
    ]);

    assert!(!parsed.common.fastnet_plugin_manifest);
    assert_eq!(parsed.common.gateway_url, "http://127.0.0.1:18200");
    assert_eq!(
        parsed.common.normalized_control_addr().as_deref(),
        Some("unix:///tmp/plugin.sock")
    );
    assert_eq!(parsed.common.normalized_control_token(), None);
    assert_eq!(
        parsed.common.normalized_target_api_token().as_deref(),
        Some("secret-1")
    );
    assert_eq!(
        parsed.common.normalized_upstream_proxy().as_deref(),
        Some("socks5://127.0.0.1:1080")
    );
    parsed
        .common
        .validated_sync_intervals()
        .expect("default intervals + valid upstream proxy must succeed");

    let mut invalid_proxy = parsed.common.clone();
    invalid_proxy.upstream_proxy = Some("socks5://127.0.0.1:0".to_string());
    assert!(
        invalid_proxy
            .validated_sync_intervals()
            .expect_err("port 0 upstream proxy must fail")
            .to_string()
            .contains("non-zero")
    );

    let embedded = CommonPluginArgs::for_embedded(
        Some(PathBuf::from("/tmp/embedded-state")),
        Some(PathBuf::from("/tmp/protect.sock")),
    );
    assert!(!embedded.fastnet_plugin_manifest);
    assert_eq!(
        embedded.state_dir.as_deref(),
        Some(std::path::Path::new("/tmp/embedded-state"))
    );
    assert_eq!(
        embedded.protect_path.as_deref(),
        Some(std::path::Path::new("/tmp/protect.sock"))
    );
    assert!(embedded.upstream_proxy.is_none());
    embedded
        .validated_sync_intervals()
        .expect("embedded defaults must validate");
}

#[test]
fn upstream_proxy_addr_accepts_all_canonical_schemes_and_rejects_malformed_inputs() {
    let v4: SocketAddr = "127.0.0.1:1080".parse().expect("v4");
    let v6: SocketAddr = "[::1]:8080".parse().expect("v6");

    assert_eq!(
        UpstreamProxyAddr::parse("socks5://127.0.0.1:1080").expect("socks5"),
        UpstreamProxyAddr::Tcp {
            scheme: UpstreamProxyScheme::Socks5,
            addr: v4,
            credentials: None,
        }
    );
    assert_eq!(
        UpstreamProxyAddr::parse("127.0.0.1:1080").expect("bare socket addr"),
        UpstreamProxyAddr::Tcp {
            scheme: UpstreamProxyScheme::Socks5,
            addr: v4,
            credentials: None,
        }
    );
    let authed =
        UpstreamProxyAddr::parse("socks5://alice:s3cr3t@127.0.0.1:1080").expect("socks5 with auth");
    assert_eq!(
        authed,
        UpstreamProxyAddr::Tcp {
            scheme: UpstreamProxyScheme::Socks5,
            addr: v4,
            credentials: Some(("alice".to_string(), "s3cr3t".to_string())),
        }
    );
    assert!(!authed.to_string().contains("s3cr3t"));
    assert!(!format!("{authed:?}").contains("s3cr3t"));

    assert_eq!(
        UpstreamProxyAddr::parse("http://[::1]:8080").expect("http v6"),
        UpstreamProxyAddr::Tcp {
            scheme: UpstreamProxyScheme::Http,
            addr: v6,
            credentials: None,
        }
    );
    assert_eq!(
        UpstreamProxyAddr::parse("https://u:p@[::1]:8080").expect("https authed v6"),
        UpstreamProxyAddr::Tcp {
            scheme: UpstreamProxyScheme::Https,
            addr: v6,
            credentials: Some(("u".to_string(), "p".to_string())),
        }
    );
    assert_eq!(
        UpstreamProxyAddr::parse("unix:///tmp/proxy.sock").expect("unix"),
        UpstreamProxyAddr::Unix(PathBuf::from("/tmp/proxy.sock"))
    );
    assert_eq!(
        UpstreamProxyAddr::parse("socks5+unix:///var/run/proxy.sock").expect("socks5+unix"),
        UpstreamProxyAddr::Unix(PathBuf::from("/var/run/proxy.sock"))
    );

    for bad in [
        "",
        "   ",
        "socks5://999.999.999.999:1080",
        "socks5://127.0.0.1:0",
        "socks5://127.0.0.1:99999",
        "socks5://example.com:1080",
        "http://127.0.0.1:0",
        "ftp://127.0.0.1:21",
        "unix://relative.sock",
        "unix:///",
        "socks5://user:supersecret@127.0.0.1:0",
    ] {
        let err = UpstreamProxyAddr::parse(bad).expect_err(bad);
        assert!(
            !err.to_string().contains("supersecret"),
            "error must redact password: {err}"
        );
    }
}

#[test]
fn connector_feature_env_roundtrips_kv_and_json_and_rejects_invalid_entries() {
    let mut map = BTreeMap::new();
    map.insert("daita".to_string(), true);
    map.insert("split_tunnel-v2".to_string(), false);

    let encoded = ConnectorFeatureEnv::encode(&map).expect("encode features");
    assert_eq!(encoded, "daita=true,split_tunnel-v2=false");
    assert_eq!(
        ConnectorFeatureEnv::decode(&encoded).expect("decode kv"),
        map
    );
    assert_eq!(
        ConnectorFeatureEnv::decode(r#"{"daita":true,"split_tunnel-v2":false}"#)
            .expect("decode json"),
        map
    );
    assert_eq!(
        ConnectorFeatureEnv::decode("daita=1, split_tunnel-v2=FALSE").expect("decode case/bool"),
        map
    );
    assert!(
        ConnectorFeatureEnv::decode("   ")
            .expect("empty decode")
            .is_empty()
    );

    for bad in [
        "Upper=true",
        "daita=maybe",
        "daita",
        "daita=true,",
        r#"{"../bad":true}"#,
        r#"{"daita":"yes"}"#,
    ] {
        let err = ConnectorFeatureEnv::decode(bad).expect_err(bad);
        assert!(
            err.to_string().contains(FASTNET_PLUGIN_FEATURES_ENV),
            "{bad}: {err}"
        );
    }

    let mut bad_encode = BTreeMap::new();
    bad_encode.insert("BadKey".to_string(), true);
    assert!(ConnectorFeatureEnv::encode(&bad_encode).is_err());
}
