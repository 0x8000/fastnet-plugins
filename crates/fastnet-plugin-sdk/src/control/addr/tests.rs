use super::*;

#[test]
fn parses_loopback_tcp_and_unix_control_addresses_and_rejects_invalid_binds() {
    assert_eq!(
        PluginControlAddr::parse("127.0.0.1:18202").expect("ipv4 loopback"),
        PluginControlAddr::Tcp("127.0.0.1:18202".parse::<SocketAddr>().expect("sockaddr"))
    );
    assert_eq!(
        PluginControlAddr::parse("http://[::1]:18202").expect("ipv6 loopback"),
        PluginControlAddr::Tcp("[::1]:18202".parse::<SocketAddr>().expect("sockaddr"))
    );
    assert_eq!(
        PluginControlAddr::parse("unix:///tmp/mullvad.sock").expect("unix socket"),
        PluginControlAddr::Unix(PathBuf::from("/tmp/mullvad.sock"))
    );

    assert!(
        PluginControlAddr::parse("")
            .expect_err("empty address must fail")
            .to_string()
            .contains("must not be empty")
    );
    assert!(
        PluginControlAddr::parse("unix://relative.sock")
            .expect_err("relative unix socket must fail")
            .to_string()
            .contains("invalid plugin control address")
    );
    assert!(
        PluginControlAddr::parse("0.0.0.0:18202")
            .expect_err("public bind must fail")
            .to_string()
            .contains("non-loopback")
    );
}
