use std::path::PathBuf;

use super::*;

#[test]
fn parses_tcp_auth_and_unix_uris_with_password_redaction() {
    let socks = UpstreamProxyAddr::parse("SOCKS5://alice:s3cr3t@127.0.0.1:1080")
        .expect("parse authenticated SOCKS5 URI");
    assert_eq!(socks.to_redacted_uri(), "socks5://alice:***@127.0.0.1:1080");
    assert!(!format!("{socks:?}").contains("s3cr3t"));

    let bare = UpstreamProxyAddr::parse("[::1]:1055").expect("parse bare IPv6 socket");
    assert_eq!(bare.to_redacted_uri(), "socks5://[::1]:1055");

    let unix = UpstreamProxyAddr::parse("unix:///tmp/fastnet.sock").expect("parse unix URI");
    assert_eq!(
        unix,
        UpstreamProxyAddr::Unix(PathBuf::from("/tmp/fastnet.sock"))
    );
    assert_eq!(unix.to_redacted_uri(), "socks5+unix:///tmp/fastnet.sock");
}

#[test]
fn rejects_invalid_ports_control_chars_and_oversized_credentials() {
    assert!(UpstreamProxyAddr::parse("").is_err());
    assert!(UpstreamProxyAddr::parse("socks5://127.0.0.1:0").is_err());
    assert!(UpstreamProxyAddr::parse("socks5://999.0.0.1:1080").is_err());
    assert!(UpstreamProxyAddr::parse("unix:///").is_err());
    assert!(UpstreamProxyAddr::parse("unix:///tmp/bad\nsock").is_err());

    let long_pass = "p".repeat(256);
    let err = UpstreamProxyAddr::parse(&format!("socks5://u:{long_pass}@127.0.0.1:1080"))
        .expect_err("oversized SOCKS5 password must fail");
    assert!(!err.to_string().contains(&long_pass));
}
