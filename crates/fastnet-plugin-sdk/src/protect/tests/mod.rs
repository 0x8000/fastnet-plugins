#[cfg(unix)]
mod client;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use url::Url;

use super::{
    HttpOptions, HttpRequest, LoopbackTunnelAuth, ProtectedDialer, ProtectedHttpClient, VerifiedTls,
};

#[tokio::test]
async fn open_http_rejects_cleartext_non_loopback_hosts_and_allows_loopback() -> anyhow::Result<()>
{
    let dialer = ProtectedDialer::default();
    let remote_http = Url::parse("http://api.mullvad.net/app/v1/relays")?;
    let err = match dialer.open_http(&remote_http, VerifiedTls::Http11).await {
        Ok(_) => anyhow::bail!("cleartext remote HTTP must be rejected"),
        Err(error) => error,
    };
    assert!(
        err.to_string()
            .contains("refusing insecure cleartext http://"),
        "unexpected error: {err}"
    );

    let remote_ip_http = Url::parse("http://198.51.100.10:8080/control")?;
    let ip_err = match dialer.open_http(&remote_ip_http, VerifiedTls::Http11).await {
        Ok(_) => anyhow::bail!("cleartext remote IP HTTP must be rejected"),
        Err(error) => error,
    };
    assert!(
        ip_err
            .to_string()
            .contains("refusing insecure cleartext http://")
    );

    let loopback_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let loopback_addr = loopback_listener.local_addr()?;
    let accept_task = tokio::spawn(async move { loopback_listener.accept().await });
    let loopback_url = Url::parse(&format!("http://{loopback_addr}/health"))?;
    let _stream = dialer.open_http(&loopback_url, VerifiedTls::Http11).await?;
    let _ = accept_task.await??;

    assert!(ProtectedDialer::is_loopback_host("127.0.0.1"));
    assert!(ProtectedDialer::is_loopback_host("[::1]"));
    assert!(ProtectedDialer::is_loopback_host("localhost"));
    assert!(!ProtectedDialer::is_loopback_host("api.mullvad.net"));
    Ok(())
}

#[test]
fn open_http_rejects_non_loopback_resolved_addrs_for_cleartext_dns_rebinding() {
    let loopback_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
    let loopback_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 8080));
    let remote_v4 = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 10), 8080));
    let mapped_remote_v6 =
        SocketAddr::from((Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x640a), 8080));

    ProtectedDialer::ensure_cleartext_loopback_addrs("localhost", &[loopback_v4, loopback_v6])
        .expect("pure loopback resolution must be accepted");

    let empty_err = ProtectedDialer::ensure_cleartext_loopback_addrs("localhost", &[])
        .expect_err("empty resolution must be rejected");
    assert!(empty_err.to_string().contains("zero addresses"));

    let rebind_err = ProtectedDialer::ensure_cleartext_loopback_addrs("localhost", &[remote_v4])
        .expect_err("non-loopback resolved IP must be rejected");
    assert!(rebind_err.to_string().contains("non-loopback address"));

    let mixed_err =
        ProtectedDialer::ensure_cleartext_loopback_addrs("localhost", &[loopback_v4, remote_v4])
            .expect_err("mixed loopback + remote resolution must fail closed");
    assert!(mixed_err.to_string().contains("non-loopback address"));

    let mapped_err =
        ProtectedDialer::ensure_cleartext_loopback_addrs("localhost", &[mapped_remote_v6])
            .expect_err("IPv4-mapped remote IPv6 address must be rejected");
    assert!(mapped_err.to_string().contains("non-loopback address"));
}

#[test]
fn public_ip_and_public_addr_filters_reject_non_public_ranges() {
    for public in [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "198.51.100.10",
        "2606:4700:4700::1111",
        "::ffff:1.1.1.1",
        "64:ff9b::1.1.1.1",
    ] {
        let ip: IpAddr = public.parse().expect("parse public IP");
        assert!(
            ProtectedDialer::is_public_ip(ip),
            "expected {public} to be treated as public"
        );
    }

    for non_public in [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.255.254",
        "198.18.0.1",
        "198.19.255.254",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:100.64.0.1",
        "::ffff:198.18.0.1",
        "::127.0.0.1",
        "64:ff9b::127.0.0.1",
        "64:ff9b:1::1",
    ] {
        let ip: IpAddr = non_public.parse().expect("parse non-public IP");
        assert!(
            !ProtectedDialer::is_public_ip(ip),
            "expected {non_public} to be rejected as non-public"
        );
    }

    let public_addr = SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443));
    let private_addr = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 443));
    ProtectedDialer::ensure_public_addrs("example.com", &[public_addr])
        .expect("pure public resolution must be accepted");
    let empty_err = ProtectedDialer::ensure_public_addrs("example.com", &[])
        .expect_err("empty public resolution must fail");
    assert!(empty_err.to_string().contains("zero addresses"));
    let mixed_err =
        ProtectedDialer::ensure_public_addrs("rebind.example", &[public_addr, private_addr])
            .expect_err("mixed public + private DNS resolution must fail closed");
    assert!(mixed_err.to_string().contains("non-public address"));
}

#[tokio::test]
async fn public_only_dialer_and_http_client_reject_loopback_and_private_targets()
-> anyhow::Result<()> {
    let dialer = ProtectedDialer::default();
    for host in [
        "localhost",
        "127.0.0.1",
        "[::1]",
        "10.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "198.18.0.1",
        "[fc00::1]",
        "[fe80::1]",
        "[::ffff:127.0.0.1]",
    ] {
        let err = dialer
            .connect_tcp_public_only(host, 443)
            .await
            .expect_err("non-public target must be rejected before connecting");
        assert!(
            err.to_string().contains("non-public"),
            "unexpected error for {host}: {err}"
        );
    }

    let client = ProtectedHttpClient::new(
        dialer,
        HttpOptions {
            user_agent: "fastnet-test/0.1",
            max_response_body_bytes: 1024,
            tls: VerifiedTls::Http11,
            allow_unclean_eof: false,
            public_hosts_only: true,
        },
    );
    for (url, expected_fragment) in [
        ("http://127.0.0.1:8080/sub", "public_hosts_only"),
        ("https://127.0.0.1:8443/sub", "non-public"),
        ("https://localhost/sub", "non-public"),
        ("https://169.254.169.254/latest/meta-data", "non-public"),
        ("https://[::ffff:10.0.0.1]/sub", "non-public"),
    ] {
        let err = client
            .send(HttpRequest {
                method: "GET".to_string(),
                url: url.to_string(),
                bearer_token: None,
                if_none_match: None,
                json_body: None,
            })
            .await
            .expect_err("public_hosts_only client must reject non-public or cleartext target");
        let msg = err.to_string();
        assert!(
            msg.contains(expected_fragment),
            "unexpected error for {url}: expected {expected_fragment:?}, got {msg}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn http_client_rejects_crlf_header_injection() -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let client = ProtectedHttpClient::new(
        ProtectedDialer::default(),
        HttpOptions {
            user_agent: "fastnet-test/0.1",
            max_response_body_bytes: 1024,
            tls: VerifiedTls::Http11,
            allow_unclean_eof: false,
            public_hosts_only: false,
        },
    );
    let err = client
        .send(HttpRequest {
            method: "GET".to_string(),
            url: format!("http://{addr}/v1/test"),
            bearer_token: Some("bad\r\nX-Injected: 1".to_string()),
            if_none_match: None,
            json_body: None,
        })
        .await
        .expect_err("CRLF in bearer token must be rejected");
    assert!(err.to_string().contains("CR or LF"));
    Ok(())
}

#[test]
fn loopback_tunnel_auth_rejects_invalid_credentials_and_redacts_debug() -> anyhow::Result<()> {
    for (user, pass) in [
        ("", "secret"),
        ("user", ""),
        (&"u".repeat(256), "secret"),
        ("user", &"p".repeat(256)),
        ("user", "bad\npass"),
        ("fastnet", "p@ss:word/1"),
        ("user:name", "secret"),
        ("user", "has space"),
        ("user", "tok/en"),
        ("café", "secret"),
    ] {
        assert!(
            LoopbackTunnelAuth::new(user, pass).is_err(),
            "expected invalid credentials ({user:?}, {pass:?}) to be rejected"
        );
    }

    let generated_a = LoopbackTunnelAuth::generate_ephemeral()?;
    let generated_b = LoopbackTunnelAuth::generate_ephemeral()?;
    assert_eq!(generated_a.username, "fastnet");
    assert_eq!(generated_a.password.len(), 32);
    assert_ne!(generated_a.password, generated_b.password);

    let debug_rendered = format!("{generated_a:?}");
    assert!(debug_rendered.contains("fastnet"));
    assert!(!debug_rendered.contains(&generated_a.password));
    assert!(debug_rendered.contains("<redacted>"));

    let auth = LoopbackTunnelAuth::new("fastnet_1", "tok.en-2~ok")?;
    assert_eq!(auth.username, "fastnet_1");
    assert_eq!(auth.password, "tok.en-2~ok");
    Ok(())
}
