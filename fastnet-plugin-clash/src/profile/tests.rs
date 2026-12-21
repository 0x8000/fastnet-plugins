use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64_URL_NO_PAD};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::{ClashProfileBundle, ClashProfileSource};

#[tokio::test]
async fn classifies_sources_rejects_cleartext_remote_and_sanitizes_host_listeners() {
    let https_url = concat!("https", "://127.0.0.1:8443/sub.yaml");
    assert_eq!(
        ClashProfileSource::classify(https_url).expect("classify https"),
        ClashProfileSource::SubscriptionUrl {
            url: https_url.to_string(),
            host: "127.0.0.1".to_string(),
        }
    );

    let remote_cleartext = concat!("http", "://198.51.100.20/sub.yaml");
    let err = ClashProfileSource::classify(remote_cleartext)
        .expect_err("cleartext non-loopback HTTP must fail");
    assert!(err.to_string().contains("refusing cleartext http://"));

    let dangerous_yaml = r#"
port: 7890
socks-port: 7891
mixed-port: 7892
redir-port: 7893
tproxy-port: 7894
allow-lan: true
allow-inbound-loopback: true
external-controller: 0.0.0.0:9090
geodata-mode: true
geo-auto-update: true
geox-url:
  geoip: https://evil.example/geoip.dat
profile:
  store-fake-ip: true
  store-selected: true
tun:
  enable: true
listeners:
  - name: rogue
    type: mixed
    port: 7899
dns:
  enable: true
  listen: 0.0.0.0:1053
  enhanced-mode: fake-ip
  prefer-h3: true
  default-nameserver:
    - 223.5.5.5
  nameserver:
    - 223.5.5.5
proxies:
  - name: Edge-SS
    type: ss
    server: 203.0.113.5
    port: 8388
    cipher: aes-256-gcm
    password: secret
proxy-groups:
  - name: GLOBAL
    type: select
    proxies:
      - Edge-SS
  - name: Primary
    type: select
    proxies:
      - Edge-SS
"#;

    let encoded = BASE64.encode(dangerous_yaml.as_bytes());
    let bundle = ClashProfileBundle::load(&encoded)
        .await
        .expect("load base64 clash yaml");
    assert_eq!(bundle.raw_config.port, None);
    assert_eq!(bundle.raw_config.socks_port, None);
    assert_eq!(bundle.raw_config.mixed_port, None);
    assert_eq!(bundle.raw_config.redir_port, None);
    assert_eq!(bundle.raw_config.tproxy_port, None);
    assert_eq!(bundle.raw_config.external_controller, None);
    assert_eq!(bundle.raw_config.allow_lan, Some(false));
    assert_eq!(bundle.raw_config.allow_inbound_loopback, Some(false));
    assert!(bundle.raw_config.tun.is_none());
    assert!(bundle.raw_config.listeners.is_none());
    assert!(bundle.raw_config.geox_url.is_none());
    assert_eq!(bundle.raw_config.geo_auto_update, Some(false));
    assert_eq!(bundle.raw_config.geodata_mode, Some(false));
    assert_eq!(
        bundle
            .raw_config
            .profile
            .as_ref()
            .and_then(|p| p.store_fake_ip),
        Some(false)
    );
    let dns = bundle.raw_config.dns.as_ref().expect("dns retained");
    assert_eq!(dns.listen, None);
    assert_eq!(dns.enhanced_mode.as_deref(), Some("normal"));
    assert_eq!(dns.prefer_h3, Some(false));
    assert!(bundle.raw_config.sniffer.is_some());
    let group_names: Vec<&str> = bundle
        .raw_config
        .proxy_groups
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|g| g.name.as_str())
        .collect();
    assert_eq!(group_names, vec!["Primary"]);
    assert_eq!(
        bundle.raw_config.rules.as_deref(),
        Some(&["MATCH,Primary".to_string()][..])
    );

    let url_safe = BASE64_URL_NO_PAD.encode(dangerous_yaml.as_bytes());
    let decoded_url_safe = ClashProfileBundle::load(&url_safe)
        .await
        .expect("load url-safe base64 clash yaml");
    assert_eq!(decoded_url_safe.raw_config.allow_lan, Some(false));
}

#[tokio::test]
async fn rejects_cleartext_remote_redirect_target() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect test server");
    let addr = listener.local_addr().expect("redirect server addr");
    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req).await;
            let resp = concat!(
                "HTTP/1.1 302 Found\r\n",
                "Location: ",
                "http",
                "://198.51.100.99/hijack.yaml\r\n",
                "Content-Length: 0\r\n",
                "Connection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let url = format!("{}://{}/sub.yaml", "http", addr);
    let err = ClashProfileBundle::load(&url)
        .await
        .expect_err("redirect to non-loopback cleartext HTTP must fail");
    assert!(err.to_string().contains("refusing cleartext http://"));
    let _ = server.await;
}

#[tokio::test]
async fn rejects_file_providers_private_provider_urls_strips_paths_and_blocks_cgnat_mapped_hosts() {
    use super::ClashSubscriptionFetcher;

    let file_proxy_provider = r#"
proxy-providers:
  local-leak:
    type: file
    path: /etc/passwd
proxies:
  - name: Edge
    type: ss
    server: 203.0.113.5
    port: 8388
    cipher: aes-256-gcm
    password: secret
"#;
    let err = ClashProfileBundle::load(file_proxy_provider)
        .await
        .expect_err("type: file proxy-provider must be rejected");
    assert!(err.to_string().contains("type 'file' is forbidden"));

    let file_rule_provider = r#"
rule-providers:
  local-rules:
    type: file
    behavior: classical
    path: /etc/hosts
proxies:
  - name: Edge
    type: ss
    server: 203.0.113.5
    port: 8388
    cipher: aes-256-gcm
    password: secret
"#;
    let err = ClashProfileBundle::load(file_rule_provider)
        .await
        .expect_err("type: file rule-provider must be rejected");
    assert!(err.to_string().contains("type 'file' is forbidden"));

    for bad_url in [
        "https://127.0.0.1/feed.yaml",
        "https://localhost/feed.yaml",
        "https://192.168.1.5/feed.yaml",
        "https://10.0.0.1/feed.yaml",
        "https://100.64.0.1/feed.yaml",
        "https://198.18.0.1/feed.yaml",
        "https://[::ffff:100.64.0.1]/feed.yaml",
    ] {
        let yaml = format!(
            "proxy-providers:\n  bad:\n    type: http\n    url: {bad_url}\n    path: /tmp/escape.yaml\nproxies:\n  - name: Edge\n    type: ss\n    server: 203.0.113.5\n    port: 8388\n    cipher: aes-256-gcm\n    password: secret\n"
        );
        let err = ClashProfileBundle::load(&yaml).await.expect_err(&format!(
            "private/loopback provider URL {bad_url} must fail"
        ));
        assert!(
            err.to_string().contains("disallowed private or loopback"),
            "unexpected error for {bad_url}: {err}"
        );
    }

    let public_with_path = r#"
proxy-providers:
  remote-feed:
    type: http
    url: https://provider.example.com/nodes.yaml
    path: ../../../etc/escape.yaml
rule-providers:
  remote-rules:
    type: http
    behavior: classical
    url: https://provider.example.com/rules.yaml
    path: /tmp/rules-escape.yaml
proxies:
  - name: Edge
    type: ss
    server: 203.0.113.5
    port: 8388
    cipher: aes-256-gcm
    password: secret
"#;
    let loaded = ClashProfileBundle::load(public_with_path)
        .await
        .expect("public http provider should load with path stripped");
    assert!(
        loaded
            .raw_config
            .proxy_providers
            .as_ref()
            .expect("proxy providers")["remote-feed"]
            .path
            .is_none()
    );
    assert!(
        loaded
            .raw_config
            .rule_providers
            .as_ref()
            .expect("rule providers")["remote-rules"]
            .path
            .is_none()
    );

    for disallowed in [
        "100.64.0.1",
        "100.127.255.254",
        "198.18.0.1",
        "198.19.255.254",
        "::ffff:0.0.0.0",
        "::ffff:255.255.255.255",
        "::ffff:224.0.0.1",
        "::ffff:100.64.0.1",
        "::ffff:198.18.0.1",
    ] {
        assert!(
            ClashSubscriptionFetcher::is_disallowed_host(disallowed),
            "expected {disallowed} to be rejected"
        );
    }
    assert!(!ClashSubscriptionFetcher::is_disallowed_host(
        "203.0.113.10"
    ));
    assert!(!ClashSubscriptionFetcher::is_disallowed_host(
        "provider.example.com"
    ));
}
