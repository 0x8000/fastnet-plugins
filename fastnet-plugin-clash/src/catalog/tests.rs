use std::collections::HashSet;
use std::net::IpAddr;

use super::{CLASH_RULE_MODE_IPV4, ClashExitCatalog, ClashExitKind};

#[test]
fn builds_rule_group_and_proxy_targets_with_stable_disjoint_virtual_ips() {
    let yaml = r#"
dns:
  enable: true
  default-nameserver:
    - 223.5.5.5
  nameserver:
    - https://dns.quad9.net/dns-query
proxy-providers:
  hk-feed:
    type: http
    url: https://provider.edge.internal/nodes.yaml
proxies:
  - name: HK-Edge-01
    type: ss
    server: 203.0.113.10
    port: 8388
    cipher: aes-256-gcm
    password: secret
  - name: JP-Edge-02
    type: trojan
    server: jp.relay.internal
    port: 443
    password: secret
  - name: LocalDirect
    type: direct
proxy-groups:
  - name: PrimarySelect
    type: select
    proxies:
      - AutoFast
      - HK-Edge-01
      - JP-Edge-02
  - name: AutoFast
    type: url-test
    proxies:
      - HK-Edge-01
      - JP-Edge-02
  - name: HiddenInternal
    type: select
    hidden: true
    proxies:
      - HK-Edge-01
rules:
  - MATCH,PrimarySelect
"#;
    let raw = meow_config::parse_raw_yaml(yaml).expect("parse sample yaml");
    let catalog = ClashExitCatalog::from_raw_config(&raw, Some("sub.provider.internal"));

    assert_eq!(catalog.targets().len(), 5);
    let ips: HashSet<_> = catalog.targets().iter().map(|t| t.virtual_ip).collect();
    assert_eq!(ips.len(), catalog.targets().len());
    for ip in &ips {
        let octets = ip.octets();
        assert_eq!((octets[0], octets[1]), (198, 19));
        assert!(
            octets[2] < 64,
            "virtual IP {ip} must stay inside 198.19.0.0/18"
        );
    }

    assert_eq!(catalog.targets()[0].virtual_ip, CLASH_RULE_MODE_IPV4);
    assert_eq!(catalog.targets()[0].kind, ClashExitKind::RuleMode);
    assert_eq!(catalog.targets()[0].category, "Rule Routing");

    assert_eq!(catalog.targets()[1].display_name, "PrimarySelect");
    assert_eq!(catalog.targets()[1].category, "Proxy Groups");
    assert_eq!(
        catalog.targets()[1].kind.global_target_name(),
        Some("PrimarySelect")
    );

    assert_eq!(catalog.targets()[2].display_name, "AutoFast");
    assert_eq!(catalog.targets()[3].display_name, "HK-Edge-01");
    assert_eq!(catalog.targets()[4].display_name, "JP-Edge-02");

    let hk_ip = IpAddr::V4(catalog.targets()[3].virtual_ip);
    let resolved = catalog.target_by_ip(hk_ip).expect("lookup HK target");
    assert_eq!(resolved.kind.global_target_name(), Some("HK-Edge-01"));

    assert_eq!(
        catalog.bypass_endpoints(),
        &[
            "203.0.113.10".to_string(),
            "223.5.5.5".to_string(),
            "dns.quad9.net".to_string(),
            "jp.relay.internal".to_string(),
            "provider.edge.internal".to_string(),
            "sub.provider.internal".to_string()
        ]
    );

    let second = ClashExitCatalog::from_raw_config(&raw, Some("sub.provider.internal"));
    assert_eq!(catalog, second);
}

#[test]
fn generates_distinct_dns_slugs_for_non_ascii_names_sharing_ascii_suffix() {
    let yaml = concat!(
        "proxies:\n",
        "  - name: \"\u{9999}\u{6E2F}-01\"\n",
        "    type: ss\n    server: 203.0.113.21\n    port: 8388\n    cipher: aes-256-gcm\n    password: a\n",
        "  - name: \"\u{65E5}\u{672C}-01\"\n",
        "    type: ss\n    server: 203.0.113.22\n    port: 8388\n    cipher: aes-256-gcm\n    password: b\n",
        "  - name: \"\u{65B0}\u{52A0}\u{5761}\"\n",
        "    type: ss\n    server: 203.0.113.23\n    port: 8388\n    cipher: aes-256-gcm\n    password: c\n",
        "  - name: \"\u{65B0}\u{52A0}\u{5761}\u{8282}\u{70B9}\"\n",
        "    type: ss\n    server: 203.0.113.24\n    port: 8388\n    cipher: aes-256-gcm\n    password: d\n",
    );
    let raw = meow_config::parse_raw_yaml(yaml).expect("parse unicode collision yaml");
    let catalog = ClashExitCatalog::from_raw_config(&raw, None);

    assert_eq!(catalog.targets().len(), 5);
    let proxy_targets = &catalog.targets()[1..];
    assert!(
        proxy_targets.iter().all(|t| !t.display_name.is_ascii()),
        "test proxies must use genuine non-ASCII Unicode names"
    );
    assert!(proxy_targets[0].dns_slug.starts_with("proxy-01-"));
    assert!(proxy_targets[1].dns_slug.starts_with("proxy-01-"));
    assert_ne!(proxy_targets[0].dns_slug, proxy_targets[1].dns_slug);
    assert!(proxy_targets[2].dns_slug.starts_with("proxy-"));
    assert!(proxy_targets[3].dns_slug.starts_with("proxy-"));
    assert_ne!(proxy_targets[2].dns_slug, proxy_targets[3].dns_slug);

    let slugs: HashSet<&str> = catalog
        .targets()
        .iter()
        .map(|t| t.dns_slug.as_str())
        .collect();
    assert_eq!(slugs.len(), catalog.targets().len());
    for target in catalog.targets() {
        assert!(target.dns_slug.is_ascii());
        assert!(target.dns_slug.len() <= 63);
        if target.virtual_ip != CLASH_RULE_MODE_IPV4 {
            let hash_suffix = target
                .dns_slug
                .rsplit('-')
                .next()
                .expect("dns slug hash suffix");
            assert_eq!(
                hash_suffix.len(),
                8,
                "DNS slug must use 32-bit (8 hex char) suffix: {}",
                target.dns_slug
            );
            assert!(hash_suffix.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }
}

#[test]
fn filters_private_loopback_special_bypass_endpoints_and_enforces_cap() {
    let mut yaml = String::from(
        "dns:\n  enable: true\n  nameserver:\n    - 127.0.0.1\n    - \"::1\"\n    - localhost\n    - sub.localhost\n    - 0.0.0.0\n    - \"::\"\n    - 169.254.169.254\n    - \"fe80::1\"\n    - 224.0.0.1\n    - 10.0.0.1\n    - 172.16.5.5\n    - 192.168.1.1\n    - \"fd00::1\"\n    - 100.64.0.1\n    - 198.18.0.1\n    - \"::ffff:127.0.0.1\"\n    - \"::ffff:10.0.0.1\"\n    - 203.0.113.1\nproxies:\n",
    );
    for i in 1..=80u16 {
        yaml.push_str(&format!(
            "  - name: pub-{i}\n    type: ss\n    server: 198.51.100.{}\n    port: 8388\n    cipher: aes-256-gcm\n    password: x\n",
            i + 10
        ));
    }
    let raw = meow_config::parse_raw_yaml(&yaml).expect("parse filtered bypass yaml");
    let catalog = ClashExitCatalog::from_raw_config(&raw, Some("127.0.0.1"));
    let bypass = catalog.bypass_endpoints();

    assert_eq!(bypass.len(), super::MAX_BYPASS_ENDPOINTS);
    for forbidden in [
        "127.0.0.1",
        "::1",
        "localhost",
        "sub.localhost",
        "0.0.0.0",
        "::",
        "169.254.169.254",
        "fe80::1",
        "224.0.0.1",
        "10.0.0.1",
        "172.16.5.5",
        "192.168.1.1",
        "fd00::1",
        "100.64.0.1",
        "198.18.0.1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
    ] {
        assert!(
            !bypass.iter().any(|entry| entry == forbidden),
            "disallowed bypass endpoint {forbidden} leaked into {bypass:?}"
        );
    }
}
