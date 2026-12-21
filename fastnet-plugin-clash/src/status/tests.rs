use std::net::{IpAddr, Ipv4Addr};

use fastnet_plugin_api::connector_plugin::ConnectorAuthState;

use crate::catalog::{CLASH_RULE_MODE_IPV4, ClashExitKind, ClashExitTarget};
use crate::engine::{ClashEngineState, ClashSnapshot};

use super::ClashStatusView;

#[test]
fn converts_connected_snapshot_into_exit_only_targets_and_fails_closed_otherwise() {
    let sample = ClashSnapshot {
        auth_state: ClashEngineState::Connected,
        profile_name: Some("HK Edge Feed".to_string()),
        source_url: Some("https://sub.example.com/clash?token=supersecret".to_string()),
        expires_at_unix: Some(1_800_000_000),
        upstream_proxy: Some("socks5://127.0.0.1:10808".to_string()),
        active_exit_ip: Some(IpAddr::V4(CLASH_RULE_MODE_IPV4)),
        active_target_label: Some("Automatic (Clash Rules)".to_string()),
        targets: vec![
            ClashExitTarget {
                virtual_ip: CLASH_RULE_MODE_IPV4,
                display_name: "Automatic (Clash Rules)".to_string(),
                category: "Rule Routing".to_string(),
                dns_slug: "clash-rule-mode".to_string(),
                relay_hint: Some("rule".to_string()),
                kind: ClashExitKind::RuleMode,
            },
            ClashExitTarget {
                virtual_ip: Ipv4Addr::new(198, 19, 10, 1),
                display_name: "PrimaryGroup".to_string(),
                category: "Proxy Groups".to_string(),
                dns_slug: "group-primary".to_string(),
                relay_hint: Some("select".to_string()),
                kind: ClashExitKind::ProxyGroup {
                    group_name: "PrimaryGroup".to_string(),
                    group_type: "select".to_string(),
                },
            },
            ClashExitTarget {
                virtual_ip: Ipv4Addr::new(198, 19, 12, 34),
                display_name: "HK-01".to_string(),
                category: "Proxies".to_string(),
                dns_slug: "proxy-hk-01".to_string(),
                relay_hint: Some("vless (203.0.113.8)".to_string()),
                kind: ClashExitKind::ProxyLeaf {
                    proxy_name: "HK-01".to_string(),
                    protocol: "vless".to_string(),
                },
            },
        ],
        bypass_endpoints: vec!["203.0.113.8".to_string()],
        last_error: Some("cached warning".to_string()),
    };

    let targets = ClashStatusView::targets_from_snapshot(&sample);
    assert_eq!(targets.len(), 3);
    assert_eq!(targets[0].ip, "198.19.0.1");
    assert!(
        targets[0]
            .labels
            .iter()
            .any(|l| l.key == "role" && l.value == "exit_only")
    );
    assert!(
        targets[0]
            .labels
            .iter()
            .any(|l| l.key == "exit_node_option" && l.value == "true")
    );
    assert!(
        targets[1]
            .labels
            .iter()
            .any(|l| l.key == "tag" && l.value == "group")
    );
    assert!(
        targets[1]
            .labels
            .iter()
            .any(|l| l.key == "relay" && l.value == "select")
    );
    assert!(
        targets[2]
            .labels
            .iter()
            .any(|l| l.key == "group_name" && l.value == "Proxies")
    );
    assert!(!targets[2].labels.iter().any(|l| l.key == "country_name"));

    let overlay = ClashStatusView::overlay_from_snapshot(&sample);
    assert_eq!(overlay.plugin_id.as_deref(), Some("clash"));
    assert_eq!(
        overlay.bypass_endpoints.as_deref(),
        Some(&["203.0.113.8".to_string()][..])
    );

    let status = ClashStatusView::status_from_snapshot(&sample, Some("explicit override error"));
    assert_eq!(status.auth_state, ConnectorAuthState::Connected);
    assert_eq!(status.account_name.as_deref(), Some("HK Edge Feed"));
    assert_eq!(status.network_name, None);
    assert_eq!(status.key_expires_at_unix, Some(1_800_000_000));
    assert_eq!(status.self_ipv4, None);
    assert_eq!(status.control_url, None);
    assert_eq!(status.features, None);
    assert_eq!(
        status.last_error.as_deref(),
        Some("explicit override error")
    );

    // Whitespace-only or absent override_error falls back to snapshot.last_error.
    let blank_override = ClashStatusView::status_from_snapshot(&sample, Some("   "));
    assert_eq!(blank_override.last_error.as_deref(), Some("cached warning"));
    let no_override = ClashStatusView::status_from_snapshot(&sample, None);
    assert_eq!(no_override.last_error.as_deref(), Some("cached warning"));

    // Connected snapshot with empty bypass_endpoints omits the optional field.
    let mut no_bypass = sample.clone();
    no_bypass.bypass_endpoints.clear();
    assert_eq!(
        ClashStatusView::overlay_from_snapshot(&no_bypass).bypass_endpoints,
        None
    );

    for fail_closed_state in [
        ClashEngineState::NeedsLogin,
        ClashEngineState::Authenticating,
        ClashEngineState::Stopped,
        ClashEngineState::Error,
    ] {
        let mut disconnected = sample.clone();
        disconnected.auth_state = fail_closed_state;
        assert!(ClashStatusView::targets_from_snapshot(&disconnected).is_empty());
        assert!(
            ClashStatusView::overlay_from_snapshot(&disconnected)
                .bypass_endpoints
                .is_none()
        );
    }
}
