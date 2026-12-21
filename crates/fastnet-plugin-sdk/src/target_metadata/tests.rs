use super::*;

#[test]
fn round_trips_exit_group_and_peer_fields_deterministically() {
    let meta = ConnectorTargetMeta {
        kind: Some("clash".to_string()),
        exit_only: true,
        online: true,
        exit_node_option: true,
        hostname: Some("Auto Select".to_string()),
        group_name: Some("Proxy Groups".to_string()),
        relay: Some("url-test".to_string()),
        tags: vec!["clash".to_string(), "group".to_string()],
        ..ConnectorTargetMeta::default()
    };

    let pairs = meta.to_label_pairs();
    let borrowed: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let parsed = ConnectorTargetMeta::from_label_pairs(borrowed.iter().copied());

    assert_eq!(parsed, meta);
    assert_eq!(
        meta.to_label_pairs(),
        pairs,
        "to_label_pairs must be deterministic"
    );
    assert_eq!(parsed.exit_group(), Some("Proxy Groups"));
    assert!(ConnectorTargetMeta::is_exit_only_labels(
        borrowed.iter().copied()
    ));
    assert!(ConnectorTargetMeta::is_exit_option_labels(borrowed));
}

#[test]
fn parses_country_ssh_subnet_aliases_and_rejects_malformed_values() {
    let labels = [
        (TARGET_LABEL_COUNTRY_NAME, "Sweden"),
        (TARGET_LABEL_ONLINE, "false"),
        (TARGET_LABEL_SSH_ENABLED, "true"),
        (TARGET_LABEL_SSH_HOST_KEY_FP, "SHA256:abc"),
        (TARGET_LABEL_ADVERTISED_ROUTE, "10.0.0.0/24"),
        (TARGET_LABEL_SUBNET, "10.0.0.0/24"),
        (TARGET_LABEL_KEY_EXPIRY_UNIX, "1735689600"),
        (TARGET_LABEL_TAG, TARGET_TAG_EXIT_ONLY),
    ];
    let parsed = ConnectorTargetMeta::from_label_pairs(labels);
    assert!(!parsed.online);
    assert!(parsed.exit_only);
    assert!(parsed.tags.is_empty());
    assert_eq!(parsed.exit_group(), Some("Sweden"));
    assert!(parsed.ssh_enabled);
    assert_eq!(parsed.ssh_host_key_fps, vec!["SHA256:abc"]);
    assert_eq!(parsed.advertised_routes, vec!["10.0.0.0/24"]);
    assert_eq!(parsed.key_expires_at_unix, Some(1_735_689_600));
    assert!(ConnectorTargetMeta::is_subnet_label_key(
        TARGET_LABEL_ADVERTISED_ROUTE
    ));

    let malformed = ConnectorTargetMeta::from_label_pairs([
        (TARGET_LABEL_KEY_EXPIRY_UNIX, "0"),
        (TARGET_LABEL_KEY_EXPIRY_UNIX, "-42"),
        (TARGET_LABEL_KEY_EXPIRY_UNIX, "not-a-number"),
        (" hostname ", "  trimmed-node  "),
        (TARGET_LABEL_ONLINE, "yes"),
        ("   ", "ignored"),
    ]);
    assert_eq!(malformed.key_expires_at_unix, None);
    assert_eq!(malformed.hostname.as_deref(), Some("trimmed-node"));
    assert!(!malformed.online);
}
