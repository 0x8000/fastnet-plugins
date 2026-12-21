use fastnet_plugin_api::connector_plugin::ConnectorExitFilterSpec;

use super::sample_manifest;

#[test]
fn manifest_validates_and_converts_exit_filters() {
    let mut with_filters = sample_manifest();
    with_filters.exit_filters = vec![
        ConnectorExitFilterSpec {
            tag: "daita".to_string(),
            label: "DAITA".to_string(),
        },
        ConnectorExitFilterSpec {
            tag: "owned".to_string(),
            label: "Owned".to_string(),
        },
    ];
    with_filters
        .validate_common()
        .expect("valid exit_filters must pass");
    assert_eq!(
        with_filters.to_connector_manifest().exit_filters,
        Some(with_filters.exit_filters.clone())
    );

    let mut empty_tag = sample_manifest();
    empty_tag.exit_filters = vec![ConnectorExitFilterSpec {
        tag: "   ".to_string(),
        label: "DAITA".to_string(),
    }];
    let tag_err = empty_tag
        .validate_common()
        .expect_err("empty exit_filter tag must fail");
    assert!(
        tag_err
            .to_string()
            .contains("exit_filter tag must not be empty"),
        "{tag_err}"
    );

    let mut empty_label = sample_manifest();
    empty_label.exit_filters = vec![ConnectorExitFilterSpec {
        tag: "daita".to_string(),
        label: "  ".to_string(),
    }];
    let label_err = empty_label
        .validate_common()
        .expect_err("empty exit_filter label must fail");
    assert!(
        label_err.to_string().contains("label must not be empty"),
        "{label_err}"
    );

    let mut dup_tag = sample_manifest();
    dup_tag.exit_filters = vec![
        ConnectorExitFilterSpec {
            tag: "owned".to_string(),
            label: "Owned".to_string(),
        },
        ConnectorExitFilterSpec {
            tag: "owned".to_string(),
            label: "Owned Again".to_string(),
        },
    ];
    let dup_err = dup_tag
        .validate_common()
        .expect_err("duplicate exit_filter tag must fail");
    assert!(
        dup_err
            .to_string()
            .contains("duplicate plugin exit_filter tag"),
        "{dup_err}"
    );
}
