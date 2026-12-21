use std::sync::Arc;

use fastnet_plugin_api::connector_plugin::{
    ConnectorAuthState, ConnectorExitNodeRequest, ConnectorKeyLoginRequest,
    ConnectorOauthLoginRequest, ConnectorPingRequest, ConnectorPluginControl,
    ConnectorRevokeSeatRequest, ConnectorSetFeatureRequest,
};
use tokio::sync::Notify;

use crate::engine::{ClashEngine, ClashEngineConfig};

use super::ClashControlHandler;

#[tokio::test]
async fn control_handler_reports_manifest_rejects_oauth_and_handles_invalid_profile() {
    let _serial = crate::engine::ENGINE_TEST_LOCK.lock().await;
    let temp = tempfile::tempdir().expect("temp dir");
    let notify = Arc::new(Notify::new());
    let engine = ClashEngine::start(
        ClashEngineConfig {
            state_dir: temp.path().to_path_buf(),
            protect_path: None,
        },
        Arc::clone(&notify),
    )
    .await
    .expect("start engine");
    let handler = ClashControlHandler::new(Arc::clone(&engine), notify);

    let manifest = handler.manifest().await.expect("manifest");
    assert_eq!(manifest.plugin_id, "clash");

    let oauth_err = handler
        .start_oauth_login(ConnectorOauthLoginRequest {
            control_url: None,
            hostname: None,
        })
        .await
        .expect_err("oauth must return HTTP 501");
    assert_eq!(oauth_err.code, 501);
    assert!(oauth_err.message.contains("subscription URL or YAML"));

    let feature_err = handler
        .set_feature(ConnectorSetFeatureRequest {
            id: "daita".to_string(),
            enabled: true,
        })
        .await
        .expect_err("set_feature must return HTTP 501");
    assert_eq!(feature_err.code, 501);

    let empty_err = handler
        .login_with_key(ConnectorKeyLoginRequest {
            auth_key: "   ".to_string(),
            control_url: None,
            hostname: None,
        })
        .await
        .expect_err("blank auth_key must return HTTP 400");
    assert_eq!(empty_err.code, 400);

    let revoke_err = handler
        .revoke_seat(ConnectorRevokeSeatRequest {
            seat_id: "seat-1".to_string(),
        })
        .await
        .expect_err("revoke_seat must return HTTP 501");
    assert_eq!(revoke_err.code, 501);

    let bad_exit_err = handler
        .set_exit_node(ConnectorExitNodeRequest {
            exit_node_ip: Some("not-an-ip".to_string()),
        })
        .await
        .expect_err("malformed exit_node_ip must return HTTP 400");
    assert_eq!(bad_exit_err.code, 400);

    let bad_login = handler
        .login_with_key(ConnectorKeyLoginRequest {
            auth_key: "proxies: []".to_string(),
            control_url: None,
            hostname: None,
        })
        .await
        .expect("bad login status");
    assert_eq!(bad_login.auth_state, ConnectorAuthState::Error);
    assert!(
        bad_login
            .last_error
            .as_deref()
            .is_some_and(|msg| msg.contains("at least one entry in 'proxies'"))
    );

    let bad_ping_err = handler
        .ping_peer(ConnectorPingRequest {
            peer_ip: "not-an-ip".to_string(),
        })
        .await
        .expect_err("invalid peer_ip must return HTTP 400");
    assert_eq!(bad_ping_err.code, 400);

    let failed_ping_err = handler
        .ping_peer(ConnectorPingRequest {
            peer_ip: "198.19.0.1".to_string(),
        })
        .await
        .expect_err("ping failure must return HTTP 502");
    assert_eq!(failed_ping_err.code, 502);

    engine.shutdown().await;
}
