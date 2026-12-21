use axum::http::{HeaderMap, StatusCode};
use axum::response::Redirect;
use axum::routing::get;
use axum::{Json, Router};
use fastnet_plugin_api::target_gateway::{TargetGateway, TargetGatewayHealth};
use tokio::net::TcpListener;

use super::HttpTargetGateway;

#[test]
fn validates_gateway_url_and_token_format() {
    for bad_url in [
        "",
        "ftp://127.0.0.1:18200",
        "unix:///tmp/gw.sock",
        "http://user:pass@127.0.0.1:18200",
        "http://127.0.0.1:18200?foo=bar",
    ] {
        let err = match HttpTargetGateway::new(bad_url, None) {
            Ok(_) => panic!("expected invalid gateway_url {bad_url:?} to fail"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("gateway_url"),
            "{bad_url:?}: {err}"
        );
    }

    let token_err = match HttpTargetGateway::new("http://127.0.0.1:18200", Some("bad token")) {
        Ok(_) => panic!("bearer token with whitespace must fail"),
        Err(error) => error,
    };
    assert!(
        token_err.to_string().contains("--target-api-token"),
        "{token_err}"
    );
    assert!(HttpTargetGateway::new("http://127.0.0.1:18200/", Some("good-token")).is_ok());
    assert!(HttpTargetGateway::new("https://127.0.0.1:18200", None).is_ok());
}

#[tokio::test]
async fn gateway_client_sends_bearer_token_strips_trailing_slash_and_blocks_redirects()
-> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = Router::new().route(
        "/v1/targets/health",
        get(|headers: HeaderMap| async move {
            let auth = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if auth != Some("Bearer secret-token") {
                return Err(StatusCode::UNAUTHORIZED);
            }
            Ok(Json(TargetGatewayHealth {
                synced: true,
                generation: 7,
                target_count: 2,
                active_subscriptions: 1,
                active_sessions: 0,
                upstream_proxy: None,
            }))
        }),
    );
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    // Trailing slash in base URL must not produce double-slash routes, and Bearer header must arrive.
    let client = HttpTargetGateway::new(&format!("http://{addr}/"), Some("secret-token"))?;
    let health = client.health().await?;
    assert!(health.synced);
    assert_eq!(health.generation, 7);
    assert_eq!(health.target_count, 2);

    let unauth_client = HttpTargetGateway::new(&format!("http://{addr}"), None)?;
    let unauth_err = unauth_client
        .health()
        .await
        .expect_err("missing Bearer header must return 401");
    assert_eq!(unauth_err.code, 401);
    server.abort();

    // Redirects must not be followed.
    let redirect_listener = TcpListener::bind("127.0.0.1:0").await?;
    let redirect_addr = redirect_listener.local_addr()?;
    let redirect_router = Router::new().route(
        "/v1/targets/health",
        get(|| async { Redirect::temporary("http://127.0.0.1:1/leak") }),
    );
    let redirect_server = tokio::spawn(async move {
        let _ = axum::serve(redirect_listener, redirect_router).await;
    });

    let redirect_client =
        HttpTargetGateway::new(&format!("http://{redirect_addr}"), Some("secret-token"))?;
    let err = redirect_client
        .health()
        .await
        .expect_err("HttpTargetGateway must not follow redirects");
    assert_eq!(err.code, 307);

    redirect_server.abort();
    Ok(())
}
