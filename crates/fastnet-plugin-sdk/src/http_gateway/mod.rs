#[cfg(test)]
mod tests;

use std::time::Duration;

use fastnet_plugin_api::target_gateway::{
    TargetGateway, TargetGatewayClient, TargetGatewayHealth, TargetHeartbeatRequest,
    TargetSnapshotRequest,
};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::redirect::Policy;

use crate::utils::{has_whitespace, validate_http_base_url};

const GATEWAY_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP transport for the generated Target Gateway API client.
pub struct HttpTargetGateway {
    client: TargetGatewayClient,
}

impl HttpTargetGateway {
    /// Builds a gateway client with optional Bearer authentication, strict URL validation,
    /// disabled proxy inheritance, disabled redirects, and a request timeout.
    pub fn new(gateway_url: &str, token: Option<&str>) -> anyhow::Result<Self> {
        let base_url = validate_http_base_url(gateway_url, "gateway_url")?;
        let mut headers = HeaderMap::new();
        if let Some(raw) = token.map(str::trim).filter(|val| !val.is_empty()) {
            if has_whitespace(raw) {
                anyhow::bail!(
                    "invalid --target-api-token: bearer token must not contain whitespace"
                );
            }
            let mut value = HeaderValue::from_str(&format!("Bearer {raw}")).map_err(|error| {
                anyhow::anyhow!("invalid --target-api-token header value: {error}")
            })?;
            value.set_sensitive(true);
            headers.insert(AUTHORIZATION, value);
        }
        let http = reqwest::Client::builder()
            .default_headers(headers)
            .no_proxy()
            .redirect(Policy::none())
            .timeout(GATEWAY_HTTP_TIMEOUT)
            .build()?;

        Ok(Self {
            client: TargetGatewayClient::with_http(&base_url, http),
        })
    }
}

#[async_trait::async_trait]
impl TargetGateway for HttpTargetGateway {
    async fn put_targets(
        &self,
        snapshot: TargetSnapshotRequest,
    ) -> xidl_rust_axum::Result<TargetGatewayHealth> {
        self.client.put_targets(snapshot).await
    }

    async fn heartbeat(
        &self,
        request: TargetHeartbeatRequest,
    ) -> xidl_rust_axum::Result<TargetGatewayHealth> {
        self.client.heartbeat(request).await
    }

    async fn health(&self) -> xidl_rust_axum::Result<TargetGatewayHealth> {
        self.client.health().await
    }
}
