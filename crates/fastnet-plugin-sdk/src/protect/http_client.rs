use std::time::Duration;

use tokio::io::AsyncWriteExt;
use url::Url;

use super::{HttpRequest, HttpResponse, ProtectedDialer, VerifiedTls};

const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// HTTP/1.1 transport settings for a protected API client.
#[derive(Clone, Copy)]
pub struct HttpOptions {
    /// User-Agent sent with each request.
    pub user_agent: &'static str,
    /// Maximum number of decoded bytes in a response body.
    pub max_response_body_bytes: usize,
    /// TLS negotiation mode.
    pub tls: VerifiedTls,
    /// Whether a TLS EOF without close_notify may end a close-delimited response.
    pub allow_unclean_eof: bool,
    /// Whether resolved target addresses must all be globally routable public IPs.
    pub public_hosts_only: bool,
}

/// HTTP/1.1 client that opens each request through a protected dialer.
#[derive(Clone)]
pub struct ProtectedHttpClient {
    dialer: ProtectedDialer,
    options: HttpOptions,
}

impl ProtectedHttpClient {
    /// Configures a protected client and its response limits.
    pub fn new(dialer: ProtectedDialer, options: HttpOptions) -> Self {
        Self { dialer, options }
    }

    /// Sends one request with verified TLS for HTTPS, bounded writes and reads, and a body cap.
    pub async fn send(&self, request: HttpRequest) -> anyhow::Result<HttpResponse> {
        let url = Url::parse(&request.url).map_err(|error| {
            anyhow::anyhow!("parse HTTP request URL {:?}: {error}", request.url)
        })?;
        let mut stream = if self.options.public_hosts_only {
            self.dialer
                .open_http_public_only(&url, self.options.tls)
                .await?
        } else {
            self.dialer.open_http(&url, self.options.tls).await?
        };
        let wire = request.encode(&url, self.options.user_agent)?;
        tokio::time::timeout(HTTP_IO_TIMEOUT, async {
            stream.write_all(&wire).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| anyhow::anyhow!("writing HTTP request timed out"))??;

        tokio::time::timeout(
            HTTP_IO_TIMEOUT,
            HttpResponse::read_from(&mut stream, self.options),
        )
        .await
        .map_err(|_| anyhow::anyhow!("reading HTTP response timed out"))?
    }
}
