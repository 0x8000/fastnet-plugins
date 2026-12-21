use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::OnceCell;
use tokio_rustls::TlsConnector;

use super::ProtectedDialer;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Negotiation mode for verified TLS with Mozilla and system trust roots.
#[derive(Clone, Copy)]
pub enum VerifiedTls {
    /// Omits ALPN for TS2021 and DERP protocol upgrades.
    NoAlpn,
    /// Advertises HTTP/1.1 for REST requests.
    Http11,
}

impl VerifiedTls {
    /// Builds a connector for this mode using the local trust store.
    pub fn build(self) -> anyhow::Result<TlsConnector> {
        static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();

        let roots = ROOTS.get_or_init(|| {
            let mut roots = RootCertStore::empty();
            for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
                let _ = roots.add(cert.clone());
            }
            let native = rustls_native_certs::load_native_certs();
            for error in &native.errors {
                tracing::debug!(%error, "could not load native TLS root certificate");
            }
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            Arc::new(roots)
        });
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| anyhow::anyhow!("configure TLS protocol versions: {error}"))?
            .with_root_certificates(Arc::clone(roots))
            .with_no_client_auth();
        if matches!(self, Self::Http11) {
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        Ok(TlsConnector::from(Arc::new(config)))
    }

    /// Reuses a connector for this mode and initializes its roots off the async runtime.
    pub async fn cached(self) -> anyhow::Result<TlsConnector> {
        static NO_ALPN: OnceCell<TlsConnector> = OnceCell::const_new();
        static HTTP11: OnceCell<TlsConnector> = OnceCell::const_new();

        let cache = match self {
            Self::NoAlpn => &NO_ALPN,
            Self::Http11 => &HTTP11,
        };
        let connector = cache
            .get_or_try_init(|| async move {
                tokio::task::spawn_blocking(move || self.build())
                    .await
                    .map_err(|error| anyhow::anyhow!("join TLS root store init task: {error}"))?
            })
            .await?;
        Ok(connector.clone())
    }

    /// Performs a verified TLS handshake over an already connected TCP stream.
    pub async fn wrap(
        connector: &TlsConnector,
        host: &str,
        tcp: TcpStream,
    ) -> anyhow::Result<BoxedByteStream> {
        let host = ProtectedDialer::host_without_brackets(host);
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|error| anyhow::anyhow!("invalid TLS server name {host:?}: {error}"))?;
        let tls = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow::anyhow!("TLS handshake to {host} timed out"))??;
        Ok(Box::new(tls))
    }
}

/// Async byte stream covering plain TCP and TLS connections.
pub trait AsyncByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncByteStream for T {}

/// Heap-allocated async byte stream for a plain TCP or TLS transport.
pub type BoxedByteStream = Box<dyn AsyncByteStream>;
