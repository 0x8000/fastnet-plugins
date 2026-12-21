mod addr;
mod bearer;
mod helpers;
mod manifest_json;
#[cfg(test)]
mod tests;

pub use addr::*;
pub(crate) use bearer::*;
pub use helpers::*;
pub use manifest_json::*;

use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use fastnet_plugin_api::connector_plugin::{ConnectorPluginControl, ConnectorPluginControlServer};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Serves [`fastnet_plugin_api::connector_plugin::ConnectorPluginControl`] over a
/// host-provisioned Unix domain socket or loopback TCP socket.
pub struct ControlServer {
    addr: PluginControlAddr,
    router: Router,
    private_socket_parent: bool,
}

impl ControlServer {
    /// Builds a control server with optional constant-time Bearer authentication.
    ///
    /// If `private_socket_parent` is set, the Unix socket parent is made owner-only.
    pub fn new(
        addr: PluginControlAddr,
        token: Option<String>,
        handler: impl ConnectorPluginControl + Send + Sync + 'static,
        private_socket_parent: bool,
    ) -> Self {
        let token = token
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let service = ConnectorPluginControlServer::new(handler);
        let base = Router::new().merge(service.router());
        let router = match token {
            Some(expected) => {
                let expected = Arc::new(expected);
                base.layer(middleware::from_fn(move |req: Request, next: Next| {
                    let expected = Arc::clone(&expected);
                    async move { Self::enforce_bearer(req, next, &expected).await }
                }))
            }
            None => base,
        };
        Self {
            addr,
            router,
            private_socket_parent,
        }
    }

    /// Returns the listener address and its authenticated Axum router.
    pub fn into_router(self) -> (PluginControlAddr, Router) {
        (self.addr, self.router)
    }

    /// Binds the configured control endpoint and serves RPCs until `shutdown`.
    pub async fn serve(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        match self.addr {
            PluginControlAddr::Tcp(sock_addr) => {
                let listener = TcpListener::bind(sock_addr).await.map_err(|error| {
                    anyhow::anyhow!("bind plugin control TCP socket {sock_addr}: {error}")
                })?;
                let bound = listener.local_addr()?;
                tracing::info!(
                    bind = %bound,
                    "Serving connector control API over TCP"
                );
                axum::serve(listener, self.router)
                    .with_graceful_shutdown(async move {
                        shutdown.cancelled().await;
                    })
                    .await?;
                Ok(())
            }
            PluginControlAddr::Unix(path) => {
                Self::serve_unix(path, self.router, shutdown, self.private_socket_parent).await
            }
        }
    }

    #[cfg(unix)]
    async fn serve_unix(
        path: std::path::PathBuf,
        router: Router,
        shutdown: CancellationToken,
        private_socket_parent: bool,
    ) -> anyhow::Result<()> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

        fn unlink_if_same_socket(path: &std::path::Path, expected_identity: (u64, u64)) {
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                return;
            };
            if !meta.file_type().is_socket() || (meta.dev(), meta.ino()) != expected_identity {
                return;
            }
            let _ = std::fs::remove_file(path);
        }

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                anyhow::anyhow!(
                    "create plugin control socket parent {}: {error}",
                    parent.display()
                )
            })?;
            if private_socket_parent {
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(
                    |error| {
                        anyhow::anyhow!(
                            "set permissions on plugin control socket parent {}: {error}",
                            parent.display()
                        )
                    },
                )?;
            }
        }

        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() {
                    anyhow::bail!(
                        "refusing to replace non-socket path {} when binding plugin control Unix socket",
                        path.display()
                    );
                }
                std::fs::remove_file(&path).map_err(|error| {
                    anyhow::anyhow!(
                        "remove stale plugin control Unix socket {}: {error}",
                        path.display()
                    )
                })?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                anyhow::bail!(
                    "inspect existing plugin control Unix socket {}: {error}",
                    path.display()
                );
            }
        }

        let listener = tokio::net::UnixListener::bind(&path).map_err(|error| {
            anyhow::anyhow!(
                "bind plugin control Unix socket {}: {error}",
                path.display()
            )
        })?;
        let bound_identity = match std::fs::symlink_metadata(&path) {
            Ok(meta) => (meta.dev(), meta.ino()),
            Err(error) => {
                let _ = std::fs::remove_file(&path);
                anyhow::bail!(
                    "stat bound plugin control Unix socket {}: {error}",
                    path.display()
                );
            }
        };
        if let Err(error) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        {
            unlink_if_same_socket(&path, bound_identity);
            anyhow::bail!(
                "set owner-only permissions on plugin control Unix socket {}: {error}",
                path.display()
            );
        }

        tracing::info!(
            socket = %path.display(),
            "Serving connector control API over Unix socket"
        );
        let result = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                shutdown.cancelled().await;
            })
            .await;
        unlink_if_same_socket(&path, bound_identity);
        result?;
        Ok(())
    }

    #[cfg(not(unix))]
    async fn serve_unix(
        path: std::path::PathBuf,
        _router: Router,
        _shutdown: CancellationToken,
        _private_socket_parent: bool,
    ) -> anyhow::Result<()> {
        anyhow::bail!(
            "Unix control socket {} requires a Unix platform; use 127.0.0.1:<port> on Windows",
            path.display()
        )
    }

    async fn enforce_bearer(req: Request, next: Next, expected: &str) -> Response {
        let header_value = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        if !BearerTokenAuth::verify_header(header_value, expected) {
            let mut resp = Response::new(axum::body::Body::from("unauthorized"));
            *resp.status_mut() = StatusCode::UNAUTHORIZED;
            return resp;
        }
        next.run(req).await
    }
}
