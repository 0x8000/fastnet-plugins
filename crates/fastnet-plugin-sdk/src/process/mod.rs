#[cfg(test)]
mod tests;

use std::future::Future;

use crate::concurrency::{AsyncClose, TaskScope, shutdown_signal};
use fastnet_plugin_api::connector_plugin::ConnectorPluginControl;
use tokio_util::sync::CancellationToken;

use crate::{ControlServer, PluginControlAddr};

/// Standalone connector runtime with an optional local control endpoint.
pub struct StandalonePlugin {
    control: Option<ControlServer>,
}

impl StandalonePlugin {
    /// Initializes stderr logging and the rustls crypto provider.
    pub fn init() {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    /// Builds a process runtime with its optional local control endpoint.
    pub fn with_control_addr<H: ConnectorPluginControl + Send + Sync + 'static>(
        raw_addr: Option<&str>,
        token: Option<String>,
        handler: impl FnOnce() -> H,
        private_socket_parent: bool,
    ) -> anyhow::Result<Self> {
        let control = raw_addr
            .map(PluginControlAddr::parse)
            .transpose()?
            .map(|addr| ControlServer::new(addr, token, handler(), private_socket_parent));
        Ok(Self { control })
    }

    /// Runs synchronization and the control endpoint together, aborting both if either fails.
    pub async fn run<F>(self, sync: impl FnOnce(CancellationToken) -> F) -> anyhow::Result<()>
    where
        F: Future<Output = anyhow::Result<()>>,
    {
        let scope = TaskScope::new();
        let shutdown = scope.token();
        let control = self.control;
        let control_shutdown = shutdown.clone();
        let control_fut = async move {
            match control {
                Some(server) => server.serve(control_shutdown).await,
                None => {
                    control_shutdown.cancelled().await;
                    Ok(())
                }
            }
        };

        let sync_fut = sync(shutdown);
        tokio::pin!(control_fut);
        tokio::pin!(sync_fut);

        let result = tokio::select! {
            sync_res = &mut sync_fut => {
                scope.cancel();
                let control_res = control_fut.await;
                sync_res.and(control_res)
            }
            control_res = &mut control_fut => {
                if let Err(ref error) = control_res {
                    tracing::error!(%error, "Connector control server stopped with error");
                }
                scope.cancel();
                let sync_res = sync_fut.await;
                control_res.and(sync_res)
            }
            signal = shutdown_signal() => {
                scope.cancel();
                let (sync_res, control_res) = tokio::join!(sync_fut, control_fut);
                sync_res
                    .and(control_res)
                    .and(signal.map_err(anyhow::Error::from))
            }
        };

        scope.close().await;
        result
    }
}
