#[cfg(test)]
mod tests;

use std::io;
use std::path::{Path, PathBuf};

use fastnet_plugin_sdk::SocketProtectClient;

/// Bridges `meow-rs` outbound socket creation to FastNet's `SCM_RIGHTS`
/// `VpnService.protect(fd)` Unix domain socket (`FASTNET_PROTECT_PATH`).
#[derive(Debug, Clone)]
pub struct ClashSocketProtector {
    client: SocketProtectClient,
}

impl ClashSocketProtector {
    /// Creates a socket protector contacting `socket_path`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            client: SocketProtectClient::new(socket_path),
        }
    }

    /// Returns the Unix domain socket path contacted by this protector.
    pub fn socket_path(&self) -> &Path {
        self.client.socket_path()
    }

    /// Protects `raw_fd` when the host protection daemon is listening, allowing
    /// direct sockets while the Android VPN service is offline.
    pub fn protect_fd(&self, raw_fd: i32) -> io::Result<()> {
        if let Ok(handle) = tokio::runtime::Handle::try_current()
            && matches!(
                handle.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            )
        {
            return tokio::task::block_in_place(|| self.client.protect_if_active_sync(raw_fd));
        }
        self.client.protect_if_active_sync(raw_fd)
    }

    /// Installs this protector into `meow_common`'s global outbound dialer hook
    /// on Android targets when `protect_path` is provided.
    pub fn install_global(protect_path: Option<PathBuf>) -> Option<Self> {
        let path = protect_path?;
        let protector = Self::new(path);
        #[cfg(target_os = "android")]
        {
            meow_common::set_socket_protector(std::sync::Arc::new(protector.clone()));
        }
        Some(protector)
    }
}

#[cfg(target_os = "android")]
impl meow_common::SocketProtector for ClashSocketProtector {
    fn protect(&self, fd: std::os::fd::RawFd) -> io::Result<()> {
        self.protect_fd(fd)
    }
}
