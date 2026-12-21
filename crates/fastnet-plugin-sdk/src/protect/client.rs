use std::io;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
const PROTECT_CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

/// Client used by external connector plugins to request VPN bypass protection
/// for outbound physical sockets over [`super::PROTECT_PATH_ENV`].
#[derive(Debug, Clone)]
pub struct SocketProtectClient {
    socket_path: PathBuf,
}

impl SocketProtectClient {
    /// Creates a socket-protection client targeting `socket_path`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    /// Loads a client from [`super::PROTECT_PATH_ENV`] when set and non-empty.
    pub fn from_env() -> Option<Self> {
        let raw = std::env::var(super::PROTECT_PATH_ENV).ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(Self::new(PathBuf::from(trimmed)))
    }

    /// Returns the Unix domain socket path contacted by this client.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Sends `raw_fd` to the host protection server and awaits confirmation.
    pub async fn protect_raw_fd(&self, raw_fd: i32) -> io::Result<()> {
        #[cfg(unix)]
        {
            use tokio::io::AsyncReadExt;
            use tokio::net::UnixStream;

            if raw_fd < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socket protect descriptor must be non-negative",
                ));
            }
            tokio::time::timeout(PROTECT_CLIENT_TIMEOUT, async {
                let mut stream = UnixStream::connect(&self.socket_path).await?;
                super::cmsg::send_single_fd(&stream, raw_fd).await?;
                let mut reply = [0u8; 1];
                stream.read_exact(&mut reply).await?;
                if super::cmsg::decode_verdict(reply[0]) {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "host VPN service rejected socket protection on {}",
                            self.socket_path.display()
                        ),
                    ))
                }
            })
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "timed out awaiting socket protection response on {}",
                        self.socket_path.display()
                    ),
                )
            })?
        }
        #[cfg(not(unix))]
        {
            let _ = raw_fd;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SCM_RIGHTS socket protection is only supported on Unix platforms",
            ))
        }
    }

    /// Sends `raw_fd` to the host protection server synchronously and awaits confirmation.
    pub fn protect_raw_fd_sync(&self, raw_fd: i32) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::io::Read;
            use std::os::fd::AsRawFd;
            use std::os::unix::net::UnixStream;

            if raw_fd < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socket protect descriptor must be non-negative",
                ));
            }
            let mut stream = UnixStream::connect(&self.socket_path)?;
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                let enable: libc::c_int = 1;
                // SAFETY: `stream` owns a valid socket fd and `enable` is a valid `c_int`.
                let rc = unsafe {
                    libc::setsockopt(
                        stream.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_NOSIGPIPE,
                        (&raw const enable).cast(),
                        std::mem::size_of_val(&enable) as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            stream.set_write_timeout(Some(PROTECT_CLIENT_TIMEOUT))?;
            stream.set_read_timeout(Some(PROTECT_CLIENT_TIMEOUT))?;
            let marker = [super::cmsg::encode_verdict(true)];
            let sent = super::cmsg::send_fds(stream.as_raw_fd(), &marker, &[raw_fd])?;
            if sent != marker.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "socket protect stream closed before sending descriptor marker",
                ));
            }
            let mut reply = [0u8; 1];
            stream.read_exact(&mut reply)?;
            if super::cmsg::decode_verdict(reply[0]) {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "host VPN service rejected socket protection on {}",
                        self.socket_path.display()
                    ),
                ))
            }
        }
        #[cfg(not(unix))]
        {
            let _ = raw_fd;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SCM_RIGHTS socket protection is only supported on Unix platforms",
            ))
        }
    }

    /// Protects `raw_fd` synchronously when the host protection daemon is listening,
    /// allowing direct sockets while the Android VPN service is offline.
    pub fn protect_if_active_sync(&self, raw_fd: i32) -> io::Result<()> {
        match self.protect_raw_fd_sync(raw_fd) {
            Ok(()) => Ok(()),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                tracing::debug!(
                    %err,
                    "Android socket protect daemon inactive; proceeding with direct socket"
                );
                Ok(())
            }
            Err(err) => Err(err),
        }
    }
}
