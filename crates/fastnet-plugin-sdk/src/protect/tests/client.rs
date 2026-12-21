use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::Duration;

use tokio::io::{AsyncWriteExt, Interest};
use tokio::net::UnixListener;

use super::super::cmsg::recv_fds;
use super::super::{ProtectedDialer, SocketProtectClient};

const STUB_TIMEOUT: Duration = Duration::from_secs(3);

fn spawn_protect_stub(
    listener: UnixListener,
    verdict: u8,
    expected_local_addr: Option<SocketAddr>,
) -> tokio::task::JoinHandle<io::Result<()>> {
    tokio::spawn(async move {
        let (mut stream, _) = tokio::time::timeout(STUB_TIMEOUT, listener.accept())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stub accept timed out"))??;
        let mut buf = [0u8; 16];
        let (read, fds) = tokio::time::timeout(
            STUB_TIMEOUT,
            stream.async_io(Interest::READABLE, || {
                recv_fds(stream.as_raw_fd(), &mut buf)
            }),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stub recv timed out"))??;
        assert_eq!(read, 1, "protect client must send 1-byte marker");
        assert_eq!(buf[0], 0x01, "protect marker byte must be 0x01");
        assert_eq!(fds.len(), 1, "protect client must pass exactly one fd");
        if let Some(expected_addr) = expected_local_addr {
            let received = UdpSocket::from(fds.into_iter().next().expect("received fd"));
            assert_eq!(received.local_addr()?, expected_addr);
        }
        stream.write_all(&[verdict]).await?;
        Ok(())
    })
}

#[tokio::test]
async fn async_and_sync_client_forward_fd_and_propagate_allow_deny_and_validation() -> io::Result<()>
{
    let temp = tempfile::tempdir()?;
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    let expected_addr = sock.local_addr()?;

    // Async allow path verifies marker byte and exact kernel socket identity.
    let async_allow_path = temp.path().join("async-allow.sock");
    let listener = UnixListener::bind(&async_allow_path)?;
    let stub = spawn_protect_stub(listener, 0x01, Some(expected_addr));
    SocketProtectClient::new(&async_allow_path)
        .protect_raw_fd(sock.as_raw_fd())
        .await?;
    stub.await.expect("join async allow stub")?;

    // Async deny verdict must return PermissionDenied.
    let async_deny_path = temp.path().join("async-deny.sock");
    let listener = UnixListener::bind(&async_deny_path)?;
    let stub = spawn_protect_stub(listener, 0x00, Some(expected_addr));
    let deny_err = SocketProtectClient::new(&async_deny_path)
        .protect_raw_fd(sock.as_raw_fd())
        .await
        .expect_err("deny verdict must fail");
    assert_eq!(deny_err.kind(), io::ErrorKind::PermissionDenied);
    stub.await.expect("join async deny stub")?;

    // Sync allow path verifies marker byte and kernel socket identity.
    let sync_allow_path = temp.path().join("sync-allow.sock");
    let listener = UnixListener::bind(&sync_allow_path)?;
    let stub = spawn_protect_stub(listener, 0x01, Some(expected_addr));
    let raw_fd = sock.as_raw_fd();
    let client_path = sync_allow_path.clone();
    tokio::task::spawn_blocking(move || {
        SocketProtectClient::new(&client_path).protect_raw_fd_sync(raw_fd)
    })
    .await
    .expect("join sync allow")?;
    stub.await.expect("join sync allow stub")?;

    // Sync deny verdict must NOT be swallowed by protect_if_active_sync.
    let sync_deny_path = temp.path().join("sync-deny.sock");
    let listener = UnixListener::bind(&sync_deny_path)?;
    let stub = spawn_protect_stub(listener, 0x00, Some(expected_addr));
    let client_path = sync_deny_path.clone();
    let sync_deny_err = tokio::task::spawn_blocking(move || {
        SocketProtectClient::new(&client_path).protect_if_active_sync(raw_fd)
    })
    .await
    .expect("join sync deny")
    .expect_err("protect_if_active_sync must not swallow PermissionDenied");
    assert_eq!(sync_deny_err.kind(), io::ErrorKind::PermissionDenied);
    stub.await.expect("join sync deny stub")?;

    // Negative fd must fail with InvalidInput before connecting.
    let async_neg = SocketProtectClient::new(&async_allow_path)
        .protect_raw_fd(-1)
        .await
        .expect_err("negative fd must fail async");
    assert_eq!(async_neg.kind(), io::ErrorKind::InvalidInput);
    let sync_neg = SocketProtectClient::new(&sync_allow_path)
        .protect_raw_fd_sync(-1)
        .expect_err("negative fd must fail sync");
    assert_eq!(sync_neg.kind(), io::ErrorKind::InvalidInput);
    Ok(())
}

#[tokio::test]
async fn inactive_and_stale_protect_sockets_allow_direct_use_and_dialer_protects_udp()
-> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let sock = UdpSocket::bind("127.0.0.1:0")?;

    // Missing socket: raw returns NotFound, protect_if_active_sync allows direct use.
    let missing = temp.path().join("missing.sock");
    let missing_err = SocketProtectClient::new(&missing)
        .protect_raw_fd_sync(sock.as_raw_fd())
        .expect_err("missing socket must return NotFound");
    assert_eq!(missing_err.kind(), io::ErrorKind::NotFound);
    SocketProtectClient::new(&missing).protect_if_active_sync(sock.as_raw_fd())?;

    // Stale socket file with no listener: raw returns ConnectionRefused, protect_if_active_sync allows.
    let stale = temp.path().join("stale.sock");
    {
        let _listener = std::os::unix::net::UnixListener::bind(&stale)?;
    }
    let stale_err = SocketProtectClient::new(&stale)
        .protect_raw_fd_sync(sock.as_raw_fd())
        .expect_err("stale socket must return ConnectionRefused");
    assert_eq!(stale_err.kind(), io::ErrorKind::ConnectionRefused);
    SocketProtectClient::new(&stale).protect_if_active_sync(sock.as_raw_fd())?;

    // ProtectedDialer::bind_udp_unspecified forwards the created UDP fd before binding.
    let dialer_path = temp.path().join("dialer.sock");
    let listener = UnixListener::bind(&dialer_path)?;
    let stub = spawn_protect_stub(listener, 0x01, None);
    let dialer = ProtectedDialer::new(Some(dialer_path));
    let bound = dialer.bind_udp_unspecified(false).await?;
    assert!(bound.local_addr()?.port() > 0);
    stub.await.expect("join dialer stub")?;
    Ok(())
}
