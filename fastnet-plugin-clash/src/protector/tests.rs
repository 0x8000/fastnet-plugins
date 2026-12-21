#[cfg(unix)]
mod unix_tests {
    use std::io;
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::time::Duration;

    use tokio::io::{AsyncWriteExt, Interest};
    use tokio::net::UnixListener;

    use super::super::ClashSocketProtector;

    const STUB_TIMEOUT: Duration = Duration::from_secs(3);

    #[repr(C)]
    union CmsgSpace {
        buf: [u8; 64],
        align: libc::cmsghdr,
    }

    fn recv_one_fd(sock: RawFd, payload: &mut [u8]) -> io::Result<(usize, OwnedFd)> {
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        let mut cmsg_space = CmsgSpace { buf: [0u8; 64] };
        let mut msg = std::mem::MaybeUninit::<libc::msghdr>::zeroed();
        let msg_ptr = msg.as_mut_ptr();
        unsafe {
            (*msg_ptr).msg_iov = &mut iov;
            (*msg_ptr).msg_iovlen = 1;
            (*msg_ptr).msg_control = std::ptr::addr_of_mut!(cmsg_space.buf).cast();
            (*msg_ptr).msg_controllen = std::mem::size_of_val(&cmsg_space.buf) as _;
        }
        let read = loop {
            let rc = unsafe { libc::recvmsg(sock, msg_ptr, 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            break rc as usize;
        };
        let received_fd = unsafe {
            let mut found: Option<RawFd> = None;
            let cmsg = libc::CMSG_FIRSTHDR(msg_ptr);
            if !cmsg.is_null()
                && (*cmsg).cmsg_level == libc::SOL_SOCKET
                && (*cmsg).cmsg_type == libc::SCM_RIGHTS
            {
                let mut raw: RawFd = -1;
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    &mut raw as *mut RawFd as *mut u8,
                    std::mem::size_of::<RawFd>(),
                );
                if raw >= 0 {
                    found = Some(raw);
                }
            }
            found.map(|raw| OwnedFd::from_raw_fd(raw)).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing SCM_RIGHTS fd")
            })?
        };
        Ok((read, received_fd))
    }

    fn spawn_stub(
        listener: UnixListener,
        verdict: u8,
        expected_addr: SocketAddr,
    ) -> tokio::task::JoinHandle<io::Result<()>> {
        tokio::spawn(async move {
            let (mut stream, _) = tokio::time::timeout(STUB_TIMEOUT, listener.accept())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stub accept timed out"))??;
            let mut buf = [0u8; 16];
            let (read, fd) = tokio::time::timeout(
                STUB_TIMEOUT,
                stream.async_io(Interest::READABLE, || {
                    recv_one_fd(stream.as_raw_fd(), &mut buf)
                }),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stub recv timed out"))??;
            assert_eq!(read, 1, "protector must send 1-byte marker");
            assert_eq!(buf[0], 0x01, "protector marker byte must be 0x01");
            let received = UdpSocket::from(fd);
            assert_eq!(received.local_addr()?, expected_addr);
            stream.write_all(&[verdict]).await?;
            Ok(())
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn protector_forwards_fd_over_scm_rights_handles_deny_and_allows_offline_vpn()
    -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let sock = UdpSocket::bind("127.0.0.1:0")?;
        let expected_addr = sock.local_addr()?;
        let raw_fd = sock.as_raw_fd();

        // Missing socket: VPN offline -> direct socket allowed.
        let missing_path = temp.path().join("offline.sock");
        let offline = ClashSocketProtector::new(missing_path.clone());
        assert_eq!(offline.socket_path(), missing_path.as_path());
        offline.protect_fd(raw_fd)?;

        // Stale socket with no listener -> ConnectionRefused treated as inactive.
        let stale_path = temp.path().join("stale.sock");
        {
            let _listener = std::os::unix::net::UnixListener::bind(&stale_path)?;
        }
        ClashSocketProtector::new(&stale_path).protect_fd(raw_fd)?;

        // Active allow verdict directly invoked inside a MultiThread Tokio runtime,
        // exercising ClashSocketProtector's block_in_place branch.
        let allow_path = temp.path().join("active-allow.sock");
        let allow_listener = UnixListener::bind(&allow_path)?;
        let allow_stub = spawn_stub(allow_listener, 0x01, expected_addr);
        ClashSocketProtector::new(&allow_path).protect_fd(raw_fd)?;
        allow_stub.await.expect("join allow stub")?;

        // Active deny verdict must surface PermissionDenied instead of falling back.
        let deny_path = temp.path().join("active-deny.sock");
        let deny_listener = UnixListener::bind(&deny_path)?;
        let deny_stub = spawn_stub(deny_listener, 0x00, expected_addr);
        let deny_err = ClashSocketProtector::new(&deny_path)
            .protect_fd(raw_fd)
            .expect_err("deny verdict must return PermissionDenied");
        assert_eq!(deny_err.kind(), io::ErrorKind::PermissionDenied);
        deny_stub.await.expect("join deny stub")?;
        Ok(())
    }
}
