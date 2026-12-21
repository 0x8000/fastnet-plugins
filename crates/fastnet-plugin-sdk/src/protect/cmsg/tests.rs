use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use super::{recv_fds, send_fds};

#[test]
fn round_trips_payload_without_descriptors() {
    let (left, right) = UnixStream::pair().expect("create unix stream pair");
    let sent = send_fds(left.as_raw_fd(), b"hello", &[]).expect("send payload without fds");
    assert_eq!(sent, 5);

    let mut buf = [0u8; 16];
    let (read, fds) = recv_fds(right.as_raw_fd(), &mut buf).expect("recv payload without fds");
    assert_eq!(&buf[..read], b"hello");
    assert!(fds.is_empty());
}

#[test]
fn round_trips_payload_with_descriptor_and_sets_cloexec() {
    let (left, right) = UnixStream::pair().expect("create unix stream pair");
    let (pipe_a, _pipe_b) = UnixStream::pair().expect("create descriptor pair");
    let sent = send_fds(left.as_raw_fd(), b"fd", &[pipe_a.as_raw_fd()]).expect("send payload");
    assert_eq!(sent, 2);

    let mut buf = [0u8; 16];
    let (read, fds) = recv_fds(right.as_raw_fd(), &mut buf).expect("recv payload with fd");
    assert_eq!(&buf[..read], b"fd");
    assert_eq!(fds.len(), 1);

    let flags = unsafe { libc::fcntl(fds[0].as_raw_fd(), libc::F_GETFD) };
    assert!(flags >= 0, "fcntl(F_GETFD) must succeed");
    assert_ne!(
        flags & libc::FD_CLOEXEC,
        0,
        "received SCM_RIGHTS descriptor must carry FD_CLOEXEC"
    );
}

#[test]
fn recv_fds_rejects_truncated_ancillary_control_data() {
    #[repr(C)]
    union LargeCmsgBuffer {
        buf: [u8; 256],
        align: libc::cmsghdr,
    }

    let (left, right) = UnixStream::pair().expect("create unix stream pair");
    let (seed_a, _seed_b) = UnixStream::pair().expect("create seed descriptor");
    let raw_fds = [seed_a.as_raw_fd(); 20];
    let fd_bytes = std::mem::size_of_val(&raw_fds);

    let payload = [0x42u8];
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast::<libc::c_void>().cast_mut(),
        iov_len: payload.len(),
    };
    let mut cmsg_space = LargeCmsgBuffer { buf: [0u8; 256] };
    let mut msg = std::mem::MaybeUninit::<libc::msghdr>::zeroed();
    let msg_ptr = msg.as_mut_ptr();
    unsafe {
        let cmsg_len = libc::CMSG_LEN(fd_bytes as u32);
        let cmsg_space_len = libc::CMSG_SPACE(fd_bytes as u32);
        (*msg_ptr).msg_iov = &mut iov;
        (*msg_ptr).msg_iovlen = 1;
        (*msg_ptr).msg_control = std::ptr::addr_of_mut!(cmsg_space.buf).cast();
        (*msg_ptr).msg_controllen = cmsg_space_len as _;
        let cmsg = libc::CMSG_FIRSTHDR(msg_ptr);
        assert!(!cmsg.is_null());
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = cmsg_len as _;
        std::ptr::copy_nonoverlapping(
            raw_fds.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            fd_bytes,
        );
        let rc = libc::sendmsg(left.as_raw_fd(), msg_ptr, 0);
        assert_eq!(rc, 1, "sendmsg with 20 fds must succeed");
    }

    let mut recv_buf = [0u8; 16];
    let err = recv_fds(right.as_raw_fd(), &mut recv_buf)
        .expect_err("truncated ancillary control payload must return InvalidData");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("MSG_CTRUNC"));
}

#[test]
fn send_fds_rejects_empty_payload_negative_fds_and_oversized_batches() {
    let (left, _right) = UnixStream::pair().expect("create unix stream pair");
    let (pipe_a, _pipe_b) = UnixStream::pair().expect("create descriptor pair");

    let empty_err = send_fds(left.as_raw_fd(), b"", &[pipe_a.as_raw_fd()])
        .expect_err("empty payload with fds must fail");
    assert_eq!(empty_err.kind(), io::ErrorKind::InvalidInput);
    assert!(
        empty_err.to_string().contains("at least one payload byte"),
        "{empty_err}"
    );

    let neg_err = send_fds(left.as_raw_fd(), b"x", &[-1]).expect_err("negative fd must fail");
    assert_eq!(neg_err.kind(), io::ErrorKind::InvalidInput);
    assert!(neg_err.to_string().contains("non-negative"), "{neg_err}");

    let too_many = [pipe_a.as_raw_fd(); 32];
    let oversize_err =
        send_fds(left.as_raw_fd(), b"x", &too_many).expect_err("oversized fd batch must fail");
    assert_eq!(oversize_err.kind(), io::ErrorKind::InvalidInput);
    assert!(
        oversize_err.to_string().contains("exceeds"),
        "{oversize_err}"
    );
}
