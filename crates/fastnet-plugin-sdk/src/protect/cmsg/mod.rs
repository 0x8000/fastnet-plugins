//! Shared Unix ancillary-data helpers for descriptor passing.

use std::io;
use std::os::fd::{AsRawFd, RawFd};
#[cfg(test)]
use std::os::fd::{FromRawFd, OwnedFd};

use tokio::io::Interest;
use tokio::net::UnixStream;

#[cfg(test)]
mod tests;

const CMSG_BUFFER_LEN: usize = 64;

#[cfg(all(
    test,
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    )
))]
const RECVMSG_CLOEXEC_FLAG: libc::c_int = libc::MSG_CMSG_CLOEXEC;

#[cfg(all(
    test,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))
))]
const RECVMSG_CLOEXEC_FLAG: libc::c_int = 0;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
))]
const SENDMSG_NOSIGNAL_FLAG: libc::c_int = libc::MSG_NOSIGNAL;

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
)))]
const SENDMSG_NOSIGNAL_FLAG: libc::c_int = 0;

#[repr(C)]
union CmsgBuffer {
    buf: [u8; CMSG_BUFFER_LEN],
    align: libc::cmsghdr,
}

/// Sends `data` along with optional `SCM_RIGHTS` file descriptors over a Unix socket.
pub(super) fn send_fds(sock: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast::<libc::c_void>().cast_mut(),
        iov_len: data.len(),
    };
    let mut msg = std::mem::MaybeUninit::<libc::msghdr>::zeroed();
    let msg_ptr = msg.as_mut_ptr();
    unsafe {
        (*msg_ptr).msg_iov = &mut iov;
        (*msg_ptr).msg_iovlen = 1;
    }
    let mut cmsg_space = CmsgBuffer {
        buf: [0u8; CMSG_BUFFER_LEN],
    };
    if !fds.is_empty() {
        if data.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SCM_RIGHTS descriptor transfer requires at least one payload byte",
            ));
        }
        if fds.iter().any(|&fd| fd < 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SCM_RIGHTS file descriptors must be non-negative",
            ));
        }
        let fd_bytes = std::mem::size_of_val(fds);
        if fd_bytes > CMSG_BUFFER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("descriptor ancillary payload exceeds {CMSG_BUFFER_LEN} bytes"),
            ));
        }
        // SAFETY: `fd_bytes <= CMSG_BUFFER_LEN` fits in `u32`; `CMSG_LEN` and `CMSG_SPACE`
        // compute aligned ancillary buffer sizes.
        let cmsg_len = unsafe { libc::CMSG_LEN(fd_bytes as u32) };
        let cmsg_space_len = unsafe { libc::CMSG_SPACE(fd_bytes as u32) };
        if cmsg_space_len as usize > CMSG_BUFFER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("descriptor ancillary payload exceeds {CMSG_BUFFER_LEN} bytes"),
            ));
        }
        unsafe {
            (*msg_ptr).msg_control = std::ptr::addr_of_mut!(cmsg_space.buf).cast();
            (*msg_ptr).msg_controllen = cmsg_space_len as _;
            let cmsg = libc::CMSG_FIRSTHDR(msg_ptr);
            if cmsg.is_null() {
                return Err(io::Error::other(
                    "descriptor control header allocation failed",
                ));
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = cmsg_len as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                fd_bytes,
            );
        }
    }
    // SAFETY: `msghdr` and its ancillary buffer stay live for the `sendmsg` call.
    loop {
        let sent = unsafe { libc::sendmsg(sock, msg_ptr, SENDMSG_NOSIGNAL_FLAG) };
        if sent < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(sent as usize);
    }
}

/// Receives payload bytes and any attached `SCM_RIGHTS` file descriptors from a Unix socket.
#[cfg(test)]
pub(super) fn recv_fds(sock: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    fn set_cloexec(fd: &OwnedFd) -> io::Result<()> {
        let raw = fd.as_raw_fd();
        // SAFETY: `raw` is a valid owned file descriptor received from `recvmsg`.
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if (flags & libc::FD_CLOEXEC) == 0 {
            // SAFETY: setting `FD_CLOEXEC` only updates descriptor inheritance flags.
            let rc = unsafe { libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_space = CmsgBuffer {
        buf: [0u8; CMSG_BUFFER_LEN],
    };
    let mut msg = std::mem::MaybeUninit::<libc::msghdr>::zeroed();
    let msg_ptr = msg.as_mut_ptr();
    unsafe {
        (*msg_ptr).msg_iov = &mut iov;
        (*msg_ptr).msg_iovlen = 1;
        (*msg_ptr).msg_control = std::ptr::addr_of_mut!(cmsg_space.buf).cast();
        (*msg_ptr).msg_controllen = std::mem::size_of_val(&cmsg_space.buf) as _;
    }
    // SAFETY: `msghdr` references valid stack buffers during `recvmsg`.
    let bytes_read = loop {
        let rc = unsafe { libc::recvmsg(sock, msg_ptr, RECVMSG_CLOEXEC_FLAG) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break rc;
    };
    fn cmsg_len_to_usize(len: impl TryInto<usize>) -> usize {
        len.try_into().unwrap_or(usize::MAX)
    }

    let mut raw_received = Vec::new();
    let msg_flags = unsafe {
        let control_start = (*msg_ptr).msg_control as usize;
        let control_end =
            control_start.saturating_add(cmsg_len_to_usize((*msg_ptr).msg_controllen));
        let mut cmsg = libc::CMSG_FIRSTHDR(msg_ptr);
        while !cmsg.is_null() {
            let cmsg_addr = cmsg as usize;
            if cmsg_addr.saturating_add(std::mem::size_of::<libc::cmsghdr>()) > control_end {
                break;
            }
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let cmsg_end = cmsg_addr
                    .saturating_add(cmsg_len_to_usize((*cmsg).cmsg_len))
                    .min(control_end);
                let data_addr = libc::CMSG_DATA(cmsg) as usize;
                let payload_bytes = cmsg_end.saturating_sub(data_addr);
                for index in 0..payload_bytes / std::mem::size_of::<RawFd>() {
                    let mut fd: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        (data_addr + index * std::mem::size_of::<RawFd>()) as *const u8,
                        &mut fd as *mut RawFd as *mut u8,
                        std::mem::size_of::<RawFd>(),
                    );
                    if fd >= 0 {
                        raw_received.push(fd);
                    }
                }
            }
            let next = libc::CMSG_NXTHDR(msg_ptr, cmsg);
            if next.is_null() || (next as usize) <= cmsg_addr {
                break;
            }
            cmsg = next;
        }
        (*msg_ptr).msg_flags
    };
    if (msg_flags & libc::MSG_CTRUNC) != 0 {
        for fd in raw_received {
            unsafe {
                let _ = libc::close(fd);
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ancillary control message truncated (MSG_CTRUNC)",
        ));
    }
    let received: Vec<OwnedFd> = raw_received
        .into_iter()
        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
        .collect();
    for fd in &received {
        set_cloexec(fd)?;
    }
    Ok((bytes_read as usize, received))
}

const PROTECT_VERDICT_ALLOW: u8 = 0x01;
const PROTECT_VERDICT_DENY: u8 = 0x00;

pub(super) fn encode_verdict(allowed: bool) -> u8 {
    if allowed {
        PROTECT_VERDICT_ALLOW
    } else {
        PROTECT_VERDICT_DENY
    }
}

pub(super) fn decode_verdict(byte: u8) -> bool {
    byte == PROTECT_VERDICT_ALLOW
}

pub(super) async fn send_single_fd(stream: &UnixStream, fd: RawFd) -> io::Result<()> {
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket protect descriptor must be non-negative",
        ));
    }
    let marker = [PROTECT_VERDICT_ALLOW];
    let sent = stream
        .async_io(Interest::WRITABLE, || {
            send_fds(stream.as_raw_fd(), &marker, &[fd])
        })
        .await?;
    if sent != marker.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "socket protect stream closed before sending descriptor marker",
        ));
    }
    Ok(())
}
