use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use url::Url;

use super::{BoxedByteStream, SocketProtectClient, VerifiedTls};

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectScope {
    Any,
    LoopbackOnly,
    PublicOnly,
}

/// Outbound network dialer that exempts every physical TCP and UDP descriptor
/// from VPN capture via [`SocketProtectClient`] when `protect_path` is configured.
#[derive(Debug, Clone, Default)]
pub struct ProtectedDialer {
    protect: Option<SocketProtectClient>,
}

impl ProtectedDialer {
    /// Creates a dialer using an optional Unix socket path for Android `VpnService.protect`.
    pub fn new(protect_path: Option<PathBuf>) -> Self {
        Self {
            protect: protect_path.map(SocketProtectClient::new),
        }
    }

    /// Creates a dialer configured from the `FASTNET_PROTECT_PATH` environment variable.
    pub fn from_env() -> Self {
        Self {
            protect: SocketProtectClient::from_env(),
        }
    }

    /// Returns whether `host` refers to `localhost` or a loopback IPv4/IPv6 literal.
    pub fn is_loopback_host(host: &str) -> bool {
        let stripped = Self::host_without_brackets(host);
        stripped.eq_ignore_ascii_case("localhost")
            || stripped
                .parse::<IpAddr>()
                .is_ok_and(|addr| addr.is_loopback())
    }

    /// Returns whether `ip` is a globally routable public IP address.
    ///
    /// Rejects loopback, RFC 1918 private, IPv6 ULA (`fc00::/7`), link-local
    /// (`169.254.0.0/16`, `fe80::/10`), site-local (`fec0::/10`), CGNAT (`100.64.0.0/10`),
    /// benchmark (`198.18.0.0/15`), unspecified (`0.0.0.0/8`, `::`), broadcast/reserved
    /// (`240.0.0.0/4`), multicast, and IPv4-mapped/IPv4-compatible/NAT64 IPv6 equivalents.
    pub fn is_public_ip(ip: IpAddr) -> bool {
        fn is_public_ipv4(v4: Ipv4Addr) -> bool {
            let octets = v4.octets();
            let is_this_network = octets[0] == 0;
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            let is_benchmark = octets[0] == 198 && matches!(octets[1], 18 | 19);
            let is_reserved = octets[0] >= 240;
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_this_network
                || is_cgnat
                || is_benchmark
                || is_reserved)
        }

        match ip {
            IpAddr::V4(v4) => is_public_ipv4(v4),
            IpAddr::V6(v6) => {
                let segments = v6.segments();
                if v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || (segments[0] & 0xffc0) == 0xfec0
                    || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 1)
                {
                    return false;
                }
                if let [0x0064, 0xff9b, 0, 0, 0, 0, hi, lo] = segments {
                    let embedded = Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
                    return is_public_ipv4(embedded);
                }
                if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                    return is_public_ipv4(v4);
                }
                true
            }
        }
    }

    /// Resolves `host:port` (short-circuiting IP literals) and establishes a protected [`TcpStream`].
    pub async fn connect_tcp(&self, host: &str, port: u16) -> anyhow::Result<TcpStream> {
        self.connect_tcp_with_scope(host, port, ConnectScope::Any)
            .await
    }

    /// Resolves `host:port`, requires every resolved address to be a public IP, and establishes a
    /// protected [`TcpStream`] directly to the validated socket address.
    pub async fn connect_tcp_public_only(
        &self,
        host: &str,
        port: u16,
    ) -> anyhow::Result<TcpStream> {
        self.connect_tcp_with_scope(host, port, ConnectScope::PublicOnly)
            .await
    }

    /// Opens a verified TLS stream for `https://` URLs, or a loopback-only plain TCP stream for `http://`.
    pub async fn open_http(&self, url: &Url, tls: VerifiedTls) -> anyhow::Result<BoxedByteStream> {
        self.open_http_with_scope(url, tls, false).await
    }

    /// Opens a verified TLS stream for `https://` URLs whose resolved targets are all public IPs.
    pub async fn open_http_public_only(
        &self,
        url: &Url,
        tls: VerifiedTls,
    ) -> anyhow::Result<BoxedByteStream> {
        self.open_http_with_scope(url, tls, true).await
    }

    async fn open_http_with_scope(
        &self,
        url: &Url,
        tls: VerifiedTls,
        public_hosts_only: bool,
    ) -> anyhow::Result<BoxedByteStream> {
        let host = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("HTTP URL missing host"))?;
        let (use_tls, scope) = match url.scheme() {
            "https" => (
                true,
                if public_hosts_only {
                    ConnectScope::PublicOnly
                } else {
                    ConnectScope::Any
                },
            ),
            "http" if public_hosts_only => {
                anyhow::bail!(
                    "refusing insecure cleartext http:// connection to host {host:?} when public_hosts_only is enabled"
                )
            }
            "http" if Self::is_loopback_host(host) => (false, ConnectScope::LoopbackOnly),
            "http" => {
                anyhow::bail!(
                    "refusing insecure cleartext http:// connection to non-loopback host {host:?}"
                )
            }
            other => anyhow::bail!("unsupported HTTP URL scheme {other:?}"),
        };
        let port = url.port().unwrap_or(if use_tls { 443 } else { 80 });
        let tcp = self.connect_tcp_with_scope(host, port, scope).await?;
        if !use_tls {
            return Ok(Box::new(tcp));
        }
        let connector = tls.cached().await?;
        VerifiedTls::wrap(&connector, host, tcp).await
    }

    async fn connect_tcp_with_scope(
        &self,
        host: &str,
        port: u16,
        scope: ConnectScope,
    ) -> anyhow::Result<TcpStream> {
        if scope == ConnectScope::PublicOnly && Self::is_loopback_host(host) {
            anyhow::bail!("refusing non-public TCP connection to loopback host {host:?}");
        }
        let stripped = Self::host_without_brackets(host);
        let stream = if let Ok(ip) = stripped.parse::<IpAddr>() {
            let addr = SocketAddr::new(ip, port);
            Self::validate_addrs_for_scope(host, &[addr], scope)?;
            self.connect_tcp_addr(addr).await?
        } else {
            let addresses: Vec<SocketAddr> =
                tokio::time::timeout(DNS_LOOKUP_TIMEOUT, lookup_host((stripped, port)))
                    .await
                    .map_err(|_| anyhow::anyhow!("DNS resolution for {stripped}:{port} timed out"))?
                    .map_err(|error| anyhow::anyhow!("resolve {stripped}:{port}: {error}"))?
                    .collect();
            if addresses.is_empty() {
                anyhow::bail!("DNS resolution returned zero addresses for {stripped}:{port}");
            }
            Self::validate_addrs_for_scope(host, &addresses, scope)?;

            let mut iter = addresses.into_iter();
            let first = iter.next().ok_or_else(|| {
                anyhow::anyhow!("DNS resolution returned zero addresses for {stripped}:{port}")
            })?;
            let mut connection = self.connect_tcp_addr(first).await;
            for addr in iter {
                if connection.is_ok() {
                    break;
                }
                connection = self.connect_tcp_addr(addr).await;
            }
            connection?
        };
        if scope != ConnectScope::Any {
            let peer = stream.peer_addr().map_err(|error| {
                anyhow::anyhow!("inspect resolved peer address for host {host:?}: {error}")
            })?;
            Self::validate_addrs_for_scope(host, &[peer], scope)?;
        }
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    fn validate_addrs_for_scope(
        host: &str,
        addrs: &[SocketAddr],
        scope: ConnectScope,
    ) -> anyhow::Result<()> {
        match scope {
            ConnectScope::Any => Ok(()),
            ConnectScope::LoopbackOnly => Self::ensure_cleartext_loopback_addrs(host, addrs),
            ConnectScope::PublicOnly => Self::ensure_public_addrs(host, addrs),
        }
    }

    pub(super) fn ensure_cleartext_loopback_addrs(
        host: &str,
        addrs: &[SocketAddr],
    ) -> anyhow::Result<()> {
        if addrs.is_empty() {
            anyhow::bail!(
                "refusing insecure cleartext http:// connection to host {host:?}: resolved zero addresses"
            );
        }
        for addr in addrs {
            if !addr.ip().is_loopback() {
                anyhow::bail!(
                    "refusing insecure cleartext http:// connection to resolved non-loopback address {addr} for host {host:?}"
                );
            }
        }
        Ok(())
    }

    pub(super) fn ensure_public_addrs(host: &str, addrs: &[SocketAddr]) -> anyhow::Result<()> {
        if addrs.is_empty() {
            anyhow::bail!(
                "refusing non-public connection to host {host:?}: resolved zero addresses"
            );
        }
        for addr in addrs {
            if !Self::is_public_ip(addr.ip()) {
                anyhow::bail!(
                    "refusing connection to resolved non-public address {addr} for host {host:?}"
                );
            }
        }
        Ok(())
    }

    /// Connects a protected non-blocking [`TcpStream`] to an explicit [`SocketAddr`].
    pub async fn connect_tcp_addr(&self, target: SocketAddr) -> anyhow::Result<TcpStream> {
        let domain = match target {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        sock.set_nonblocking(true)?;
        self.protect_socket(&sock).await?;

        fn is_connect_in_progress(err: &io::Error) -> bool {
            #[cfg(unix)]
            const IN_PROGRESS: i32 = libc::EINPROGRESS;
            #[cfg(windows)]
            const IN_PROGRESS: i32 = 10035;

            err.kind() == io::ErrorKind::WouldBlock
                || err.kind() == io::ErrorKind::Interrupted
                || err.raw_os_error() == Some(IN_PROGRESS)
        }

        match sock.connect(&SockAddr::from(target)) {
            Ok(()) => {}
            Err(err) if is_connect_in_progress(&err) => {}
            Err(err) => return Err(err.into()),
        }

        let std_stream: std::net::TcpStream = sock.into();
        let stream = TcpStream::from_std(std_stream)?;
        tokio::time::timeout(TCP_CONNECT_TIMEOUT, stream.writable())
            .await
            .map_err(|_| anyhow::anyhow!("TCP connect to {target} timed out"))??;
        if let Some(err) = stream.take_error()? {
            return Err(err.into());
        }
        Ok(stream)
    }

    /// Binds a protected IPv6-only or IPv4 non-blocking [`UdpSocket`] for WireGuard/Disco/STUN.
    pub async fn bind_udp_unspecified(&self, ipv6: bool) -> anyhow::Result<UdpSocket> {
        let (domain, bind_addr) = if ipv6 {
            (
                Domain::IPV6,
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            )
        } else {
            (
                Domain::IPV4,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if ipv6 {
            let _ = sock.set_only_v6(true);
        }
        sock.set_nonblocking(true)?;
        self.protect_socket(&sock).await?;
        sock.bind(&SockAddr::from(bind_addr))?;

        let std_udp: std::net::UdpSocket = sock.into();
        Ok(UdpSocket::from_std(std_udp)?)
    }

    async fn protect_socket(&self, sock: &Socket) -> io::Result<()> {
        let Some(ref client) = self.protect else {
            return Ok(());
        };
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            match client.protect_raw_fd(sock.as_raw_fd()).await {
                Ok(()) => {}
                // When Android VpnService is stopped, the protect Unix socket is unlinked;
                // no VPN route capture is active, so direct dialing is safe.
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
                }
                Err(err) => return Err(err),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (client, sock);
        }
        Ok(())
    }

    pub(super) fn host_without_brackets(host: &str) -> &str {
        let trimmed = host.trim();
        // Matches a bracketed IPv6 host literal such as `[::1]` or `[2001:db8::1]`
        // and captures the inner address without surrounding brackets.
        lazy_regex::regex!(r"^\[([^\[\]]+)\]$")
            .captures(trimmed)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str())
            .unwrap_or(trimmed)
    }
}
