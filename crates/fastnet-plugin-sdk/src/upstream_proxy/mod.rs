#[cfg(test)]
mod tests;

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;

/// Transport scheme for a TCP [`UpstreamProxyAddr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamProxyScheme {
    /// `socks5://` (or bare `<ip>:<port>`).
    Socks5,
    /// `socks5h://` (SOCKS5 with remote DNS resolution).
    Socks5h,
    /// `http://` proxy endpoint.
    Http,
    /// `https://` proxy endpoint.
    Https,
}

impl UpstreamProxyScheme {
    /// Returns the lowercase canonical URI scheme string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    fn parse_scheme(raw: &str) -> anyhow::Result<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "socks5" => Ok(Self::Socks5),
            "socks5h" => Ok(Self::Socks5h),
            "http" => Ok(Self::Http),
            "https" => Ok(Self::Https),
            other => anyhow::bail!("unsupported upstream proxy scheme {other:?}"),
        }
    }
}

/// Canonical validated upstream proxy address shared across plugins and the target gateway.
///
/// Accepts `socks5://[user:pass@]<ip>:<port>`, `socks5h://[user:pass@]<ip>:<port>`,
/// `http://[user:pass@]<ip>:<port>`, `https://[user:pass@]<ip>:<port>`, bare `<ip>:<port>`,
/// `unix:///abs/path`, and `socks5+unix:///abs/path`, enforcing strict `SocketAddr` parsing,
/// non-zero TCP ports, and RFC 1929 byte bounds on SOCKS5 credentials.
#[derive(Clone, PartialEq, Eq)]
pub enum UpstreamProxyAddr {
    /// TCP upstream proxy with a validated non-zero port and optional credentials.
    Tcp {
        /// Proxy URI scheme.
        scheme: UpstreamProxyScheme,
        /// Validated IPv4 or IPv6 socket address with `port > 0`.
        addr: SocketAddr,
        /// Optional `(username, password)` credentials.
        credentials: Option<(String, String)>,
    },
    /// Local Unix domain socket upstream proxy (`unix:///path` or `socks5+unix:///path`).
    Unix(PathBuf),
}

impl UpstreamProxyAddr {
    /// Redacts any embedded password inside a proxy URI string for safe error reporting.
    pub fn redact_uri_password(input: &str) -> String {
        // Matches `scheme://user:password@rest` for socks5, socks5h, http, or https URIs
        // so error messages never expose plaintext credentials.
        lazy_regex::regex!(r"(?i)^((?:socks5h?|https?)://[^:@/\s]+:)([^@/\s]+)(@.+)$")
            .replace(input.trim(), "${1}***${3}")
            .into_owned()
    }

    /// Parses and strictly validates an upstream proxy URI.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        fn parse_socket_addr(raw: &str, host_port: &str) -> anyhow::Result<SocketAddr> {
            let addr: SocketAddr = host_port.parse().map_err(|error| {
                anyhow::anyhow!(
                    "invalid upstream proxy {:?}: invalid socket address: {error}",
                    UpstreamProxyAddr::redact_uri_password(raw)
                )
            })?;
            if addr.port() == 0 {
                anyhow::bail!(
                    "invalid upstream proxy {:?}: proxy port must be non-zero",
                    UpstreamProxyAddr::redact_uri_password(raw)
                );
            }
            Ok(addr)
        }

        let trimmed = raw.trim();
        if trimmed.is_empty() {
            anyhow::bail!("invalid upstream proxy: proxy URI must not be empty");
        }

        // Matches Unix domain socket proxy URIs such as `unix:///tmp/plugin.sock` or
        // `socks5+unix:///var/run/plugin.sock` with a non-empty absolute path and no control chars.
        if let Some((_, path_str)) =
            lazy_regex::regex_captures!(r"(?i)^(?:socks5\+unix|unix)://(/[^\x00\r\n]+)$", trimmed)
        {
            if path_str.len() <= 1 {
                anyhow::bail!(
                    "invalid upstream proxy {trimmed:?}: Unix socket path must not be root `/`"
                );
            }
            return Ok(Self::Unix(PathBuf::from(path_str)));
        }

        // Matches authenticated proxy URIs with IPv4 or bracketed IPv6 socket addresses such as
        // `socks5://user:pass@127.0.0.1:1080`, `socks5h://u:p@[::1]:1080`,
        // `http://user:pass@127.0.0.1:8080`, or `https://user:pass@[::1]:8443`.
        if let Some((_, scheme_raw, user, pass, host_port)) = lazy_regex::regex_captures!(
            r"(?i)^(socks5h?|https?)://([^:@/\s]+):([^@/\s]+)@(\[[\da-fA-F:]+\]:\d+|[\d.]+:\d+)$",
            trimmed
        ) {
            let scheme = UpstreamProxyScheme::parse_scheme(scheme_raw)?;
            if matches!(
                scheme,
                UpstreamProxyScheme::Socks5 | UpstreamProxyScheme::Socks5h
            ) && (u8::try_from(user.len()).is_err() || u8::try_from(pass.len()).is_err())
            {
                anyhow::bail!(
                    "invalid upstream proxy {:?}: SOCKS5 username and password must be 1..=255 bytes",
                    Self::redact_uri_password(raw)
                );
            }
            let addr = parse_socket_addr(raw, host_port)?;
            return Ok(Self::Tcp {
                scheme,
                addr,
                credentials: Some((user.to_string(), pass.to_string())),
            });
        }

        // Matches unauthenticated proxy URIs and bare socket addresses such as
        // `socks5://127.0.0.1:1080`, `socks5h://[::1]:1080`, `http://127.0.0.1:8080`,
        // `https://[::1]:8443`, `127.0.0.1:1080`, or `[::1]:1080`.
        if let Some((_, scheme_raw, host_port)) = lazy_regex::regex_captures!(
            r"(?i)^(?:(socks5h?|https?)://)?(\[[\da-fA-F:]+\]:\d+|[\d.]+:\d+)$",
            trimmed
        ) {
            let scheme = if scheme_raw.is_empty() {
                UpstreamProxyScheme::Socks5
            } else {
                UpstreamProxyScheme::parse_scheme(scheme_raw)?
            };
            let addr = parse_socket_addr(raw, host_port)?;
            return Ok(Self::Tcp {
                scheme,
                addr,
                credentials: None,
            });
        }

        anyhow::bail!(
            "invalid upstream proxy {:?}: expected socks5://[user:pass@]<ip>:<port>, \
             http://[user:pass@]<ip>:<port>, or unix:///path",
            Self::redact_uri_password(raw)
        )
    }

    /// Formats the proxy into a redacted URI suitable for logs and diagnostics.
    pub fn to_redacted_uri(&self) -> String {
        match self {
            Self::Tcp {
                scheme,
                addr,
                credentials: None,
            } => format!("{}://{addr}", scheme.as_str()),
            Self::Tcp {
                scheme,
                addr,
                credentials: Some((user, _)),
            } => format!("{}://{user}:***@{addr}", scheme.as_str()),
            Self::Unix(path) => format!("socks5+unix://{}", path.display()),
        }
    }
}

impl fmt::Debug for UpstreamProxyAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp {
                scheme,
                addr,
                credentials,
            } => f
                .debug_struct("Tcp")
                .field("scheme", scheme)
                .field("addr", addr)
                .field(
                    "credentials",
                    &credentials.as_ref().map(|(user, _)| (user, "[REDACTED]")),
                )
                .finish(),
            Self::Unix(path) => f.debug_tuple("Unix").field(path).finish(),
        }
    }
}

impl fmt::Display for UpstreamProxyAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_redacted_uri())
    }
}

impl FromStr for UpstreamProxyAddr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}
