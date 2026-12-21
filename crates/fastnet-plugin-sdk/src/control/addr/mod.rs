#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::PathBuf;

/// Bind target parsed from `FASTNET_PLUGIN_CONTROL_ADDR` / `--control-addr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginControlAddr {
    /// Loopback TCP listener (`127.0.0.1:<port>` or `[::1]:<port>`).
    Tcp(SocketAddr),
    /// Local Unix domain socket listener (`unix:///path/to/plugin.sock`).
    Unix(PathBuf),
}

impl PluginControlAddr {
    /// Parses a control endpoint specification into a typed listener address.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            anyhow::bail!("plugin control address must not be empty");
        }
        // Matches Unix domain socket URIs such as `unix:///tmp/fastnet-plugin.sock`
        // and captures the absolute filesystem socket path.
        if let Some(caps) = lazy_regex::regex!(r"^unix://(/.+)$").captures(trimmed)
            && let Some(path_match) = caps.get(1)
        {
            return Ok(Self::Unix(PathBuf::from(path_match.as_str())));
        }
        // Matches loopback TCP endpoints with or without an HTTP scheme prefix such as
        // `127.0.0.1:18201` or `[::1]:18201` and captures the `host:port` authority.
        if let Some(caps) = lazy_regex::regex!(r"^(?:https?://)?((?:\[[\da-fA-F:]+\]|[\d.]+):\d+)$")
            .captures(trimmed)
            && let Some(host_port) = caps.get(1)
        {
            let addr: SocketAddr = host_port.as_str().parse().map_err(|error| {
                anyhow::anyhow!("parse plugin control TCP address {trimmed:?}: {error}")
            })?;
            if !addr.ip().is_loopback() {
                anyhow::bail!(
                    "refusing to bind plugin control server on non-loopback address {addr}"
                );
            }
            return Ok(Self::Tcp(addr));
        }
        anyhow::bail!(
            "invalid plugin control address {trimmed:?}: expected unix:///path or 127.0.0.1:<port>"
        )
    }
}
