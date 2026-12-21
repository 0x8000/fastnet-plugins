//! Plugin-side socket-protection client for external connector plugins.
//!
//! On platforms such as Android, the host VPN service listens on a Unix socket
//! whose path arrives in [`PROTECT_PATH_ENV`]. The plugin sends outbound socket
//! descriptors with `SCM_RIGHTS` via [`SocketProtectClient`] before connecting.

mod client;
#[cfg(unix)]
mod cmsg;
mod dialer;
mod http_client;
mod http_request;
mod http_response;
mod loopback_auth;
#[cfg(test)]
mod tests;
mod tls;

pub use client::*;
pub use dialer::*;
pub use http_client::*;
pub use http_request::*;
pub use http_response::*;
pub use loopback_auth::*;
pub use tls::*;

/// Environment variable carrying the Unix socket path of the host VPN protect service.
pub const PROTECT_PATH_ENV: &str = "FASTNET_PROTECT_PATH";
