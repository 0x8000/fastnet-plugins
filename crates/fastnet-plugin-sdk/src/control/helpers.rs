use std::net::IpAddr;

/// Reusable input parsing and status-code helpers for `ConnectorPluginControl` handlers.
pub struct ConnectorControlHelpers;

impl ConnectorControlHelpers {
    /// Parses an optional IP address from a control RPC request.
    ///
    /// Returns `Ok(None)` when `raw` is `None` or whitespace-only, `Ok(Some(ip))` for a valid
    /// IPv4/IPv6 literal, and HTTP `400 Bad Request` for a non-empty malformed address.
    pub fn parse_optional_ip(raw: Option<&str>) -> xidl_rust_axum::Result<Option<IpAddr>> {
        let Some(trimmed) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(None);
        };
        let ip = trimmed.parse::<IpAddr>().map_err(|error| {
            xidl_rust_axum::Error::new(400, format!("invalid IP address {trimmed:?}: {error}"))
        })?;
        Ok(Some(ip))
    }

    /// Parses a required IP address from a control RPC request, returning HTTP `400 Bad Request`
    /// when empty or malformed.
    pub fn parse_required_ip(raw: &str) -> xidl_rust_axum::Result<IpAddr> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(xidl_rust_axum::Error::new(
                400,
                "IP address must not be empty",
            ));
        }
        trimmed.parse::<IpAddr>().map_err(|error| {
            xidl_rust_axum::Error::new(400, format!("invalid IP address {trimmed:?}: {error}"))
        })
    }

    /// Returns a standard HTTP `501 Not Implemented` error for unsupported connector capabilities.
    pub fn unsupported_capability(msg: &str) -> xidl_rust_axum::Error {
        xidl_rust_axum::Error::new(501, msg.to_string())
    }

    /// Returns an HTTP `400 Bad Request` error carrying a descriptive validation failure message.
    pub fn bad_request(msg: impl Into<String>) -> xidl_rust_axum::Error {
        xidl_rust_axum::Error::new(400, msg.into())
    }
}
