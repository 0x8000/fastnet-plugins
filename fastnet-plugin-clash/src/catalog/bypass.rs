use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use url::Url;

use crate::profile::ClashSubscriptionFetcher;

/// Upper bound on physical-link bypass endpoints advertised by a single Clash profile.
pub const MAX_BYPASS_ENDPOINTS: usize = 64;

/// Filtered, bounded set of public physical-link bypass hostnames and IP literals.
#[derive(Default)]
pub(super) struct BypassEndpointSet {
    hosts: BTreeSet<String>,
}

impl BypassEndpointSet {
    pub(super) fn insert_host(&mut self, raw: &str) {
        let trimmed = raw.trim().trim_matches(['[', ']']);
        if trimmed.is_empty() || ClashSubscriptionFetcher::is_disallowed_host(trimmed) {
            return;
        }
        self.hosts.insert(trimmed.to_string());
    }

    pub(super) fn insert_nameserver(&mut self, entry: &str) {
        if let Some(host) = Self::extract_nameserver_host(entry) {
            self.insert_host(&host);
        }
    }

    pub(super) fn into_vec(self) -> Vec<String> {
        self.hosts.into_iter().take(MAX_BYPASS_ENDPOINTS).collect()
    }

    fn extract_nameserver_host(entry: &str) -> Option<String> {
        let trimmed = entry.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("system")
            || trimmed.to_ascii_lowercase().starts_with("dhcp://")
        {
            return None;
        }
        // Matches a Clash nameserver entry with optional `#PROXY` suffix such as
        // `https://dns.quad9.net/dns-query#DIRECT` or `223.5.5.5:53#PROXY` and captures
        // the URI or host:port prefix before `#`.
        let before_hash = lazy_regex::regex_captures!(r"^([^#]+)", trimmed)
            .map(|(_, prefix)| prefix.trim())
            .unwrap_or(trimmed);
        if before_hash.contains("://") {
            let parsed = Url::parse(before_hash).ok()?;
            return parsed
                .host_str()
                .map(|host| host.trim_matches(['[', ']']).to_string());
        }
        if let Ok(sock) = before_hash.parse::<SocketAddr>() {
            return Some(sock.ip().to_string());
        }
        if let Ok(ip) = before_hash.trim_matches(['[', ']']).parse::<IpAddr>() {
            return Some(ip.to_string());
        }
        // Matches `host:port` or bare `host` DNS server entries such as `dns.example.com:53`
        // or `dns.example.com` and captures the hostname before any `:port` suffix.
        lazy_regex::regex_captures!(r"^([^:\s]+)(?::\d+)?$", before_hash)
            .map(|(_, host)| host.to_string())
    }
}
