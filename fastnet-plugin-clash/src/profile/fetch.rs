use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use fastnet_plugin_sdk::{
    HttpOptions, HttpRequest, HttpResponse, ProtectedDialer, ProtectedHttpClient, VerifiedTls,
};
use url::Url;

use super::ClashProfileSource;

pub(crate) const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;

/// Bounded, redirect-validated HTTP/HTTPS client for fetching Clash subscriptions.
pub(crate) struct ClashSubscriptionFetcher;

impl ClashSubscriptionFetcher {
    /// Fetches a validated Clash subscription URL with strict size caps, redirect scheme
    /// enforcement (no HTTPS -> HTTP downgrade), and non-loopback SSRF protection.
    pub(crate) async fn fetch(
        initial_url: &str,
        protect_path: Option<&Path>,
    ) -> anyhow::Result<HttpResponse> {
        let mut current = Url::parse(initial_url)
            .map_err(|error| anyhow::anyhow!("invalid Clash subscription URL: {error}"))?;
        let initial_is_loopback = current.host_str().is_some_and(Self::is_loopback_host);

        let dialer = ProtectedDialer::new(protect_path.map(Path::to_path_buf));
        let client = ProtectedHttpClient::new(
            dialer,
            HttpOptions {
                user_agent: concat!("fastnet-plugin-clash/", env!("CARGO_PKG_VERSION")),
                max_response_body_bytes: MAX_SUBSCRIPTION_BYTES,
                tls: VerifiedTls::Http11,
                allow_unclean_eof: true,
                public_hosts_only: !initial_is_loopback,
            },
        );

        for hop in 0..=MAX_REDIRECT_HOPS {
            let response = client
                .send(HttpRequest {
                    method: "GET".to_string(),
                    url: current.to_string(),
                    bearer_token: None,
                    if_none_match: None,
                    json_body: None,
                })
                .await
                .map_err(|error| {
                    anyhow::anyhow!(
                        "fetch Clash subscription {}: {error}",
                        current.host_str().unwrap_or("unknown")
                    )
                })?;

            if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                if hop == MAX_REDIRECT_HOPS {
                    anyhow::bail!(
                        "Clash subscription exceeded maximum {MAX_REDIRECT_HOPS} HTTP redirects"
                    );
                }
                let location = response.header("location").ok_or_else(|| {
                    anyhow::anyhow!("HTTP {} redirect missing Location header", response.status)
                })?;
                let next = current.join(location).map_err(|error| {
                    anyhow::anyhow!("resolve Clash redirect URL {location:?}: {error}")
                })?;
                Self::validate_redirect_target(&current, &next, initial_is_loopback)?;
                current = next;
                continue;
            }

            if !(200..300).contains(&response.status) {
                anyhow::bail!(
                    "Clash subscription server {} returned HTTP {}",
                    current.host_str().unwrap_or("unknown"),
                    response.status
                );
            }
            return Ok(response);
        }

        anyhow::bail!("Clash subscription exceeded maximum {MAX_REDIRECT_HOPS} HTTP redirects")
    }

    pub(crate) fn is_loopback_host(host: &str) -> bool {
        let bare = host.trim_matches(['[', ']']);
        bare.eq_ignore_ascii_case("localhost")
            || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    fn validate_redirect_target(
        previous: &Url,
        next: &Url,
        initial_is_loopback: bool,
    ) -> anyhow::Result<()> {
        if previous.scheme() == "https" && next.scheme() != "https" {
            anyhow::bail!(
                "refusing Clash subscription redirect downgrade from https:// to {}://",
                next.scheme()
            );
        }
        let source = ClashProfileSource::classify(next.as_str())?;
        let ClashProfileSource::SubscriptionUrl { host, .. } = source else {
            anyhow::bail!(
                "refusing Clash subscription redirect to non-HTTP target {:?}",
                next.scheme()
            );
        };
        if !initial_is_loopback && Self::is_disallowed_host(&host) {
            anyhow::bail!(
                "refusing Clash subscription redirect to private or loopback host {host:?}"
            );
        }
        Ok(())
    }

    /// Returns whether `host` targets loopback, private LAN, link-local, CGNAT,
    /// benchmarking, unspecified, broadcast, or multicast space.
    pub(crate) fn is_disallowed_host(host: &str) -> bool {
        fn is_disallowed_ipv4(v4: Ipv4Addr) -> bool {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            let is_benchmark = octets[0] == 198 && matches!(octets[1], 18 | 19);
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
                || is_benchmark
        }

        let bare = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        if bare.is_empty()
            || bare == "localhost"
            || bare.ends_with(".localhost")
            || bare.ends_with(".local")
        {
            return true;
        }
        let Ok(ip) = bare.parse::<IpAddr>() else {
            return false;
        };
        match ip {
            IpAddr::V4(v4) => is_disallowed_ipv4(v4),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.to_ipv4_mapped().is_some_and(is_disallowed_ipv4)
            }
        }
    }
}
