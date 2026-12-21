mod bypass;
#[cfg(test)]
mod tests;

pub use bypass::*;

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use meow_common::Proxy;
use meow_config::raw::{RawConfig, RawNspValue};
use serde_json::Value;
use url::Url;

/// Base IPv4 address for Clash's deterministic exit virtual IP pool (`198.19.0.0/18`),
/// disjoint from `198.18.0.0/16` Fake-IP, `198.18.128.0/18` connector fallback,
/// `198.18.192.0/18` Mullvad exit pool, and `198.19.240.0/20` nearby ephemeral pool.
pub const CLASH_EXIT_POOL_IPV4: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 0);
/// Reserved virtual IPv4 representing automatic Clash rule-based split routing (`198.19.0.1`).
pub const CLASH_RULE_MODE_IPV4: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 1);

const CLASH_EXIT_POOL_PREFIX: u8 = 18;
const EXIT_POOL_HOST_COUNT: u32 = (1 << (32 - CLASH_EXIT_POOL_PREFIX)) - 3;

/// Routing behavior selected when a [`ClashExitTarget`] is chosen in FastNet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClashExitKind {
    /// Evaluates the Clash YAML `rules:` table (`TunnelMode::Rule`).
    RuleMode,
    /// Pins `GLOBAL` to a Clash proxy group (`TunnelMode::Global`).
    ProxyGroup {
        /// Declared Clash `proxy-groups` name.
        group_name: String,
        /// Group strategy type (`select`, `url-test`, `fallback`, `load-balance`, `relay`).
        group_type: String,
    },
    /// Pins `GLOBAL` to an individual Clash outbound proxy leaf (`TunnelMode::Global`).
    ProxyLeaf {
        /// Declared Clash `proxies` entry name.
        proxy_name: String,
        /// Outbound protocol type (`ss`, `vless`, `trojan`, `hysteria2`, `vmess`, etc.).
        protocol: String,
    },
}

impl ClashExitKind {
    /// Returns the Clash `"GLOBAL"` selector member name when this exit pins a specific target.
    pub fn global_target_name(&self) -> Option<&str> {
        match self {
            Self::RuleMode => None,
            Self::ProxyGroup { group_name, .. } => Some(group_name.as_str()),
            Self::ProxyLeaf { proxy_name, .. } => Some(proxy_name.as_str()),
        }
    }
}

/// One selectable Clash exit option advertised to FastNet as a synthetic `TargetRecord`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashExitTarget {
    /// Deterministic virtual IPv4 from `198.19.0.0/18`.
    pub virtual_ip: Ipv4Addr,
    /// Human-readable label shown in FastNet's Exit Node picker.
    pub display_name: String,
    /// Collapsible section title used in FastNet's Exit Node catalog.
    pub category: String,
    /// Stable slug stored in `TargetRecord.dns_names`.
    pub dns_slug: String,
    /// Optional protocol or server hint stored in `relay` label metadata.
    pub relay_hint: Option<String>,
    /// Underlying Clash routing mode or `GLOBAL` target binding.
    pub kind: ClashExitKind,
}

/// Deterministic catalog of Clash rule, group, and proxy exit targets plus physical bypass hosts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClashExitCatalog {
    targets: Vec<ClashExitTarget>,
    bypass_endpoints: Vec<String>,
}

impl ClashExitCatalog {
    /// Builds a deterministic exit catalog and physical-link bypass list from `raw`.
    pub fn from_raw_config(raw: &RawConfig, subscription_host: Option<&str>) -> Self {
        Self::build::<String>(raw, None, subscription_host)
    }

    /// Builds a deterministic exit catalog filtered against the actually constructed `meow-rs`
    /// `built_proxies` table so dropped/unsupported nodes are not advertised as online targets.
    pub fn from_built_proxies<K>(
        raw: &RawConfig,
        built_proxies: &HashMap<K, Arc<dyn Proxy>>,
        subscription_host: Option<&str>,
    ) -> Self
    where
        K: Borrow<str> + Eq + Hash,
    {
        Self::build(raw, Some(built_proxies), subscription_host)
    }

    fn build<K>(
        raw: &RawConfig,
        built_proxies: Option<&HashMap<K, Arc<dyn Proxy>>>,
        subscription_host: Option<&str>,
    ) -> Self
    where
        K: Borrow<str> + Eq + Hash,
    {
        fn allocate_virtual_ip(seed_key: &str, used: &mut HashSet<Ipv4Addr>) -> Ipv4Addr {
            let hash = blake3::hash(seed_key.as_bytes());
            let seed = u32::from_be_bytes([
                hash.as_bytes()[0],
                hash.as_bytes()[1],
                hash.as_bytes()[2],
                hash.as_bytes()[3],
            ]);
            let base = u32::from(CLASH_EXIT_POOL_IPV4);
            let mut offset = (seed % EXIT_POOL_HOST_COUNT) + 2;
            for _ in 0..EXIT_POOL_HOST_COUNT {
                let candidate = Ipv4Addr::from(base + offset);
                if used.insert(candidate) {
                    return candidate;
                }
                offset = ((offset - 1) % EXIT_POOL_HOST_COUNT) + 2;
            }
            Ipv4Addr::from(base + 2)
        }

        fn sanitize_slug(prefix: &str, raw_name: &str) -> String {
            let hash = blake3::hash(format!("{prefix}:{raw_name}").as_bytes());
            let bytes = hash.as_bytes();
            let suffix = format!(
                "{:02x}{:02x}{:02x}{:02x}",
                bytes[0], bytes[1], bytes[2], bytes[3]
            );
            // Matches sequences of non-ASCII-alphanumeric characters such as spaces, CJK, or emoji.
            let cleaned = lazy_regex::regex_replace_all!(r"[^A-Za-z\d]+", raw_name, "-");
            let trimmed = cleaned.trim_matches('-').to_ascii_lowercase();
            let max_body = 63usize.saturating_sub(prefix.len() + 1 + suffix.len() + 1);
            let body: String = trimmed.chars().take(max_body).collect();
            let body = body.trim_end_matches('-');
            if body.is_empty() {
                format!("{prefix}-{suffix}")
            } else {
                format!("{prefix}-{body}-{suffix}")
            }
        }

        fn is_builtin_pseudo_proxy(name: &str, kind: &str) -> bool {
            name.eq_ignore_ascii_case("DIRECT")
                || name.eq_ignore_ascii_case("REJECT")
                || name.eq_ignore_ascii_case("REJECT-DROP")
                || name.eq_ignore_ascii_case("PASS")
                || name.eq_ignore_ascii_case("PASS-RULE")
                || name.eq_ignore_ascii_case("COMPATIBLE")
                || name.eq_ignore_ascii_case("GLOBAL")
                || kind.eq_ignore_ascii_case("direct")
                || kind.eq_ignore_ascii_case("reject")
                || kind.eq_ignore_ascii_case("rematch")
                || kind.eq_ignore_ascii_case("dns")
        }

        let mut used_vips = HashSet::new();
        used_vips.insert(CLASH_RULE_MODE_IPV4);

        let mut targets = Vec::new();
        targets.push(ClashExitTarget {
            virtual_ip: CLASH_RULE_MODE_IPV4,
            display_name: "Automatic (Clash Rules)".to_string(),
            category: "Rule Routing".to_string(),
            dns_slug: "clash-rule-mode".to_string(),
            relay_hint: Some("rule".to_string()),
            kind: ClashExitKind::RuleMode,
        });

        let mut seen_group_names = HashSet::new();
        for group in raw.proxy_groups.as_deref().unwrap_or(&[]) {
            let name = group.name.trim();
            let group_type = group.group_type.trim().to_ascii_lowercase();
            if name.is_empty()
                || name.eq_ignore_ascii_case("GLOBAL")
                || group.hidden == Some(true)
                || !seen_group_names.insert(name.to_string())
            {
                continue;
            }
            if let Some(live) = built_proxies
                && !live.contains_key(name)
            {
                continue;
            }
            let virtual_ip = allocate_virtual_ip(&format!("clash-group:{name}"), &mut used_vips);
            targets.push(ClashExitTarget {
                virtual_ip,
                display_name: name.to_string(),
                category: "Proxy Groups".to_string(),
                dns_slug: sanitize_slug("group", name),
                relay_hint: (!group_type.is_empty()).then_some(group_type.clone()),
                kind: ClashExitKind::ProxyGroup {
                    group_name: name.to_string(),
                    group_type,
                },
            });
        }

        let mut bypass_set = BypassEndpointSet::default();
        if let Some(host) = subscription_host {
            bypass_set.insert_host(host);
        }

        // Keep DNS nameservers off the exit TUN route so desktop exit routing cannot loop.
        if let Some(ref dns) = raw.dns {
            for list in [
                dns.default_nameserver.as_deref(),
                dns.nameserver.as_deref(),
                dns.fallback.as_deref(),
                dns.proxy_server_nameserver.as_deref(),
                dns.direct_nameserver.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                for item in list {
                    bypass_set.insert_nameserver(item);
                }
            }
            if let Some(ref policy) = dns.nameserver_policy {
                for val in policy.values() {
                    match val {
                        RawNspValue::One(item) => bypass_set.insert_nameserver(item),
                        RawNspValue::Many(items) => {
                            for item in items {
                                bypass_set.insert_nameserver(item);
                            }
                        }
                    }
                }
            }
        }

        // Keep remote proxy-provider and rule-provider feed hosts off the exit tunnel.
        if let Some(ref providers) = raw.proxy_providers {
            for provider in providers.values() {
                if let Some(ref raw_url) = provider.url
                    && let Ok(parsed) = Url::parse(raw_url)
                    && let Some(host) = parsed.host_str()
                {
                    bypass_set.insert_host(host);
                }
            }
        }
        if let Some(ref providers) = raw.rule_providers {
            for provider in providers.values() {
                if let Some(ref raw_url) = provider.url
                    && let Ok(parsed) = Url::parse(raw_url)
                    && let Some(host) = parsed.host_str()
                {
                    bypass_set.insert_host(host);
                }
            }
        }

        // Follow meow-config's last-wins semantics for duplicate proxy names.
        let mut last_entries: Vec<(String, &HashMap<String, Value>)> = Vec::new();
        let mut index_by_name: HashMap<String, usize> = HashMap::new();
        for entry in raw.proxies.as_deref().unwrap_or(&[]) {
            let Some(name) = entry.get("name").and_then(Value::as_str).map(str::trim) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            if let Some(&existing_idx) = index_by_name.get(name) {
                last_entries[existing_idx] = (name.to_string(), entry);
            } else {
                index_by_name.insert(name.to_string(), last_entries.len());
                last_entries.push((name.to_string(), entry));
            }
        }

        for (name, entry) in last_entries {
            let protocol = entry
                .get("type")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("proxy")
                .to_ascii_lowercase();
            if is_builtin_pseudo_proxy(&name, &protocol) || seen_group_names.contains(&name) {
                continue;
            }
            if let Some(live) = built_proxies
                && !live.contains_key(&name)
            {
                continue;
            }
            let server = entry
                .get("server")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(host) = server {
                bypass_set.insert_host(host);
            }
            if let Some(peers) = entry.get("peers").and_then(Value::as_array) {
                for peer in peers {
                    if let Some(peer_server) = peer.get("server").and_then(Value::as_str) {
                        bypass_set.insert_host(peer_server);
                    }
                }
            }
            let relay_hint = match server {
                Some(host) => Some(format!("{protocol} ({host})")),
                None => Some(protocol.clone()),
            };
            let virtual_ip = allocate_virtual_ip(&format!("clash-proxy:{name}"), &mut used_vips);
            targets.push(ClashExitTarget {
                virtual_ip,
                display_name: name.clone(),
                category: "Proxies".to_string(),
                dns_slug: sanitize_slug("proxy", &name),
                relay_hint,
                kind: ClashExitKind::ProxyLeaf {
                    proxy_name: name,
                    protocol,
                },
            });
        }

        Self {
            targets,
            bypass_endpoints: bypass_set.into_vec(),
        }
    }

    /// Returns all advertised exit targets, starting with [`CLASH_RULE_MODE_IPV4`].
    pub fn targets(&self) -> &[ClashExitTarget] {
        &self.targets
    }

    /// Returns deduplicated upstream server hostnames/IPs requiring VPN route bypass.
    pub fn bypass_endpoints(&self) -> &[String] {
        &self.bypass_endpoints
    }

    /// Looks up a Clash exit target by its synthetic virtual IPv4 address.
    pub fn target_by_ip(&self, ip: IpAddr) -> Option<&ClashExitTarget> {
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        self.targets.iter().find(|item| item.virtual_ip == v4)
    }
}
