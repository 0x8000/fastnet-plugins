mod fetch;
mod source;
#[cfg(test)]
mod tests;

pub(crate) use fetch::*;
pub use source::*;

use std::collections::HashMap;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::{
    STANDARD as BASE64, STANDARD_NO_PAD as BASE64_NO_PAD, URL_SAFE as BASE64_URL,
    URL_SAFE_NO_PAD as BASE64_URL_NO_PAD,
};
use meow_config::raw::{RawConfig, RawProfile, RawSniffProtocol, RawSniffer};
use meow_config::subscription_userinfo::{HEADER as USERINFO_HEADER, SubscriptionUserinfo};
use tokio::io::AsyncReadExt;
use url::Url;

/// Validated, connector-hardened Clash profile ready to build into a `meow-rs` runtime.
#[derive(Debug, Clone)]
pub struct ClashProfileBundle {
    /// Human-readable profile or provider title displayed in FastNet.
    pub profile_name: String,
    /// Validated subscription URL when imported from a remote feed.
    pub source_url: Option<String>,
    /// Remote subscription hostname to keep off the VPN tunnel during refreshes.
    pub subscription_host: Option<String>,
    /// Optional Unix expiration timestamp extracted from `subscription-userinfo`.
    pub expires_at_unix: Option<i64>,
    /// Original UTF-8 YAML payload persisted to `<state_dir>/profile.yaml`.
    pub yaml_text: String,
    /// Sanitized `RawConfig` stripped of host-conflicting listeners, TUN, and Fake-IP settings.
    pub raw_config: RawConfig,
}

struct ProfileMetadata {
    profile_name: String,
    source_url: Option<String>,
    subscription_host: Option<String>,
    expires_at_unix: Option<i64>,
}

impl ClashProfileBundle {
    /// Loads, decodes, validates, and sanitizes a Clash profile from `raw_input`.
    pub async fn load(raw_input: &str) -> anyhow::Result<Self> {
        Self::load_with_protect(raw_input, None).await
    }

    /// Loads, decodes, validates, and sanitizes a Clash profile using an optional Android socket
    /// protection socket for remote HTTPS subscription downloads.
    pub async fn load_with_protect(
        raw_input: &str,
        protect_path: Option<&Path>,
    ) -> anyhow::Result<Self> {
        fn extract_expiry_header(raw_header: Option<&str>) -> Option<i64> {
            let value = raw_header?;
            let info = SubscriptionUserinfo::parse(value)?;
            if info.expire > 0 {
                i64::try_from(info.expire).ok()
            } else {
                None
            }
        }

        fn extract_title_header(raw_header: Option<&str>) -> Option<String> {
            let trimmed = raw_header?.trim();
            let b64_candidate = trimmed
                .get(..7)
                .filter(|prefix| prefix.eq_ignore_ascii_case("base64:"))
                .map(|_| trimmed[7..].trim());
            if let Some(b64) = b64_candidate {
                let decoded = BASE64
                    .decode(b64.as_bytes())
                    .or_else(|_| BASE64_NO_PAD.decode(b64.trim_end_matches('=').as_bytes()))
                    .or_else(|_| BASE64_URL.decode(b64.as_bytes()))
                    .or_else(|_| BASE64_URL_NO_PAD.decode(b64.trim_end_matches('=').as_bytes()));
                if let Ok(bytes) = decoded
                    && let Ok(text) = String::from_utf8(bytes)
                {
                    let clean = text.trim();
                    if !clean.is_empty() {
                        return Some(clean.to_string());
                    }
                }
            }
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }

        let source = ClashProfileSource::classify(raw_input)?;
        match source {
            ClashProfileSource::SubscriptionUrl { url, host } => {
                let response = ClashSubscriptionFetcher::fetch(&url, protect_path).await?;
                let expires_at_unix = extract_expiry_header(response.header(USERINFO_HEADER));
                let header_title = extract_title_header(response.header("profile-title"));
                let raw_text = String::from_utf8(response.body).map_err(|error| {
                    anyhow::anyhow!("Clash subscription payload from {host} is not UTF-8: {error}")
                })?;
                let (yaml_text, raw_config) = Self::parse_yaml_or_base64(&raw_text)?;
                let profile_name = header_title.unwrap_or_else(|| host.clone());
                Self::from_parsed(
                    ProfileMetadata {
                        profile_name,
                        source_url: Some(url),
                        subscription_host: Some(host),
                        expires_at_unix,
                    },
                    yaml_text,
                    raw_config,
                )
            }
            ClashProfileSource::LocalFile(path) => {
                let file = tokio::fs::File::open(&path).await.map_err(|error| {
                    anyhow::anyhow!("open Clash YAML file {}: {error}", path.display())
                })?;
                let mut bytes = Vec::new();
                file.take((MAX_SUBSCRIPTION_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)
                    .await
                    .map_err(|error| {
                        anyhow::anyhow!("read Clash YAML file {}: {error}", path.display())
                    })?;
                if bytes.len() > MAX_SUBSCRIPTION_BYTES {
                    anyhow::bail!(
                        "Clash YAML file {} exceeds {MAX_SUBSCRIPTION_BYTES}-byte limit",
                        path.display()
                    );
                }
                let raw_text = String::from_utf8(bytes).map_err(|error| {
                    anyhow::anyhow!(
                        "Clash YAML file {} is not valid UTF-8: {error}",
                        path.display()
                    )
                })?;
                let (yaml_text, raw_config) = Self::parse_yaml_or_base64(&raw_text)?;
                let profile_name = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Local Clash Profile")
                    .to_string();
                Self::from_parsed(
                    ProfileMetadata {
                        profile_name,
                        source_url: None,
                        subscription_host: None,
                        expires_at_unix: None,
                    },
                    yaml_text,
                    raw_config,
                )
            }
            ClashProfileSource::InlineYaml => {
                let (yaml_text, raw_config) = Self::parse_yaml_or_base64(raw_input.trim())?;
                Self::from_parsed(
                    ProfileMetadata {
                        profile_name: "Clash Profile".to_string(),
                        source_url: None,
                        subscription_host: None,
                        expires_at_unix: None,
                    },
                    yaml_text,
                    raw_config,
                )
            }
        }
    }

    /// Reconstructs a sanitized profile bundle from persisted YAML and metadata without network I/O.
    pub fn from_persisted(
        profile_name: String,
        source_url: Option<String>,
        expires_at_unix: Option<i64>,
        yaml_text: String,
    ) -> anyhow::Result<Self> {
        let subscription_host = source_url
            .as_deref()
            .and_then(|u| Url::parse(u).ok())
            .and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_string()));
        let raw_config = meow_config::parse_raw_yaml(&yaml_text)
            .map_err(|error| anyhow::anyhow!("parse Clash YAML configuration: {error}"))?;
        Self::from_parsed(
            ProfileMetadata {
                profile_name,
                source_url,
                subscription_host,
                expires_at_unix,
            },
            yaml_text,
            raw_config,
        )
    }

    fn parse_yaml_or_base64(raw_text: &str) -> anyhow::Result<(String, RawConfig)> {
        let trimmed = raw_text.trim();
        if trimmed.is_empty() {
            anyhow::bail!("Clash YAML payload is empty");
        }
        if let Ok(parsed) = meow_config::parse_raw_yaml(trimmed) {
            return Ok((trimmed.to_string(), parsed));
        }
        // Matches compact Base64 payloads (standard, unpadded, or URL-safe) without whitespace or colons.
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        if lazy_regex::regex_is_match!(r"(?-u)^[\w+/=-]{16,}$", &compact) {
            let unpadded = compact.trim_end_matches('=');
            let decoded_bytes = BASE64
                .decode(compact.as_bytes())
                .or_else(|_| BASE64_NO_PAD.decode(unpadded.as_bytes()))
                .or_else(|_| BASE64_URL.decode(compact.as_bytes()))
                .or_else(|_| BASE64_URL_NO_PAD.decode(unpadded.as_bytes()));
            if let Ok(bytes) = decoded_bytes
                && let Ok(decoded_str) = String::from_utf8(bytes)
                && let Ok(parsed) = meow_config::parse_raw_yaml(&decoded_str)
            {
                return Ok((decoded_str, parsed));
            }
        }
        let parsed = meow_config::parse_raw_yaml(trimmed)
            .map_err(|error| anyhow::anyhow!("parse Clash YAML configuration: {error}"))?;
        Ok((trimmed.to_string(), parsed))
    }

    fn from_parsed(
        metadata: ProfileMetadata,
        yaml_text: String,
        mut raw_config: RawConfig,
    ) -> anyhow::Result<Self> {
        fn sanitize_connector_raw_config(raw: &mut RawConfig) -> anyhow::Result<()> {
            let has_proxies = raw.proxies.as_ref().is_some_and(|list| !list.is_empty());
            let has_providers = raw
                .proxy_providers
                .as_ref()
                .is_some_and(|map| !map.is_empty());
            if !has_proxies && !has_providers {
                anyhow::bail!(
                    "Clash profile must declare at least one entry in 'proxies' or 'proxy-providers'"
                );
            }

            raw.port = None;
            raw.socks_port = None;
            raw.mixed_port = None;
            raw.redir_port = None;
            raw.tproxy_port = None;
            raw.allow_lan = Some(false);
            raw.allow_inbound_loopback = Some(false);
            raw.listeners = None;
            raw.tun = None;
            raw.external_controller = None;
            raw.external_controller_tls = None;
            raw.external_controller_unix = None;
            raw.external_controller_pipe = None;
            raw.external_ui = None;
            raw.external_ui_name = None;
            raw.external_ui_url = None;
            raw.geodata = None;
            raw.geox_url = None;
            raw.geo_auto_update = Some(false);
            raw.geodata_mode = Some(false);
            raw.geodata_loader = None;
            raw.profile = Some(RawProfile {
                store_selected: Some(false),
                store_fake_ip: Some(false),
                ..RawProfile::default()
            });
            raw.strict = Some(false);

            // Strip any custom GLOBAL group so meow-config synthesizes the built-in GLOBAL
            // selector covering all groups and leaf proxies for FastNet exit selection.
            if let Some(ref mut groups) = raw.proxy_groups {
                groups.retain(|g| !g.name.trim().eq_ignore_ascii_case("GLOBAL"));
            }

            fn sanitize_provider_source(
                kind: &str,
                name: &str,
                provider_type: &str,
                url: Option<&str>,
            ) -> anyhow::Result<()> {
                if provider_type.trim().eq_ignore_ascii_case("file") {
                    anyhow::bail!(
                        "{kind} {name:?} with type 'file' is forbidden in Clash connector profiles"
                    );
                }
                if let Some(raw_url) = url {
                    match ClashProfileSource::classify(raw_url)? {
                        ClashProfileSource::SubscriptionUrl { host, .. } => {
                            if ClashSubscriptionFetcher::is_disallowed_host(&host) {
                                anyhow::bail!(
                                    "{kind} {name:?} URL targets disallowed private or loopback host {host:?}"
                                );
                            }
                        }
                        _ => anyhow::bail!("{kind} {name:?} uses an unsupported URL scheme"),
                    }
                }
                Ok(())
            }

            // Enforce safe provider URLs, forbid local `file` providers, and always strip
            // untrusted `path:` entries so provider caches stay inside meow-config's directory.
            if let Some(ref mut providers) = raw.proxy_providers {
                for (name, provider) in providers.iter_mut() {
                    sanitize_provider_source(
                        "proxy-provider",
                        name,
                        &provider.provider_type,
                        provider.url.as_deref(),
                    )?;
                    provider.path = None;
                }
            }
            if let Some(ref mut providers) = raw.rule_providers {
                for (name, provider) in providers.iter_mut() {
                    sanitize_provider_source(
                        "rule-provider",
                        name,
                        &provider.provider_type,
                        provider.url.as_deref(),
                    )?;
                    provider.path = None;
                }
            }

            if let Some(ref mut dns) = raw.dns {
                dns.listen = None;
                dns.prefer_h3 = Some(false);
                if dns
                    .enhanced_mode
                    .as_deref()
                    .is_some_and(|mode| mode.eq_ignore_ascii_case("fake-ip"))
                {
                    dns.enhanced_mode = Some("normal".to_string());
                }
                dns.store_fake_ip = Some(false);
            }

            if raw.sniffer.is_none() {
                let mut sniff_map = HashMap::new();
                sniff_map.insert(
                    "TLS".to_string(),
                    RawSniffProtocol {
                        ports: Some(vec![443, 8443]),
                        ..RawSniffProtocol::default()
                    },
                );
                sniff_map.insert(
                    "HTTP".to_string(),
                    RawSniffProtocol {
                        ports: Some(vec![80, 8080, 8880]),
                        ..RawSniffProtocol::default()
                    },
                );
                raw.sniffer = Some(RawSniffer {
                    enable: Some(true),
                    parse_pure_ip: Some(true),
                    sniff: Some(sniff_map),
                    ..RawSniffer::default()
                });
            }

            if raw.rules.as_ref().is_none_or(Vec::is_empty) {
                let default_target = raw
                    .proxy_groups
                    .as_deref()
                    .unwrap_or(&[])
                    .first()
                    .map(|g| g.name.clone())
                    .or_else(|| {
                        raw.proxies
                            .as_deref()
                            .unwrap_or(&[])
                            .first()
                            .and_then(|p| p.get("name").and_then(serde_json::Value::as_str))
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| "DIRECT".to_string());
                raw.rules = Some(vec![format!("MATCH,{default_target}")]);
            }

            Ok(())
        }

        sanitize_connector_raw_config(&mut raw_config)?;
        Ok(Self {
            profile_name: metadata.profile_name,
            source_url: metadata.source_url,
            subscription_host: metadata.subscription_host,
            expires_at_unix: metadata.expires_at_unix,
            yaml_text,
            raw_config,
        })
    }
}
