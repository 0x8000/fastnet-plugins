use std::path::PathBuf;

use url::Url;

use super::fetch::ClashSubscriptionFetcher;

/// Input classification accepted by `ClashControlHandler::login_with_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClashProfileSource {
    /// Remote `https://` (or loopback `http://`) Clash/Mihomo YAML subscription URL.
    SubscriptionUrl {
        /// Validated subscription URL string.
        url: String,
        /// Remote hostname extracted for route bypass metadata and display.
        host: String,
    },
    /// Local filesystem YAML profile path.
    LocalFile(PathBuf),
    /// Direct inline Clash YAML or Base64-encoded Clash YAML document.
    InlineYaml,
}

impl ClashProfileSource {
    /// Classifies `raw_input` into a subscription URL, local file path, or inline YAML payload.
    pub fn classify(raw_input: &str) -> anyhow::Result<Self> {
        let trimmed = raw_input.trim();
        if trimmed.is_empty() {
            anyhow::bail!("Clash subscription URL or YAML profile must not be empty");
        }
        // Matches multiline YAML documents or lines containing YAML keys like `proxies:` or `rules:`.
        let looks_multiline_yaml = trimmed.contains('\n')
            || lazy_regex::regex_is_match!(
                r"^(?:proxies|proxy-groups|proxy-providers|rules)\s*:",
                trimmed
            );
        if looks_multiline_yaml {
            return Ok(Self::InlineYaml);
        }

        // Matches URL schemes at the beginning of a string such as `https://...`, `http://...`, or `file:///...`.
        if lazy_regex::regex_is_match!(r"^[a-zA-Z][\w+.-]*://", trimmed) {
            let parsed = Url::parse(trimmed)
                .map_err(|error| anyhow::anyhow!("invalid Clash subscription URL: {error}"))?;
            return match parsed.scheme() {
                "https" => {
                    let host = parsed
                        .host_str()
                        .ok_or_else(|| anyhow::anyhow!("Clash subscription URL missing host"))?
                        .trim_matches(['[', ']'])
                        .to_string();
                    Ok(Self::SubscriptionUrl {
                        url: parsed.to_string(),
                        host,
                    })
                }
                "http" => {
                    let host = parsed
                        .host_str()
                        .ok_or_else(|| anyhow::anyhow!("Clash subscription URL missing host"))?;
                    if !ClashSubscriptionFetcher::is_loopback_host(host) {
                        anyhow::bail!(
                            "refusing cleartext http:// Clash subscription URL for non-loopback host {host:?}"
                        );
                    }
                    Ok(Self::SubscriptionUrl {
                        url: parsed.to_string(),
                        host: host.trim_matches(['[', ']']).to_string(),
                    })
                }
                "file" => {
                    let path = parsed.to_file_path().map_err(|()| {
                        anyhow::anyhow!("invalid file:// Clash profile path {trimmed:?}")
                    })?;
                    Ok(Self::LocalFile(path))
                }
                other => anyhow::bail!(
                    "unsupported Clash subscription URL scheme {other:?} (expected https:// or file://)"
                ),
            };
        }

        // Matches explicit filesystem paths ending in `.yaml` or `.yml` such as `/etc/clash/config.yaml`.
        if lazy_regex::regex_is_match!(r"(?i)\.(?:ya?ml)$", trimmed) {
            return Ok(Self::LocalFile(PathBuf::from(trimmed)));
        }

        Ok(Self::InlineYaml)
    }
}
