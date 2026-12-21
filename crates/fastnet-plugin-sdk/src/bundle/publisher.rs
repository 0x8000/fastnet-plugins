use url::Host;

const MANIFEST_PATH: &str = "/.well-known/fastnet-plugins.json";

const BLOCKED_SHARED_HOSTS: &[&str] = &[
    "github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "gist.githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "github.io",
];

const BLOCKED_LOCAL_SUFFIXES: &[&str] = &[".localhost", ".local", ".internal", ".lan", ".arpa"];

/// The domain or GitHub repository publishing a plugin's signing keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginPublisher {
    /// A canonical DNS hostname.
    Domain(String),
    /// A GitHub repository in lowercase `owner/repo` form.
    GithubRepo(String),
}

impl PluginPublisher {
    /// Canonicalizes a hostname or `github.com:owner/repo` publisher for packaging.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let raw = raw.trim();
        // Matches GitHub identities such as `github.com:a/b` and `github.com:my-org/plugin.v1`.
        if let Some((_, owner, repo)) = lazy_regex::regex_captures!(
            r"(?-u)(?i)^github\.com:([a-z\d](?:[a-z\d-]{0,37}[a-z\d])?)/([\w.-]{1,100})$",
            raw
        ) {
            if matches!(repo, "." | "..") {
                anyhow::bail!("invalid GitHub repository in plugin publisher {raw:?}");
            }
            return Ok(Self::GithubRepo(
                format!("{owner}/{repo}").to_ascii_lowercase(),
            ));
        }

        // Matches bare hostnames such as `example.com` and `bücher.example`, without URL delimiters.
        if !lazy_regex::regex_is_match!(r"^[^\s/\\:@?#%]+$", raw) {
            anyhow::bail!(
                "invalid plugin publisher {raw:?}: expected a hostname or github.com:owner/repo"
            );
        }
        let Ok(Host::Domain(host)) = Host::parse(raw) else {
            anyhow::bail!("invalid plugin publisher {raw:?}: expected a DNS hostname");
        };
        // Matches multi-label ASCII/Punycode hostnames, e.g. `plugins.example.com` or `xn--bcher-kva.example`.
        if host.len() > 253
            || !lazy_regex::regex_is_match!(
                r"(?-u)^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?(?:\.[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?)+$",
                &host
            )
        {
            anyhow::bail!("invalid plugin publisher {raw:?}: expected a public DNS hostname");
        }
        if BLOCKED_LOCAL_SUFFIXES
            .iter()
            .any(|suffix| host.ends_with(suffix))
            || BLOCKED_SHARED_HOSTS.contains(&host.as_str())
        {
            anyhow::bail!("invalid plugin publisher {raw:?}: local or shared hosting root");
        }
        Ok(Self::Domain(host))
    }

    /// Reads a version 1 signed authority or matching Keychain pin, never a display name.
    pub fn from_legacy_authority(raw: &str) -> anyhow::Result<Self> {
        // Matches legacy `domain:example.com` and `github:owner/repo` declarations.
        let Some((_, kind, value)) = lazy_regex::regex_captures!(r"^(domain|github):([^:]+)$", raw)
        else {
            anyhow::bail!("invalid legacy plugin authority {raw:?}");
        };
        let publisher = match kind {
            "domain" => Self::parse(value)?,
            _ => Self::parse(&format!("github.com:{value}"))?,
        };
        let (Self::Domain(canonical) | Self::GithubRepo(canonical)) = &publisher;
        if canonical != value {
            anyhow::bail!("non-canonical legacy plugin authority {raw:?}");
        }
        Ok(publisher)
    }

    /// Returns the exact identity stored in the signed manifest and shown at approval.
    pub fn canonical(&self) -> String {
        match self {
            Self::Domain(host) => host.clone(),
            Self::GithubRepo(repo) => format!("github.com:{repo}"),
        }
    }

    /// Returns the fixed HTTPS location of this publisher's signing keys.
    pub fn manifest_url(&self) -> String {
        match self {
            Self::Domain(host) => format!("https://{host}{MANIFEST_PATH}"),
            Self::GithubRepo(repo) => {
                format!("https://raw.githubusercontent.com/{repo}/HEAD{MANIFEST_PATH}")
            }
        }
    }
}
