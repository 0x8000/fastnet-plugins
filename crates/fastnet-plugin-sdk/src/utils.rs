//! Shared connector state directory, hashing, and plugin id helpers.

use anyhow::Context;
use aws_lc_rs::digest::{Context as DigestContext, SHA256, digest};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Resolves a user-private default state directory for a standalone connector plugin.
pub fn default_plugin_state_dir(plugin_id: &str) -> PathBuf {
    fn non_empty_env_path(var: &str) -> Option<PathBuf> {
        let raw = std::env::var_os(var)?;
        (!raw.is_empty()).then(|| PathBuf::from(raw))
    }

    if let Some(xdg) = non_empty_env_path("XDG_STATE_HOME") {
        return xdg.join("fastnet").join("plugins").join(plugin_id);
    }
    #[cfg(windows)]
    if let Some(local_app_data) =
        non_empty_env_path("LOCALAPPDATA").or_else(|| non_empty_env_path("APPDATA"))
    {
        return local_app_data
            .join("FastNet")
            .join("plugins")
            .join(plugin_id);
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = non_empty_env_path("HOME") {
        return home
            .join("Library")
            .join("Application Support")
            .join("FastNet")
            .join("plugins")
            .join(plugin_id);
    }
    if let Some(home) = non_empty_env_path("HOME").or_else(|| non_empty_env_path("USERPROFILE")) {
        return home
            .join(".local")
            .join("state")
            .join("fastnet")
            .join("plugins")
            .join(plugin_id);
    }
    let user_suffix = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .ok()
        .map(|val| val.trim().to_string())
        .filter(|val| !val.is_empty() && val.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or_else(|| "local".to_string());
    std::env::temp_dir().join(format!("fastnet-plugin-{plugin_id}-{user_suffix}"))
}

/// Creates the connector's state directory with optional owner-only Unix permissions.
pub fn prepare_state_dir(path: &Path, private: bool) -> anyhow::Result<()> {
    std::fs::create_dir_all(path)
        .with_context(|| format!("create plugin state directory {}", path.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).with_context(
            || {
                format!(
                    "set owner-only state directory permissions on {}",
                    path.display()
                )
            },
        )?;
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

/// Generates a 256-bit cryptographically random hex bearer token.
pub fn random_hex_token() -> anyhow::Result<String> {
    let mut raw = [0u8; 32];
    aws_lc_rs::rand::fill(&mut raw)
        .map_err(|_| anyhow::anyhow!("generate ephemeral connector token failed"))?;
    Ok(hex::encode(raw))
}

/// Returns the canonical `<os>-<arch>` key identifying the current host platform
/// inside a plugin bundle's `entrypoints` table.
pub fn current_platform_key() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Computes the lowercase hex-encoded SHA-256 digest of an in-memory byte slice.
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

/// Opens `path` without following symlinks on Unix and verifies it is a regular file.
pub(crate) fn open_regular_file_nofollow(path: &Path) -> anyhow::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("stat plugin file {}", path.display()))?;
        if !meta.is_file() {
            anyhow::bail!("refusing to open non-regular file {}", path.display());
        }
    }
    let file = opts.open(path).map_err(|error| {
        #[cfg(unix)]
        if error.raw_os_error() == Some(libc::ELOOP) {
            return anyhow::anyhow!(
                "refusing to open symlinked non-regular file {}",
                path.display()
            );
        }
        anyhow::Error::new(error).context(format!("open plugin file {}", path.display()))
    })?;
    let meta = file
        .metadata()
        .with_context(|| format!("fstat plugin file {}", path.display()))?;
    if !meta.is_file() {
        anyhow::bail!("refusing to read non-regular file {}", path.display());
    }
    Ok(file)
}

/// Reads at most `max_bytes` from regular file `path` without following symlinks.
pub(crate) fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> anyhow::Result<Vec<u8>> {
    let file = open_regular_file_nofollow(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("read plugin file {}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        anyhow::bail!(
            "plugin file {} exceeds {max_bytes}-byte limit",
            path.display()
        );
    }
    Ok(buf)
}

/// Streams a regular file from disk without following symlinks and returns its
/// lowercase hex-encoded SHA-256 digest.
pub fn sha256_hex_file(path: &Path) -> anyhow::Result<String> {
    let mut file = open_regular_file_nofollow(path)?;
    let mut ctx = DigestContext::new(&SHA256);
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut chunk)
            .with_context(|| format!("read plugin file {}", path.display()))?;
        if read == 0 {
            break;
        }
        ctx.update(&chunk[..read]);
    }
    Ok(hex::encode(ctx.finish().as_ref()))
}

pub(crate) fn is_valid_sha256_hex(value: &str) -> bool {
    // Matches 64-character lowercase ASCII hexadecimal SHA-256 digests such as `0123...abcd`.
    lazy_regex::regex_is_match!(r"(?-u)^[\da-f]{64}$", value)
}

/// Returns whether `id` is a valid lowercase ASCII connector feature identifier (`1..=64` chars).
pub fn is_valid_feature_id(id: &str) -> bool {
    // Matches lowercase ASCII alphanumeric feature identifiers with internal `_` or `-`,
    // such as `daita`, `dns_leak_guard`, or `split-tunnel` (1..=64 characters).
    lazy_regex::regex_is_match!(r"(?-u)^[a-z\d][a-z\d_-]{0,63}$", id)
}

const RESERVED_PLUGIN_IDS: &[&str] = &["installed", "data", "state", "volatile", "bin"];

/// Returns whether `id` is safe for plugin state paths and bundle directories.
pub fn is_valid_plugin_id(id: &str) -> bool {
    if RESERVED_PLUGIN_IDS.contains(&id) {
        return false;
    }
    // Matches lowercase ASCII plugin IDs with internal `_` or `-`, 1..=64 characters,
    // such as `clash`, `tailscale`, or `zero_tier-2`.
    lazy_regex::regex_is_match!(r"(?-u)^[a-z\d][a-z\d_-]{0,63}$", id)
}

pub(crate) fn validate_http_base_url(raw: &str, field_name: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("{field_name} must not be empty");
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|error| anyhow::anyhow!("invalid {field_name} {trimmed:?}: {error}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!(
            "invalid {field_name} {trimmed:?}: expected http:// or https:// scheme, got {:?}",
            parsed.scheme()
        );
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("invalid {field_name} {trimmed:?}: missing host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("invalid {field_name}: embedded URL credentials are not permitted");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        anyhow::bail!("invalid {field_name} {trimmed:?}: query and fragment are not permitted");
    }
    // Matches a URL with one or more trailing slashes (e.g. `http://127.0.0.1:18200///`)
    // and captures the base prefix without trailing slashes.
    let without_trailing = lazy_regex::regex!(r"^(.*?)/+$")
        .captures(trimmed)
        .and_then(|caps| caps.get(1))
        .map(|matched| matched.as_str().to_string())
        .unwrap_or_else(|| trimmed.to_string());
    Ok(without_trailing)
}

pub(crate) fn has_whitespace(value: &str) -> bool {
    // Matches any Unicode or ASCII whitespace character inside a token string.
    lazy_regex::regex_is_match!(r"\s", value)
}

/// Generates a collision-resistant suffix for sibling temporary files and staging directories.
pub fn unique_temp_suffix() -> String {
    let token = random_hex_token()
        .map(|hex| hex[..12].to_string())
        .unwrap_or_else(|_| format!("{}", std::process::id()));
    format!("{}-{token}", std::process::id())
}
