use std::path::Path;

use super::MAX_BUNDLE_HELP_BYTES;
use crate::utils::{read_regular_file_bounded, sha256_hex_bytes};

/// Validates bundled `help.md` UTF-8 Markdown documents against size limits and
/// binary/empty payloads prior to packaging, installation, or UI rendering.
pub struct HelpMarkdownValidator;

impl HelpMarkdownValidator {
    /// Validates `bytes` as a non-empty bounded UTF-8 Markdown document.
    pub fn validate(bytes: &[u8]) -> anyhow::Result<String> {
        if bytes.is_empty() {
            anyhow::bail!("plugin bundle help.md must not be empty");
        }
        if bytes.len() > MAX_BUNDLE_HELP_BYTES {
            anyhow::bail!(
                "plugin bundle help.md exceeds {MAX_BUNDLE_HELP_BYTES}-byte limit ({} bytes)",
                bytes.len()
            );
        }
        if bytes.contains(&0) {
            anyhow::bail!("plugin bundle help.md must not contain NUL bytes");
        }
        let text = std::str::from_utf8(bytes).map_err(|error| {
            anyhow::anyhow!("plugin bundle help.md must be valid UTF-8: {error}")
        })?;
        if text.trim().is_empty() {
            anyhow::bail!("plugin bundle help.md must not be whitespace-only");
        }
        Ok(text.to_string())
    }

    /// Reads a regular `help.md` file within size bounds, verifies its SHA-256 digest
    /// against `expected_sha256`, and validates the UTF-8 Markdown content.
    pub fn read_verified_file(path: &Path, expected_sha256: &str) -> anyhow::Result<String> {
        let bytes = read_regular_file_bounded(path, MAX_BUNDLE_HELP_BYTES as u64)?;
        let actual_sha = sha256_hex_bytes(&bytes);
        if actual_sha != expected_sha256 {
            anyhow::bail!(
                "installed plugin bundle help.md SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}"
            );
        }
        Self::validate(&bytes)
    }
}
