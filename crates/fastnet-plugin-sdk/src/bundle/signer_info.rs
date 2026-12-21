use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};

use super::PluginPublisher;
use crate::utils::sha256_hex_bytes;

const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub(crate) const ED25519_ALGORITHM: &str = "ed25519";

/// Self-contained signer metadata embedded inside `manifest.json` so archive integrity
/// can be verified before extraction and displayed to the user during approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginBundleSigner {
    /// Optional canonical hostname or `github.com:owner/repo` identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Signature algorithm identifier (`"ed25519"`).
    pub algorithm: String,
    /// Base64-encoded 32-byte raw Ed25519 public key.
    pub public_key: String,
}

impl PluginBundleSigner {
    pub(super) fn parsed_publisher(&self) -> anyhow::Result<Option<PluginPublisher>> {
        let Some(raw) = self.publisher.as_deref() else {
            return Ok(None);
        };
        let parsed = PluginPublisher::parse(raw)?;
        if parsed.canonical() != raw {
            anyhow::bail!(
                "plugin bundle signer publisher {raw:?} is not in canonical form {:?}",
                parsed.canonical()
            );
        }
        Ok(Some(parsed))
    }

    /// Validates fields and decodes the raw 32-byte Ed25519 public key.
    pub fn decode_public_key(&self) -> anyhow::Result<[u8; ED25519_PUBLIC_KEY_LEN]> {
        if !self.algorithm.eq_ignore_ascii_case(ED25519_ALGORITHM) {
            anyhow::bail!(
                "unsupported plugin bundle signature algorithm {:?} (expected {:?})",
                self.algorithm,
                ED25519_ALGORITHM
            );
        }
        Self::decode_key(&self.public_key)
    }

    pub(super) fn decode_key(encoded: &str) -> anyhow::Result<[u8; ED25519_PUBLIC_KEY_LEN]> {
        let decoded = BASE64
            .decode(encoded.trim().as_bytes())
            .map_err(|error| anyhow::anyhow!("decode signer Ed25519 public_key: {error}"))?;
        let array: [u8; ED25519_PUBLIC_KEY_LEN] = decoded.try_into().map_err(|vec: Vec<u8>| {
            anyhow::anyhow!(
                "invalid Ed25519 public_key length {} (expected {ED25519_PUBLIC_KEY_LEN} bytes)",
                vec.len()
            )
        })?;
        Ok(array)
    }

    /// Computes the canonical `"ed25519:<sha256-hex>"` public-key fingerprint displayed to users.
    pub fn fingerprint(&self) -> anyhow::Result<String> {
        let pubkey = self.decode_public_key()?;
        Ok(format!("{ED25519_ALGORITHM}:{}", sha256_hex_bytes(&pubkey)))
    }
}
