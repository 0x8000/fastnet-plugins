use std::io::{Read, Write};
use std::path::Path;

use anyhow::Context;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use super::signer_info::ED25519_ALGORITHM;
use super::{PluginBundleSigner, PluginPublisher};
use crate::utils::{open_regular_file_nofollow, sha256_hex_bytes};

const ED25519_SIGNATURE_LEN: usize = 64;
const MAX_SIGNER_KEY_BYTES: u64 = 4 * 1024;

/// Ed25519 signing keypair used to sign `manifest.json` inside a plugin `.zip` bundle.
pub struct PluginSignerKey {
    keypair: Ed25519KeyPair,
    pkcs8_der: Vec<u8>,
}

impl Drop for PluginSignerKey {
    fn drop(&mut self) {
        Self::zeroize_bytes(&mut self.pkcs8_der);
    }
}

impl PluginSignerKey {
    fn zeroize_bytes(bytes: &mut [u8]) {
        for byte in bytes {
            // SAFETY: volatile write zeroes sensitive private key material before deallocation.
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }

    /// Generates a fresh random Ed25519 signing keypair.
    pub fn generate() -> anyhow::Result<Self> {
        let keypair = Ed25519KeyPair::generate()
            .map_err(|error| anyhow::anyhow!("generate Ed25519 signing keypair: {error}"))?;
        let pkcs8_doc = keypair
            .to_pkcs8()
            .map_err(|error| anyhow::anyhow!("encode Ed25519 signing keypair PKCS#8: {error}"))?;
        Ok(Self {
            keypair,
            pkcs8_der: pkcs8_doc.as_ref().to_vec(),
        })
    }

    /// Parses a base64-encoded PKCS#8 Ed25519 private key.
    pub fn from_pkcs8_base64(encoded: &str) -> anyhow::Result<Self> {
        let pkcs8_der = BASE64
            .decode(encoded.trim().as_bytes())
            .map_err(|error| anyhow::anyhow!("decode base64 Ed25519 signing key: {error}"))?;
        let keypair = Ed25519KeyPair::from_pkcs8(&pkcs8_der)
            .map_err(|error| anyhow::anyhow!("parse PKCS#8 Ed25519 signing key: {error}"))?;
        Ok(Self { keypair, pkcs8_der })
    }

    /// Loads a PKCS#8 base64 signing key from `path`, generating and atomically persisting one
    /// with owner-only permissions (`0600` on Unix) if `path` does not yet exist.
    pub fn load_or_generate(path: &Path) -> anyhow::Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.is_file() {
                    anyhow::bail!(
                        "refusing to load Ed25519 signing key from non-regular path {}",
                        path.display()
                    );
                }
                let file = open_regular_file_nofollow(path)
                    .with_context(|| format!("open Ed25519 signing key {}", path.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let fd_meta = file
                        .metadata()
                        .with_context(|| format!("fstat Ed25519 signing key {}", path.display()))?;
                    let mode = fd_meta.permissions().mode();
                    if (mode & 0o077) != 0 {
                        anyhow::bail!(
                            "refusing to load Ed25519 signing key {} with group/world-accessible \
                             permissions {:04o} (expected owner-only 0600)",
                            path.display(),
                            mode & 0o7777
                        );
                    }
                }
                let mut buf = Vec::new();
                file.take(MAX_SIGNER_KEY_BYTES + 1)
                    .read_to_end(&mut buf)
                    .with_context(|| format!("read Ed25519 signing key {}", path.display()))?;
                let parsed = if buf.len() as u64 > MAX_SIGNER_KEY_BYTES {
                    Err(anyhow::anyhow!(
                        "Ed25519 signing key {} exceeds {MAX_SIGNER_KEY_BYTES}-byte limit",
                        path.display()
                    ))
                } else {
                    std::str::from_utf8(&buf)
                        .map_err(|error| {
                            anyhow::anyhow!(
                                "Ed25519 signing key {} is not valid UTF-8: {error}",
                                path.display()
                            )
                        })
                        .and_then(Self::from_pkcs8_base64)
                };
                Self::zeroize_bytes(&mut buf);
                return parsed;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("stat Ed25519 signing key {}", path.display()));
            }
        }

        let generated = Self::generate()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create signing key directory {}", parent.display()))?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts
            .open(path)
            .with_context(|| format!("create Ed25519 signing key {}", path.display()))?;
        let mut payload = format!("{}\n", generated.to_pkcs8_base64()).into_bytes();
        let write_res = file
            .write_all(&payload)
            .and_then(|()| file.sync_all())
            .with_context(|| format!("write Ed25519 signing key {}", path.display()));
        Self::zeroize_bytes(&mut payload);
        write_res?;
        Ok(generated)
    }

    /// Encodes the PKCS#8 private key as a single-line base64 string.
    pub fn to_pkcs8_base64(&self) -> String {
        BASE64.encode(&self.pkcs8_der)
    }

    /// Encodes the raw 32-byte Ed25519 public key as base64.
    pub fn public_key_base64(&self) -> String {
        BASE64.encode(self.keypair.public_key().as_ref())
    }

    /// Returns the `"ed25519:<sha256-hex>"` fingerprint of this key's public key.
    pub fn fingerprint(&self) -> String {
        format!(
            "{ED25519_ALGORITHM}:{}",
            sha256_hex_bytes(self.keypair.public_key().as_ref())
        )
    }

    /// Builds the [`PluginBundleSigner`] record embedded into `manifest.json`.
    pub fn to_bundle_signer(&self, publisher: Option<&PluginPublisher>) -> PluginBundleSigner {
        PluginBundleSigner {
            publisher: publisher.map(PluginPublisher::canonical),
            algorithm: ED25519_ALGORITHM.to_string(),
            public_key: self.public_key_base64(),
        }
    }

    /// Signs exact `manifest_bytes` and returns the base64-encoded 64-byte Ed25519 signature.
    pub fn sign_manifest(&self, manifest_bytes: &[u8]) -> String {
        let sig = self.keypair.sign(manifest_bytes);
        BASE64.encode(sig.as_ref())
    }

    /// Verifies `signature_text` over exact `manifest_bytes` against `signer`, returning
    /// the verified `"ed25519:<sha256-hex>"` signer fingerprint.
    pub fn verify_manifest(
        signer: &PluginBundleSigner,
        manifest_bytes: &[u8],
        signature_text: &str,
    ) -> anyhow::Result<String> {
        let pubkey_bytes = signer.decode_public_key()?;
        let sig_bytes = BASE64
            .decode(signature_text.trim().as_bytes())
            .map_err(|error| anyhow::anyhow!("decode manifest.sig base64: {error}"))?;
        if sig_bytes.len() != ED25519_SIGNATURE_LEN {
            anyhow::bail!(
                "invalid Ed25519 signature length {} (expected {ED25519_SIGNATURE_LEN} bytes)",
                sig_bytes.len()
            );
        }
        let verifier = UnparsedPublicKey::new(&ED25519, &pubkey_bytes);
        verifier
            .verify(manifest_bytes, &sig_bytes)
            .map_err(|_| anyhow::anyhow!("manifest.sig Ed25519 signature verification failed"))?;
        Ok(format!(
            "{ED25519_ALGORITHM}:{}",
            sha256_hex_bytes(&pubkey_bytes)
        ))
    }
}
