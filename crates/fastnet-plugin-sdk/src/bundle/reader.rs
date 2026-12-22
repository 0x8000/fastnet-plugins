use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::Path;

use anyhow::Context;
use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use zip::ZipArchive;

use super::archive_guard::{MAX_ARCHIVE_ENTRIES, MAX_TOTAL_ARCHIVE_BYTES, ZipArchiveGuard};
use super::{
    BUNDLE_FILE_EXTENSION, BUNDLE_HELP_FILE, BUNDLE_ICON_FILE, BUNDLE_MANIFEST_FILE,
    BUNDLE_SIGNATURE_FILE, HelpMarkdownValidator, InspectedPluginBundle, MAX_BUNDLE_HELP_BYTES,
    PluginBundleManifest, PluginSignerKey, SvgIconValidator,
};
use crate::utils::{current_platform_key, open_regular_file_nofollow, sha256_hex_bytes};

pub(crate) const MAX_MANIFEST_BYTES: u64 = 128 * 1024;
pub(crate) const MAX_SIGNATURE_BYTES: u64 = 4 * 1024;
pub(crate) const MAX_ICON_BYTES: u64 = 256 * 1024;
pub(crate) const MAX_HELP_BYTES: u64 = MAX_BUNDLE_HELP_BYTES as u64;
pub(crate) const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;

/// Verifies fixed-layout signed `.fnplugin` connector bundles in memory without extracting files.
pub struct PluginBundleReader;

impl PluginBundleReader {
    /// Returns `true` when `path` carries the canonical `.fnplugin` extension (ASCII case-insensitive).
    pub fn has_bundle_extension(path: &Path) -> bool {
        path.extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case(BUNDLE_FILE_EXTENSION))
    }

    /// Ensures `path` carries the canonical `.fnplugin` extension before reading or writing a bundle.
    pub fn validate_bundle_path(path: &Path) -> anyhow::Result<()> {
        if !Self::has_bundle_extension(path) {
            anyhow::bail!(
                "plugin bundle path {} must have a .{BUNDLE_FILE_EXTENSION} extension",
                path.display()
            );
        }
        Ok(())
    }

    /// Inspects and cryptographically verifies `bundle_path` for the current host `<os>-<arch>`.
    pub fn inspect_bundle_path(bundle_path: &Path) -> anyhow::Result<InspectedPluginBundle> {
        Self::inspect_bundle_for_platform(bundle_path, &current_platform_key())
    }

    /// Inspects and cryptographically verifies `bundle_path` targeting `platform_key`.
    pub fn inspect_bundle_for_platform(
        bundle_path: &Path,
        platform_key: &str,
    ) -> anyhow::Result<InspectedPluginBundle> {
        Self::validate_bundle_path(bundle_path)?;
        let file = open_regular_file_nofollow(bundle_path)
            .with_context(|| format!("open plugin bundle {}", bundle_path.display()))?;
        let mut archive = Self::open_archive(file)?;
        Self::inspect_archive(&mut archive, platform_key)
    }

    pub(crate) fn open_archive<R: Read + io::Seek>(reader: R) -> anyhow::Result<ZipArchive<R>> {
        ZipArchiveGuard::open_verified(reader)
    }

    pub(crate) fn inspect_archive<R: Read + io::Seek>(
        archive: &mut ZipArchive<R>,
        platform_key: &str,
    ) -> anyhow::Result<InspectedPluginBundle> {
        fn read_bounded_entry<R: Read + io::Seek>(
            archive: &mut ZipArchive<R>,
            name: &str,
            max_bytes: u64,
        ) -> anyhow::Result<Vec<u8>> {
            let entry = archive
                .by_name(name)
                .map_err(|_| anyhow::anyhow!("plugin bundle is missing required file {name:?}"))?;
            if entry.is_dir() || entry.is_symlink() {
                anyhow::bail!("archive entry {name:?} must be a regular file");
            }
            let mut buf = Vec::new();
            entry
                .take(max_bytes + 1)
                .read_to_end(&mut buf)
                .with_context(|| format!("read archive entry {name:?}"))?;
            if buf.len() as u64 > max_bytes {
                anyhow::bail!("archive entry {name:?} exceeds {max_bytes}-byte limit");
            }
            Ok(buf)
        }

        fn validate_archive_entry_name(raw: &str) -> anyhow::Result<&str> {
            if raw.is_empty() || raw.starts_with('/') || raw.contains('\\') || raw.contains('\0') {
                anyhow::bail!("invalid archive entry path {raw:?}");
            }
            let trimmed = raw.trim_end_matches('/');
            if trimmed.is_empty() {
                anyhow::bail!("invalid empty directory entry in plugin bundle");
            }
            for segment in trimmed.split('/') {
                if segment.is_empty() || segment == "." || segment == ".." {
                    anyhow::bail!("unsafe path traversal segment in archive entry {raw:?}");
                }
            }
            Ok(trimmed)
        }

        fn check_overlapping_ranges(ranges: &mut [(u64, u64, String)]) -> anyhow::Result<()> {
            ranges.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
            for pair in ranges.windows(2) {
                let (prev_start, prev_end, prev_name) = &pair[0];
                let (curr_start, _curr_end, curr_name) = &pair[1];
                if curr_start == prev_start || curr_start < prev_end {
                    anyhow::bail!(
                        "plugin bundle contains overlapping archive entries {prev_name:?} and {curr_name:?}"
                    );
                }
            }
            Ok(())
        }

        fn hash_bounded_entry<R: Read + io::Seek>(
            archive: &mut ZipArchive<R>,
            name: &str,
            max_bytes: u64,
            total_budget: &mut u64,
        ) -> anyhow::Result<String> {
            let entry = archive
                .by_name(name)
                .map_err(|_| anyhow::anyhow!("plugin bundle is missing declared file {name:?}"))?;
            if entry.is_dir() || entry.is_symlink() {
                anyhow::bail!("archive entry {name:?} must be a regular file");
            }
            let mut limited = entry.take(max_bytes + 1);
            let mut ctx = DigestContext::new(&SHA256);
            let mut total = 0u64;
            let mut chunk = [0u8; 64 * 1024];
            loop {
                let read = limited
                    .read(&mut chunk)
                    .with_context(|| format!("stream archive entry {name:?}"))?;
                if read == 0 {
                    break;
                }
                total += read as u64;
                if total > max_bytes {
                    anyhow::bail!("archive entry {name:?} exceeds {max_bytes}-byte size cap");
                }
                *total_budget = total_budget.saturating_add(read as u64);
                if *total_budget > MAX_TOTAL_ARCHIVE_BYTES {
                    anyhow::bail!(
                        "plugin bundle total decompressed size exceeds {MAX_TOTAL_ARCHIVE_BYTES}-byte cap"
                    );
                }
                ctx.update(&chunk[..read]);
            }
            Ok(hex::encode(ctx.finish().as_ref()))
        }

        if archive.len() > MAX_ARCHIVE_ENTRIES {
            anyhow::bail!(
                "plugin bundle contains {} archive entries (maximum: {MAX_ARCHIVE_ENTRIES})",
                archive.len()
            );
        }

        let mut regular_files = BTreeSet::new();
        let mut data_ranges: Vec<(u64, u64, String)> = Vec::new();
        for index in 0..archive.len() {
            let entry = archive
                .by_index(index)
                .with_context(|| format!("read zip entry #{index}"))?;
            if entry.is_symlink() {
                anyhow::bail!(
                    "plugin bundle contains forbidden symlink {:?}",
                    entry.name()
                );
            }
            let name = validate_archive_entry_name(entry.name())?.to_string();
            if entry.is_dir() {
                continue;
            }
            if !regular_files.insert(name.clone()) {
                anyhow::bail!("plugin bundle contains duplicate entry {name:?}");
            }
            let start = entry.data_start();
            let end = start.checked_add(entry.compressed_size()).ok_or_else(|| {
                anyhow::anyhow!("archive entry {name:?} compressed byte range overflows u64")
            })?;
            data_ranges.push((start, end, name));
        }
        check_overlapping_ranges(&mut data_ranges)?;

        let manifest_bytes = read_bounded_entry(archive, BUNDLE_MANIFEST_FILE, MAX_MANIFEST_BYTES)?;
        let sig_bytes = read_bounded_entry(archive, BUNDLE_SIGNATURE_FILE, MAX_SIGNATURE_BYTES)?;
        let sig_text =
            std::str::from_utf8(&sig_bytes).context("manifest.sig must be valid UTF-8 base64")?;

        let manifest: PluginBundleManifest =
            PluginBundleManifest::from_signed_bytes(&manifest_bytes)
                .context("parse plugin bundle manifest.json")?;
        let signer = manifest.validate_for_bundle()?;
        let signer_fingerprint =
            PluginSignerKey::verify_manifest(&signer, &manifest_bytes, sig_text)?;

        let mut expected_hashes = BTreeMap::new();
        for entry in manifest.entrypoints.values() {
            if let Some(prev) = expected_hashes.insert(entry.path.clone(), entry.sha256.clone())
                && prev != entry.sha256
            {
                anyhow::bail!(
                    "conflicting sha256 digests declared for entrypoint {:?}",
                    entry.path
                );
            }
        }

        let mut expected_files = BTreeSet::new();
        expected_files.insert(BUNDLE_MANIFEST_FILE.to_string());
        expected_files.insert(BUNDLE_SIGNATURE_FILE.to_string());
        for path in expected_hashes.keys() {
            expected_files.insert(path.clone());
        }
        if manifest.icon_sha256.is_some() {
            expected_files.insert(BUNDLE_ICON_FILE.to_string());
        }
        if manifest.help_sha256.is_some() {
            expected_files.insert(BUNDLE_HELP_FILE.to_string());
        }

        if let Some(extra) = regular_files.difference(&expected_files).next() {
            anyhow::bail!("plugin bundle contains unlisted extra file {extra:?}");
        }
        if let Some(missing) = expected_files.difference(&regular_files).next() {
            anyhow::bail!("plugin bundle is missing declared file {missing:?}");
        }

        let mut total_budget = (manifest_bytes.len() + sig_bytes.len()) as u64;
        if let Some(ref expected_icon_sha) = manifest.icon_sha256 {
            let bytes = read_bounded_entry(archive, BUNDLE_ICON_FILE, MAX_ICON_BYTES)?;
            total_budget = total_budget.saturating_add(bytes.len() as u64);
            let actual_icon_sha = sha256_hex_bytes(&bytes);
            if actual_icon_sha != *expected_icon_sha {
                anyhow::bail!(
                    "SHA-256 mismatch for {BUNDLE_ICON_FILE:?}: expected {expected_icon_sha}, got {actual_icon_sha}"
                );
            }
            SvgIconValidator::validate(&bytes)?;
        }

        if let Some(ref expected_help_sha) = manifest.help_sha256 {
            let bytes = read_bounded_entry(archive, BUNDLE_HELP_FILE, MAX_HELP_BYTES)?;
            total_budget = total_budget.saturating_add(bytes.len() as u64);
            let actual_help_sha = sha256_hex_bytes(&bytes);
            if actual_help_sha != *expected_help_sha {
                anyhow::bail!(
                    "SHA-256 mismatch for {BUNDLE_HELP_FILE:?}: expected {expected_help_sha}, got {actual_help_sha}"
                );
            }
            let _ = HelpMarkdownValidator::validate(&bytes)?;
        }

        for (entry_path, expected_sha) in &expected_hashes {
            let actual_sha =
                hash_bounded_entry(archive, entry_path, MAX_BINARY_BYTES, &mut total_budget)?;
            if actual_sha != *expected_sha {
                anyhow::bail!(
                    "SHA-256 mismatch for {entry_path:?}: expected {expected_sha}, got {actual_sha}"
                );
            }
        }

        let entrypoint = manifest
            .entrypoints
            .get(platform_key)
            .cloned()
            .ok_or_else(|| {
                let supported: Vec<&str> = manifest.entrypoints.keys().map(String::as_str).collect();
                anyhow::anyhow!(
                    "plugin {:?} does not include a binary for platform {platform_key:?} (available: {})",
                    manifest.plugin_id,
                    supported.join(", ")
                )
            })?;
        let binary_sha256 = entrypoint.sha256.clone();

        Ok(InspectedPluginBundle {
            manifest,
            signer,
            signer_fingerprint,
            platform_key: platform_key.to_string(),
            entrypoint,
            binary_sha256,
        })
    }
}
