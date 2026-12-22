use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::Path;

use anyhow::Context;
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

use super::{
    BUNDLE_FILE_EXTENSION, BUNDLE_HELP_FILE, BUNDLE_ICON_FILE, BUNDLE_MANIFEST_FILE,
    BUNDLE_SIGNATURE_FILE, HelpMarkdownValidator, InspectedPluginBundle, PluginBundleEntrypoint,
    PluginBundleManifest, PluginBundlePackInput, PluginBundleReader, PluginSignerKey,
    SvgIconValidator,
};
use crate::utils::{
    open_regular_file_nofollow, sha256_hex_bytes, sha256_hex_file, unique_temp_suffix,
};

/// Produces deterministic signed fixed-layout `.fnplugin` archives and static Android
/// `assets/fastnet-plugin/manifest.json` files.
pub struct PluginBundlePackager;

impl PluginBundlePackager {
    /// Packages `input`, signs `manifest.json` with `signer_key`, writes
    /// `out_bundle` atomically, and verifies the resulting archive with [`PluginBundleReader`].
    pub fn pack_signed_bundle(
        mut input: PluginBundlePackInput,
        signer_key: &PluginSignerKey,
        out_bundle: &Path,
    ) -> anyhow::Result<InspectedPluginBundle> {
        PluginBundleReader::validate_bundle_path(out_bundle)?;
        if input.platform_binaries.is_empty() {
            anyhow::bail!("PluginBundlePackInput requires at least one platform binary");
        }
        input.manifest.format_version = super::SUPPORTED_BUNDLE_FORMAT_VERSION;
        input.manifest.permissions = input.manifest.normalized_permissions();
        input.manifest.signer = Some(signer_key.to_bundle_signer(input.publisher.as_ref()));

        let mut entrypoints = BTreeMap::new();
        let mut staged_binaries = Vec::with_capacity(input.platform_binaries.len());
        for (platform_key, binary_path) in &input.platform_binaries {
            let is_windows = platform_key.starts_with("windows-");
            let suffix = if is_windows { ".exe" } else { "" };
            let archive_path = format!(
                "bin/{platform_key}/fastnet-plugin-{}{suffix}",
                input.manifest.plugin_id
            );
            let sha256 = sha256_hex_file(binary_path)?;
            let entry = PluginBundleEntrypoint {
                path: archive_path.clone(),
                sha256,
            };
            entry.validate(platform_key, &input.manifest.plugin_id)?;
            entrypoints.insert(platform_key.clone(), entry);
            staged_binaries.push((archive_path, binary_path.clone()));
        }
        if let Some(ref icon_bytes) = input.icon_svg {
            SvgIconValidator::validate(icon_bytes)?;
        }
        if let Some(ref help_bytes) = input.help_markdown {
            let _ = HelpMarkdownValidator::validate(help_bytes)?;
        }
        input.manifest.entrypoints = entrypoints;
        input.manifest.icon_sha256 = input.icon_svg.as_deref().map(sha256_hex_bytes);
        input.manifest.help_sha256 = input.help_markdown.as_deref().map(sha256_hex_bytes);
        let _ = input.manifest.validate_for_bundle()?;

        let mut manifest_json = serde_json::to_vec_pretty(&input.manifest)
            .context("serialize plugin bundle manifest.json")?;
        manifest_json.push(b'\n');
        let signature = format!("{}\n", signer_key.sign_manifest(&manifest_json));

        if let Some(parent) = out_bundle.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create output directory {}", parent.display()))?;
        }
        let temp_bundle = out_bundle.with_extension(format!(
            "{BUNDLE_FILE_EXTENSION}.tmp.{}",
            unique_temp_suffix()
        ));
        let _ = std::fs::remove_file(&temp_bundle);

        let write_result = (|| -> anyhow::Result<()> {
            let file = File::create(&temp_bundle)
                .with_context(|| format!("create temporary bundle {}", temp_bundle.display()))?;
            let mut zip = zip::ZipWriter::new(file);
            let meta_opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(0o644);
            let bin_opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(0o755);

            zip.start_file(BUNDLE_MANIFEST_FILE, meta_opts)?;
            zip.write_all(&manifest_json)?;

            zip.start_file(BUNDLE_SIGNATURE_FILE, meta_opts)?;
            zip.write_all(signature.as_bytes())?;

            if let Some(ref icon_bytes) = input.icon_svg {
                zip.start_file(BUNDLE_ICON_FILE, meta_opts)?;
                zip.write_all(icon_bytes)?;
            }

            if let Some(ref help_bytes) = input.help_markdown {
                zip.start_file(BUNDLE_HELP_FILE, meta_opts)?;
                zip.write_all(help_bytes)?;
            }

            for (archive_path, source_path) in &staged_binaries {
                zip.start_file(archive_path.as_str(), bin_opts)?;
                let mut src = open_regular_file_nofollow(source_path)
                    .with_context(|| format!("open binary {}", source_path.display()))?;
                std::io::copy(&mut src, &mut zip)?;
            }

            let finished = zip.finish()?;
            finished.sync_all()?;
            Ok(())
        })();

        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&temp_bundle);
            return Err(error);
        }

        #[cfg(windows)]
        if out_bundle.exists() {
            let _ = std::fs::remove_file(out_bundle);
        }
        std::fs::rename(&temp_bundle, out_bundle).with_context(|| {
            format!(
                "finalize signed plugin bundle into {}",
                out_bundle.display()
            )
        })?;

        let verify_platform = input
            .platform_binaries
            .keys()
            .next()
            .cloned()
            .unwrap_or_default();
        PluginBundleReader::inspect_bundle_for_platform(out_bundle, &verify_platform)
    }

    /// Writes a validated Android companion APK static manifest (`assets/fastnet-plugin/manifest.json`).
    pub fn write_android_manifest(
        mut manifest: PluginBundleManifest,
        out_path: &Path,
    ) -> anyhow::Result<()> {
        manifest.format_version = super::ORIGINAL_BUNDLE_FORMAT_VERSION;
        manifest.permissions = manifest.normalized_permissions();
        manifest.entrypoints.clear();
        manifest.signer = None;
        manifest.icon_sha256 = None;
        manifest.help_sha256 = None;
        manifest.validate_common()?;

        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create directory {}", parent.display()))?;
        }
        let mut json = serde_json::to_vec_pretty(&manifest)
            .context("serialize Android plugin manifest.json")?;
        json.push(b'\n');
        std::fs::write(out_path, json)
            .with_context(|| format!("write Android plugin manifest {}", out_path.display()))
    }
}
