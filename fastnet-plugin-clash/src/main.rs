use std::sync::Arc;

use clap::Parser;
use fastnet_plugin_clash::{
    Args, ClashControlHandler, ClashEngine, ClashPluginManifest, ClashSnapshotSource,
};
use fastnet_plugin_sdk::{
    BUNDLE_HELP_FILE, PluginBundlePackInput, PluginBundlePackager, PluginInstallPaths,
    PluginSignerKey, StandalonePlugin,
    utils::{default_plugin_state_dir, prepare_state_dir},
};
use tokio::sync::Notify;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    if args.common.fastnet_plugin_manifest {
        println!("{}", ClashPluginManifest::to_pretty_json()?);
        return Ok(());
    }
    if let Some(ref android_manifest_path) = args.write_android_manifest {
        PluginBundlePackager::write_android_manifest(
            ClashPluginManifest::bundle_manifest(),
            android_manifest_path,
        )?;
        if let Some(parent) = android_manifest_path.parent() {
            std::fs::write(
                parent.join(BUNDLE_HELP_FILE),
                ClashPluginManifest::help_markdown(),
            )?;
        }
        println!("{}", android_manifest_path.display());
        return Ok(());
    }
    if let Some(out_bundle) = args.validated_pack_bundle()? {
        let publisher = args.parsed_publisher()?;
        let platform_binaries = args.resolved_pack_binaries()?;
        let default_key_path = default_plugin_state_dir("clash").join("clash-signer.key");
        let key_path = args.signing_key.as_deref().unwrap_or(&default_key_path);
        let signer_key = PluginSignerKey::load_or_generate(key_path)?;
        let inspected = PluginBundlePackager::pack_signed_bundle(
            PluginBundlePackInput {
                manifest: ClashPluginManifest::bundle_manifest(),
                platform_binaries,
                icon_svg: None,
                help_markdown: Some(ClashPluginManifest::help_markdown().as_bytes().to_vec()),
                publisher,
            },
            &signer_key,
            out_bundle,
        )?;
        println!(
            "{} ({}, sha256={})",
            out_bundle.display(),
            inspected.signer_fingerprint,
            inspected.binary_sha256
        );
        return Ok(());
    }
    if args.print_install_dir {
        let dir = match args.install_dir.as_ref() {
            Some(custom) => custom.clone(),
            None => PluginInstallPaths::default_user_bin_dir()?,
        };
        println!("{}", dir.display());
        return Ok(());
    }
    if args.install {
        let current_exe = std::env::current_exe()?;
        let installed =
            PluginInstallPaths::install_binary(&current_exe, "clash", args.install_dir.as_deref())?;
        println!("{}", installed.display());
        return Ok(());
    }
    if args.uninstall {
        let removed = PluginInstallPaths::uninstall_binary("clash", args.install_dir.as_deref())?;
        println!("{}", removed.display());
        return Ok(());
    }

    StandalonePlugin::init();
    args.validate()?;
    let config = args.engine_config();
    prepare_state_dir(&config.state_dir, true)?;

    let resync_notify = Arc::new(Notify::new());
    let engine = ClashEngine::new(config, Arc::clone(&resync_notify));
    if let Some(subscription) = args.normalized_subscription() {
        engine.spawn_initial_import(subscription);
    } else {
        engine.spawn_restore();
    }

    let process = StandalonePlugin::with_control_addr(
        args.normalized_control_addr().as_deref(),
        args.common.normalized_control_token(),
        || ClashControlHandler::new(Arc::clone(&engine), Arc::clone(&resync_notify)),
        true,
    )?;
    let runner = ClashSnapshotSource::build_sync_runner(&args, Arc::clone(&engine), resync_notify)?;
    let run_result = process.run(|shutdown| runner.run(shutdown)).await;
    engine.shutdown().await;
    run_result
}
