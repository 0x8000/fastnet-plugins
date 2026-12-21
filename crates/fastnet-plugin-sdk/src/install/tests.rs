use super::{FASTNET_APP_IDENTIFIER, PluginInstallPaths};

#[test]
fn binary_filename_validates_plugin_id_and_appends_platform_exe_suffix() {
    let name = PluginInstallPaths::binary_filename("clash").expect("valid plugin id");
    assert_eq!(
        name,
        format!("fastnet-plugin-clash{}", std::env::consts::EXE_SUFFIX)
    );
    let err_traversal =
        PluginInstallPaths::binary_filename("../clash").expect_err("traversal must fail");
    assert!(
        err_traversal
            .to_string()
            .contains("invalid connector plugin id"),
        "{err_traversal}"
    );
    let err_upper =
        PluginInstallPaths::binary_filename("ClashUpper").expect_err("uppercase must fail");
    assert!(
        err_upper
            .to_string()
            .contains("invalid connector plugin id"),
        "{err_upper}"
    );
    let err_reserved =
        PluginInstallPaths::binary_filename("installed").expect_err("reserved id must fail");
    assert!(
        err_reserved
            .to_string()
            .contains("invalid connector plugin id"),
        "{err_reserved}"
    );
}

#[test]
fn atomic_install_and_uninstall_preserve_executable_permissions_and_idempotency() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source = temp.path().join("source-clash-bin");
    std::fs::write(&source, b"#!/bin/sh\necho v1\n").expect("write v1");

    let target_dir =
        PluginInstallPaths::user_bin_dir_from_app_data(&temp.path().join(FASTNET_APP_IDENTIFIER));
    let installed = PluginInstallPaths::install_binary(&source, "clash", Some(&target_dir))
        .expect("install v1");
    assert!(installed.is_file());
    assert_eq!(
        std::fs::read(&installed).expect("read v1"),
        b"#!/bin/sh\necho v1\n"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&installed)
            .expect("stat installed")
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o755);
    }

    // Installing the already-installed file onto itself is a safe no-op.
    let self_installed = PluginInstallPaths::install_binary(&installed, "clash", Some(&target_dir))
        .expect("same-file install");
    assert_eq!(self_installed, installed);

    // Upgrading overwrites via atomic rename without leaving temporary files behind.
    std::fs::write(&source, b"#!/bin/sh\necho v2\n").expect("write v2");
    let upgraded = PluginInstallPaths::install_binary(&source, "clash", Some(&target_dir))
        .expect("install v2");
    assert_eq!(upgraded, installed);
    assert_eq!(
        std::fs::read(&upgraded).expect("read v2"),
        b"#!/bin/sh\necho v2\n"
    );

    let entries: Vec<_> = std::fs::read_dir(&target_dir)
        .expect("read target_dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "no temporary files may remain after atomic install"
    );

    let removed =
        PluginInstallPaths::uninstall_binary("clash", Some(&target_dir)).expect("uninstall");
    assert_eq!(removed, installed);
    assert!(!removed.exists());

    // Second uninstall is idempotent.
    PluginInstallPaths::uninstall_binary("clash", Some(&target_dir))
        .expect("idempotent second uninstall");
}
