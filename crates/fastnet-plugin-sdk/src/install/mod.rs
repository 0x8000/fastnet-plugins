#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use anyhow::Context;

use crate::utils::is_valid_plugin_id;
use crate::utils::unique_temp_suffix;

/// Canonical FastNet application identifier shared across desktop user/system plugin paths.
pub const FASTNET_APP_IDENTIFIER: &str = "com.fastnet.fast";

/// Resolves update-safe external connector plugin directories and performs atomic
/// binary installation outside FastNet's own application bundle/install directory.
///
/// Keeping standalone plugin binaries in per-user data directories or dedicated
/// system-wide plugin directories ensures FastNet application upgrades (macOS DMG
/// or `updater-plus` bundle replacement, Windows NSIS/MSI/updater, Linux `.deb`/`.rpm`/AppImage)
/// never delete or overwrite third-party or companion connector binaries.
pub struct PluginInstallPaths;

impl PluginInstallPaths {
    /// Returns the per-user external plugin binary directory inside a resolved `app_data_dir`.
    pub fn user_bin_dir_from_app_data(app_data_dir: &Path) -> PathBuf {
        app_data_dir.join("plugins").join("bin")
    }

    /// Resolves the default update-safe per-user external plugin binary directory on desktop OSes.
    ///
    /// Honors `FASTNET_PLUGIN_DIR` when explicitly set; otherwise matches Tauri's
    /// `app_data_dir` layout for [`FASTNET_APP_IDENTIFIER`]:
    /// - macOS: `$HOME/Library/Application Support/com.fastnet.fast/plugins/bin`
    /// - Linux: `${XDG_DATA_HOME:-$HOME/.local/share}/com.fastnet.fast/plugins/bin`
    /// - Windows: `%APPDATA%\com.fastnet.fast\plugins\bin`
    pub fn default_user_bin_dir() -> anyhow::Result<PathBuf> {
        fn default_desktop_app_data_dir() -> anyhow::Result<PathBuf> {
            #[cfg(windows)]
            {
                if let Some(appdata) = non_empty_env_path("APPDATA") {
                    return Ok(appdata.join(FASTNET_APP_IDENTIFIER));
                }
                anyhow::bail!("APPDATA environment variable is not set");
            }
            #[cfg(target_os = "macos")]
            {
                if let Some(home) = non_empty_env_path("HOME") {
                    return Ok(home
                        .join("Library")
                        .join("Application Support")
                        .join(FASTNET_APP_IDENTIFIER));
                }
                anyhow::bail!("HOME environment variable is not set");
            }
            #[cfg(all(not(windows), not(target_os = "macos")))]
            {
                if let Some(xdg) = non_empty_env_path("XDG_DATA_HOME") {
                    return Ok(xdg.join(FASTNET_APP_IDENTIFIER));
                }
                if let Some(home) = non_empty_env_path("HOME") {
                    return Ok(home
                        .join(".local")
                        .join("share")
                        .join(FASTNET_APP_IDENTIFIER));
                }
                anyhow::bail!("neither XDG_DATA_HOME nor HOME environment variable is set");
            }
        }

        if let Some(override_dir) = non_empty_env_path("FASTNET_PLUGIN_DIR") {
            return Ok(override_dir);
        }
        let app_data = default_desktop_app_data_dir()?;
        Ok(Self::user_bin_dir_from_app_data(&app_data))
    }

    /// Returns update-safe machine-wide plugin directories for system package managers
    /// (`.pkg`, Homebrew, `.deb`, `.rpm`, `.msi`), all strictly outside FastNet's own
    /// application bundle or program installation directory.
    pub fn system_bin_dirs() -> Vec<PathBuf> {
        #[cfg(target_os = "macos")]
        {
            vec![
                PathBuf::from("/Library/Application Support")
                    .join(FASTNET_APP_IDENTIFIER)
                    .join("plugins")
                    .join("bin"),
                PathBuf::from("/opt/homebrew/lib/fastnet/plugins"),
                PathBuf::from("/usr/local/lib/fastnet/plugins"),
            ]
        }
        #[cfg(all(
            unix,
            not(target_os = "macos"),
            not(target_os = "android"),
            not(target_os = "ios")
        ))]
        {
            vec![
                PathBuf::from("/usr/local/lib/fastnet/plugins"),
                PathBuf::from("/usr/lib/fastnet/plugins"),
            ]
        }
        #[cfg(windows)]
        {
            let mut dirs = Vec::new();
            if let Some(program_data) = non_empty_env_path("ProgramData") {
                dirs.push(
                    program_data
                        .join(FASTNET_APP_IDENTIFIER)
                        .join("plugins")
                        .join("bin"),
                );
            }
            dirs
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            Vec::new()
        }
    }

    /// Computes the canonical standalone executable filename for `plugin_id` on the current OS.
    pub fn binary_filename(plugin_id: &str) -> anyhow::Result<String> {
        let trimmed = plugin_id.trim();
        if !is_valid_plugin_id(trimmed) {
            anyhow::bail!("invalid connector plugin id {plugin_id:?}");
        }
        Ok(format!(
            "fastnet-plugin-{trimmed}{}",
            std::env::consts::EXE_SUFFIX
        ))
    }

    /// Atomically installs `source_binary` into `target_dir` (or [`Self::default_user_bin_dir`])
    /// via a sibling temporary file so running plugin processes on Unix never hit `ETXTBSY`.
    pub fn install_binary(
        source_binary: &Path,
        plugin_id: &str,
        target_dir: Option<&Path>,
    ) -> anyhow::Result<PathBuf> {
        fn paths_refer_to_same_file(left: &Path, right: &Path) -> bool {
            let (Ok(canon_left), Ok(canon_right)) = (left.canonicalize(), right.canonicalize())
            else {
                return false;
            };
            canon_left == canon_right
        }

        let file_name = Self::binary_filename(plugin_id)?;
        let dest_dir = match target_dir {
            Some(dir) => dir.to_path_buf(),
            None => Self::default_user_bin_dir()?,
        };
        std::fs::create_dir_all(&dest_dir)
            .with_context(|| format!("create plugin directory {}", dest_dir.display()))?;

        let dest_path = dest_dir.join(&file_name);
        if paths_refer_to_same_file(source_binary, &dest_path) {
            return Ok(dest_path);
        }

        let suffix = unique_temp_suffix();
        let temp_path = dest_dir.join(format!(".{file_name}.tmp.{suffix}"));
        let _ = std::fs::remove_file(&temp_path);

        if let Err(error) = std::fs::copy(source_binary, &temp_path) {
            let _ = std::fs::remove_file(&temp_path);
            return Err(error).with_context(|| {
                format!(
                    "copy plugin binary from {} to {}",
                    source_binary.display(),
                    temp_path.display()
                )
            });
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(error) =
                std::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(0o755))
            {
                let _ = std::fs::remove_file(&temp_path);
                return Err(error).with_context(|| {
                    format!("set executable permissions on {}", temp_path.display())
                });
            }
        }

        #[cfg(windows)]
        let backup_path = {
            let backup = dest_dir.join(format!(".{file_name}.bak.{suffix}"));
            let _ = std::fs::remove_file(&backup);
            if std::fs::symlink_metadata(&dest_path).is_ok() {
                std::fs::rename(&dest_path, &backup).with_context(|| {
                    format!("backup existing plugin binary {}", dest_path.display())
                })?;
                Some(backup)
            } else {
                None
            }
        };

        if let Err(error) = std::fs::rename(&temp_path, &dest_path) {
            let _ = std::fs::remove_file(&temp_path);
            #[cfg(windows)]
            if let Some(backup) = backup_path {
                let _ = std::fs::rename(&backup, &dest_path);
            }
            return Err(error).with_context(|| {
                format!(
                    "atomically install plugin binary into {}",
                    dest_path.display()
                )
            });
        }

        #[cfg(windows)]
        if let Some(backup) = backup_path {
            let _ = std::fs::remove_file(&backup);
        }

        Ok(dest_path)
    }

    /// Removes the installed standalone plugin binary for `plugin_id` from `target_dir`
    /// (or [`Self::default_user_bin_dir`]), succeeding idempotently if already absent.
    pub fn uninstall_binary(plugin_id: &str, target_dir: Option<&Path>) -> anyhow::Result<PathBuf> {
        let file_name = Self::binary_filename(plugin_id)?;
        let dest_dir = match target_dir {
            Some(dir) => dir.to_path_buf(),
            None => Self::default_user_bin_dir()?,
        };
        let dest_path = dest_dir.join(file_name);
        match std::fs::remove_file(&dest_path) {
            Ok(()) => Ok(dest_path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(dest_path),
            Err(err) => Err(err)
                .with_context(|| format!("remove installed plugin binary {}", dest_path.display())),
        }
    }
}

fn non_empty_env_path(var: &str) -> Option<PathBuf> {
    let raw = std::env::var_os(var)?;
    let path = PathBuf::from(&raw);
    (!raw.is_empty() && !path.as_os_str().is_empty()).then_some(path)
}
