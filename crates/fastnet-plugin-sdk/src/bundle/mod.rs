mod archive_guard;
mod entrypoint;
mod help;
mod inspected;
mod manifest;
mod pack_input;
mod packager;
mod publisher;
mod reader;
mod signer_info;
mod signing;
mod svg;
#[cfg(test)]
mod tests;

pub use entrypoint::*;
pub use help::*;
pub use inspected::*;
pub use manifest::*;
pub use pack_input::*;
pub use packager::*;
pub use publisher::*;
pub use reader::*;
pub use signer_info::*;
pub use signing::*;
pub(crate) use svg::*;

/// Canonical file extension for signed desktop connector plugin bundles.
pub const BUNDLE_FILE_EXTENSION: &str = "fnplugin";

/// Current fixed-layout plugin archive format version.
pub const SUPPORTED_BUNDLE_FORMAT_VERSION: u32 = 2;

pub(super) const ORIGINAL_BUNDLE_FORMAT_VERSION: u32 = 1;

/// Filename of the canonical JSON manifest at the archive root.
pub const BUNDLE_MANIFEST_FILE: &str = "manifest.json";

/// Filename of the detached Ed25519 signature over raw `manifest.json` bytes.
pub const BUNDLE_SIGNATURE_FILE: &str = "manifest.sig";

/// Optional SVG icon filename at the archive root.
pub const BUNDLE_ICON_FILE: &str = "icon.svg";

/// Optional GFM Markdown help document filename at the archive root.
pub const BUNDLE_HELP_FILE: &str = "help.md";

/// Maximum permitted byte length for a bundled `help.md` document (64 KiB).
pub const MAX_BUNDLE_HELP_BYTES: usize = 64 * 1024;
