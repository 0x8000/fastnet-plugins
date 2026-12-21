mod source;
#[cfg(test)]
mod tests;

pub use source::*;

use fastnet_plugin_sdk::ConnectorSync;

/// Synchronizes Clash rule, group, and proxy exit targets plus the loopback
/// SOCKS5 listener URI from [`crate::ClashEngine`] into a FastNet gateway.
pub type ClashSyncRunner = ConnectorSync<ClashSnapshotSource>;
