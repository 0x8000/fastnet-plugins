//! Standalone Clash/Mihomo-compatible exit-node connector binary for FastNet
//! backed by the `meow-rs` pure-Rust proxy engine.

mod args;
mod catalog;
mod control;
mod engine;
mod manifest;
mod profile;
mod protector;
mod status;
mod syncer;

pub use args::Args;
pub use catalog::{
    CLASH_EXIT_POOL_IPV4, CLASH_RULE_MODE_IPV4, ClashExitCatalog, ClashExitKind, ClashExitTarget,
};
pub use control::ClashControlHandler;
pub use engine::{ClashEngine, ClashEngineConfig, ClashEngineState, ClashSnapshot};
pub use manifest::ClashPluginManifest;
pub use profile::{ClashProfileBundle, ClashProfileSource};
pub use protector::ClashSocketProtector;
pub use status::ClashStatusView;
pub use syncer::{ClashSnapshotSource, ClashSyncRunner};
