//! Plugin protocol bindings generated from the connector and target-gateway IDLs.

/// External connector plugin control and authentication API bindings.
#[allow(clippy::empty_line_after_outer_attr)]
#[allow(clippy::too_many_arguments)]
#[allow(clippy::upper_case_acronyms)]
pub mod connector_plugin {
    include!(concat!(env!("OUT_DIR"), "/connector_plugin.rs"));
}

/// Dynamic target gateway HTTP API bindings.
#[allow(clippy::empty_line_after_outer_attr)]
#[allow(clippy::too_many_arguments)]
#[allow(clippy::upper_case_acronyms)]
pub mod target_gateway {
    include!(concat!(env!("OUT_DIR"), "/target_gateway.rs"));
}
