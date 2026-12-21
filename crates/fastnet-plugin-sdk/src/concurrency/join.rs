use anyhow::{Context, Result, anyhow};

/// Converts a spawned server task's join result into the outcome reported by the
/// owning runtime's run loop.
///
/// A normal `Ok(())` from a long-running server task means it stopped without being
/// asked to, which is treated as an error.
pub fn join_outcome(
    label: &str,
    result: std::result::Result<Result<()>, tokio::task::JoinError>,
) -> Result<()> {
    match result {
        Err(join_error) => Err(anyhow!("{label} task join failed: {join_error}")),
        Ok(Err(task_error)) => Err(task_error).context(format!("{label} failed")),
        Ok(Ok(())) => Err(anyhow!("{label} stopped unexpectedly")),
    }
}
