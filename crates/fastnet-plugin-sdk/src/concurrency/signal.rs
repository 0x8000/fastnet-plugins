#[cfg(unix)]
pub fn sigterm() -> std::io::Result<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
}

#[cfg(unix)]
pub fn sigint() -> std::io::Result<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
}

#[cfg(windows)]
pub fn sigterm() -> std::io::Result<tokio::signal::windows::CtrlClose> {
    tokio::signal::windows::ctrl_close()
}

#[cfg(windows)]
pub fn sigint() -> std::io::Result<tokio::signal::windows::CtrlC> {
    tokio::signal::windows::ctrl_c()
}

/// Completes when the process is asked to stop: SIGTERM or SIGINT on Unix,
/// Ctrl-Close or Ctrl-C on Windows.
pub async fn shutdown_signal() -> std::io::Result<()> {
    let mut sigterm_receiver = sigterm()?;
    let mut sigint_receiver = sigint()?;

    tokio::select! {
        _ = sigterm_receiver.recv() => {
            tracing::info!("Received a termination signal, initiating shutdown...");
        }
        _ = sigint_receiver.recv() => {
            tracing::info!("Received an interrupt signal, initiating shutdown...");
        }
    }
    Ok(())
}
