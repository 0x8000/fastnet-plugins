use std::future::Future;

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Uniform asynchronous shutdown: cancel owned tasks and wait for them to exit.
///
/// The method returns an explicit `impl Future<Output = ()> + Send` (rather than
/// being declared `async fn`), so the trait does not trip the `async_fn_in_trait`
/// lint and callers can rely on the returned future being `Send`. Implementations
/// may still be written as `async fn close(&self)`.
pub trait AsyncClose {
    /// Cancels any tasks owned by `self` and waits for them to finish.
    fn close(&self) -> impl Future<Output = ()> + Send;
}

/// Bundles a [`CancellationToken`] with a [`TaskTracker`] so a group of spawned
/// tasks can be cancelled and awaited together.
///
/// Cloning a `TaskScope` shares the same token and tracker. [`TaskScope::child`]
/// derives a nested scope whose token is a child of this scope's token, so
/// cancelling a parent scope also cancels every child scope.
#[derive(Clone)]
pub struct TaskScope {
    token: CancellationToken,
    tracker: TaskTracker,
}

impl TaskScope {
    /// Creates a fresh, independent scope.
    pub fn new() -> Self {
        Self {
            token: CancellationToken::new(),
            tracker: TaskTracker::new(),
        }
    }

    /// Creates a nested scope whose token is a child of this scope's token
    /// (cancelling the parent cancels the child) with its own task tracker so it
    /// can be drained independently.
    pub fn child(&self) -> Self {
        Self {
            token: self.token.child_token(),
            tracker: TaskTracker::new(),
        }
    }

    /// Returns a clone of this scope's cancellation token for use inside spawned
    /// tasks (e.g. `tokio::select!` on `token.cancelled()`).
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    /// Returns whether this scope's token has been cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Cancels this scope's token without waiting for tasks to finish.
    ///
    /// Used by `Drop` implementations for fire-and-forget cancellation.
    pub fn cancel(&self) {
        self.token.cancel();
    }

    /// Spawns a task tracked by this scope's tracker.
    ///
    /// The task is responsible for observing cancellation via [`TaskScope::token`];
    /// tracking only lets [`AsyncClose::close`] wait for it to exit.
    pub fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.tracker.spawn(future)
    }
}

impl Default for TaskScope {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncClose for TaskScope {
    async fn close(&self) {
        self.token.cancel();
        self.tracker.close();
        self.tracker.wait().await;
    }
}
