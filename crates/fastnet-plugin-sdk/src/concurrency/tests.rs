use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::Notify;

use super::{AsyncClose, TaskScope, join_outcome};

#[tokio::test]
async fn close_cancels_token_and_waits_for_spawned_tasks() {
    let scope = TaskScope::new();
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let finished = Arc::new(AtomicBool::new(false));
    let started_task = Arc::clone(&started);
    let release_task = Arc::clone(&release);
    let finished_task = Arc::clone(&finished);
    let token = scope.token();
    scope.spawn(async move {
        started_task.notify_one();
        token.cancelled().await;
        release_task.notified().await;
        finished_task.store(true, Ordering::SeqCst);
    });

    started.notified().await;
    let mut close_fut = Box::pin(scope.close());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut close_fut)
            .await
            .is_err(),
        "close() must wait until spawned tasks finish"
    );
    assert!(scope.is_cancelled());
    assert!(!finished.load(Ordering::SeqCst));

    release.notify_one();
    tokio::time::timeout(Duration::from_secs(2), close_fut)
        .await
        .expect("close() must resolve once spawned task exits");
    assert!(finished.load(Ordering::SeqCst));
}

#[tokio::test]
async fn child_scope_is_cancelled_with_parent() {
    let parent = TaskScope::new();
    let child = parent.child();
    assert!(!child.is_cancelled());

    parent.cancel();
    assert!(child.is_cancelled());
}

#[tokio::test]
async fn child_scope_drains_independently() {
    let parent = TaskScope::new();
    let child = parent.child();
    let token = child.token();
    child.spawn(async move {
        tokio::select! {
            _ = token.cancelled() => {}
            _ = std::future::pending::<()>() => {}
        }
    });

    child.close().await;
    assert!(child.is_cancelled());
    // The parent must remain usable after a child scope is drained.
    assert!(!parent.is_cancelled());
}

#[test]
fn join_outcome_reports_expected_ok_as_error() {
    let result = join_outcome("probe", Ok(Ok(())));
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("probe"));
}

#[test]
fn join_outcome_reports_task_error() {
    let task_error = anyhow::anyhow!("boom");
    let result = join_outcome("probe", Ok(Err(task_error)));
    let error = result.unwrap_err();
    assert!(format!("{error:#}").contains("probe"));
    assert!(format!("{error:#}").contains("boom"));
}

#[tokio::test]
async fn join_outcome_reports_join_error() {
    let handle = tokio::spawn(async move {
        std::future::pending::<()>().await;
        Ok(())
    });
    handle.abort();
    let error =
        join_outcome("probe", handle.await).expect_err("aborted task JoinError must be reported");
    let text = error.to_string();
    assert!(
        text.contains("probe") && text.contains("join failed"),
        "{text}"
    );
}

#[tokio::test]
async fn spawned_task_finishes_before_close_returns() {
    let scope = TaskScope::new();
    let done = Arc::new(Notify::new());
    let done_task = done.clone();
    scope.spawn(async move {
        done_task.notify_one();
    });

    done.notified().await;
    tokio::time::timeout(Duration::from_secs(2), scope.close())
        .await
        .expect("close() must not hang when tracked task already exited");
    assert!(scope.is_cancelled());
}
