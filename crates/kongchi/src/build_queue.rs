//! A serialized build queue over the shared per-repo build cache.
//!
//! Builds are the resource-contending part of a run: agents edit in parallel,
//! but only a bounded number of builds may run at once so they never swamp
//! the box (the overnight failure was 16 concurrent full-workspace builds on
//! 6 cores). The queue is language-agnostic — a job is just "one repo needs a
//! build slot" — and enforces two things:
//!
//! 1. A global concurrency cap (`[build] queue_concurrency`, default 1).
//! 2. A per-repo lock, so two builds of the same repo never race on the
//!    shared dependency/target cache even when the global cap is > 1.
//!
//! Waiting is normal: a queued task is not a failed task. The existing
//! scheduler retry/backoff handles long queues. Native per-language locks
//! (cargo's target-dir lock, npm's cache lock) remain as a secondary safety
//! net if two builds ever slip through.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// A held build slot. Dropping it releases both the per-repo lock and the
/// global concurrency permit, so the next queued build can start.
pub struct BuildPermit {
    queue: Arc<BuildQueue>,
    _global: OwnedSemaphorePermit,
    _repo: OwnedSemaphorePermit,
}

/// The queue itself. Shared as an `Arc` through [`AppState`]; every build
/// acquires a slot through [`BuildQueue::acquire`].
pub struct BuildQueue {
    global: Arc<Semaphore>,
    /// One single-permit semaphore per repo, created lazily. Keyed by the
    /// repo identity the caller passes (the repo path).
    per_repo: Mutex<HashMap<String, Arc<Semaphore>>>,
    running: AtomicUsize,
    /// Task IDs waiting for a slot, in arrival order. The first entry is next
    /// to start. The console reads this to show a queue position instead of
    /// claiming a queued verification is already running.
    waiting: Mutex<Vec<String>>,
    /// The global concurrency cap this queue was built with. A settings
    /// change swaps in a fresh queue rather than mutating this one, so
    /// in-flight permits keep the old cap's queue alive through their own
    /// [`BuildPermit`] handle.
    concurrency: usize,
}

impl BuildQueue {
    /// A queue allowing `concurrency` builds at once. `0` is treated as `1`:
    /// the intended setting is one build at a time, and a zero-permit queue
    /// would deadlock every caller.
    pub fn new(concurrency: u32) -> Self {
        Self {
            global: Arc::new(Semaphore::new(concurrency.max(1) as usize)),
            per_repo: Mutex::new(HashMap::new()),
            running: AtomicUsize::new(0),
            waiting: Mutex::new(Vec::new()),
            concurrency: concurrency.max(1) as usize,
        }
    }

    /// The global concurrency cap this queue admits at once. The settings
    /// UI reads this back to confirm a change was applied live.
    pub fn concurrency(&self) -> usize {
        self.concurrency
    }

    /// Acquire a build slot for `repo`/`task_id`, waiting (FIFO) until both
    /// the per-repo lock and a global permit are free. The slot is held until
    /// the returned [`BuildPermit`] drops.
    pub async fn acquire(self: &Arc<Self>, repo: &str, task_id: &str) -> BuildPermit {
        // Record the wait before blocking so the console can report this
        // task's place in line. The guard removes it if the future is dropped
        // while waiting (a task cancelled between checks).
        let mut waiter = self.register_waiter(task_id);
        let repo_lock = {
            let mut repos = self.per_repo.lock().unwrap_or_else(|e| e.into_inner());
            repos
                .entry(repo.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(1)))
                .clone()
        };
        // Consistent acquisition order (repo lock, then global permit) means
        // no deadlock: a repo lock is only ever held while waiting for a
        // global permit, never for another repo's lock.
        let repo_permit = repo_lock
            .acquire_owned()
            .await
            .expect("repo semaphore is never closed");
        let global_permit = self
            .global
            .clone()
            .acquire_owned()
            .await
            .expect("global semaphore is never closed");
        waiter.armed = false;
        self.clear_waiter(task_id);
        self.running.fetch_add(1, Ordering::SeqCst);
        BuildPermit {
            queue: self.clone(),
            _global: global_permit,
            _repo: repo_permit,
        }
    }

    /// Number of builds currently holding a slot. Useful for console
    /// observability: contention is visible before it becomes a death spiral.
    pub fn running_count(&self) -> usize {
        self.running.load(Ordering::SeqCst)
    }

    /// 1-based position of `task_id` among builds waiting for a slot, or
    /// `None` when it is not waiting (it is either running or not queued).
    /// Position 1 is next to start.
    pub fn queue_position(&self, task_id: &str) -> Option<usize> {
        let waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        waiting
            .iter()
            .position(|id| id == task_id)
            .map(|index| index + 1)
    }

    fn register_waiter(self: &Arc<Self>, task_id: &str) -> WaiterGuard {
        {
            let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
            if !waiting.iter().any(|id| id == task_id) {
                waiting.push(task_id.to_string());
            }
        }
        WaiterGuard {
            queue: self.clone(),
            task_id: task_id.to_string(),
            armed: true,
        }
    }

    fn clear_waiter(&self, task_id: &str) {
        let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(index) = waiting.iter().position(|id| id == task_id) {
            waiting.remove(index);
        }
    }
}

/// Removes a waiting task from the queue when its acquire future is dropped
/// before it gets a slot (for example, a task cancelled while queued).
struct WaiterGuard {
    queue: Arc<BuildQueue>,
    task_id: String,
    armed: bool,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if self.armed {
            self.queue.clear_waiter(&self.task_id);
        }
    }
}

impl Drop for BuildPermit {
    fn drop(&mut self) {
        self.queue.running.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn short() -> Duration {
        Duration::from_millis(100)
    }

    #[tokio::test]
    async fn serializes_same_repo_builds() {
        // Even with a generous global cap, two builds of one repo never run
        // at once: they share the dependency/target cache.
        let queue = Arc::new(BuildQueue::new(4));
        let first = queue.acquire("repo-a", "task-1").await;
        assert_eq!(queue.running_count(), 1);

        let second = tokio::time::timeout(short(), queue.acquire("repo-a", "task-2")).await;
        assert!(
            second.is_err(),
            "same-repo build must wait for the first"
        );

        drop(first);
        let second = tokio::time::timeout(short(), queue.acquire("repo-a", "task-2"))
            .await
            .expect("released slot must admit the next build");
        assert_eq!(queue.running_count(), 1);
        drop(second);
    }

    #[tokio::test]
    async fn limits_global_concurrency() {
        let queue = Arc::new(BuildQueue::new(2));
        let a = queue.acquire("repo-a", "task-1").await;
        let b = queue.acquire("repo-b", "task-2").await;
        assert_eq!(queue.running_count(), 2);

        // The third distinct repo must wait for a permit.
        let c = tokio::time::timeout(short(), queue.acquire("repo-c", "task-3")).await;
        assert!(c.is_err(), "global cap must bound concurrent builds");

        drop(b);
        let c = tokio::time::timeout(short(), queue.acquire("repo-c", "task-3"))
            .await
            .expect("released permit must admit the next build");
        assert_eq!(queue.running_count(), 2);
        drop(a);
        drop(c);
    }

    #[tokio::test]
    async fn distinct_repos_run_concurrently_up_to_the_cap() {
        let queue = Arc::new(BuildQueue::new(3));
        let permits: Vec<_> = vec![
            queue.acquire("repo-a", "task-1").await,
            queue.acquire("repo-b", "task-2").await,
            queue.acquire("repo-c", "task-3").await,
        ];
        assert_eq!(queue.running_count(), 3);
        // A fourth repo queues behind the cap.
        assert!(tokio::time::timeout(short(), queue.acquire("repo-d", "task-4"))
            .await
            .is_err());
        drop(permits);
        assert_eq!(queue.running_count(), 0);
    }

    #[tokio::test]
    async fn zero_concurrency_clamps_to_one() {
        let queue = Arc::new(BuildQueue::new(0));
        let first = queue.acquire("repo-a", "task-1").await;
        assert_eq!(queue.running_count(), 1);
        assert!(tokio::time::timeout(short(), queue.acquire("repo-b", "task-2"))
            .await
            .is_err());
        drop(first);
        assert_eq!(queue.running_count(), 0);
    }

    #[tokio::test]
    async fn dropping_a_permit_frees_the_slot() {
        let queue = Arc::new(BuildQueue::new(1));
        let permit = queue.acquire("repo-a", "task-1").await;
        assert_eq!(queue.running_count(), 1);
        drop(permit);
        assert_eq!(queue.running_count(), 0);
        // The slot is free again; a new build is admitted.
        let next = tokio::time::timeout(short(), queue.acquire("repo-a", "task-2"))
            .await
            .expect("released slot must admit the next build");
        assert_eq!(queue.running_count(), 1);
        drop(next);
    }

    #[tokio::test]
    async fn mixed_repo_contention_never_deadlocks() {
        // Eight builds over four repos (with duplicates) at the default
        // concurrency of one: every task must eventually get a slot, and at
        // most one build may run at any instant. The bounded timeout turns a
        // lock-ordering regression into a test failure instead of a hang.
        let queue = Arc::new(BuildQueue::new(1));
        let repos = [
            "repo-a",
            "repo-b",
            "repo-c",
            "repo-a",
            "repo-d",
            "repo-b",
            "repo-c",
            "repo-a",
        ];
        let mut handles = Vec::new();
        for (index, repo) in repos.iter().copied().enumerate() {
            let queue = Arc::clone(&queue);
            handles.push(tokio::spawn(async move {
                let permit = tokio::time::timeout(
                    short() * 20,
                    queue.acquire(repo, &format!("task-{index}")),
                )
                .await
                .expect("mixed-repo contention must not deadlock");
                assert_eq!(
                    queue.running_count(),
                    1,
                    "concurrency 1 admits exactly one build"
                );
                // Release the slot inside the task so the next queued build
                // can proceed; the parent must not hold permits open.
                drop(permit);
            }));
        }
        for handle in handles {
            handle.await.expect("worker task must not panic");
        }
        assert_eq!(queue.running_count(), 0);
    }

    #[tokio::test]
    async fn panicked_build_releases_its_slot() {
        // A build that panics mid-run must still give its slot and repo lock
        // back: unwinding drops the permit, and the queue must not stall on
        // the crashed task.
        let queue = Arc::new(BuildQueue::new(1));
        let crashed = Arc::clone(&queue);
        let handle = tokio::spawn(async move {
            let _permit = crashed.acquire("repo-a", "task-1").await;
            panic!("build crashed mid-run");
        });
        assert!(
            handle.await.is_err(),
            "the panicking build must fail its join"
        );
        let permit = tokio::time::timeout(short(), queue.acquire("repo-a", "task-2"))
            .await
            .expect("a panicked build must still release its slot");
        assert_eq!(queue.running_count(), 1);
        drop(permit);
        assert_eq!(queue.running_count(), 0);
    }

    async fn wait_for_position(queue: &BuildQueue, task: &str, position: usize) {
        for _ in 0..10_000 {
            if queue.queue_position(task) == Some(position) {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!(
            "task {task} never reached position {position}; saw {:?}",
            queue.queue_position(task)
        );
    }

    #[tokio::test]
    async fn queue_position_reports_waiting_order_and_clears_on_cancel() {
        // The console shows "queued, position N" instead of "running", so the
        // position must follow arrival order and disappear when the task is
        // either admitted or cancelled while waiting.
        let queue = Arc::new(BuildQueue::new(1));
        let running = queue.acquire("repo-a", "task-running").await;
        assert_eq!(queue.queue_position("task-running"), None);

        let first = {
            let queue = Arc::clone(&queue);
            tokio::spawn(async move { queue.acquire("repo-a", "task-first").await })
        };
        wait_for_position(&queue, "task-first", 1).await;

        let second = {
            let queue = Arc::clone(&queue);
            tokio::spawn(async move { queue.acquire("repo-a", "task-second").await })
        };
        wait_for_position(&queue, "task-second", 2).await;

        // A cancelled waiter must not leave a stale place in line.
        second.abort();
        assert!(second.await.is_err());
        wait_for_position(&queue, "task-first", 1).await;
        assert_eq!(queue.queue_position("task-second"), None);

        drop(running);
        let first_permit = first.await.expect("first waiter gets the slot");
        assert_eq!(queue.queue_position("task-first"), None);
        drop(first_permit);
        assert_eq!(queue.running_count(), 0);
    }

    #[tokio::test]
    async fn cancelled_acquire_releases_the_repo_lock() {
        // A queued build that is cancelled (task killed/aborted while waiting
        // on the repo lock) must not wedge the lock for the next build of
        // that repo.
        let queue = Arc::new(BuildQueue::new(2));
        let held = queue.acquire("repo-a", "task-1").await;
        let waiter = {
            let queue = Arc::clone(&queue);
            tokio::spawn(async move { queue.acquire("repo-a", "task-2").await })
        };
        // Let the waiter queue behind the held repo lock.
        tokio::time::sleep(short()).await;
        waiter.abort();
        match waiter.await {
            Ok(_) => panic!("aborted acquire must report cancellation"),
            Err(error) => assert!(
                error.is_cancelled(),
                "aborted acquire must report cancellation"
            ),
        }
        drop(held);
        let permit = tokio::time::timeout(short(), queue.acquire("repo-a", "task-3"))
            .await
            .expect("a cancelled waiter must not hold the repo lock");
        assert_eq!(queue.running_count(), 1);
        drop(permit);
    }
}