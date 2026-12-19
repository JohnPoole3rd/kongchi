//! Task-scoped file tools.
//!
//! Every path is relative to a task workspace root. Linux builds use
//! `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS`, so a symlink cannot escape the task root.
//!
//! Besides the confinement primitives, this crate carries the small,
//! dependency-free pieces the MCP server uses to save agent context:
//! [`digest`] for content digests, [`cache`] for repeated-read detection, and
//! [`edit`] for in-place edits plus the full-write heuristic.

pub mod error;
pub mod workspace;

pub use error::{Result, ToolError};
pub use workspace::{GrepMatch, ListEntry, ListKind, ReadResult, Workspace, WriteResult};

pub use budget::{BudgetReport, BudgetTracker};
pub use cache::{ReadCache, ReadRecord};
pub use edit::{
    estimate_line_change, full_write_guard, full_write_needs_edit, replace_in_file, EditError,
    EditResult, FullWriteGuard, LineChange,
};

/// Fast, stable content digests used for change detection.
///
/// These are **not** cryptographic hashes and must never be used for integrity
/// or security decisions; they only need to change when the bytes change.
/// FNV-1a is used because `sha2` is not a dependency of this crate and the
/// digest is only compared inside one process.
pub mod digest {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    /// 64-bit FNV-1a digest of `bytes`.
    pub fn fnv1a64(bytes: &[u8]) -> u64 {
        let mut hash = FNV_OFFSET_BASIS;
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        hash
    }

    /// Self-describing digest token, for example `fnv1a64:9e1d5f0c8a1b2c3d`.
    ///
    /// The algorithm prefix keeps a future switch (for example to SHA-256)
    /// from silently comparing a new digest with an old one.
    pub fn read_sha(bytes: &[u8]) -> String {
        format!("fnv1a64:{:016x}", fnv1a64(bytes))
    }
}

/// Bounded, scope-isolated cache of the last read of each file slice.
///
/// Keys are `(workspace root, session, path, offset, limit)`, so two task
/// workspaces - or two sessions in one workspace - never see each other's
/// reads. A hit requires the digest of the bytes read from disk to equal the
/// stored digest, so changed content misses even before explicit invalidation.
/// Writers still call [`ReadCache::invalidate_path`] to reset repeat counts
/// promptly. Entries retain only the digest, slice size, and repeat
/// bookkeeping — never the file body — so a long-lived MCP process does not
/// accumulate workspace content (which may contain secrets) in its cache;
/// entries are bounded by both entry count and recorded slice bytes.
pub mod cache {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Mutex;

    use crate::digest;

    /// Upper bound on cached slices per process; the least recently used entry
    /// is dropped when the cache is full.
    pub const MAX_ENTRIES: usize = 256;
    /// Upper bound on tracked slice bytes per process. A single slice larger
    /// than this is not cached; otherwise the least recently used entry is
    /// evicted first.
    pub const MAX_BYTES: usize = 8 * 1024 * 1024;

    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct Key {
        root: String,
        session: String,
        path: String,
        offset: usize,
        limit: usize,
    }

    #[derive(Debug, Clone)]
    struct Entry {
        sha: String,
        bytes: usize,
        reads: u32,
        last_used: u64,
    }

    #[derive(Debug, Default)]
    struct Inner {
        entries: HashMap<Key, Entry>,
        clock: u64,
    }

    impl Inner {
        fn touch(&mut self) -> u64 {
            self.clock = self.clock.wrapping_add(1);
            self.clock
        }

        fn total_bytes(&self) -> usize {
            self.entries.values().map(|entry| entry.bytes).sum()
        }

        /// Drop least recently used entries until both bounds hold, never
        /// dropping `keep` (the entry just written by this read).
        fn evict_overflow(&mut self, keep: &Key) {
            while self.entries.len() > MAX_ENTRIES || self.total_bytes() > MAX_BYTES {
                let oldest = self
                    .entries
                    .iter()
                    .filter(|(key, _)| *key != keep)
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(key, _)| key.clone());
                match oldest {
                    Some(key) => {
                        self.entries.remove(&key);
                    }
                    None => break,
                }
            }
        }
    }

    /// Outcome of recording one read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ReadRecord {
        /// Digest of the returned content (`fnv1a64:<hex>`).
        pub read_sha: String,
        /// True when this session already received identical content for the
        /// same slice.
        pub repeated: bool,
        /// Number of times this slice was read with the current content.
        pub repeat_count: u32,
        /// The bounded body for this slice (fresh on a miss, cached on a hit).
        pub content: String,
    }

    impl ReadRecord {
        /// Short, model-facing hint for repeated reads of unchanged content.
        /// Semantics are unchanged: the caller still returns the fresh content.
        pub fn hint(&self) -> Option<String> {
            self.repeated.then(|| {
                format!(
                    "unchanged since your last read (repeat {}); reuse the content above instead of reading it again",
                    self.repeat_count
                )
            })
        }
    }

    /// Process-local read cache shared by every session served by one MCP
    /// server instance.
    #[derive(Debug, Default)]
    pub struct ReadCache {
        inner: Mutex<Inner>,
    }

    impl ReadCache {
        pub fn new() -> Self {
            Self::default()
        }

        /// Record a completed read and report whether it repeats an earlier one.
        ///
        /// `content` must be the bytes just read from disk. A hit means the
        /// freshly computed digest equals the stored digest, so changed content
        /// always misses even before explicit invalidation. Only the digest,
        /// size, and repeat bookkeeping are retained — never the body; slices
        /// larger than [`MAX_BYTES`] are not cached.
        pub fn record(
            &self,
            root: &Path,
            session: &str,
            path: &str,
            offset: usize,
            limit: usize,
            content: &str,
        ) -> ReadRecord {
            let sha = digest::read_sha(content.as_bytes());
            let bytes = content.len();
            let path = normalize_relative(path);
            let key = Key {
                root: root.to_string_lossy().into_owned(),
                session: session.to_owned(),
                path,
                offset,
                limit,
            };
            let mut inner = self.lock();
            let clock = inner.touch();

            if bytes > MAX_BYTES {
                inner.entries.remove(&key);
                return ReadRecord {
                    read_sha: sha,
                    repeated: false,
                    repeat_count: 1,
                    content: content.to_owned(),
                };
            }

            let repeated = match inner.entries.entry(key.clone()) {
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    let entry = slot.get_mut();
                    let repeated = entry.sha == sha;
                    entry.sha = sha.clone();
                    entry.bytes = bytes;
                    entry.reads = if repeated {
                        entry.reads.saturating_add(1)
                    } else {
                        1
                    };
                    entry.last_used = clock;
                    repeated.then_some(entry.reads)
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(Entry {
                        sha: sha.clone(),
                        bytes,
                        reads: 1,
                        last_used: clock,
                    });
                    None
                }
            };

            // Run eviction on every update, not only on insert: a content
            // change can grow an existing entry past the byte bound.
            inner.evict_overflow(&key);

            match repeated {
                Some(repeat_count) => ReadRecord {
                    read_sha: sha,
                    repeated: true,
                    repeat_count,
                    content: content.to_owned(),
                },
                None => ReadRecord {
                    read_sha: sha,
                    repeated: false,
                    repeat_count: 1,
                    content: content.to_owned(),
                },
            }
        }

        /// Forget one path (and anything below it) in one workspace.
        pub fn invalidate_path(&self, root: &Path, path: &str) -> usize {
            let root = root.to_string_lossy().into_owned();
            let path = normalize_relative(path);
            let prefix = format!("{path}/");
            let mut inner = self.lock();
            let before = inner.entries.len();
            inner.entries.retain(|key, _| {
                !(key.root == root && (key.path == path || key.path.starts_with(&prefix)))
            });
            before - inner.entries.len()
        }

        /// Forget every cached slice for one workspace.
        pub fn invalidate_root(&self, root: &Path) -> usize {
            let root = root.to_string_lossy().into_owned();
            let mut inner = self.lock();
            let before = inner.entries.len();
            inner.entries.retain(|key, _| key.root != root);
            before - inner.entries.len()
        }

        /// Forget one session's slices in one workspace (shell commands may
        /// change any file).
        pub fn invalidate_workspace(&self, root: &Path, session: &str) -> usize {
            let root = root.to_string_lossy().into_owned();
            let mut inner = self.lock();
            let before = inner.entries.len();
            inner
                .entries
                .retain(|key, _| !(key.root == root && key.session == session));
            before - inner.entries.len()
        }

        pub fn len(&self) -> usize {
            self.lock().entries.len()
        }

        pub fn is_empty(&self) -> bool {
            self.len() == 0
        }

        pub fn clear(&self) {
            self.lock().entries.clear();
        }

        fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
            match self.inner.lock() {
                Ok(guard) => guard,
                // A panic while holding the lock must not disable the cache;
                // the data is only hints and stays consistent enough.
                Err(poisoned) => poisoned.into_inner(),
            }
        }
    }

    /// Mirror the workspace's relative-path normalization closely enough for
    /// cache keys: drop empty and `.` components, keep everything else.
    fn normalize_relative(path: &str) -> String {
        let mut parts = Vec::new();
        for part in path.split('/') {
            if part.is_empty() || part == "." {
                continue;
            }
            parts.push(part);
        }
        parts.join("/")
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::path::Path;

        #[test]
        fn repeated_reads_are_detected_and_changed_content_resets() {
            let cache = ReadCache::new();
            let root = Path::new("/work/task");
            let first = cache.record(root, "ses_a", "src/lib.rs", 0, 2000, "alpha\n");
            assert!(!first.repeated);
            assert_eq!(first.repeat_count, 1);
            assert!(first.hint().is_none());

            let again = cache.record(root, "ses_a", "src/lib.rs", 0, 2000, "alpha\n");
            assert!(again.repeated);
            assert_eq!(again.repeat_count, 2);
            assert_eq!(again.read_sha, first.read_sha);
            assert!(again.hint().unwrap().contains("repeat 2"));

            let changed = cache.record(root, "ses_a", "src/lib.rs", 0, 2000, "beta\n");
            assert!(!changed.repeated);
            assert_ne!(changed.read_sha, first.read_sha);
            assert!(changed.hint().is_none());
        }

        #[test]
        fn invalidating_after_an_edit_forces_a_miss() {
            let dir = std::env::temp_dir().join(format!("kongchi-cache-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let workspace = crate::Workspace::open(&dir).unwrap();
            workspace.write("src/lib.rs", "alpha\nbeta\n").unwrap();

            let cache = ReadCache::new();
            let first = cache.record(
                workspace.root(),
                "ses_a",
                "src/lib.rs",
                0,
                2000,
                "alpha\nbeta",
            );
            assert!(!first.repeated);

            crate::edit::replace_in_file(&workspace, "src/lib.rs", "beta", "BETA", false).unwrap();
            assert_eq!(cache.invalidate_path(workspace.root(), "src/lib.rs"), 1);

            let after = cache.record(
                workspace.root(),
                "ses_a",
                "src/lib.rs",
                0,
                2000,
                "alpha\nBETA",
            );
            assert!(!after.repeated);
            assert_ne!(after.read_sha, first.read_sha);
            let _ = std::fs::remove_dir_all(dir);
        }

        #[test]
        fn hits_echo_the_body_without_storing_it() {
            // The cache retains digest/size bookkeeping only: a hit must
            // return the caller-supplied body unchanged, so no workspace
            // content (possibly secret-bearing) accumulates in the cache.
            let cache = ReadCache::new();
            let root = Path::new("/work/task");
            let body = "API_TOKEN=super-secret-value\n";
            let first = cache.record(root, "ses_a", "src/config.toml", 0, 2000, body);
            assert_eq!(first.content, body);
            let hit = cache.record(root, "ses_a", "src/config.toml", 0, 2000, body);
            assert!(hit.repeated);
            assert_eq!(hit.content, body);
            assert_eq!(cache.len(), 1);
        }

        #[test]
        fn sessions_roots_slices_and_paths_are_isolated() {
            let cache = ReadCache::new();
            let one = Path::new("/work/one");
            let two = Path::new("/work/two");
            assert!(
                !cache
                    .record(one, "ses_a", "src/lib.rs", 0, 2000, "alpha")
                    .repeated
            );
            assert!(
                !cache
                    .record(one, "ses_b", "src/lib.rs", 0, 2000, "alpha")
                    .repeated
            );
            assert!(
                !cache
                    .record(two, "ses_a", "src/lib.rs", 0, 2000, "alpha")
                    .repeated
            );
            assert!(
                !cache
                    .record(one, "ses_a", "src/lib.rs", 10, 2000, "alpha")
                    .repeated
            );
            assert!(
                !cache
                    .record(one, "ses_a", "src/main.rs", 0, 2000, "alpha")
                    .repeated
            );
            assert!(
                cache
                    .record(one, "ses_a", "src/lib.rs", 0, 2000, "alpha")
                    .repeated
            );
        }

        #[test]
        fn invalidation_clears_a_path_its_children_and_a_workspace() {
            let cache = ReadCache::new();
            let root = Path::new("/work/task");
            for path in ["src/lib.rs", "src/deep/mod.rs", "docs/readme.md"] {
                cache.record(root, "ses_a", path, 0, 2000, "body");
            }
            assert_eq!(cache.len(), 3);
            assert_eq!(cache.invalidate_path(root, "src/lib.rs"), 1);
            assert_eq!(cache.invalidate_path(root, "./src"), 1);
            assert_eq!(cache.len(), 1);
            assert_eq!(cache.invalidate_workspace(root, "ses_a"), 1);
            assert!(cache.is_empty());
        }

        #[test]
        fn cache_size_is_bounded() {
            let cache = ReadCache::new();
            let root = Path::new("/work/task");
            for index in 0..(MAX_ENTRIES + 16) {
                cache.record(root, "ses_a", &format!("src/{index}.rs"), 0, 10, "x");
            }
            assert!(cache.len() <= MAX_ENTRIES);
            assert_eq!(cache.len(), MAX_ENTRIES);
        }

        #[test]
        fn content_changes_still_respect_the_byte_bound() {
            let cache = ReadCache::new();
            let root = Path::new("/work/task");
            let chunk = "x".repeat(MAX_BYTES / 4);
            for index in 0..4 {
                cache.record(root, "ses_a", &format!("src/{index}.rs"), 0, 10, &chunk);
            }
            assert_eq!(cache.len(), 4);
            assert_eq!(cache.lock().total_bytes(), MAX_BYTES);

            // Updating one entry to different content must re-run eviction;
            // otherwise the tracked bytes can exceed MAX_BYTES.
            let bigger = "y".repeat(MAX_BYTES / 4 + 1);
            cache.record(root, "ses_a", "src/0.rs", 0, 10, &bigger);
            let total = cache.lock().total_bytes();
            assert!(total <= MAX_BYTES, "cache tracked {total} bytes");
        }

        #[test]
        fn slices_larger_than_the_bound_are_not_cached() {
            let cache = ReadCache::new();
            let root = Path::new("/work/task");
            let big = "x".repeat(MAX_BYTES + 1);
            let first = cache.record(root, "ses_a", "huge.log", 0, 10, &big);
            assert!(!first.repeated);
            assert!(cache.is_empty());

            let again = cache.record(root, "ses_a", "huge.log", 0, 10, &big);
            assert!(!again.repeated);
            assert!(cache.is_empty());
        }
    }
}

/// Soft, deterministic tool-call and context-byte budgets.
///
/// Counters are process-local and keyed by `(workspace root, session)`, so
/// parallel tasks and sessions never share a budget. These are hints only: no
/// call is rejected. The number of tracked scopes is bounded, evicting the
/// least recently used scope.
pub mod budget {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::{Mutex, MutexGuard};

    /// The first tool-call warning is emitted on this call.
    pub const TOOL_CALL_WARN_AT: u64 = 100;
    /// After the first warning, warn again every this many calls.
    pub const TOOL_CALL_WARN_EVERY: u64 = 50;
    /// The first context warning is emitted at this many returned bytes.
    pub const CONTEXT_BYTES_WARN_AT: u64 = 1_500_000;
    /// Warn again each time another this many bytes are returned.
    pub const CONTEXT_BYTES_WARN_EVERY: u64 = 1_500_000;
    /// Maximum tracked `(root, session)` scopes; the least recently used scope
    /// is dropped.
    pub const MAX_SCOPES: usize = 256;

    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct Key {
        root: String,
        session: String,
    }

    #[derive(Debug, Clone)]
    struct Counter {
        tool_calls: u64,
        context_bytes: u64,
        next_call_warn: u64,
        next_context_warn: u64,
        last_used: u64,
    }

    impl Counter {
        fn new(clock: u64) -> Self {
            Self {
                tool_calls: 0,
                context_bytes: 0,
                next_call_warn: TOOL_CALL_WARN_AT,
                next_context_warn: CONTEXT_BYTES_WARN_AT,
                last_used: clock,
            }
        }
    }

    #[derive(Debug, Default)]
    struct Inner {
        counters: HashMap<Key, Counter>,
        clock: u64,
    }

    /// A counter snapshot plus any threshold hints crossed by this update.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BudgetReport {
        pub tool_calls: u64,
        pub context_bytes: u64,
        pub hints: Vec<String>,
    }

    impl BudgetReport {
        /// One short line for a tool response, or `None` below the thresholds.
        pub fn hint_text(&self) -> Option<String> {
            (!self.hints.is_empty()).then(|| format!("budget hint: {}", self.hints.join("; ")))
        }
    }

    /// Process-local soft budget tracker shared by all sessions of one MCP
    /// server.
    #[derive(Debug, Default)]
    pub struct BudgetTracker {
        inner: Mutex<Inner>,
    }

    impl BudgetTracker {
        pub fn new() -> Self {
            Self::default()
        }

        /// Count one workspace tool call for `(root, session)`.
        pub fn record_call(&self, root: &Path, session: &str) {
            let mut inner = self.lock();
            let key = Self::key(root, session);
            let clock = inner.next_clock();
            Self::ensure_scope(&mut inner, &key, clock);
            if let Some(counter) = inner.counters.get_mut(&key) {
                counter.tool_calls = counter.tool_calls.saturating_add(1);
                counter.last_used = clock;
            }
        }

        /// Add approximate bytes returned by a tool and report threshold hints.
        pub fn record_context(&self, root: &Path, session: &str, bytes: usize) -> BudgetReport {
            let mut inner = self.lock();
            let key = Self::key(root, session);
            let clock = inner.next_clock();
            Self::ensure_scope(&mut inner, &key, clock);
            let counter = inner
                .counters
                .get_mut(&key)
                .expect("scope was just ensured");

            counter.context_bytes = counter.context_bytes.saturating_add(bytes as u64);
            counter.last_used = clock;

            let mut hints = Vec::new();
            if counter.tool_calls >= counter.next_call_warn {
                hints.push(format!(
                    "{} workspace tool calls in this session",
                    counter.tool_calls
                ));
                counter.next_call_warn = counter.tool_calls.saturating_add(TOOL_CALL_WARN_EVERY);
            }
            while counter.context_bytes >= counter.next_context_warn {
                hints.push(format!(
                    "~{} bytes of tool output returned in this session",
                    counter.context_bytes
                ));
                counter.next_context_warn = counter
                    .next_context_warn
                    .saturating_add(CONTEXT_BYTES_WARN_EVERY);
            }

            BudgetReport {
                tool_calls: counter.tool_calls,
                context_bytes: counter.context_bytes,
                hints,
            }
        }

        /// Read a snapshot without crossing a threshold.
        pub fn report(&self, root: &Path, session: &str) -> BudgetReport {
            let inner = self.lock();
            let key = Self::key(root, session);
            inner
                .counters
                .get(&key)
                .map(|counter| BudgetReport {
                    tool_calls: counter.tool_calls,
                    context_bytes: counter.context_bytes,
                    hints: Vec::new(),
                })
                .unwrap_or(BudgetReport {
                    tool_calls: 0,
                    context_bytes: 0,
                    hints: Vec::new(),
                })
        }

        pub fn scopes(&self) -> usize {
            self.lock().counters.len()
        }

        pub fn clear(&self) {
            self.lock().counters.clear();
        }

        fn key(root: &Path, session: &str) -> Key {
            Key {
                root: root.to_string_lossy().into_owned(),
                session: session.to_owned(),
            }
        }

        fn ensure_scope(inner: &mut Inner, key: &Key, clock: u64) {
            if inner.counters.contains_key(key) {
                return;
            }
            if inner.counters.len() >= MAX_SCOPES {
                let oldest = inner
                    .counters
                    .iter()
                    .min_by_key(|(_, counter)| counter.last_used)
                    .map(|(key, _)| key.clone());
                if let Some(oldest) = oldest {
                    inner.counters.remove(&oldest);
                }
            }
            inner.counters.insert(key.clone(), Counter::new(clock));
        }

        fn lock(&self) -> MutexGuard<'_, Inner> {
            match self.inner.lock() {
                Ok(guard) => guard,
                // Counters are hints; a panic elsewhere must not disable tools.
                Err(poisoned) => poisoned.into_inner(),
            }
        }
    }

    impl Inner {
        fn next_clock(&mut self) -> u64 {
            self.clock = self.clock.wrapping_add(1);
            self.clock
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::path::Path;

        #[test]
        fn warns_once_at_the_call_threshold_then_every_fifty() {
            let budgets = BudgetTracker::new();
            let root = Path::new("/work/task");
            for _ in 0..TOOL_CALL_WARN_AT {
                budgets.record_call(root, "ses_a");
            }
            let first = budgets.record_context(root, "ses_a", 10);
            assert!(first
                .hint_text()
                .unwrap()
                .contains("100 workspace tool calls"));
            assert!(budgets
                .record_context(root, "ses_a", 10)
                .hint_text()
                .is_none());

            for _ in 0..TOOL_CALL_WARN_EVERY {
                budgets.record_call(root, "ses_a");
            }
            let second = budgets.record_context(root, "ses_a", 10);
            assert!(second
                .hint_text()
                .unwrap()
                .contains("150 workspace tool calls"));
        }

        #[test]
        fn context_bytes_warn_at_thresholds_and_remain_soft() {
            let budgets = BudgetTracker::new();
            let root = Path::new("/work/task");
            budgets.record_call(root, "ses_a");
            let first = budgets.record_context(root, "ses_a", CONTEXT_BYTES_WARN_AT as usize);
            assert!(first.hint_text().unwrap().contains("bytes of tool output"));
            assert!(budgets
                .record_context(root, "ses_a", 10)
                .hint_text()
                .is_none());
            let next = budgets.record_context(root, "ses_a", CONTEXT_BYTES_WARN_EVERY as usize);
            assert!(next.hint_text().unwrap().contains("bytes of tool output"));
        }

        #[test]
        fn scopes_are_isolated_and_bounded() {
            let budgets = BudgetTracker::new();
            budgets.record_call(Path::new("/work/one"), "ses_a");
            budgets.record_call(Path::new("/work/two"), "ses_a");
            budgets.record_call(Path::new("/work/one"), "ses_b");
            assert_eq!(
                budgets.report(Path::new("/work/one"), "ses_a").tool_calls,
                1
            );
            assert_eq!(
                budgets.report(Path::new("/work/two"), "ses_a").tool_calls,
                1
            );
            assert_eq!(
                budgets.report(Path::new("/work/one"), "ses_b").tool_calls,
                1
            );

            for index in 0..(MAX_SCOPES + 16) {
                budgets.record_call(Path::new(&format!("/work/{index}")), "ses_a");
            }
            assert_eq!(budgets.scopes(), MAX_SCOPES);
        }
    }
}

/// In-place edits and the heuristic that pushes agents away from rewriting
/// whole files for small changes.
pub mod edit {
    use serde::Serialize;
    use thiserror::Error;

    use crate::digest;
    use crate::error::ToolError;
    use crate::workspace::Workspace;

    /// A file at least this many lines long is worth editing in place instead
    /// of rewriting wholesale.
    pub const FULL_WRITE_MIN_LINES: usize = 120;
    /// A dense file with few or no newlines is still large enough to guard at
    /// this byte size.
    pub const FULL_WRITE_MIN_BYTES: usize = 8 * 1024;
    /// A rewrite is "small" while at most one in this many lines changes.
    const FULL_WRITE_MAX_CHANGED_SHARE: usize = 4;
    /// A full-file write of an existing non-trivial file at or above this byte
    /// size is likely a rewrite worth confirming with the escape hatch, even
    /// when the line diff is not localized.
    pub const FULL_WRITE_MAX_BYTES: usize = 64 * 1024;
    /// Bound a single `replace_all` call. Without this, a two-character
    /// replacement can exponentially amplify a small file.
    pub const MAX_REPLACE_ALL_MATCHES: usize = 4096;

    #[derive(Debug, Error)]
    pub enum EditError {
        #[error("edit_conflict: `old` text was not found in {path}")]
        NotFound { path: String },

        #[error(
            "edit_conflict: `old` text matches {count} times in {path}; include more surrounding context or pass replace_all"
        )]
        Ambiguous { path: String, count: usize },

        #[error("edit_conflict: `old` text must not be empty")]
        EmptyMatch,

        #[error(
            "edit_conflict: replace_all would replace {count} occurrences in {path}; the limit is {max}. Use a more specific match or a smaller edit."
        )]
        TooManyMatches {
            path: String,
            count: usize,
            max: usize,
        },

        #[error(transparent)]
        Tool(#[from] ToolError),

        #[error(transparent)]
        Io(#[from] std::io::Error),
    }

    /// Cheap line-level estimate of how much a rewrite changes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LineChange {
        pub old_lines: usize,
        pub new_lines: usize,
        /// Lines removed plus lines added, ignoring a common prefix/suffix.
        pub changed_lines: usize,
    }

    pub fn estimate_line_change(old: &str, new: &str) -> LineChange {
        let old_lines: Vec<&str> = old.lines().collect();
        let new_lines: Vec<&str> = new.lines().collect();

        let mut prefix = 0;
        while prefix < old_lines.len()
            && prefix < new_lines.len()
            && old_lines[prefix] == new_lines[prefix]
        {
            prefix += 1;
        }

        let mut suffix = 0;
        while suffix + prefix < old_lines.len()
            && suffix + prefix < new_lines.len()
            && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
        {
            suffix += 1;
        }

        let changed_lines =
            (old_lines.len() - prefix - suffix) + (new_lines.len() - prefix - suffix);
        LineChange {
            old_lines: old_lines.len(),
            new_lines: new_lines.len(),
            changed_lines,
        }
    }

    /// Why a full-file write should be refused in favor of [`replace_in_file`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FullWriteGuard {
        /// The rewrite touches only a small part of a large file.
        LocalizedChange,
        /// The rewrite payload is large enough to deserve explicit
        /// confirmation even when the change is not localized.
        LargePayload,
    }

    /// Classify a full-file write, returning the guard reason when it should be
    /// refused unless the caller passes its explicit force escape hatch.
    ///
    /// Pure appends and truncations are allowed: an append is a common,
    /// legitimate full write and `starts_with` already detects it without
    /// paying for a full diff. A normalized read (for example CRLF lines joined
    /// with `\n`) can make a real rewrite estimate zero changed lines, so a
    /// zero estimate is treated as "not localized" instead of triggering the
    /// small-change rejection.
    pub fn full_write_guard(old: &str, new: &str) -> Option<FullWriteGuard> {
        if old == new {
            return None;
        }
        // A large payload needs confirmation even when it is an append or a
        // last-line extension; the prefix shortcut must not hide it.
        if new.len() >= FULL_WRITE_MAX_BYTES && old.lines().count() >= FULL_WRITE_MIN_LINES {
            return Some(FullWriteGuard::LargePayload);
        }
        if new.starts_with(old) || old.starts_with(new) {
            return None;
        }
        let change = estimate_line_change(old, new);
        let dense_file = old.len() >= FULL_WRITE_MIN_BYTES;
        if change.changed_lines == 0 || (!dense_file && change.old_lines < FULL_WRITE_MIN_LINES) {
            return None;
        }
        let localized = change.changed_lines * FULL_WRITE_MAX_CHANGED_SHARE <= change.old_lines
            || (dense_file && change.changed_lines <= 8);
        if localized {
            Some(FullWriteGuard::LocalizedChange)
        } else if new.len() >= FULL_WRITE_MAX_BYTES {
            Some(FullWriteGuard::LargePayload)
        } else {
            None
        }
    }

    /// True when [`full_write_guard`] would refuse this write.
    pub fn full_write_needs_edit(old: &str, new: &str) -> bool {
        full_write_guard(old, new).is_some()
    }

    #[derive(Debug, Clone, Serialize)]
    pub struct EditResult {
        pub path: String,
        /// Occurrences replaced (1 unless `replace_all` matched several).
        pub replaced: usize,
        /// Byte length of the file after the edit.
        pub bytes: usize,
        /// Digest of the file after the edit.
        pub read_sha: String,
    }

    /// Replace exact text in a file inside `workspace`.
    ///
    /// The path is validated by [`Workspace::read`] first, so the same
    /// `openat2` confinement (no escapes, no symlinks, no denied paths) applies
    /// before the bytes are read and written back.
    pub fn replace_in_file(
        workspace: &Workspace,
        path: &str,
        old: &str,
        new: &str,
        replace_all: bool,
    ) -> std::result::Result<EditResult, EditError> {
        if old.is_empty() {
            return Err(EditError::EmptyMatch);
        }

        // Stay on the confinement checked by `Workspace`; do not re-resolve
        // with std::fs, which would reopen a TOCTOU window against a racing
        // host-writable symlink.
        let raw = workspace.read_raw(path)?;
        let trailing_newline = raw.ends_with('\n');
        let crlf = raw.contains("\r\n");
        let normalized = raw.replace("\r\n", "\n");
        let used_normalized = normalized.contains(old);
        let content = if used_normalized { normalized } else { raw };
        let count = content.matches(old).count();
        if count == 0 {
            return Err(EditError::NotFound {
                path: path.to_owned(),
            });
        }
        if count > 1 && !replace_all {
            return Err(EditError::Ambiguous {
                path: path.to_owned(),
                count,
            });
        }
        if replace_all && count > MAX_REPLACE_ALL_MATCHES {
            return Err(EditError::TooManyMatches {
                path: path.to_owned(),
                count,
                max: MAX_REPLACE_ALL_MATCHES,
            });
        }

        let mut updated = if replace_all {
            content.replace(old, new)
        } else {
            content.replacen(old, new, 1)
        };
        if trailing_newline && !updated.ends_with('\n') {
            updated.push('\n');
        }
        if used_normalized && crlf {
            updated = updated.replace("\r\n", "\n").replace('\n', "\r\n");
        }
        let written = workspace.write(path, &updated)?;
        Ok(EditResult {
            path: written.path,
            replaced: if replace_all { count } else { 1 },
            bytes: written.bytes,
            read_sha: digest::read_sha(updated.as_bytes()),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::path::PathBuf;
        use uuid::Uuid;

        fn workspace() -> (Workspace, PathBuf) {
            let dir = std::env::temp_dir().join(format!("kongchi-edit-{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            let workspace = Workspace::open(&dir).unwrap();
            (workspace, dir)
        }

        #[test]
        fn replaces_a_unique_match_and_keeps_the_trailing_newline() {
            let (workspace, dir) = workspace();
            workspace
                .write("src/lib.rs", "alpha\nbeta\ngamma\n")
                .unwrap();
            let result = replace_in_file(&workspace, "src/lib.rs", "beta", "BETA", false).unwrap();
            assert_eq!(result.replaced, 1);
            assert!(result.read_sha.starts_with("fnv1a64:"));
            assert_eq!(
                fs::read_to_string(dir.join("src/lib.rs")).unwrap(),
                "alpha\nBETA\ngamma\n"
            );
            let _ = fs::remove_dir_all(dir);
        }

        #[test]
        fn preserves_crlf_and_rejects_symlink_edits() {
            let (workspace, dir) = workspace();
            workspace.write("crlf.txt", "alpha\r\nbeta\r\n").unwrap();
            replace_in_file(&workspace, "crlf.txt", "beta", "BETA", false).unwrap();
            assert_eq!(
                fs::read_to_string(dir.join("crlf.txt")).unwrap(),
                "alpha\r\nBETA\r\n"
            );

            symlink("/etc/passwd", dir.join("escape")).unwrap();
            assert!(replace_in_file(&workspace, "escape", "root", "pwned", false).is_err());
            assert!(replace_in_file(&workspace, ".git/config", "x", "y", false).is_err());
            let _ = fs::remove_dir_all(dir);
        }

        #[test]
        fn rejects_ambiguous_and_missing_matches_and_honours_replace_all() {
            let (workspace, dir) = workspace();
            workspace.write("notes.txt", "beta\nbeta\n").unwrap();
            match replace_in_file(&workspace, "notes.txt", "beta", "BETA", false) {
                Err(EditError::Ambiguous { count, .. }) => assert_eq!(count, 2),
                other => panic!("expected ambiguity, got {other:?}"),
            }
            let all = replace_in_file(&workspace, "notes.txt", "beta", "BETA", true).unwrap();
            assert_eq!(all.replaced, 2);
            assert_eq!(
                fs::read_to_string(dir.join("notes.txt")).unwrap(),
                "BETA\nBETA\n"
            );
            match replace_in_file(&workspace, "notes.txt", "nope", "x", false) {
                Err(EditError::NotFound { .. }) => {}
                other => panic!("expected a missing match, got {other:?}"),
            }
            let _ = fs::remove_dir_all(dir);
        }

        #[test]
        fn rejects_empty_matches_and_path_escapes() {
            let (workspace, dir) = workspace();
            workspace.write("notes.txt", "body\n").unwrap();
            assert!(matches!(
                replace_in_file(&workspace, "notes.txt", "", "x", false),
                Err(EditError::EmptyMatch)
            ));
            assert!(matches!(
                replace_in_file(&workspace, "../escape.txt", "a", "b", false),
                Err(EditError::Tool(ToolError::InvalidPath(_)))
            ));
            let _ = fs::remove_dir_all(dir);
        }

        #[test]
        fn guards_dense_files_and_caps_replace_all() {
            let old = "A".repeat(2 * 1024 * 1024);
            let new = "B".repeat(32);
            assert_eq!(
                full_write_guard(&old, &new),
                Some(FullWriteGuard::LocalizedChange)
            );

            let (workspace, dir) = workspace();
            let content = "A".repeat(MAX_REPLACE_ALL_MATCHES + 1);
            workspace.write("dense.txt", &content).unwrap();
            assert!(matches!(
                replace_in_file(&workspace, "dense.txt", "A", "B", true),
                Err(EditError::TooManyMatches { .. })
            ));
            let _ = fs::remove_dir_all(dir);
        }

        #[test]
        fn estimates_changes_and_guards_only_large_small_rewrites() {
            let old: String = (0..200).map(|line| format!("line {line}\n")).collect();
            let small = old.replace("line 40\n", "LINE 40\n");
            let change = estimate_line_change(&old, &small);
            assert_eq!(change.old_lines, 200);
            assert_eq!(change.changed_lines, 2);
            assert!(full_write_needs_edit(&old, &small));

            assert!(!full_write_needs_edit("a\nb\n", "a\nB\n"));
            assert!(!full_write_needs_edit(&old, &format!("{old}appended\n")));
            assert!(!full_write_needs_edit(&old, &old));

            let rewritten: String = (0..200).map(|line| format!("other {line}\n")).collect();
            assert!(!full_write_needs_edit(&old, &rewritten));

            // A very large replacement of an existing non-trivial file still
            // needs the explicit escape hatch, and the reason is distinct from
            // a localized change.
            let huge = "z".repeat(FULL_WRITE_MAX_BYTES);
            assert!(full_write_needs_edit(&old, &huge));
            assert_eq!(
                full_write_guard(&old, &huge),
                Some(FullWriteGuard::LargePayload)
            );
            // A short file is never guarded by size alone.
            assert!(!full_write_needs_edit("a\nb\n", &huge));

            // Workspace reads normalize CRLF to LF and drop the final newline.
            // A byte-identical rewrite must not look like a localized change.
            let crlf: String = (0..200).map(|line| format!("line {line}\r\n")).collect();
            let normalized: String = crlf.lines().collect::<Vec<_>>().join("\n");
            assert!(!full_write_needs_edit(&normalized, &crlf));
            assert_eq!(full_write_guard(&normalized, &crlf), None);
        }
    }
}
