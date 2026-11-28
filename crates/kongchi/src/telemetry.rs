//! Pure cost and reliability telemetry.
//!
//! This module defines the event vocabulary and the aggregation rules. It never
//! stores prompt text or note bodies: prompt events carry byte counts and a
//! stated token estimate only, and note events carry counts and byte sizes.
//!
//! Persistence and HTTP routes belong to the daemon/store layers. The store
//! persists one `TelemetryEvent` per `usage_events` row and keeps the exact
//! wire JSON in `event_json`; [`TelemetryEvent::to_store_json`] and
//! [`TelemetryEvent::from_store_json`] are the explicit bridge, and
//! [`TelemetryEvent::to_store_row`] mirrors the indexed columns
//! (`at`, `run_id`, `task_id`, `kind`, `event_json`). The wire shape is:
//!
//! ```json
//! {
//!   "at": "2026-01-01T00:00:00Z",
//!   "run_id": "run",
//!   "task_id": "task",
//!   "kind": { "kind": "prompt_size", "bytes": 9, "estimated_tokens": 3 }
//! }
//! ```
//!
//! The store extracts `kind.kind` for its tag column and validates it against
//! the same six stable tags exposed by [`TelemetryKind::store_tag`].
//!
//! [`TelemetryLog`] is bounded by [`DEFAULT_RETENTION_EVENTS`] (2,000 events).
//! [`UsageAccumulator`] is bounded by [`DEFAULT_RETENTION_RUNS`] per-run rows,
//! evicting the run that was first seen longest ago (including its abandoned
//! dedupe keys). Feed it from a bounded store when lifetime totals are needed.
//!
//! Units are stable: prompt and note sizes are UTF-8 `bytes`, task-title lengths
//! are `chars`, scope waits are `ms`, abandoned spend is `micros_usd`
//! (millionths of a US dollar), and review churn is a `count`.
//!
//! Aggregation is event-once: each recorded event increments exactly one
//! metric family. Abandoned spend is the exception on purpose: it is deduped by
//! `(run_id, task_id)` so a task that transitions through `cancelled` and then
//! `blocked` is charged once.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use kongchi_store::model::review_verdicts::REQUEST_CHANGES;
use serde::{Deserialize, Serialize};

/// Bounded retention for the in-memory log (and the documented store cap).
pub const DEFAULT_RETENTION_EVENTS: usize = 2_000;
/// Bounded retention for [`UsageAccumulator`] per-run rows.
pub const DEFAULT_RETENTION_RUNS: usize = DEFAULT_RETENTION_EVENTS;
/// Stated prompt token estimate: one token per four input bytes.
pub const BYTES_PER_ESTIMATED_TOKEN: u64 = 4;

/// One metric occurrence.
///
/// Serialized as a nested object under the event's `kind` field, with the
/// metric tag under `kind.kind` (see the module documentation). This matches
/// the store's `usage_events.event_json` persistence contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TelemetryKind {
    /// One dispatch prompt. No prompt text is stored.
    PromptSize { bytes: u64, estimated_tokens: u64 },
    /// One task title at create/edit time.
    TaskTitleLength { length: u64, limit: u64 },
    /// Notes injected into one dispatch prompt.
    NotesUsage {
        notes: u64,
        bytes: u64,
        #[serde(default)]
        plan_notes: u64,
        #[serde(default)]
        spec_notes: u64,
        #[serde(default)]
        handoff_notes: u64,
    },
    /// Time a task waited for an overlapping file scope before dispatch.
    ScopeWait { waited_ms: u64 },
    /// Spend on a task that ended `cancelled` or `blocked`.
    AbandonedSpend {
        /// Millionths of a US dollar, avoiding floating-point aggregation.
        micros_usd: u64,
        terminal_state: String,
    },
    /// One review verdict. `previous_verdict` refers to the prior review of the
    /// same changeset, when known.
    ReviewChurn {
        changeset_id: String,
        #[serde(default)]
        previous_verdict: Option<String>,
        verdict: String,
    },
}

impl TelemetryKind {
    /// Stable metric tag persisted in `usage_events.kind`.
    pub fn store_tag(&self) -> &'static str {
        match self {
            Self::PromptSize { .. } => "prompt_size",
            Self::TaskTitleLength { .. } => "task_title_length",
            Self::NotesUsage { .. } => "notes_usage",
            Self::ScopeWait { .. } => "scope_wait",
            Self::AbandonedSpend { .. } => "abandoned_spend",
            Self::ReviewChurn { .. } => "review_churn",
        }
    }

    /// Primary unit for the event's main value.
    pub fn unit(&self) -> &'static str {
        match self {
            Self::PromptSize { .. } => "bytes",
            Self::TaskTitleLength { .. } => "chars",
            Self::NotesUsage { .. } => "bytes",
            Self::ScopeWait { .. } => "ms",
            Self::AbandonedSpend { .. } => "micros_usd",
            Self::ReviewChurn { .. } => "count",
        }
    }
}

/// One timestamped telemetry row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    /// RFC 3339 timestamp supplied by the caller (the module is clock-free).
    /// Lexical ordering is used by [`TelemetryLog::summary_since`].
    #[serde(default)]
    pub at: String,
    pub run_id: String,
    #[serde(default)]
    pub task_id: String,
    pub kind: TelemetryKind,
}

/// The indexed columns of a `kongchi-store` `usage_events` row.
///
/// `event_json` is exactly [`TelemetryEvent::to_store_json`]; the store copies
/// `at`, `run_id` and `task_id` into columns and flattens `kind.kind` into the
/// `kind` column.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoreUsageEvent {
    pub at: String,
    pub run_id: String,
    pub task_id: String,
    pub kind: String,
    pub event_json: serde_json::Value,
}

impl StoreUsageEvent {
    /// Decode the exact `event_json` persisted by `kongchi-store` back into a
    /// typed event. The indexed columns are intentionally not consulted so a
    /// row and its wire payload can be validated against each other.
    pub fn decode(&self) -> Result<TelemetryEvent, serde_json::Error> {
        TelemetryEvent::from_store_json(&self.event_json)
    }
}

impl TelemetryEvent {
    pub fn new(
        at: impl Into<String>,
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        kind: TelemetryKind,
    ) -> Self {
        Self {
            at: at.into(),
            run_id: run_id.into(),
            task_id: task_id.into(),
            kind,
        }
    }

    pub fn prompt_size(
        at: impl Into<String>,
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        bytes: u64,
    ) -> Self {
        Self::new(
            at,
            run_id,
            task_id,
            TelemetryKind::PromptSize {
                bytes,
                estimated_tokens: estimate_tokens(bytes),
            },
        )
    }

    pub fn task_title_length(
        at: impl Into<String>,
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        length: u64,
        limit: u64,
    ) -> Self {
        Self::new(
            at,
            run_id,
            task_id,
            TelemetryKind::TaskTitleLength { length, limit },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn notes_usage(
        at: impl Into<String>,
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        notes: u64,
        bytes: u64,
        plan_notes: u64,
        spec_notes: u64,
        handoff_notes: u64,
    ) -> Self {
        Self::new(
            at,
            run_id,
            task_id,
            TelemetryKind::NotesUsage {
                notes,
                bytes,
                plan_notes,
                spec_notes,
                handoff_notes,
            },
        )
    }

    pub fn scope_wait(
        at: impl Into<String>,
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        waited_ms: u64,
    ) -> Self {
        Self::new(at, run_id, task_id, TelemetryKind::ScopeWait { waited_ms })
    }

    pub fn abandoned_spend(
        at: impl Into<String>,
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        micros_usd: u64,
        terminal_state: impl Into<String>,
    ) -> Self {
        Self::new(
            at,
            run_id,
            task_id,
            TelemetryKind::AbandonedSpend {
                micros_usd,
                terminal_state: terminal_state.into(),
            },
        )
    }

    pub fn review_churn(
        at: impl Into<String>,
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        changeset_id: impl Into<String>,
        previous_verdict: Option<String>,
        verdict: impl Into<String>,
    ) -> Self {
        Self::new(
            at,
            run_id,
            task_id,
            TelemetryKind::ReviewChurn {
                changeset_id: changeset_id.into(),
                previous_verdict,
                verdict: verdict.into(),
            },
        )
    }

    /// Stable tag the store keeps in `usage_events.kind`.
    pub fn store_tag(&self) -> &'static str {
        self.kind.store_tag()
    }

    /// Exact JSON persisted by `kongchi-store` in `usage_events.event_json`.
    ///
    /// Serialization is infallible for this event model.
    pub fn to_store_json(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("TelemetryEvent always serializes to JSON")
    }

    /// Decode the exact wire JSON persisted in `usage_events.event_json`.
    pub fn from_store_json(value: &serde_json::Value) -> Result<Self, serde_json::Error> {
        serde_json::from_value(value.clone())
    }

    /// Build the indexed store row for this event.
    pub fn to_store_row(&self) -> StoreUsageEvent {
        StoreUsageEvent {
            at: self.at.clone(),
            run_id: self.run_id.clone(),
            task_id: self.task_id.clone(),
            kind: self.store_tag().to_string(),
            event_json: self.to_store_json(),
        }
    }
}

/// Stated token estimate for a prompt of `bytes` UTF-8 bytes.
pub fn estimate_tokens(bytes: u64) -> u64 {
    bytes.div_ceil(BYTES_PER_ESTIMATED_TOKEN)
}

/// Convert a dollar amount to integer millionths, clamping invalid or negative
/// inputs to zero.
pub fn usd_to_micros(usd: f64) -> u64 {
    if !usd.is_finite() || usd <= 0.0 {
        return 0;
    }
    let micros = (usd * 1_000_000.0).round();
    if micros >= u64::MAX as f64 {
        u64::MAX
    } else {
        micros as u64
    }
}

pub fn micros_to_usd(micros: u64) -> f64 {
    micros as f64 / 1_000_000.0
}

/// Aggregated counters for one run.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RunUsage {
    pub run_id: String,
    pub prompt_dispatches: u64,
    pub prompt_bytes: u64,
    pub prompt_tokens_estimated: u64,
    pub title_updates: u64,
    pub title_max_length: u64,
    pub title_limit: u64,
    pub notes_dispatches: u64,
    pub notes_injected: u64,
    pub notes_bytes: u64,
    pub plan_notes: u64,
    pub spec_notes: u64,
    pub handoff_notes: u64,
    pub scope_waits: u64,
    pub scope_wait_ms: u64,
    pub scope_wait_max_ms: u64,
    pub abandoned_tasks: u64,
    pub abandoned_micros_usd: u64,
    pub reviews: u64,
    pub review_verdict_changes: u64,
    pub review_changes_requested: u64,
}

impl RunUsage {
    pub fn new(run_id: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            ..Self::default()
        }
    }

    /// Apply one event. Abandoned deduplication is the accumulator's job.
    pub fn record(&mut self, kind: &TelemetryKind) {
        match kind {
            TelemetryKind::PromptSize {
                bytes,
                estimated_tokens,
            } => {
                self.prompt_dispatches = self.prompt_dispatches.saturating_add(1);
                self.prompt_bytes = self.prompt_bytes.saturating_add(*bytes);
                let estimated = if *estimated_tokens == 0 {
                    estimate_tokens(*bytes)
                } else {
                    *estimated_tokens
                };
                self.prompt_tokens_estimated =
                    self.prompt_tokens_estimated.saturating_add(estimated);
            }
            TelemetryKind::TaskTitleLength { length, limit } => {
                self.title_updates = self.title_updates.saturating_add(1);
                self.title_max_length = self.title_max_length.max(*length);
                // Keep the largest configured limit so aggregation is
                // order-independent and matches `merge`.
                self.title_limit = self.title_limit.max(*limit);
            }
            TelemetryKind::NotesUsage {
                notes,
                bytes,
                plan_notes,
                spec_notes,
                handoff_notes,
            } => {
                self.notes_dispatches = self.notes_dispatches.saturating_add(1);
                self.notes_injected = self.notes_injected.saturating_add(*notes);
                self.notes_bytes = self.notes_bytes.saturating_add(*bytes);
                self.plan_notes = self.plan_notes.saturating_add(*plan_notes);
                self.spec_notes = self.spec_notes.saturating_add(*spec_notes);
                self.handoff_notes = self.handoff_notes.saturating_add(*handoff_notes);
            }
            TelemetryKind::ScopeWait { waited_ms } => {
                self.scope_waits = self.scope_waits.saturating_add(1);
                self.scope_wait_ms = self.scope_wait_ms.saturating_add(*waited_ms);
                self.scope_wait_max_ms = self.scope_wait_max_ms.max(*waited_ms);
            }
            TelemetryKind::AbandonedSpend { micros_usd, .. } => {
                self.abandoned_tasks = self.abandoned_tasks.saturating_add(1);
                self.abandoned_micros_usd = self.abandoned_micros_usd.saturating_add(*micros_usd);
            }
            TelemetryKind::ReviewChurn {
                previous_verdict,
                verdict,
                ..
            } => {
                self.reviews = self.reviews.saturating_add(1);
                if previous_verdict
                    .as_deref()
                    .is_some_and(|previous| previous != verdict.as_str())
                {
                    self.review_verdict_changes = self.review_verdict_changes.saturating_add(1);
                }
                if verdict.as_str() == REQUEST_CHANGES {
                    self.review_changes_requested = self.review_changes_requested.saturating_add(1);
                }
            }
        }
    }

    /// Merge another run's counters into this one. Maxima are preserved;
    /// `title_limit` is the largest observed limit.
    pub fn merge(&mut self, other: &RunUsage) {
        self.prompt_dispatches = self
            .prompt_dispatches
            .saturating_add(other.prompt_dispatches);
        self.prompt_bytes = self.prompt_bytes.saturating_add(other.prompt_bytes);
        self.prompt_tokens_estimated = self
            .prompt_tokens_estimated
            .saturating_add(other.prompt_tokens_estimated);
        self.title_updates = self.title_updates.saturating_add(other.title_updates);
        self.title_max_length = self.title_max_length.max(other.title_max_length);
        self.title_limit = self.title_limit.max(other.title_limit);
        self.notes_dispatches = self.notes_dispatches.saturating_add(other.notes_dispatches);
        self.notes_injected = self.notes_injected.saturating_add(other.notes_injected);
        self.notes_bytes = self.notes_bytes.saturating_add(other.notes_bytes);
        self.plan_notes = self.plan_notes.saturating_add(other.plan_notes);
        self.spec_notes = self.spec_notes.saturating_add(other.spec_notes);
        self.handoff_notes = self.handoff_notes.saturating_add(other.handoff_notes);
        self.scope_waits = self.scope_waits.saturating_add(other.scope_waits);
        self.scope_wait_ms = self.scope_wait_ms.saturating_add(other.scope_wait_ms);
        self.scope_wait_max_ms = self.scope_wait_max_ms.max(other.scope_wait_max_ms);
        self.abandoned_tasks = self.abandoned_tasks.saturating_add(other.abandoned_tasks);
        self.abandoned_micros_usd = self
            .abandoned_micros_usd
            .saturating_add(other.abandoned_micros_usd);
        self.reviews = self.reviews.saturating_add(other.reviews);
        self.review_verdict_changes = self
            .review_verdict_changes
            .saturating_add(other.review_verdict_changes);
        self.review_changes_requested = self
            .review_changes_requested
            .saturating_add(other.review_changes_requested);
    }
}

/// Aggregate response shape for `GET /api/v1/usage`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UsageSummary {
    /// Sum across runs. `totals.run_id` is `"all"`.
    pub totals: RunUsage,
    /// Per-run rows sorted by `run_id`.
    pub runs: Vec<RunUsage>,
    /// Number of input events considered (before abandoned dedupe).
    pub events: u64,
}

/// Event-once aggregator with abandoned-spend dedupe and bounded run rows.
#[derive(Debug, Clone)]
pub struct UsageAccumulator {
    retention: usize,
    runs: BTreeMap<String, RunUsage>,
    /// First-seen order for bounded eviction. A run id appears at most once
    /// while its row exists.
    order: VecDeque<String>,
    abandoned: BTreeSet<(String, String)>,
    events: u64,
}

impl Default for UsageAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl UsageAccumulator {
    pub fn new() -> Self {
        Self::with_retention(DEFAULT_RETENTION_RUNS)
    }

    /// Create an accumulator retaining at most `retention` per-run rows.
    /// Values below one are clamped to one.
    pub fn with_retention(retention: usize) -> Self {
        Self {
            retention: retention.max(1),
            runs: BTreeMap::new(),
            order: VecDeque::new(),
            abandoned: BTreeSet::new(),
            events: 0,
        }
    }

    pub fn retention(&self) -> usize {
        self.retention
    }

    pub fn record(&mut self, event: &TelemetryEvent) {
        self.events = self.events.saturating_add(1);
        if matches!(&event.kind, TelemetryKind::AbandonedSpend { .. }) {
            let key = (event.run_id.clone(), event.task_id.clone());
            if !self.abandoned.insert(key) {
                return;
            }
        }
        if !self.runs.contains_key(&event.run_id) {
            self.order.push_back(event.run_id.clone());
        }
        let run = self
            .runs
            .entry(event.run_id.clone())
            .or_insert_with(|| RunUsage::new(event.run_id.clone()));
        run.record(&event.kind);
        self.evict_oldest_runs();
    }

    fn evict_oldest_runs(&mut self) {
        while self.runs.len() > self.retention {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.runs.remove(&oldest);
            self.abandoned.retain(|(run_id, _)| run_id != &oldest);
        }
    }

    pub fn run(&self, run_id: &str) -> Option<&RunUsage> {
        self.runs.get(run_id)
    }

    pub fn events(&self) -> u64 {
        self.events
    }

    pub fn summary(&self) -> UsageSummary {
        let runs: Vec<RunUsage> = self.runs.values().cloned().collect();
        let mut totals = RunUsage::new("all");
        for run in &runs {
            totals.merge(run);
        }
        UsageSummary {
            totals,
            runs,
            events: self.events,
        }
    }
}

/// Bounded in-memory telemetry log. Oldest events are evicted first.
#[derive(Debug, Clone)]
pub struct TelemetryLog {
    retention: usize,
    events: VecDeque<TelemetryEvent>,
}

impl Default for TelemetryLog {
    fn default() -> Self {
        Self::new(DEFAULT_RETENTION_EVENTS)
    }
}

impl TelemetryLog {
    pub fn new(retention: usize) -> Self {
        Self {
            retention: retention.max(1),
            events: VecDeque::new(),
        }
    }

    pub fn retention(&self) -> usize {
        self.retention
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Append an event, returning the evicted oldest event when the cap was
    /// reached.
    pub fn push(&mut self, event: TelemetryEvent) -> Option<TelemetryEvent> {
        let evicted = if self.events.len() >= self.retention {
            self.events.pop_front()
        } else {
            None
        };
        self.events.push_back(event);
        evicted
    }

    pub fn iter(&self) -> impl Iterator<Item = &TelemetryEvent> {
        self.events.iter()
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }

    pub fn summary(&self) -> UsageSummary {
        self.summary_since(None)
    }

    /// Aggregate events whose `at` timestamp is lexically at or after `since`.
    /// Callers should emit RFC 3339 UTC timestamps for this comparison to be
    /// chronological.
    pub fn summary_since(&self, since: Option<&str>) -> UsageSummary {
        // A log with `retention` events can contain at most that many distinct
        // runs, so this accumulator cannot silently evict a retained run while
        // `events` still counts it.
        let mut accumulator = UsageAccumulator::with_retention(self.retention);
        for event in &self.events {
            if since.is_none_or(|since| event.at.as_str() >= since) {
                accumulator.record(event);
            }
        }
        accumulator.summary()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_size_counts_once_and_estimates_tokens() {
        let event = TelemetryEvent::prompt_size("2026-01-01T00:00:00Z", "run", "task", 9);
        let mut accumulator = UsageAccumulator::new();
        accumulator.record(&event);
        let summary = accumulator.summary();
        assert_eq!(summary.totals.prompt_dispatches, 1);
        assert_eq!(summary.totals.prompt_bytes, 9);
        assert_eq!(summary.totals.prompt_tokens_estimated, 3);
        assert_eq!(summary.totals.run_id, "all");
        assert_eq!(summary.runs[0].run_id, "run");
    }

    #[test]
    fn title_length_tracks_max_and_limit() {
        let mut accumulator = UsageAccumulator::new();
        accumulator.record(&TelemetryEvent::task_title_length(
            "t1", "run", "task", 20, 100,
        ));
        accumulator.record(&TelemetryEvent::task_title_length(
            "t2", "run", "task", 75, 80,
        ));
        let totals = accumulator.summary().totals;
        assert_eq!(totals.title_updates, 2);
        assert_eq!(totals.title_max_length, 75);
        assert_eq!(totals.title_limit, 100);
    }

    #[test]
    fn title_limit_is_max_not_latest() {
        let mut accumulator = UsageAccumulator::new();
        accumulator.record(&TelemetryEvent::task_title_length(
            "t1", "run", "task", 10, 100,
        ));
        accumulator.record(&TelemetryEvent::task_title_length(
            "t2", "run", "task", 10, 60,
        ));
        assert_eq!(accumulator.summary().totals.title_limit, 100);
    }

    #[test]
    fn notes_usage_aggregates_counts_without_bodies() {
        let event = TelemetryEvent::notes_usage("t", "run", "task", 4, 512, 1, 2, 1);
        let mut accumulator = UsageAccumulator::new();
        accumulator.record(&event);
        let totals = accumulator.summary().totals;
        assert_eq!(totals.notes_dispatches, 1);
        assert_eq!(totals.notes_injected, 4);
        assert_eq!(totals.notes_bytes, 512);
        assert_eq!(totals.plan_notes, 1);
        assert_eq!(totals.spec_notes, 2);
        assert_eq!(totals.handoff_notes, 1);
    }

    #[test]
    fn scope_wait_aggregates_count_sum_and_max() {
        let mut accumulator = UsageAccumulator::new();
        accumulator.record(&TelemetryEvent::scope_wait("t1", "run", "task-a", 100));
        accumulator.record(&TelemetryEvent::scope_wait("t2", "run", "task-b", 250));
        let totals = accumulator.summary().totals;
        assert_eq!(totals.scope_waits, 2);
        assert_eq!(totals.scope_wait_ms, 350);
        assert_eq!(totals.scope_wait_max_ms, 250);
    }

    #[test]
    fn abandoned_spend_is_deduped_per_task() {
        let mut accumulator = UsageAccumulator::new();
        accumulator.record(&TelemetryEvent::abandoned_spend(
            "t1",
            "run",
            "task",
            125_000,
            "cancelled",
        ));
        accumulator.record(&TelemetryEvent::abandoned_spend(
            "t2", "run", "task", 125_000, "blocked",
        ));
        accumulator.record(&TelemetryEvent::abandoned_spend(
            "t3",
            "run",
            "other",
            50_000,
            "cancelled",
        ));
        let summary = accumulator.summary();
        assert_eq!(summary.totals.abandoned_tasks, 2);
        assert_eq!(summary.totals.abandoned_micros_usd, 175_000);
        assert_eq!(micros_to_usd(summary.totals.abandoned_micros_usd), 0.175);
    }

    #[test]
    fn review_churn_counts_only_verdict_changes_and_requested_rounds() {
        let mut accumulator = UsageAccumulator::new();
        accumulator.record(&TelemetryEvent::review_churn(
            "t1",
            "run",
            "task",
            "changeset",
            None,
            "request_changes",
        ));
        accumulator.record(&TelemetryEvent::review_churn(
            "t2",
            "run",
            "task",
            "changeset",
            Some("request_changes".into()),
            "request_changes",
        ));
        accumulator.record(&TelemetryEvent::review_churn(
            "t3",
            "run",
            "task",
            "changeset",
            Some("request_changes".into()),
            "approved",
        ));
        let totals = accumulator.summary().totals;
        assert_eq!(totals.reviews, 3);
        assert_eq!(totals.review_verdict_changes, 1);
        assert_eq!(totals.review_changes_requested, 2);
    }

    #[test]
    fn accumulator_retention_evicts_oldest_runs() {
        let mut accumulator = UsageAccumulator::with_retention(2);
        assert_eq!(accumulator.retention(), 2);
        accumulator.record(&TelemetryEvent::prompt_size("t", "a", "task", 40));
        accumulator.record(&TelemetryEvent::prompt_size("t", "b", "task", 80));
        accumulator.record(&TelemetryEvent::prompt_size("t", "c", "task", 10));
        assert!(accumulator.run("a").is_none());
        assert!(accumulator.run("b").is_some());
        assert!(accumulator.run("c").is_some());
        let summary = accumulator.summary();
        assert_eq!(summary.runs.len(), 2);
        assert_eq!(summary.totals.prompt_bytes, 90);
        assert_eq!(summary.events, 3);
    }

    #[test]
    fn default_accumulator_retention_matches_store_cap() {
        assert_eq!(
            UsageAccumulator::new().retention(),
            DEFAULT_RETENTION_EVENTS
        );
        assert_eq!(DEFAULT_RETENTION_RUNS, DEFAULT_RETENTION_EVENTS);
    }

    #[test]
    fn retention_evicts_oldest_events() {
        let mut log = TelemetryLog::new(2);
        assert!(log
            .push(TelemetryEvent::scope_wait("t1", "run", "one", 1))
            .is_none());
        assert!(log
            .push(TelemetryEvent::scope_wait("t2", "run", "two", 2))
            .is_none());
        let evicted = log
            .push(TelemetryEvent::scope_wait("t3", "run", "three", 3))
            .expect("oldest evicted");
        assert_eq!(evicted.task_id, "one");
        assert_eq!(log.len(), 2);
        assert_eq!(log.retention(), 2);
        let tasks: Vec<&str> = log.iter().map(|event| event.task_id.as_str()).collect();
        assert_eq!(tasks, vec!["two", "three"]);
    }

    #[test]
    fn default_log_retention_is_bounded() {
        let mut log = TelemetryLog::default();
        for index in 0..DEFAULT_RETENTION_EVENTS + 5 {
            log.push(TelemetryEvent::scope_wait(
                "t",
                "run",
                format!("task-{index}"),
                1,
            ));
        }
        assert_eq!(log.len(), DEFAULT_RETENTION_EVENTS);
    }

    #[test]
    fn summary_since_keeps_every_run_a_large_log_retains() {
        let retention = DEFAULT_RETENTION_EVENTS + 2;
        let mut log = TelemetryLog::new(retention);
        for index in 0..retention {
            assert!(log
                .push(TelemetryEvent::prompt_size(
                    "t",
                    format!("run-{index}"),
                    "task",
                    4,
                ))
                .is_none());
        }
        let summary = log.summary_since(None);
        assert_eq!(summary.runs.len(), retention);
        assert_eq!(summary.events as usize, retention);
        assert_eq!(summary.totals.prompt_bytes, 4 * retention as u64);
    }

    #[test]
    fn summary_since_filters_by_timestamp() {
        let mut log = TelemetryLog::default();
        log.push(TelemetryEvent::scope_wait(
            "2026-01-01T00:00:00Z",
            "run",
            "old",
            10,
        ));
        log.push(TelemetryEvent::scope_wait(
            "2026-02-01T00:00:00Z",
            "run",
            "new",
            20,
        ));
        let summary = log.summary_since(Some("2026-01-15T00:00:00Z"));
        assert_eq!(summary.totals.scope_waits, 1);
        assert_eq!(summary.totals.scope_wait_ms, 20);
        assert_eq!(summary.events, 1);
    }

    #[test]
    fn totals_equal_sum_of_per_run_rows() {
        let mut accumulator = UsageAccumulator::new();
        accumulator.record(&TelemetryEvent::prompt_size("t", "a", "task", 40));
        accumulator.record(&TelemetryEvent::prompt_size("t", "b", "task", 80));
        accumulator.record(&TelemetryEvent::scope_wait("t", "b", "task", 25));
        let summary = accumulator.summary();
        assert_eq!(summary.runs.len(), 2);
        let prompt_bytes: u64 = summary.runs.iter().map(|run| run.prompt_bytes).sum();
        let waits: u64 = summary.runs.iter().map(|run| run.scope_wait_ms).sum();
        assert_eq!(summary.totals.prompt_bytes, prompt_bytes);
        assert_eq!(summary.totals.scope_wait_ms, waits);
        assert_eq!(summary.events, 3);
    }

    #[test]
    fn events_serialize_without_prompt_or_note_text() {
        let event = TelemetryEvent::notes_usage("t", "run", "task", 2, 300, 1, 1, 0);
        let text = serde_json::to_string(&event).expect("serialize");
        assert!(
            text.contains("\"kind\":{\"kind\":\"notes_usage\""),
            "{text}"
        );
        assert!(text.contains("\"bytes\":300"), "{text}");
        let parsed: TelemetryEvent = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(parsed, event);
    }

    #[test]
    fn store_row_decodes_typed_event() {
        let event = TelemetryEvent::prompt_size("2026-01-01T00:00:00Z", "run", "task", 9);
        let row = event.to_store_row();
        assert_eq!(row.decode().expect("decode store row"), event);
    }

    #[test]
    fn store_bridge_round_trips_exact_wire_json() {
        let event =
            TelemetryEvent::notes_usage("2026-01-01T00:00:00Z", "run", "task", 2, 300, 1, 1, 0);
        let json = event.to_store_json();
        assert_eq!(json["at"].as_str(), Some("2026-01-01T00:00:00Z"));
        assert_eq!(json["kind"]["kind"].as_str(), Some("notes_usage"));
        assert_eq!(json["kind"]["bytes"].as_u64(), Some(300));

        let row = event.to_store_row();
        assert_eq!(row.at, event.at);
        assert_eq!(row.run_id, "run");
        assert_eq!(row.task_id, "task");
        assert_eq!(row.kind, "notes_usage");
        assert_eq!(row.event_json, json);

        assert_eq!(
            TelemetryEvent::from_store_json(&json).expect("decode"),
            event
        );
    }

    #[test]
    fn kind_tags_and_units_are_stable() {
        let cases = [
            (
                TelemetryKind::PromptSize {
                    bytes: 1,
                    estimated_tokens: 1,
                },
                "prompt_size",
                "bytes",
            ),
            (
                TelemetryKind::TaskTitleLength {
                    length: 1,
                    limit: 1,
                },
                "task_title_length",
                "chars",
            ),
            (
                TelemetryKind::NotesUsage {
                    notes: 1,
                    bytes: 1,
                    plan_notes: 0,
                    spec_notes: 0,
                    handoff_notes: 0,
                },
                "notes_usage",
                "bytes",
            ),
            (
                TelemetryKind::ScopeWait { waited_ms: 1 },
                "scope_wait",
                "ms",
            ),
            (
                TelemetryKind::AbandonedSpend {
                    micros_usd: 1,
                    terminal_state: "cancelled".into(),
                },
                "abandoned_spend",
                "micros_usd",
            ),
            (
                TelemetryKind::ReviewChurn {
                    changeset_id: "c".into(),
                    previous_verdict: None,
                    verdict: "approved".into(),
                },
                "review_churn",
                "count",
            ),
        ];
        for (kind, tag, unit) in cases {
            assert_eq!(kind.store_tag(), tag);
            assert_eq!(kind.unit(), unit);
        }
    }

    #[test]
    fn usd_conversion_is_integer_and_clamped() {
        assert_eq!(usd_to_micros(0.123456), 123_456);
        assert_eq!(usd_to_micros(-1.0), 0);
        assert_eq!(usd_to_micros(f64::NAN), 0);
        assert_eq!(micros_to_usd(1_500_000), 1.5);
    }
}
