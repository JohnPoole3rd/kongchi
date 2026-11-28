//! Pure per-task circuit breaker for repeated non-productive outcomes.
//!
//! The breaker is deliberately clock-free and process-free. Callers decide
//! when an attempt is a no-op submit, an empty worktree, or an identical
//! failure, then persist [`CircuitBreaker`] (or its [`BreakerSnapshot`]) as
//! JSON. The daemon maps a trip to the stable `circuit_breaker_tripped` blocked
//! reason and stops retrying.
//!
//! Defaults and semantics:
//! - threshold: 3 occurrences of the same failure class (configurable), and
//! - only the three non-productive classes count; distinct transient errors,
//!   review `changes_requested`, and budget stops are ignored by callers,
//! - identical-failure counting is consecutive: a different fingerprint
//!   restarts the identical class at one, so unrelated errors cannot
//!   accumulate into a trip,
//! - operator reset (`ready`) calls [`CircuitBreaker::reset`], clearing the
//!   counters, fingerprint, and trip.
//!
//! Store bridge: [`FailureKind::as_str`] matches
//! `kongchi_store::model::failure_classes` (`no_op_submit`, `empty_worktree`,
//! `identical_failure`). [`CircuitBreaker::snapshot`] is a serializable view for
//! `task_failure_state`; the store keeps the single repeated class it cares
//! about plus the fingerprint/streak, while the full snapshot remains the
//! authoritative JSON if a caller wants to persist all counters.

#![allow(dead_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Default number of repeated occurrences before the breaker trips.
pub const DEFAULT_THRESHOLD: u32 = 3;
/// Stable error/reason code the daemon reports when blocked by the breaker.
pub const TRIPPED_CODE: &str = "circuit_breaker_tripped";
/// Task state the daemon should enter when tripped.
pub const TRIPPED_TASK_STATE: &str = "blocked";

/// The non-productive outcomes that are allowed to trip the breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// A submission found nothing to commit (`NothingToCommit` / 409).
    NoOpSubmit,
    /// The worktree had no diff after dispatch.
    EmptyWorktree,
    /// The same normalized failure output hash repeated across attempts.
    IdenticalFailure,
}

impl FailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoOpSubmit => "no_op_submit",
            Self::EmptyWorktree => "empty_worktree",
            Self::IdenticalFailure => "identical_failure",
        }
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::NoOpSubmit => "repeated no-op submissions",
            Self::EmptyWorktree => "repeated empty worktree submissions",
            Self::IdenticalFailure => "repeated identical failures",
        }
    }
}

/// Recorded trip details. `code` is stable across releases; `reason` is human
/// readable and intentionally excludes variable text or secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitTrip {
    pub code: String,
    pub reason: String,
    pub failure: FailureKind,
    pub attempts: u32,
    /// Hash of the repeated normalized failure output, when the class is
    /// [`FailureKind::IdenticalFailure`].
    #[serde(default)]
    pub fingerprint: Option<String>,
}

/// Result of recording an attempt or checking the current state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum BreakerDecision {
    /// The task may continue or be retried.
    Closed,
    /// Automatic retries must stop and the task must be blocked.
    Tripped(CircuitTrip),
}

impl BreakerDecision {
    pub fn is_tripped(&self) -> bool {
        matches!(self, Self::Tripped(_))
    }

    pub fn trip(&self) -> Option<&CircuitTrip> {
        match self {
            Self::Tripped(trip) => Some(trip),
            Self::Closed => None,
        }
    }
}

/// Serializable breaker state stored alongside a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreaker {
    #[serde(default = "default_threshold")]
    pub threshold: u32,
    #[serde(default)]
    pub counts: BTreeMap<FailureKind, u32>,
    #[serde(default)]
    pub last_failure_fingerprint: Option<String>,
    #[serde(default)]
    pub trip: Option<CircuitTrip>,
}

/// A documented, serializable snapshot of breaker state.
///
/// This is the API and persistence contract for callers that must not depend
/// on [`CircuitBreaker`]'s internal field layout. `is_tripped` is derived and
/// informational; [`CircuitBreaker::from_snapshot`] recomputes it from `trip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakerSnapshot {
    pub threshold: u32,
    pub counts: BTreeMap<FailureKind, u32>,
    #[serde(default)]
    pub last_failure_fingerprint: Option<String>,
    #[serde(default)]
    pub trip: Option<CircuitTrip>,
    pub is_tripped: bool,
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self::new(DEFAULT_THRESHOLD)
    }
}

impl CircuitBreaker {
    /// Create a breaker. A threshold below one is clamped to one so a
    /// misconfiguration cannot silently disable the guard.
    pub fn new(threshold: u32) -> Self {
        Self {
            threshold: threshold.max(1),
            counts: BTreeMap::new(),
            last_failure_fingerprint: None,
            trip: None,
        }
    }

    /// Restore a breaker from a persisted snapshot. The threshold is clamped
    /// exactly like [`Self::new`].
    pub fn from_snapshot(snapshot: BreakerSnapshot) -> Self {
        Self {
            threshold: snapshot.threshold.max(1),
            counts: snapshot.counts,
            last_failure_fingerprint: snapshot.last_failure_fingerprint,
            trip: snapshot.trip,
        }
    }

    pub fn is_tripped(&self) -> bool {
        self.trip.is_some()
    }

    pub fn decision(&self) -> BreakerDecision {
        match &self.trip {
            Some(trip) => BreakerDecision::Tripped(trip.clone()),
            None => BreakerDecision::Closed,
        }
    }

    /// Snapshot the full counter state for diagnostics or persistence.
    pub fn snapshot(&self) -> BreakerSnapshot {
        BreakerSnapshot {
            threshold: self.threshold,
            counts: self.counts.clone(),
            last_failure_fingerprint: self.last_failure_fingerprint.clone(),
            trip: self.trip.clone(),
            is_tripped: self.is_tripped(),
        }
    }

    /// Record one attempt. Already-tripped breakers are immutable until
    /// [`Self::reset`] so a late duplicate event cannot change the stable trip.
    pub fn record(&mut self, kind: FailureKind, fingerprint: Option<&str>) -> BreakerDecision {
        if let Some(trip) = &self.trip {
            return BreakerDecision::Tripped(trip.clone());
        }

        let fingerprint = match kind {
            FailureKind::IdenticalFailure => {
                let Some(fingerprint) = fingerprint.filter(|value| !value.is_empty()) else {
                    // An identical-failure report without a fingerprint cannot
                    // prove equality, so it must not count toward a trip.
                    return BreakerDecision::Closed;
                };
                if self.last_failure_fingerprint.as_deref() != Some(fingerprint) {
                    // A different failure breaks the identical run.
                    self.last_failure_fingerprint = Some(fingerprint.to_string());
                    self.counts.insert(FailureKind::IdenticalFailure, 0);
                }
                Some(fingerprint.to_string())
            }
            FailureKind::NoOpSubmit | FailureKind::EmptyWorktree => {
                // Any other outcome ends the consecutive identical run.
                self.last_failure_fingerprint = None;
                None
            }
        };

        let count = self.counts.entry(kind).or_insert(0);
        *count = count.saturating_add(1);
        if *count >= self.threshold {
            let trip = CircuitTrip {
                code: TRIPPED_CODE.to_string(),
                reason: kind.reason().to_string(),
                failure: kind,
                attempts: *count,
                fingerprint,
            };
            self.trip = Some(trip.clone());
            BreakerDecision::Tripped(trip)
        } else {
            BreakerDecision::Closed
        }
    }

    pub fn record_no_op_submit(&mut self) -> BreakerDecision {
        self.record(FailureKind::NoOpSubmit, None)
    }

    pub fn record_empty_worktree(&mut self) -> BreakerDecision {
        self.record(FailureKind::EmptyWorktree, None)
    }

    pub fn record_identical_failure(&mut self, fingerprint: &str) -> BreakerDecision {
        self.record(FailureKind::IdenticalFailure, Some(fingerprint))
    }

    /// Operator reset or a deliberate `ready` retry clears all breaker state.
    pub fn reset(&mut self) {
        self.counts.clear();
        self.last_failure_fingerprint = None;
        self.trip = None;
    }

    pub fn attempts(&self, kind: FailureKind) -> u32 {
        self.counts.get(&kind).copied().unwrap_or(0)
    }
}

/// Normalize failure text before hashing.
///
/// This strips CRLF noise, trailing whitespace, blank lines, and repeated
/// intra-line whitespace. It deliberately does not lowercase or remove
/// variable values, so genuinely different errors stay distinct.
pub fn normalize_failure_text(text: &str) -> String {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Stable SHA-256 fingerprint of normalized failure output.
pub fn failure_fingerprint(text: &str) -> String {
    let normalized = normalize_failure_text(text);
    Sha256::digest(normalized.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn default_threshold() -> u32 {
    DEFAULT_THRESHOLD
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expect_trip(decision: BreakerDecision) -> CircuitTrip {
        match decision {
            BreakerDecision::Tripped(trip) => trip,
            other => panic!("expected trip, got {other:?}"),
        }
    }

    #[test]
    fn default_threshold_is_three() {
        assert_eq!(CircuitBreaker::default().threshold, 3);
        assert_eq!(CircuitBreaker::new(0).threshold, 1);
    }

    #[test]
    fn trips_after_threshold_no_op_submissions() {
        let mut breaker = CircuitBreaker::default();
        assert_eq!(breaker.record_no_op_submit(), BreakerDecision::Closed);
        assert_eq!(breaker.record_no_op_submit(), BreakerDecision::Closed);
        let trip = expect_trip(breaker.record_no_op_submit());
        assert_eq!(trip.code, TRIPPED_CODE);
        assert_eq!(trip.failure, FailureKind::NoOpSubmit);
        assert_eq!(trip.attempts, 3);
        assert_eq!(trip.reason, "repeated no-op submissions");
        assert!(breaker.is_tripped());
    }

    #[test]
    fn trips_after_threshold_empty_worktrees() {
        let mut breaker = CircuitBreaker::new(2);
        assert_eq!(breaker.record_empty_worktree(), BreakerDecision::Closed);
        assert!(breaker.record_empty_worktree().is_tripped());
        assert_eq!(breaker.attempts(FailureKind::EmptyWorktree), 2);
    }

    #[test]
    fn distinct_identical_failures_do_not_trip() {
        let mut breaker = CircuitBreaker::default();
        for fingerprint in ["a", "b", "c", "d"] {
            assert_eq!(
                breaker.record_identical_failure(fingerprint),
                BreakerDecision::Closed
            );
        }
        assert!(!breaker.is_tripped());
        assert_eq!(breaker.attempts(FailureKind::IdenticalFailure), 1);
    }

    #[test]
    fn identical_fingerprints_trip_at_threshold() {
        let mut breaker = CircuitBreaker::default();
        assert_eq!(
            breaker.record_identical_failure("same"),
            BreakerDecision::Closed
        );
        assert_eq!(
            breaker.record_identical_failure("same"),
            BreakerDecision::Closed
        );
        let trip = expect_trip(breaker.record_identical_failure("same"));
        assert_eq!(trip.failure, FailureKind::IdenticalFailure);
        assert_eq!(trip.fingerprint.as_deref(), Some("same"));
        assert_eq!(trip.attempts, 3);
    }

    #[test]
    fn different_fingerprint_restarts_identical_run() {
        let mut breaker = CircuitBreaker::default();
        breaker.record_identical_failure("a");
        breaker.record_identical_failure("a");
        assert_eq!(
            breaker.record_identical_failure("b"),
            BreakerDecision::Closed
        );
        assert_eq!(breaker.attempts(FailureKind::IdenticalFailure), 1);
    }

    #[test]
    fn identical_failure_without_fingerprint_is_ignored() {
        let mut breaker = CircuitBreaker::default();
        for _ in 0..10 {
            assert_eq!(
                breaker.record(FailureKind::IdenticalFailure, None),
                BreakerDecision::Closed
            );
        }
        assert!(!breaker.is_tripped());
        assert_eq!(breaker.attempts(FailureKind::IdenticalFailure), 0);
    }

    #[test]
    fn non_identical_failure_breaks_identical_run() {
        let mut breaker = CircuitBreaker::default();
        breaker.record_identical_failure("same");
        breaker.record_identical_failure("same");
        breaker.record_no_op_submit();
        // The identical run restarted, so one more identical sample is not a trip.
        assert_eq!(
            breaker.record_identical_failure("same"),
            BreakerDecision::Closed
        );
        assert!(!breaker.is_tripped());
    }

    #[test]
    fn a_tripped_breaker_does_not_count_late_events() {
        let mut breaker = CircuitBreaker::new(1);
        let first = expect_trip(breaker.record_no_op_submit());
        let second = expect_trip(breaker.record_no_op_submit());
        assert_eq!(first, second);
        assert_eq!(breaker.attempts(FailureKind::NoOpSubmit), 1);
    }

    #[test]
    fn reset_clears_counters_fingerprint_and_trip() {
        let mut breaker = CircuitBreaker::new(1);
        assert!(breaker.record_identical_failure("same").is_tripped());
        breaker.reset();
        assert!(!breaker.is_tripped());
        assert!(breaker.counts.is_empty());
        assert_eq!(breaker.last_failure_fingerprint, None);
        assert_eq!(
            breaker.record_identical_failure("same"),
            BreakerDecision::Tripped(CircuitTrip {
                code: TRIPPED_CODE.into(),
                reason: FailureKind::IdenticalFailure.reason().into(),
                failure: FailureKind::IdenticalFailure,
                attempts: 1,
                fingerprint: Some("same".into()),
            })
        );
    }

    #[test]
    fn snapshot_reports_state_and_round_trips() {
        let mut breaker = CircuitBreaker::default();
        breaker.record_identical_failure("same");
        breaker.record_no_op_submit();
        let snapshot = breaker.snapshot();
        assert_eq!(snapshot.threshold, DEFAULT_THRESHOLD);
        assert_eq!(
            snapshot.counts.get(&FailureKind::IdenticalFailure),
            Some(&1)
        );
        assert_eq!(snapshot.counts.get(&FailureKind::NoOpSubmit), Some(&1));
        assert_eq!(snapshot.last_failure_fingerprint, None);
        assert!(!snapshot.is_tripped);

        let text = serde_json::to_string(&snapshot).expect("serialize");
        let parsed: BreakerSnapshot = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(parsed, snapshot);
        assert_eq!(CircuitBreaker::from_snapshot(parsed), breaker);
    }

    #[test]
    fn tripped_snapshot_reports_trip() {
        let mut breaker = CircuitBreaker::new(1);
        breaker.record_no_op_submit();
        let snapshot = breaker.snapshot();
        assert!(snapshot.is_tripped);
        assert_eq!(
            snapshot.trip.as_ref().map(|trip| trip.code.as_str()),
            Some(TRIPPED_CODE)
        );
        assert_eq!(CircuitBreaker::from_snapshot(snapshot), breaker);
    }

    #[test]
    fn failure_kind_strings_match_store_constants() {
        assert_eq!(FailureKind::NoOpSubmit.as_str(), "no_op_submit");
        assert_eq!(FailureKind::EmptyWorktree.as_str(), "empty_worktree");
        assert_eq!(FailureKind::IdenticalFailure.as_str(), "identical_failure");
    }

    #[test]
    fn serialized_state_round_trips() {
        let mut breaker = CircuitBreaker::default();
        breaker.record_no_op_submit();
        breaker.record_no_op_submit();
        let text = serde_json::to_string(&breaker).expect("serialize");
        let parsed: CircuitBreaker = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(parsed, breaker);
        assert_eq!(parsed.attempts(FailureKind::NoOpSubmit), 2);
    }

    #[test]
    fn failure_fingerprint_ignores_cosmetic_whitespace() {
        let left = failure_fingerprint("error: boom\r\n\r\n  at line 4   \r\n");
        let right = failure_fingerprint("  error: boom\n at line 4\n");
        assert_eq!(left, right);
        assert_ne!(left, failure_fingerprint("error: different"));
        assert_eq!(left.len(), 64);
    }
}
