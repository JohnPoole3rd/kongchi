//! Sanitized git operations for Kongchi.
//!
//! The controller is the only writer of task history. Every command clears the
//! environment, disables hooks, ignores user/system git config, and disables
//! network prompts.

pub mod repo;

pub use repo::{GitError, Repo};
