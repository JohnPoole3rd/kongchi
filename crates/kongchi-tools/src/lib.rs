//! Task-scoped file tools.
//!
//! Every path is relative to a task workspace root. Linux builds use
//! `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS`, so a symlink cannot escape the task root.

pub mod error;
pub mod workspace;

pub use error::{Result, ToolError};
pub use workspace::{GrepMatch, ListEntry, ListKind, ReadResult, Workspace, WriteResult};
