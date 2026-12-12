//! Durable state store for Kongchi.

pub mod error;
pub mod model;
pub mod store;

pub use error::{Result, StoreError};
pub use model::{
    AgentMessage, AgentSession, AgentTranscript, BrokerLease, BrokerRequest, ChangeSet,
    ConsoleAudit, ConsoleUser, ConsoleUserSecret, ConsoleUserUpdate, Evidence, FileHit, Finding,
    MergeConflict, NewAgentMessage, NewAgentTranscript, NewConsoleAudit, NewConsoleUser,
    NewEvidence, NewNixEnv, NewOperatorMessage, NewReview, NewRun, NewTask, NewUserMessage, NixEnv,
    OperatorMessage, RepoDevshell, RepoEntry, RepoNote, RepoPlaybook, RepoPlaybookProposal,
    RepoPlaybookVersion, Review, Run, RunActivity, ScopeConflict, SearchResults, Task, TaskEdit,
    TaskEditOutcome, UserMessage, Worktree,
};
pub use store::{extract_note_links, normalize_note_path, RepoNoteMove, RepoNoteWrite, Store};
