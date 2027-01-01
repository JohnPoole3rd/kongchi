//! Durable state store for Kongchi.

pub mod error;
pub mod model;
pub mod store;

pub use error::{Result, StoreError};
pub use model::{
    AgentMessage, AgentSession, AgentTranscript, BrokerLease, BrokerRequest, ChangeSet,
    ConsoleAudit, ConsoleAuthEvent, ConsoleUser, ConsoleUserSecret, ConsoleUserUpdate, Evidence,
    FileHit, Finding, ImplicitSerialPair, MergeConflict, MessageQuestion, NewAgentMessage,
    NewAgentTranscript, NewConsoleAudit, NewConsoleUser, NewEvidence, NewNixEnv,
    NewOperatorMessage, NewPushSubscription, NewReview, NewRun, NewTask, NewUserMessage, NixEnv,
    OperatorMessage, PlanParallelism, PushSubscription, RepoDepApproval, RepoDevshell, RepoEntry,
    RepoNote, RepoPlaybook, RepoPlaybookProposal, RepoPlaybookVersion, RepoSettings, Review,
    ReviewHistory, Run, RunActivity, ScopeConflict, SearchResults, Task, TaskEdit, TaskEditOutcome,
    TranscriptMatch, TranscriptSearch, UserMessage, Worktree, CONSOLE_AUTH_EVENT_COLOR,
};
pub use store::{
    extract_note_links, normalize_note_path, now, RepoNoteMove, RepoNoteWrite, Store,
    MAX_TASK_NAME_CHARS,
};
