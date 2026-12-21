//! Durable inter-agent messaging scoped to a Kongchi run.
//!
//! Senders are identified by their OpenCode session id, which the daemon
//! associates with a task and role. A message is addressed to another task in
//! the same run, stored in SQLite, and read or acknowledged by the recipient's
//! MCP tools.

use std::sync::Arc;

use crate::validation;
use kongchi_store::{AgentMessage, AgentSession, NewAgentMessage, NewTask, Store, Task};
use serde::Serialize;

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_FOCUS_CHARS: usize = 200;
const MAX_REASON_CHARS: usize = 4_000;
const MAX_REDTEAM_PER_HOUR: usize = 2;

#[derive(Debug, Clone, Serialize)]
pub struct AgentIdentity {
    pub session_id: String,
    pub task_id: String,
    pub task_title: String,
    pub task_state: String,
    pub run_id: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedteamRequest {
    pub task_id: String,
    pub run_id: String,
}

#[derive(Clone)]
pub struct Messaging {
    store: Arc<Store>,
}

impl Messaging {
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    pub fn whoami(&self, session_id: &str) -> Result<AgentIdentity, String> {
        let (agent, task) = self.resolve(session_id)?;
        Ok(AgentIdentity {
            session_id: agent.session_id,
            task_id: task.id,
            task_title: task.title,
            task_state: task.state,
            run_id: task.run_id,
            role: agent.role,
        })
    }

    pub fn send(
        &self,
        session_id: &str,
        to_task: &str,
        body: &str,
        kind: Option<&str>,
    ) -> Result<AgentMessage, String> {
        let body = body.trim();
        if body.is_empty() {
            return Err("message body must not be empty".into());
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(format!("message body exceeds {MAX_BODY_BYTES} bytes"));
        }

        let (agent, from_task) = self.resolve(session_id)?;
        let target = self
            .store
            .get_task(to_task)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| format!("target task {to_task} not found"))?;
        if target.run_id != from_task.run_id {
            return Err("target task is not in the sender's run".into());
        }

        // MC-07: enforce the documented kind vocabulary so downstream
        // kind-branching consumers see a controlled set of values.
        let kind = match kind.map(str::trim).filter(|value| !value.is_empty()) {
            Some(kind) => {
                validation::validate_message_kind(kind)?;
                kind.to_owned()
            }
            None => "note".to_owned(),
        };

        self.store
            .create_agent_message(NewAgentMessage {
                run_id: from_task.run_id,
                from_task_id: from_task.id,
                from_session_id: agent.session_id,
                to_task_id: target.id,
                kind,
                body: body.to_owned(),
            })
            .map_err(|error| error.to_string())
    }

    /// Ask the orchestrator to run a red-team task in the caller's run. The
    /// request is also queued as a message so the red-team agent sees the
    /// focus and can reply to the requesting task.
    ///
    /// MC-02: repeated requests are deduplicated against an open red-team
    /// task in the same run (the new focus/reason is queued as a handoff
    /// message instead of spawning another task), and new red-team tasks are
    /// rate-limited to 2 per run per hour.
    pub fn request_redteam(
        &self,
        session_id: &str,
        focus: &str,
        reason: Option<&str>,
    ) -> Result<RedteamRequest, String> {
        let focus = focus.trim();
        if focus.is_empty() {
            return Err("red-team focus must not be empty".into());
        }
        let focus: String = focus.chars().take(MAX_FOCUS_CHARS).collect();
        let reason: Option<String> = reason
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| value.chars().take(MAX_REASON_CHARS).collect());
        let (agent, caller) = self.resolve(session_id)?;

        // Dedup: reuse an open red-team task in this run instead of
        // spawning another; the new focus/reason still reaches the agent.
        if let Some(open) = self.open_redteam_task(&caller.run_id)? {
            self.queue_redteam_handoff(&caller, &agent, &open.id, &focus, reason.as_deref())?;
            return Ok(RedteamRequest {
                task_id: open.id,
                run_id: open.run_id,
            });
        }

        // Rate limit: at most MAX_REDTEAM_PER_HOUR new red-team tasks per
        // run per hour, so a looping agent cannot explode the task list or
        // burn the per-request budget unbounded.
        let since = chrono::Utc::now() - chrono::Duration::hours(1);
        let recent = self
            .store
            .list_tasks(&caller.run_id)
            .map_err(|error| error.to_string())?
            .iter()
            .filter(|task| task.role == "redteam")
            .filter(|task| {
                chrono::DateTime::parse_from_rfc3339(&task.created_at)
                    .map(|created| created >= since)
                    .unwrap_or(false)
            })
            .count();
        if recent >= MAX_REDTEAM_PER_HOUR {
            return Err(format!(
                "red-team request rate limit reached for this run ({MAX_REDTEAM_PER_HOUR} new tasks/hour)"
            ));
        }

        let title = format!("Red-team: {focus}");
        let task = self
            .store
            .create_task(NewTask {
                run_id: caller.run_id.clone(),
                title,
                name: None,
                role: "redteam".into(),
                risk: "low".into(),
                priority: 80,
                budget_usd: 0.5,
            })
            .map_err(|error| error.to_string())?;
        let task = self
            .store
            .update_task_state(&task.id, "ready")
            .map_err(|error| error.to_string())?;
        self.queue_redteam_handoff(&caller, &agent, &task.id, &focus, reason.as_deref())?;

        Ok(RedteamRequest {
            task_id: task.id,
            run_id: task.run_id,
        })
    }

    /// The caller run's open red-team task, if any (MC-02 dedup).
    fn open_redteam_task(&self, run_id: &str) -> Result<Option<Task>, String> {
        const OPEN_STATES: [&str; 6] = [
            "draft",
            "ready",
            "blocked",
            "submitted",
            "reviewing",
            "running",
        ];
        Ok(self
            .store
            .list_tasks(run_id)
            .map_err(|error| error.to_string())?
            .into_iter()
            .find(|task| task.role == "redteam" && OPEN_STATES.contains(&task.state.as_str())))
    }

    /// Queue the focus/reason as a handoff message for a red-team task so
    /// the red-team agent sees every request, deduplicated or not.
    fn queue_redteam_handoff(
        &self,
        caller: &Task,
        agent: &AgentSession,
        redteam_task_id: &str,
        focus: &str,
        reason: Option<&str>,
    ) -> Result<(), String> {
        let mut body = format!(
            "Red-team request from task {} ({}): {focus}",
            caller.id, agent.role
        );
        if let Some(reason) = reason {
            body.push_str(&format!("\n\nReason: {reason}"));
        }
        self.store
            .create_agent_message(NewAgentMessage {
                run_id: caller.run_id.clone(),
                from_task_id: caller.id.clone(),
                from_session_id: agent.session_id.clone(),
                to_task_id: redteam_task_id.to_owned(),
                kind: "handoff".into(),
                body,
            })
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn inbox(
        &self,
        session_id: &str,
        unread_only: bool,
        limit: usize,
    ) -> Result<Vec<AgentMessage>, String> {
        let (_, task) = self.resolve(session_id)?;
        self.store
            .list_agent_messages(&task.id, unread_only, limit.clamp(1, 100))
            .map_err(|error| error.to_string())
    }

    pub fn ack(&self, session_id: &str, message_id: &str) -> Result<(), String> {
        let (_, task) = self.resolve(session_id)?;
        if self
            .store
            .mark_agent_message_read(message_id, &task.id)
            .map_err(|error| error.to_string())?
        {
            Ok(())
        } else {
            Err(format!(
                "message {message_id} was not found, was already read, or is for another task"
            ))
        }
    }

    pub(crate) fn resolve(&self, session_id: &str) -> Result<(AgentSession, Task), String> {
        let agent = self
            .store
            .find_agent_session(session_id)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| format!("session {session_id} is not a registered Kongchi agent"))?;
        let task = self
            .store
            .get_task(&agent.task_id)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| {
                format!(
                    "task {} for session {session_id} no longer exists",
                    agent.task_id
                )
            })?;
        Ok((agent, task))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kongchi_store::{NewRun, NewTask};
    use uuid::Uuid;

    fn fixtures() -> (Arc<Store>, String, String, String, String) {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let run = store
            .create_run(NewRun::new("messaging test", "/repo"))
            .unwrap();
        let other = store.create_run(NewRun::new("other run", "/repo")).unwrap();
        let task = |run_id: &str, title: &str| {
            store
                .create_task(NewTask {
                    run_id: run_id.to_owned(),
                    title: title.into(),
                    name: None,
                    role: "implementer".into(),
                    risk: "low".into(),
                    priority: 50,
                    budget_usd: 0.25,
                })
                .unwrap()
        };
        let alpha = task(&run.id, "alpha");
        let beta = task(&run.id, "beta");
        let foreign = task(&other.id, "foreign");
        store
            .create_agent_session(&alpha.id, "implementer", "ses_alpha", None)
            .unwrap();
        store
            .create_agent_session(&beta.id, "reviewer", "ses_beta", None)
            .unwrap();
        (
            store,
            alpha.id,
            beta.id,
            foreign.id,
            format!("ses_{}", Uuid::new_v4().simple()),
        )
    }

    #[test]
    fn sends_reads_and_acknowledges_between_tasks() {
        let (store, alpha, beta, _, _) = fixtures();
        let messaging = Messaging::new(store);

        let identity = messaging.whoami("ses_alpha").unwrap();
        assert_eq!(identity.task_id, alpha);
        assert_eq!(identity.role, "implementer");

        let message = messaging
            .send("ses_alpha", &beta, "  please verify the limiter  ", None)
            .unwrap();
        assert_eq!(message.from_task_id, alpha);
        assert_eq!(message.to_task_id, beta);
        assert_eq!(message.kind, "note");

        let inbox = messaging.inbox("ses_beta", true, 10).unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].body, "please verify the limiter");

        messaging.ack("ses_beta", &message.id).unwrap();
        assert!(messaging.inbox("ses_beta", true, 10).unwrap().is_empty());
        assert_eq!(messaging.inbox("ses_beta", false, 10).unwrap().len(), 1);

        // Only the intended task may acknowledge.
        let other = messaging
            .send("ses_alpha", &beta, "second", Some("question"))
            .unwrap();
        assert!(messaging.ack("ses_alpha", &other.id).is_err());
    }

    #[test]
    fn requests_create_a_ready_redteam_task_and_handoff_message() {
        let (store, alpha, _, _, _) = fixtures();
        let messaging = Messaging::new(store.clone());
        let request = messaging
            .request_redteam(
                "ses_alpha",
                "probe file capabilities on /work",
                Some("reviewer wants a second opinion"),
            )
            .unwrap();
        let task = store.get_task(&request.task_id).unwrap().unwrap();
        assert_eq!(task.role, "redteam");
        assert_eq!(task.state, "ready");
        assert_eq!(task.run_id, request.run_id);
        assert!(task.title.contains("file capabilities"));

        let messages = store
            .list_agent_messages(&request.task_id, true, 10)
            .unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].from_task_id, alpha);
        assert_eq!(messages[0].kind, "handoff");
        assert!(messages[0].body.contains("probe file capabilities"));
        assert!(messages[0].body.contains("reviewer wants a second opinion"));
    }

    #[test]
    fn rejects_cross_run_and_unknown_sessions() {
        let (store, _, beta, foreign, unknown) = fixtures();
        let messaging = Messaging::new(store);
        assert!(messaging.send("ses_alpha", &foreign, "nope", None).is_err());
        assert!(messaging.send(&unknown, &beta, "nope", None).is_err());
        assert!(messaging.whoami("missing").is_err());
        assert!(messaging.send("ses_alpha", &beta, "   ", None).is_err());
    }

    #[test]
    fn message_kind_must_be_in_vocabulary() {
        let (store, _alpha, beta, _, _) = fixtures();
        let messaging = Messaging::new(store);
        // MC-07: free-form kinds are rejected; the documented vocabulary is
        // enforced, with "note" as the default.
        assert!(messaging
            .send("ses_alpha", &beta, "ok", Some("bug"))
            .is_err());
        assert!(messaging
            .send("ses_alpha", &beta, "ok", Some("handoff"))
            .is_ok());
        let default = messaging.send("ses_alpha", &beta, "ok", None).unwrap();
        assert_eq!(default.kind, "note");
        // Whitespace-only kind falls back to the default.
        let padded = messaging
            .send("ses_alpha", &beta, "ok", Some("  "))
            .unwrap();
        assert_eq!(padded.kind, "note");
    }

    #[test]
    fn redteam_requests_dedup_against_open_task_and_rate_limit() {
        let (store, _alpha, _, _, _) = fixtures();
        let messaging = Messaging::new(store.clone());

        let first = messaging
            .request_redteam("ses_alpha", "probe file capabilities", None)
            .unwrap();
        // MC-02: a second request reuses the open red-team task instead of
        // spawning another one; the new focus is queued as a handoff.
        let second = messaging
            .request_redteam("ses_alpha", "probe network egress", None)
            .unwrap();
        assert_eq!(first.task_id, second.task_id);
        let handoffs = store.list_agent_messages(&first.task_id, true, 10).unwrap();
        assert_eq!(handoffs.len(), 2);
        assert!(handoffs
            .iter()
            .any(|message| message.body.contains("probe network egress")));

        // Close it, then two more requests exhaust the 2-new-tasks/hour cap.
        store
            .update_task_state(&first.task_id, "cancelled")
            .unwrap();
        let third = messaging
            .request_redteam("ses_alpha", "probe scheduler priority", None)
            .unwrap();
        assert_ne!(first.task_id, third.task_id);
        store
            .update_task_state(&third.task_id, "cancelled")
            .unwrap();
        let fourth = messaging.request_redteam("ses_alpha", "one more", None);
        assert!(fourth.is_err());
        assert!(fourth.unwrap_err().contains("rate limit"));
    }

    #[test]
    fn redteam_reason_is_capped() {
        let (store, _alpha, _, _, _) = fixtures();
        let messaging = Messaging::new(store.clone());
        let long_reason = "x".repeat(5_000);
        let request = messaging
            .request_redteam("ses_alpha", "focus", Some(&long_reason))
            .unwrap();
        let messages = store
            .list_agent_messages(&request.task_id, true, 10)
            .unwrap();
        // MC-02: reason is capped at 4000 chars, so the stored handoff
        // body stays bounded.
        assert!(messages[0].body.len() < 5_000);
        assert!(messages[0].body.contains(&"x".repeat(4_000)));
        assert!(!messages[0].body.contains(&"x".repeat(4_001)));
    }
}
