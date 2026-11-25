//! Durable inter-agent messaging scoped to a Kongchi run.
//!
//! Senders are identified by their OpenCode session id, which the daemon
//! associates with a task and role. A message is addressed to another task in
//! the same run, stored in SQLite, and read or acknowledged by the recipient's
//! MCP tools.

use std::sync::Arc;

use kongchi_store::{AgentMessage, AgentSession, NewAgentMessage, Store, Task};
use serde::Serialize;

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_KIND_CHARS: usize = 32;

#[derive(Debug, Clone, Serialize)]
pub struct AgentIdentity {
    pub session_id: String,
    pub task_id: String,
    pub task_title: String,
    pub task_state: String,
    pub run_id: String,
    pub role: String,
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

        let kind = kind
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("note");
        let kind: String = kind.chars().take(MAX_KIND_CHARS).collect();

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

    fn resolve(&self, session_id: &str) -> Result<(AgentSession, Task), String> {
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
    fn rejects_cross_run_and_unknown_sessions() {
        let (store, _, beta, foreign, unknown) = fixtures();
        let messaging = Messaging::new(store);
        assert!(messaging.send("ses_alpha", &foreign, "nope", None).is_err());
        assert!(messaging.send(&unknown, &beta, "nope", None).is_err());
        assert!(messaging.whoami("missing").is_err());
        assert!(messaging.send("ses_alpha", &beta, "   ", None).is_err());
    }
}
