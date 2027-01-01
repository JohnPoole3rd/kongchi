//! Minimal GitHub forge API client for PR-mode landing.
//!
//! PR-mode landing pushes the run branch to `origin` over SSH and then opens
//! the pull request through the GitHub REST API. The token lives in the
//! global config (`git.github_token`), not in the repo-local `repo.toml`,
//! and the API base is configurable for GitHub Enterprise
//! (`git.github_api_base`).

use serde::Deserialize;

/// A pull request as returned by the forge API, trimmed to what the landing
/// flow and the console need.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PullRequest {
    pub number: i64,
    pub url: String,
    pub title: String,
    pub head: String,
    pub base: String,
}

/// Failures of the forge API. The caller (daemon landing flow) maps these
/// to operator-facing API errors.
#[derive(Debug)]
pub enum ForgeError {
    /// The token was rejected (401) or lacks permission.
    Unauthenticated,
    /// The repository does not exist on the forge (404).
    NotFound(String),
    /// The PR body was rejected for a domain reason (422) once the
    /// open-PR fallback found nothing to reuse.
    Validation(String),
    /// Rate limit or permission error (403/429).
    RateLimited,
    /// The request never reached the API (DNS, TLS, connection).
    Transport(String),
    /// Any other status, kept for diagnostics.
    Unexpected(u16, String),
}

impl ForgeError {
    /// A short operator-facing description. API response text is clipped so
    /// it cannot flood a console toast.
    pub fn message(&self) -> String {
        match self {
            ForgeError::Unauthenticated => {
                "GitHub rejected the token (401); check git.github_token in Settings → General"
                    .to_string()
            }
            ForgeError::NotFound(detail) => {
                format!("GitHub repo not found (404): {detail}; check the origin remote")
            }
            ForgeError::Validation(detail) => {
                format!("GitHub refused the pull request (422): {detail}")
            }
            ForgeError::RateLimited => {
                "GitHub returned a rate limit or permission error (403/429); retry later or check the token scopes".to_string()
            }
            ForgeError::Transport(detail) => format!("GitHub API request failed: {detail}"),
            ForgeError::Unexpected(status, detail) => {
                format!("GitHub API returned {status}: {detail}")
            }
        }
    }
}

const DEFAULT_API_BASE: &str = "https://api.github.com";

/// Extract the `owner`/`repo` pair from a git remote URL. Accepts the
/// scp-like (`git@host:owner/repo.git`), scheme (`ssh://`, `https://`,
/// `http://`), bare `owner/repo`, and local-path (`/home/me/repo`,
/// `~/repos/project`) forms. A bare local path has no forge identity of
/// its own, so it is normalized like a `file://` URL: the directory name
/// is the repo and its parent is the owner. The last two path segments
/// serve as the owner/repo pair for every form.
pub fn parse_github_repo(remote: &str) -> Option<(String, String)> {
    let remote = remote.trim();
    if remote.is_empty() {
        return None;
    }
    let path = if remote.starts_with('/') || remote.starts_with('~') {
        // Bare local path: the directory name is the repo, its parent is
        // the owner — no URL rewriting needed before parsing.
        remote
    } else if let Some(rest) = remote
        .strip_prefix("ssh://")
        .or_else(|| remote.strip_prefix("https://"))
        .or_else(|| remote.strip_prefix("http://"))
    {
        // scheme://[user@]host/owner/repo — keep everything after the host.
        rest.split_once('/').map(|(_, path)| path)?
    } else if let Some(rest) = remote.strip_prefix("git@") {
        // git@host:owner/repo (scp-like syntax).
        rest.split_once(':').map(|(_, path)| path)?
    } else if remote.contains(':') {
        // host:owner/repo without a user prefix.
        remote.split_once(':').map(|(_, path)| path)?
    } else {
        remote
    };
    let path = path.trim_end_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let mut parts = path.split('/').filter(|part| !part.is_empty());
    let repo = parts.next_back()?;
    let owner = parts.next_back()?;
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some((owner.to_owned(), repo.to_owned()))
}

#[derive(Deserialize)]
struct PullRequestResponse {
    number: i64,
    html_url: String,
    title: String,
    head: PullRequestRef,
    base: PullRequestRef,
}

#[derive(Deserialize)]
struct PullRequestRef {
    r#ref: String,
}

impl From<PullRequestResponse> for PullRequest {
    fn from(value: PullRequestResponse) -> Self {
        Self {
            number: value.number,
            url: value.html_url,
            title: value.title,
            head: value.head.r#ref,
            base: value.base.r#ref,
        }
    }
}

/// Open a pull request on the forge. On 422 (a PR already exists for this
/// head/base) falls back to the existing open PR so landing stays
/// idempotent.
pub async fn create_pull_request(
    token: &str,
    api_base: Option<&str>,
    owner: &str,
    repo: &str,
    title: &str,
    head: &str,
    base: &str,
    body: &str,
) -> Result<PullRequest, ForgeError> {
    let api_base = api_base
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_API_BASE);
    let client = reqwest::Client::new();
    let url = format!(
        "{}/repos/{owner}/{repo}/pulls",
        api_base.trim_end_matches('/')
    );
    let response = client
        .post(&url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("User-Agent", "kongchi-daemon")
        .json(&serde_json::json!({
            "title": title,
            "head": head,
            "base": base,
            "body": body,
        }))
        .send()
        .await
        .map_err(|error| ForgeError::Transport(error.to_string()))?;
    let status = response.status().as_u16();
    let text = response
        .text()
        .await
        .map_err(|error| ForgeError::Transport(error.to_string()))?;
    match status {
        201 => serde_json::from_str::<PullRequestResponse>(&text)
            .map(PullRequest::from)
            .map_err(|error| {
                ForgeError::Unexpected(status, format!("cannot parse PR response: {error}"))
            }),
        401 => Err(ForgeError::Unauthenticated),
        403 | 429 => Err(ForgeError::RateLimited),
        404 => Err(ForgeError::NotFound(clip(&text))),
        422 => match find_open_pull_request(token, api_base, owner, repo, head, base).await? {
            Some(existing) => Ok(existing),
            None => Err(ForgeError::Validation(clip(&text))),
        },
        other => Err(ForgeError::Unexpected(other, clip(&text))),
    }
}

/// Find the open PR whose head branch matches *and* targets `base`, used
/// when the forge refuses a duplicate creation (422). `head` is the bare
/// branch name; the API wants `owner:branch`. A head branch can carry open
/// PRs against several bases, so the result is filtered to the base being
/// landed into rather than returning whichever PR the forge lists first.
pub async fn find_open_pull_request(
    token: &str,
    api_base: &str,
    owner: &str,
    repo: &str,
    head: &str,
    base: &str,
) -> Result<Option<PullRequest>, ForgeError> {
    let client = reqwest::Client::new();
    let url = format!(
        "{}/repos/{owner}/{repo}/pulls?head={owner}:{head}&base={base}&state=open",
        api_base.trim_end_matches('/')
    );
    let response = client
        .get(&url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header("User-Agent", "kongchi-daemon")
        .send()
        .await
        .map_err(|error| ForgeError::Transport(error.to_string()))?;
    let status = response.status().as_u16();
    let text = response
        .text()
        .await
        .map_err(|error| ForgeError::Transport(error.to_string()))?;
    if status != 200 {
        return Err(ForgeError::Unexpected(status, clip(&text)));
    }
    let pulls: Vec<PullRequestResponse> = serde_json::from_str(&text).map_err(|error| {
        ForgeError::Unexpected(status, format!("cannot parse PR list: {error}"))
    })?;
    // Filter on the client as well as the query so a forge that ignores the
    // `base` parameter still reuses the PR targeting the landing base.
    Ok(pulls
        .into_iter()
        .filter(|pull| pull.base.r#ref == base)
        .next()
        .map(PullRequest::from))
}

/// Clip an API response body so error messages stay toast-sized.
fn clip(text: &str) -> String {
    text.chars().take(300).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_remote_url_forms() {
        let expected = ("owner".to_string(), "repo".to_string());
        // scp-like syntax, with and without the user prefix and .git suffix.
        assert_eq!(
            parse_github_repo("git@github.com:owner/repo.git").unwrap(),
            expected
        );
        assert_eq!(
            parse_github_repo("github.com:owner/repo").unwrap(),
            expected
        );
        // Scheme forms.
        assert_eq!(
            parse_github_repo("ssh://git@github.com/owner/repo.git").unwrap(),
            expected
        );
        assert_eq!(
            parse_github_repo("https://github.com/owner/repo").unwrap(),
            expected
        );
        assert_eq!(
            parse_github_repo("https://github.com/owner/repo.git").unwrap(),
            expected
        );
        // Bare owner/repo is accepted.
        assert_eq!(parse_github_repo("owner/repo").unwrap(), expected);
        // Bare local paths normalize to a file identity without URL
        // rewriting: the directory name is the repo, its parent is the owner.
        assert_eq!(
            parse_github_repo("/tmp/kongchi-origin3.git").unwrap(),
            ("tmp".to_string(), "kongchi-origin3".to_string())
        );
        assert_eq!(
            parse_github_repo("~/repos/project").unwrap(),
            ("repos".to_string(), "project".to_string())
        );
        assert_eq!(
            parse_github_repo("file:///home/me/repo").unwrap(),
            ("me".to_string(), "repo".to_string())
        );
    }

    #[test]
    fn rejects_malformed_remotes() {
        // Empty remotes carry no identity.
        assert_eq!(parse_github_repo(""), None);
        // A single path segment has no owner/repo pair.
        assert_eq!(parse_github_repo("git@github.com:solo"), None);
        assert_eq!(parse_github_repo("/repo"), None);
    }

    /// A tiny one-shot HTTP server: answers each accepted connection with
    /// the next canned `(status, body)` pair, then closes.
    fn stub_server(responses: Vec<(u16, &'static str)>) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for (status, body) in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    continue;
                };
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf); // drain the request head
                let reason = match status {
                    200 => "OK",
                    201 => "Created",
                    422 => "Unprocessable Entity",
                    _ => "Status",
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.flush();
                drop(stream);
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn create_pull_request_parses_github_response() {
        let (base, server) = stub_server(vec![(
            201,
            r#"{"number":7,"html_url":"https://github.com/o/r/pull/7","title":"Fix login","head":{"ref":"kongchi/fix-login/integration"},"base":{"ref":"main"}}"#,
        )]);
        let pr = create_pull_request(
            "tok",
            Some(&base),
            "o",
            "r",
            "Fix login",
            "kongchi/fix-login/integration",
            "main",
            "body",
        )
        .await
        .unwrap();
        server.join().unwrap();
        assert_eq!(pr.number, 7);
        assert_eq!(pr.url, "https://github.com/o/r/pull/7");
        assert_eq!(pr.title, "Fix login");
        assert_eq!(pr.head, "kongchi/fix-login/integration");
        assert_eq!(pr.base, "main");
    }

    #[tokio::test]
    async fn create_pull_request_falls_back_to_open_pr_on_422() {
        let (base, server) = stub_server(vec![
            (422, r#"{"message":"Validation Failed"}"#),
            (
                200,
                r#"[{"number":9,"html_url":"https://github.com/o/r/pull/9","title":"Existing","head":{"ref":"kongchi/x/integration"},"base":{"ref":"main"}}]"#,
            ),
        ]);
        let pr = create_pull_request(
            "tok",
            Some(&base),
            "o",
            "r",
            "T",
            "kongchi/x/integration",
            "main",
            "b",
        )
        .await
        .unwrap();
        server.join().unwrap();
        assert_eq!(pr.number, 9);
    }

    #[tokio::test]
    async fn find_open_pull_request_reuses_the_pr_for_the_landing_base() {
        // The head branch carries two open PRs against different bases; the
        // 422 fallback must reuse the one targeting the base we land into
        // (`main`), not whichever PR the forge lists first (`develop`).
        let (base, server) = stub_server(vec![
            (422, r#"{"message":"Validation Failed"}"#),
            (
                200,
                r#"[
                    {"number":9,"html_url":"https://github.com/o/r/pull/9","title":"To develop","head":{"ref":"kongchi/x/integration"},"base":{"ref":"develop"}},
                    {"number":11,"html_url":"https://github.com/o/r/pull/11","title":"To main","head":{"ref":"kongchi/x/integration"},"base":{"ref":"main"}}
                ]"#,
            ),
        ]);
        let pr = create_pull_request(
            "tok",
            Some(&base),
            "o",
            "r",
            "T",
            "kongchi/x/integration",
            "main",
            "b",
        )
        .await
        .unwrap();
        server.join().unwrap();
        assert_eq!(pr.number, 11);
        assert_eq!(pr.base, "main");
    }
}
