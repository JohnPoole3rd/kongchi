use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Global Kongchi configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct KongchiConfig {
    pub server: ServerConfig,
    pub opencode: OpenCodeConfig,
    pub scheduler: SchedulerConfig,
    pub models: ModelsConfig,
    pub agents: AgentsConfig,
    pub workspace: WorkspaceConfig,
    pub sandbox: SandboxConfig,
    pub broker: BrokerConfig,
    pub limits: LimitsConfig,
    pub nix: NixConfig,
    pub notify: NotifyConfig,
    pub build: BuildConfig,
    pub git: GitConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind: String,
    pub socket: String,
    /// PEM certificate for the console listener (V2-01). Set together with
    /// `tls_key_file`; a non-loopback bind requires TLS unless
    /// `allow_plain_http` opts into a TLS-terminating-proxy deployment.
    pub tls_cert_file: Option<PathBuf>,
    /// PEM private key for the console listener (V2-01).
    pub tls_key_file: Option<PathBuf>,
    /// Accept a plaintext non-loopback bind when no cert/key are configured
    /// (TLS-terminating proxy in front, or a trusted home/LAN network). The
    /// session cookie then follows the transport actually used: `Secure` only
    /// behind TLS or a proxy reporting `https`.
    pub allow_plain_http: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8787".into(),
            socket: "control.sock".into(),
            tls_cert_file: None,
            tls_key_file: None,
            allow_plain_http: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenCodeConfig {
    /// Production policy floor. Below this, policies may be ignored.
    pub min_version: String,
    /// Attach to an externally managed OpenCode server. When false, the
    /// daemon starts and supervises a broker-backed host itself.
    pub external: bool,
    /// Optional explicit OpenCode URL for external mode.
    pub server: Option<String>,
    /// Optional password file for an external host.
    pub password_file: Option<PathBuf>,
    /// Development-only inline password for an external host.
    pub password: Option<String>,
    /// Managed host port. `0` chooses a free loopback port.
    pub port: u16,
    /// OpenCode binary to run in managed mode. Defaults to `opencode`.
    pub binary: Option<PathBuf>,
}

impl Default for OpenCodeConfig {
    fn default() -> Self {
        Self {
            min_version: "2.2.6".into(),
            external: false,
            server: None,
            password_file: None,
            password: None,
            port: 0,
            binary: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SchedulerConfig {
    pub enabled: bool,
    pub interval_secs: u64,
    pub max_concurrent: u32,
    pub auto_review: bool,
    pub auto_merge: bool,
    pub require_redteam_for_landing: bool,
    /// Queue and require a final integration task for multi-task runs.
    pub require_integration_for_landing: bool,
    /// Block a task when its worktree grows beyond this many bytes.
    /// `0` disables the guard. This is a detection fallback, not a quota.
    pub max_worktree_bytes: u64,
    /// How often to measure the worktree while an implementer runs. The
    /// monitor polls every 2 seconds, so this is rounded up to that cadence.
    pub worktree_check_secs: u64,
    /// Timeout for host-side Nix verification builds. Cold Nix builds can
    /// exceed the sandbox shell timeout, so this is separate.
    pub nix_timeout_secs: u64,
    /// Legacy global knob for the implementer session timeout. Agent
    /// check-ins are now configured per repo: a session that runs long
    /// nudges the operator (who decides whether it is an issue) and the
    /// timer resets, instead of the session being killed at a deadline. The
    /// per-repo `agent_timeout_minutes` setting (console: Repository
    /// settings) is what the daemon reads; this field is kept so existing
    /// configs keep parsing.
    pub implementer_timeout_secs: u64,
    /// A task is churned once its review has bounced this many times (each
    /// `request_changes` verdict counts). Churned tasks get an escalation in
    /// run health: the rework loop has spun enough that the decomposition,
    /// not just the code, is suspect. `0` disables churn escalation.
    pub churn_threshold: u32,
    /// Minimum approval confidence that counts as a full pass. An approval
    /// below the floor is routed to a human (`awaiting_human_merge`) instead
    /// of straight to `approved`: a shaky yes deserves a second look before
    /// it lands. `0.0` disables confidence gating.
    pub review_confidence_floor: f64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: 2,
            max_concurrent: 8,
            auto_review: true,
            auto_merge: true,
            require_redteam_for_landing: true,
            require_integration_for_landing: true,
            max_worktree_bytes: 0,
            worktree_check_secs: 5,
            nix_timeout_secs: 1800,
            implementer_timeout_secs: 3600,
            churn_threshold: 2,
            review_confidence_floor: 0.7,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelsConfig {
    pub implementer: String,
    pub reviewer: String,
    pub architect: String,
    pub redteam: String,
    pub operator: String,
}

/// Agent capability toggles. These shape the generated OpenCode host config
/// and persona prompts; changes apply the next time the host starts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentsConfig {
    /// Give agents OpenCode's built-in web search tool so they can look up
    /// up-to-date information (package versions, releases, documentation).
    pub web_search: bool,
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self { web_search: true }
    }
}

impl Default for ModelsConfig {
    fn default() -> Self {
        Self {
            implementer: "deepseek/deepseek-flash".into(),
            reviewer: "deepseek/deepseek-flash".into(),
            architect: "deepseek/deepseek-flash".into(),
            redteam: "deepseek/deepseek-flash".into(),
            operator: "deepseek/deepseek-flash".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkspaceConfig {
    pub repos: PathBuf,
    pub worktrees: PathBuf,
}

impl Default for WorkspaceConfig {
    fn default() -> Self {
        Self {
            repos: PathBuf::from("repos"),
            worktrees: PathBuf::from("worktrees"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxConfig {
    pub allow_degraded: bool,
    pub require_landlock: bool,
    pub require_user_namespaces: bool,
    pub require_cgroup_v2: bool,
    /// Optional path to the `kongchi-sandbox` launcher.
    pub binary: Option<PathBuf>,
    /// Default shell command timeout for the MCP `shell_run` tool.
    pub shell_timeout_secs: u64,
    /// Try to apply cgroup v2 limits. Degrades to rlimits when the host has not
    /// delegated the controllers; never fails the command.
    pub cgroup_enabled: bool,
    /// Opt in to moving the daemon's cgroup members into a `manager` child so
    /// controllers can be enabled. Only safe for a dedicated cgroup.
    pub cgroup_manager: bool,
    /// `memory.max` for one sandbox. `0` leaves memory unlimited.
    pub cgroup_memory_max_bytes: u64,
    /// `pids.max` for one sandbox. `0` leaves the process count unlimited.
    pub cgroup_pids_max: u64,
    /// CPU quota in microseconds; paired with the period. `0` disables CPU.
    pub cgroup_cpu_quota_us: u64,
    /// CPU period in microseconds. `0` disables CPU.
    pub cgroup_cpu_period_us: u64,
    /// Size of the writable root tmpfs. Most of the root is read-only links.
    pub tmpfs_root_mb: u64,
    /// Size of the sandbox `/tmp`.
    pub tmpfs_tmp_mb: u64,
    /// Size of the sandbox `/home/agent`.
    pub tmpfs_home_mb: u64,
    /// Size of the sandbox `/dev`.
    pub tmpfs_dev_mb: u64,
    /// Size of the sandbox `/dev/shm`.
    pub tmpfs_shm_mb: u64,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            allow_degraded: false,
            require_landlock: true,
            require_user_namespaces: true,
            require_cgroup_v2: false,
            binary: None,
            shell_timeout_secs: 300,
            cgroup_enabled: true,
            cgroup_manager: false,
            cgroup_memory_max_bytes: 2 * 1024 * 1024 * 1024,
            cgroup_pids_max: 256,
            cgroup_cpu_quota_us: 200_000,
            cgroup_cpu_period_us: 100_000,
            tmpfs_root_mb: 2048,
            tmpfs_tmp_mb: 256,
            tmpfs_home_mb: 256,
            tmpfs_dev_mb: 64,
            tmpfs_shm_mb: 64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BrokerConfig {
    /// Broker listen address. Keep it on loopback or a private socket.
    pub bind: String,
    /// Proxy providers: upstream URL, auth style, credential/OAuth data.
    pub providers_file: Option<PathBuf>,
    /// Rotated OAuth tokens and account IDs, mode 0600.
    pub oauth_cache_file: Option<PathBuf>,
    /// Optional 32-byte key file (hex or base64) used to encrypt broker JSON.
    pub encryption_key_file: Option<PathBuf>,
    /// Optional PEM certificate for broker TLS.
    pub tls_cert_file: Option<PathBuf>,
    /// Optional PEM private key for broker TLS.
    pub tls_key_file: Option<PathBuf>,
    /// Optional PEM CA bundle; when set, broker TLS requires client certs.
    pub tls_client_ca_file: Option<PathBuf>,
    /// Host tokens and policies, mode 0600.
    pub hosts_file: Option<PathBuf>,
    /// Optional admin token for host revocation/rotation endpoints.
    pub admin_token: Option<String>,
    /// Public broker URL written into host configs; defaults to `http://<bind>`.
    pub public_url: Option<String>,
    /// Allow a non-loopback bind. Requires host/admin tokens and TLS in front.
    pub allow_remote: bool,
    /// Per-host proxy request limit per minute. Zero disables the limit.
    pub rate_limit_per_minute: u32,
    /// Optional per-provider request limits per minute.
    #[serde(default)]
    pub provider_rate_limits: std::collections::HashMap<String, u32>,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8788".into(),
            providers_file: None,
            oauth_cache_file: None,
            encryption_key_file: None,
            tls_cert_file: None,
            tls_key_file: None,
            tls_client_ca_file: None,
            hosts_file: None,
            admin_token: None,
            public_url: None,
            allow_remote: false,
            rate_limit_per_minute: 0,
            provider_rate_limits: std::collections::HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoDevshellMode {
    /// Never inspect or use a repository devshell.
    Off,
    /// Detect devshells; use only revisions a human has approved, and fall
    /// back to selected packages otherwise.
    #[default]
    Ask,
    /// Like `ask`, but approved revisions are used without a per-run prompt.
    /// New revisions still require human approval.
    Trusted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NixConfig {
    /// Treat the Nix CLI and a pinned nixpkgs source as required runtime
    /// dependencies. A missing dependency fails startup and doctor.
    pub required: bool,
    /// Nix executable, normally `nix`.
    pub binary: String,
    /// Nixpkgs source tree in the Nix store. When unset, `KONGCHI_NIXPKGS`
    /// or `nix-instantiate --find-file nixpkgs` is used.
    pub nixpkgs: Option<PathBuf>,
    /// Nix system string, for example `x86_64-linux`.
    pub system: String,
    /// Timeout for package environment builds and devshell capture.
    pub build_timeout_secs: u64,
    /// Maximum number of selected package attributes.
    pub max_packages: usize,
    pub allow_unfree: bool,
    pub allow_broken: bool,
    /// Packages added to every new run before run-specific selections.
    pub packages: Vec<String>,
    /// Repository devshell trust policy. Revisions are always hashed; a new
    /// revision is never used until a human approves it.
    pub repo_devshell: RepoDevshellMode,
}

impl Default for NixConfig {
    fn default() -> Self {
        Self {
            required: true,
            binary: "nix".into(),
            nixpkgs: None,
            system: format!("{}-linux", std::env::consts::ARCH),
            build_timeout_secs: 900,
            max_packages: 32,
            allow_unfree: false,
            allow_broken: false,
            packages: Vec::new(),
            repo_devshell: RepoDevshellMode::Ask,
        }
    }
}

/// Shared build sandbox settings: a per-repo dependency/build cache plus a
/// serialized build queue. Builds are the resource-contending part of a run,
/// so they are queued (default: one at a time) while agents keep working in
/// parallel. After the one-time dependency warm, checks run fully offline.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BuildConfig {
    /// Root of the per-repo build cache. When unset, the daemon data directory
    /// (`~/.local/share/kongchi/cache`) is used. Each repo gets its own
    /// subdirectory; caches are never shared across repos.
    pub cache_dir: Option<PathBuf>,
    /// Maximum number of builds running at once across the daemon. `1` is the
    /// intended setting (one build at a time); higher values only help when
    /// builds target different repos.
    pub queue_concurrency: u32,
    /// Strict offline posture after the dependency warm: inject per-ecosystem
    /// offline environment variables (no registry/network access during a
    /// check). Disable only to allow networked builds.
    pub offline: bool,
    /// Wall-clock timeout for one queued build (the sandboxed check command).
    /// Cold builds of large workspaces can run for many minutes, so this is
    /// deliberately generous and separate from `[sandbox] shell_timeout_secs`.
    pub timeout_secs: u64,
}

impl Default for BuildConfig {
    fn default() -> Self {
        Self {
            cache_dir: None,
            queue_concurrency: 1,
            offline: true,
            timeout_secs: 3600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    // The concurrency ceiling lives in `scheduler.max_concurrent` (enforced
    // by the scheduler's slot math); this block carries the remaining
    // per-host and per-run bounds.
    pub max_sessions_per_host: u32,
    pub run_budget_usd: f64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_sessions_per_host: 20,
            run_budget_usd: 2.0,
        }
    }
}

/// Push notifications for things that need the user.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NotifyConfig {
    /// ntfy topic. When set, the daemon pushes user-attention notifications;
    /// the topic is effectively a password, so keep it unguessable.
    pub ntfy_topic: Option<String>,
    /// ntfy server base URL. Defaults to `https://ntfy.sh`.
    pub ntfy_server: Option<String>,
    /// Optional bearer token for the ntfy server (access tokens or
    /// `user:password` basic auth are both accepted by ntfy).
    pub ntfy_token: Option<String>,
    /// Re-push a still-unresolved item at most every this many seconds.
    /// `0` pushes each item exactly once.
    pub ntfy_reminder_secs: u64,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            ntfy_topic: None,
            ntfy_server: None,
            ntfy_token: None,
            ntfy_reminder_secs: 3600,
        }
    }
}

/// Git push settings: the SSH key pair Kongchi uses to push run branches
/// to any git host (GitHub, GitLab, self-hosted). The key is generated (or
/// registered) from the console's settings and stored outside the repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GitConfig {
    /// Path to the private SSH key used for `git push` over SSH. When unset,
    /// push requests are rejected until a key is registered.
    pub ssh_key_path: Option<PathBuf>,
    /// GitHub personal access token used to open pull requests for repos
    /// whose landing mode is `pr`. A secret lives here (global config,
    /// outside the repo tree) rather than in the repo-local `repo.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_token: Option<String>,
    /// GitHub API base URL. Defaults to `https://api.github.com` when unset;
    /// set this for GitHub Enterprise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_api_base: Option<String>,
    /// Largest single file, in megabytes, that Kongchi will let into git
    /// history. A commit containing a larger file is rejected so big binaries
    /// or data never sneak into the worktree and disrupt the push. `0` means
    /// no limit. Defaults to 100, GitHub's per-file ceiling.
    #[serde(default = "default_max_file_size_mb")]
    pub max_file_size_mb: u64,
}

fn default_max_file_size_mb() -> u64 {
    // GitHub rejects any single file over 100 MB, so default to that
    // ceiling: files up to it push cleanly, larger ones are caught before
    // they reach the remote.
    100
}

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            ssh_key_path: None,
            github_token: None,
            github_api_base: None,
            max_file_size_mb: default_max_file_size_mb(),
        }
    }
}

impl KongchiConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        toml::from_str(&text).map_err(Error::ConfigParse)
    }

    /// Load the config if it exists, otherwise return defaults.
    ///
    /// Returns `(config, existed)`.
    pub fn load_or_default(path: &Path) -> Result<(Self, bool)> {
        if path.exists() {
            Ok((Self::load(path)?, true))
        } else {
            Ok((Self::default(), false))
        }
    }

    pub fn write_if_missing(&self, path: &Path) -> Result<bool> {
        if path.exists() {
            return Ok(false);
        }
        // Secrets at rest: the config can carry `broker.admin_token`,
        // `notify.ntfy_token`, and `opencode.password`, so the initial
        // write takes the same private (0600) atomic temp+rename path as
        // `write` instead of the world-readable `std::fs::write` default.
        self.write(path)?;
        Ok(true)
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(Error::ConfigSerialize)
    }

    /// Persist this configuration, creating parent directories.
    pub fn write(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = self.to_toml()?;
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("kongchi.toml");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        let temp = path.with_file_name(format!(".{file_name}.{nanos}.tmp"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let write_result = (|| -> Result<()> {
            use std::io::Write;
            let mut file = options.open(&temp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&temp, path)?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        write_result?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

/// Repository-local configuration. This is validated data, not executable code.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RepoConfig {
    pub base_branch: String,
    /// How a ready run lands: `land` merges the run branch into the base
    /// branch locally; `pr` pushes the run branch and opens a pull request
    /// on the forge (GitHub API, token in the global config).
    pub landing_mode: String,
    /// Trusted check commands the verifier may request.
    pub checks: Vec<String>,
    /// Default writable scopes for tasks, relative to the repo root.
    pub paths: Vec<String>,
    /// Paths that are always denied.
    pub deny_paths: Vec<String>,
    /// When an agent session (implementer, reviewer, architect, red-team,
    /// integrator) runs past `agent_timeout_minutes`, the daemon nudges the
    /// operator agent so it can decide whether the long session is a problem.
    /// The timeout is a check-in reminder, not a kill switch: the session
    /// keeps running and the timer resets after each nudge.
    #[serde(default = "default_agent_timeout_enabled")]
    pub agent_timeout_enabled: bool,
    /// How often (in minutes) to re-nudge the operator while an agent session
    /// keeps running past the check-in interval. Each nudge resets the timer.
    #[serde(default = "default_agent_timeout_minutes")]
    pub agent_timeout_minutes: u64,
    /// Whether the scheduler automatically retries implementer work failures
    /// (verification failures or `request_changes` reviews). When enabled, the
    /// budget below is a check-in point, not a stop: retries continue past it
    /// with recurring operator nudges, mirroring the agent-timeout knobs.
    /// When disabled, a failed task goes straight to `needs_rework` for a
    /// human decision. Optional; defaults to enabled. Console: Repository
    /// settings.
    #[serde(default = "default_implementer_retry_enabled")]
    pub implementer_retry_enabled: bool,
    /// How many automatic implementer retry sessions the scheduler may
    /// dispatch per retry window: the initial submission plus this many
    /// automatic retries. A resubmission starts a fresh window. The window
    /// boundary is a check-in point, not a stop — at each boundary the
    /// scheduler nudges the operator and keeps auto-retrying (recurring
    /// reminder, like the agent timeout), and the circuit breaker still
    /// bounds a hopeless loop. `0` disables automatic retries: a failed task
    /// goes straight to `needs_rework` for a human decision. Optional;
    /// defaults to 2.
    #[serde(default = "default_implementer_retry_budget")]
    pub implementer_retry_budget: u32,
}

impl Default for RepoConfig {
    fn default() -> Self {
        Self {
            base_branch: "main".into(),
            landing_mode: "land".into(),
            checks: Vec::new(),
            paths: vec!["**".into()],
            deny_paths: vec![
                ".git/**".into(),
                ".kongchi/**".into(),
                ".env".into(),
                ".env.*".into(),
            ],
            agent_timeout_enabled: true,
            agent_timeout_minutes: 30,
            implementer_retry_enabled: true,
            implementer_retry_budget: 2,
        }
    }
}

fn default_agent_timeout_enabled() -> bool {
    true
}

fn default_agent_timeout_minutes() -> u64 {
    30
}

fn default_implementer_retry_enabled() -> bool {
    true
}

fn default_implementer_retry_budget() -> u32 {
    2
}

impl RepoConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        toml::from_str(&text).map_err(Error::ConfigParse)
    }

    pub fn load_or_default(path: &Path) -> Result<(Self, bool)> {
        if path.exists() {
            Ok((Self::load(path)?, true))
        } else {
            Ok((Self::default(), false))
        }
    }

    pub fn write_if_missing(&self, path: &Path) -> Result<bool> {
        if path.exists() {
            return Ok(false);
        }
        self.write(path)?;
        Ok(true)
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self).map_err(Error::ConfigSerialize)?;
        // v1 C-03: atomic replace with a 0600 temp file so a repo config can
        // never be observed half-written or left world-readable.
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("repo.toml");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        let temp = path.with_file_name(format!(".{file_name}.{nanos}.tmp"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let write_result = (|| -> Result<()> {
            use std::io::Write;
            let mut file = options.open(&temp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&temp, path)?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        write_result?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_round_trips() {
        let config = KongchiConfig::default();
        let text = config.to_toml().unwrap();
        let parsed: KongchiConfig = toml::from_str(&text).unwrap();
        assert_eq!(parsed.opencode.min_version, "2.2.6");
        assert_eq!(parsed.limits.max_sessions_per_host, 20);
        assert_eq!(parsed.limits.run_budget_usd, 2.0);
        assert!(!parsed.scheduler.enabled);
        assert_eq!(parsed.scheduler.implementer_timeout_secs, 3600);
        assert_eq!(parsed.models.implementer, "deepseek/deepseek-flash");
        assert_eq!(parsed.models.redteam, "deepseek/deepseek-flash");
        assert!(!parsed.sandbox.allow_degraded);
        assert!(parsed.nix.required);
        assert_eq!(parsed.nix.repo_devshell, RepoDevshellMode::Ask);
    }

    #[test]
    fn partial_config_uses_defaults() {
        let parsed: KongchiConfig = toml::from_str(
            r#"
            [limits]
            max_sessions_per_host = 7
            "#,
        )
        .unwrap();
        assert_eq!(parsed.limits.max_sessions_per_host, 7);
        assert_eq!(parsed.limits.run_budget_usd, 2.0);
        assert_eq!(parsed.opencode.min_version, "2.2.6");
    }

    #[test]
    fn repo_defaults_deny_git_and_config() {
        let repo = RepoConfig::default();
        assert!(repo.deny_paths.iter().any(|p| p == ".git/**"));
        assert!(repo.deny_paths.iter().any(|p| p == ".kongchi/**"));
        assert_eq!(repo.landing_mode, "land");
    }

    #[test]
    fn implementer_retry_knobs_default_and_parse() {
        // A legacy repo.toml without the retry knobs must keep parsing.
        let legacy: RepoConfig = toml::from_str(
            r#"
            base_branch = "trunk"
            "#,
        )
        .unwrap();
        assert!(legacy.implementer_retry_enabled);
        assert_eq!(legacy.implementer_retry_budget, 2);
        let tuned: RepoConfig = toml::from_str(
            r#"
            implementer_retry_enabled = false
            implementer_retry_budget = 5
            "#,
        )
        .unwrap();
        assert!(!tuned.implementer_retry_enabled);
        assert_eq!(tuned.implementer_retry_budget, 5);
        let defaults = RepoConfig::default();
        assert!(defaults.implementer_retry_enabled);
        assert_eq!(defaults.implementer_retry_budget, 2);
    }

    #[test]
    fn landing_mode_defaults_to_land_and_parses_pr() {
        // A legacy repo.toml without landing_mode must keep parsing.
        let legacy: RepoConfig = toml::from_str(
            r#"
            base_branch = "trunk"
            "#,
        )
        .unwrap();
        assert_eq!(legacy.landing_mode, "land");
        let pr: RepoConfig = toml::from_str(
            r#"
            landing_mode = "pr"
            "#,
        )
        .unwrap();
        assert_eq!(pr.landing_mode, "pr");
        assert_eq!(pr.base_branch, "main");
    }

    #[test]
    fn git_config_carries_github_forge_settings() {
        let parsed: GitConfig = toml::from_str(
            r#"
            github_token = "ghp_example"
            github_api_base = "https://ghe.example.com/api/v3"
            "#,
        )
        .unwrap();
        assert_eq!(parsed.github_token.as_deref(), Some("ghp_example"));
        assert_eq!(
            parsed.github_api_base.as_deref(),
            Some("https://ghe.example.com/api/v3")
        );
        assert!(parsed.ssh_key_path.is_none());
        // A legacy [git] section without forge fields must keep parsing.
        let legacy: GitConfig = toml::from_str(r#"ssh_key_path = "/tmp/key""#).unwrap();
        assert!(legacy.github_token.is_none());
        assert!(legacy.github_api_base.is_none());
    }

    #[test]
    fn write_if_missing_creates_private_file() {
        // Secrets at rest: kongchi.toml can hold admin_token/ntfy_token/
        // password, so the initial write must be 0600 (not the 0644
        // std::fs::write default) and must never clobber an existing file.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("kongchi-core-wim-{nanos}"));
        let path = dir.join("kongchi.toml");
        let config = KongchiConfig::default();
        assert!(config.write_if_missing(&path).unwrap());
        let text = std::fs::read_to_string(&path).unwrap();
        let parsed: KongchiConfig = toml::from_str(&text).unwrap();
        assert_eq!(parsed.limits.max_sessions_per_host, 20);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "config file must be 0600");
        }
        // A second write must not overwrite the existing config.
        assert!(!config.write_if_missing(&path).unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn build_section_defaults_when_missing() {
        let parsed: KongchiConfig = toml::from_str("[limits]\nmax_sessions_per_host = 8\n").unwrap();
        assert_eq!(parsed.build.queue_concurrency, 1);
        assert!(parsed.build.offline);
        assert_eq!(parsed.build.timeout_secs, 3600);
        assert!(parsed.build.cache_dir.is_none());
    }

    #[test]
    fn build_section_overrides() {
        let parsed: KongchiConfig = toml::from_str(
            r#"
            [build]
            cache_dir = "/var/cache/kongchi"
            queue_concurrency = 4
            offline = false
            timeout_secs = 600
            "#,
        )
        .unwrap();
        assert_eq!(
            parsed.build.cache_dir.as_deref(),
            Some(std::path::Path::new("/var/cache/kongchi"))
        );
        assert_eq!(parsed.build.queue_concurrency, 4);
        assert!(!parsed.build.offline);
        assert_eq!(parsed.build.timeout_secs, 600);
    }

    #[test]
    fn git_section_defaults_and_overrides() {
        // Missing section: no key registered, pushes stay blocked.
        let parsed: KongchiConfig = toml::from_str("[limits]\nmax_sessions_per_host = 8\n").unwrap();
        assert!(parsed.git.ssh_key_path.is_none());
        // A registered key path round-trips through TOML.
        let parsed: KongchiConfig = toml::from_str(
            r#"
            [git]
            ssh_key_path = "/home/dev/.config/kongchi/ssh/kongchi_git"
            "#,
        )
        .unwrap();
        assert_eq!(
            parsed.git.ssh_key_path.as_deref(),
            Some(std::path::Path::new("/home/dev/.config/kongchi/ssh/kongchi_git"))
        );
    }

    #[test]
    fn git_max_file_size_defaults_and_overrides() {
        // A missing [git] section falls back to GitHub's 100 MB ceiling.
        let parsed: KongchiConfig = toml::from_str("").unwrap();
        assert_eq!(parsed.git.max_file_size_mb, 100);
        // An explicit limit overrides the default.
        let parsed: KongchiConfig = toml::from_str("[git]\nmax_file_size_mb = 250\n").unwrap();
        assert_eq!(parsed.git.max_file_size_mb, 250);
        // 0 disables the limit entirely.
        let parsed: KongchiConfig = toml::from_str("[git]\nmax_file_size_mb = 0\n").unwrap();
        assert_eq!(parsed.git.max_file_size_mb, 0);
    }
}
