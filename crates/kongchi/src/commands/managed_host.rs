//! Supervised local OpenCode host.
//!
//! In managed mode Kongchi owns the `opencode serve` process: it writes a
//! broker-backed host profile, starts the process on loopback, waits for the
//! API, and restarts it when providers or the managed broker host change.

use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use kongchi_core::KongchiConfig;
use kongchi_opencode::{Endpoint, OpencodeClient};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

use super::host::{apply_providers, base_config, write_agents, Models};
use crate::broker::BrokerState;

pub const HOST_NAME: &str = "kongchi-managed";

pub struct ManagedHost {
    pub dir: PathBuf,
    pub endpoint: Endpoint,
    pub password: String,
    pub host_name: String,
    log_path: PathBuf,
    binary: PathBuf,
    port: u16,
    mcp_url: String,
    mcp_token: String,
    config_path: PathBuf,
    child: Mutex<Option<Child>>,
    restart_lock: Mutex<()>,
    stale: AtomicBool,
    last_error: StdMutex<Option<String>>,
    /// v1 C-04: the reserved loopback listener, held only until the child
    /// process is spawned so the port cannot be hijacked between selection
    /// and use. It is dropped right after the spawn so the child can bind
    /// the same port; `None` when an explicit port was configured.
    port_listener: StdMutex<Option<TcpListener>>,
}

impl ManagedHost {
    pub async fn start(
        broker: &BrokerState,
        paths: &kongchi_core::Paths,
        config: &KongchiConfig,
        mcp_url: String,
        mcp_token: String,
    ) -> anyhow::Result<Arc<Self>> {
        let dir = paths.data_dir.join("opencode-host");
        // v1 C-04: reserve the port by binding a listener, then release it
        // right after the child is spawned so the child can bind the same
        // port. Holding the listener any longer would block the child's bind.
        let (port, port_listener) = if config.opencode.port == 0 {
            let (port, listener) =
                crate::commands::daemon::secrets_config::reserve_loopback_port()?;
            (port, Some(listener))
        } else {
            (config.opencode.port, None)
        };
        let password = Uuid::new_v4().simple().to_string();
        let endpoint = Endpoint::new(
            Url::parse(&format!("http://127.0.0.1:{port}"))?,
            Some(password.clone()),
        );
        let host = Arc::new(Self {
            dir: dir.clone(),
            endpoint,
            password,
            host_name: HOST_NAME.to_owned(),
            log_path: dir.join("opencode.log"),
            binary: config
                .opencode
                .binary
                .clone()
                .unwrap_or_else(|| PathBuf::from("opencode")),
            port,
            mcp_url,
            mcp_token,
            config_path: paths.config_file(),
            child: Mutex::new(None),
            restart_lock: Mutex::new(()),
            stale: AtomicBool::new(false),
            last_error: StdMutex::new(None),
            port_listener: StdMutex::new(port_listener),
        });
        host.prepare(broker)?;
        host.spawn_and_wait().await?;
        Ok(host)
    }

    pub fn url(&self) -> String {
        self.endpoint.url.to_string()
    }

    pub fn is_stale(&self) -> bool {
        self.stale.load(Ordering::Relaxed)
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|error| error.clone())
    }

    pub fn mark_stale(&self) {
        self.stale.store(true, Ordering::Relaxed);
    }

    pub async fn restart(&self, broker: &BrokerState) -> anyhow::Result<()> {
        let _guard = self.restart_lock.lock().await;
        self.prepare(broker)?;
        let mut child = self.child.lock().await;
        if let Some(mut current) = child.take() {
            let _ = current.kill().await;
            let _ = current.wait().await;
        }
        match self.spawn_child() {
            Ok(next) => {
                *child = Some(next);
            }
            Err(error) => {
                self.set_error(Some(error.to_string()));
                return Err(error);
            }
        }
        drop(child);
        if let Err(error) = self.wait_ready().await {
            self.set_error(Some(error.to_string()));
            self.stop().await;
            return Err(error);
        }
        self.stale.store(false, Ordering::Relaxed);
        Ok(())
    }

    pub async fn stop(&self) {
        if let Some(mut child) = self.child.lock().await.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        // v1 C-04: defensively release any still-held port reservation. In
        // the normal flow the listener is already dropped when the child is
        // spawned, so this is a no-op; it only matters if `stop()` runs
        // before a successful spawn.
        if let Ok(mut guard) = self.port_listener.lock() {
            let _released_reservation = guard.take();
        }
    }

    fn prepare(&self, broker: &BrokerState) -> anyhow::Result<()> {
        let config_dir = self.dir.join("config");
        let agents_dir = config_dir.join("agents");
        let state_dir = self.dir.join("state");
        let empty_dir = self.dir.join("empty");
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        set_private(&self.dir, 0o700)?;
        for path in [&config_dir, &agents_dir, &state_dir, &empty_dir] {
            std::fs::create_dir_all(path)
                .with_context(|| format!("creating {}", path.display()))?;
            set_private(path, 0o700)?;
        }
        let (config_file, _) = KongchiConfig::load_or_default(&self.config_path)?;
        let web_search = config_file.agents.web_search;
        let models = Models {
            implementer: Some(config_file.models.implementer.clone()),
            reviewer: Some(config_file.models.reviewer.clone()),
            architect: Some(config_file.models.architect.clone()),
            redteam: Some(config_file.models.redteam.clone()),
            operator: Some(config_file.models.operator.clone()),
        };
        write_agents(&agents_dir, &models, web_search)?;

        let token = broker.ensure_host(&self.host_name)?;
        let host_config = broker.host_config_json(&self.host_name)?;
        let providers = host_config
            .get("providers")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut config = base_config(&self.mcp_url, &self.mcp_token, web_search);
        apply_providers(&mut config, &providers, &token)?;
        let config_path = config_dir.join("opencode.jsonc");
        write_private(
            &config_path,
            serde_json::to_string_pretty(&config)?.as_bytes(),
        )?;
        Ok(())
    }

    fn spawn_child(&self) -> anyhow::Result<Child> {
        let log = open_private_append(&self.log_path)?;
        let log_err = log.try_clone().context("cloning host log handle")?;
        let mut command = Command::new(&self.binary);
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("LANG", std::env::var_os("LANG").unwrap_or_default())
            .env("LC_ALL", std::env::var_os("LC_ALL").unwrap_or_default())
            .env("TERM", std::env::var_os("TERM").unwrap_or_default())
            .arg("serve")
            .arg("--hostname")
            .arg("127.0.0.1")
            .arg("--port")
            .arg(self.port.to_string())
            .env("OPENCODE_CONFIG_DIR", self.dir.join("config"))
            .env("OPENCODE_DB", self.dir.join("state/opencode.db"))
            .env("OPENCODE_SERVER_PASSWORD", &self.password)
            .env("HOME", self.dir.join("state"))
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .kill_on_drop(true);
        command
            .spawn()
            .with_context(|| format!("starting {}", self.binary.display()))
    }

    async fn spawn_and_wait(&self) -> anyhow::Result<()> {
        {
            let mut child = self.child.lock().await;
            match self.spawn_child() {
                Ok(next) => *child = Some(next),
                Err(error) => {
                    self.set_error(Some(error.to_string()));
                    return Err(error);
                }
            }
        }
        // v1 C-04: release the port reservation once the child is spawned.
        // The reserved listener must not still be bound when the child tries
        // to bind the same loopback port, or the child's bind fails.
        if let Ok(mut guard) = self.port_listener.lock() {
            let _released_reservation = guard.take();
        }
        if let Err(error) = self.wait_ready().await {
            self.set_error(Some(error.to_string()));
            self.stop().await;
            return Err(error);
        }
        self.stale.store(false, Ordering::Relaxed);
        Ok(())
    }

    async fn wait_ready(&self) -> anyhow::Result<()> {
        let client = OpencodeClient::new(&self.endpoint)?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            {
                let mut child = self.child.lock().await;
                if let Some(process) = child.as_mut() {
                    if let Some(status) = process.try_wait()? {
                        let tail = tail_log(&self.log_path);
                        bail!("OpenCode host exited ({status}): {tail}");
                    }
                }
            }
            if client.info().await.is_ok() {
                if let Ok(mut error) = self.last_error.lock() {
                    *error = None;
                }
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "OpenCode host did not become ready on {}: {}",
                    self.url(),
                    tail_log(&self.log_path)
                );
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    fn set_error(&self, message: Option<String>) {
        if let Ok(mut error) = self.last_error.lock() {
            *error = message;
        }
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    set_private(path, 0o600)
}

fn open_private_append(path: &Path) -> anyhow::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .with_context(|| format!("opening {}", path.display()))
}

fn set_private(path: &Path, mode: u32) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting permissions on {}", path.display()))
}

fn tail_log(path: &Path) -> String {
    let Ok(bytes) = std::fs::read(path) else {
        return "no host log".into();
    };
    let text = String::from_utf8_lossy(&bytes);
    let start = text.len().saturating_sub(2000);
    let start = text
        .char_indices()
        .find(|(index, _)| *index >= start)
        .map(|(index, _)| index)
        .unwrap_or(0);
    text[start..].trim().to_owned()
}
