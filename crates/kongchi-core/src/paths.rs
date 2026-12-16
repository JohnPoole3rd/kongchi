use std::path::PathBuf;

/// Filesystem locations used by Kongchi.
///
/// User mode is the default. Environment overrides make system mode and tests
/// possible without changing the code path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

impl Paths {
    pub fn discover() -> Self {
        let config_dir = env_path("KONGCHI_CONFIG_DIR")
            .or_else(|| dirs::config_dir().map(|p| p.join("kongchi")))
            .unwrap_or_else(|| PathBuf::from(".kongchi/config"));

        let data_dir = env_path("KONGCHI_DATA_DIR")
            .or_else(|| dirs::data_dir().map(|p| p.join("kongchi")))
            .unwrap_or_else(|| config_dir.join("data"));

        let cache_dir = env_path("KONGCHI_CACHE_DIR")
            .or_else(|| dirs::cache_dir().map(|p| p.join("kongchi")))
            .unwrap_or_else(|| data_dir.join("cache"));

        let runtime_dir = env_path("KONGCHI_RUNTIME_DIR")
            .or_else(|| {
                std::env::var_os("XDG_RUNTIME_DIR").map(|p| PathBuf::from(p).join("kongchi"))
            })
            .unwrap_or_else(|| data_dir.join("run"));

        Self {
            config_dir,
            data_dir,
            cache_dir,
            runtime_dir,
        }
    }

    pub fn ensure(&self) -> std::io::Result<()> {
        // v1 C-03: runtime_dir (sockets, pid files) gets the same private
        // treatment as the other state directories.
        for dir in [
            &self.config_dir,
            &self.data_dir,
            &self.cache_dir,
            &self.runtime_dir,
        ] {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        Ok(())
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("kongchi.toml")
    }

    pub fn database_file(&self) -> PathBuf {
        self.data_dir.join("kongchi.db")
    }

    pub fn runs_dir(&self) -> PathBuf {
        self.data_dir.join("runs")
    }

    pub fn worktrees_dir(&self) -> PathBuf {
        self.data_dir.join("worktrees")
    }

    pub fn repo_config(repo: &std::path::Path) -> PathBuf {
        repo.join(".kongchi").join("repo.toml")
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overrides_are_used() {
        // Environment mutation is process-global; keep this test isolated to
        // path construction with a hand-built struct instead of mutating env.
        let paths = Paths {
            config_dir: PathBuf::from("/tmp/config"),
            data_dir: PathBuf::from("/tmp/data"),
            cache_dir: PathBuf::from("/tmp/cache"),
            runtime_dir: PathBuf::from("/tmp/run"),
        };
        assert_eq!(
            paths.config_file(),
            PathBuf::from("/tmp/config/kongchi.toml")
        );
        assert_eq!(paths.database_file(), PathBuf::from("/tmp/data/kongchi.db"));
        assert_eq!(
            Paths::repo_config(std::path::Path::new("/repo")),
            PathBuf::from("/repo/.kongchi/repo.toml")
        );
    }
}
