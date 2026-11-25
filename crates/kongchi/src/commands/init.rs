use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{bail, Context};
use kongchi_core::{KongchiConfig, Paths, RepoConfig};

use crate::cli::InitArgs;

pub fn run(args: InitArgs) -> anyhow::Result<ExitCode> {
    let repo = std::fs::canonicalize(&args.repo)
        .with_context(|| format!("resolving repository path {}", args.repo.display()))?;
    if !repo.is_dir() {
        bail!("{} is not a directory", repo.display());
    }

    let root = git_root(&repo)?;
    let base_branch = current_branch(&root).unwrap_or_else(|| "main".to_string());

    let paths = Paths::discover();
    paths.ensure().context("creating Kongchi directories")?;

    let config_path = paths.config_file();
    let config = KongchiConfig::default();
    let wrote_global = config
        .write_if_missing(&config_path)
        .context("writing user configuration")?;

    let repo_config_path = Paths::repo_config(&root);
    let (mut repo_config, exists) = RepoConfig::load_or_default(&repo_config_path)
        .with_context(|| format!("reading {}", repo_config_path.display()))?;
    if !exists {
        repo_config.base_branch = base_branch.clone();
    }
    let wrote_repo = repo_config
        .write_if_missing(&repo_config_path)
        .context("writing repository configuration")?;

    println!("repo:   {}", root.display());
    println!(
        "config: {}{}",
        config_path.display(),
        if wrote_global {
            " (created)"
        } else {
            " (exists)"
        }
    );
    println!(
        "repo config: {}{}",
        repo_config_path.display(),
        if wrote_repo {
            " (created)"
        } else {
            " (exists)"
        }
    );
    println!("base branch: {base_branch}");
    println!("\nnext: kongchi doctor");

    Ok(ExitCode::SUCCESS)
}

fn git_root(repo: &Path) -> anyhow::Result<PathBuf> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .context("running git rev-parse")?;
    if !output.status.success() {
        bail!(
            "{} is not a git repository; initialize it with `git init` first",
            repo.display()
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(PathBuf::from(stdout.trim()))
}

fn current_branch(root: &Path) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let branch = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!branch.is_empty() && branch != "HEAD").then_some(branch)
}
