//! Integration check for the namespace/landlock/seccomp launcher.

use std::path::PathBuf;
use std::process::Command;

use kongchi_sandbox::probe;

fn sandbox() -> &'static str {
    env!("CARGO_BIN_EXE_kongchi-sandbox")
}

fn temp_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "kongchi-sandbox-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&root).expect("create sandbox root");
    root
}

#[test]
fn sandbox_confines_writes_and_runs_commands() {
    if !probe().required_ok {
        eprintln!("skipping: host lacks required Landlock/userns support");
        return;
    }

    let root = temp_root();
    let output = Command::new(sandbox())
        .arg("run")
        .arg("--root")
        .arg(&root)
        .arg("--timeout")
        .arg("30")
        .arg("--")
        .arg("/bin/sh")
        .arg("-lc")
        .arg("echo INSIDE > /work/out.txt; echo DENIED > /usr/out.txt 2>/dev/null || true; cat /work/out.txt")
        .output()
        .expect("run sandbox launcher");

    assert!(
        output.status.success(),
        "sandbox failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("INSIDE"), "stdout: {stdout}");
    assert_eq!(
        std::fs::read_to_string(root.join("out.txt")).expect("worktree write visible on host"),
        "INSIDE\n"
    );
    assert!(
        !std::path::Path::new("/usr/out.txt").exists(),
        "sandbox wrote to the host /usr"
    );

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn cache_mount_is_writable_and_persists_to_the_host() {
    if !probe().required_ok {
        eprintln!("skipping: host lacks required Landlock/userns support");
        return;
    }

    let root = temp_root();
    let cache = std::env::temp_dir().join(format!(
        "kongchi-sandbox-cache-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&cache).expect("create host cache dir");

    let output = Command::new(sandbox())
        .arg("run")
        .arg("--root")
        .arg(&root)
        .arg("--cache")
        .arg(&cache)
        .arg("--timeout")
        .arg("30")
        .arg("--")
        .arg("/bin/sh")
        .arg("-lc")
        .arg("mkdir -p /cache/cargo && echo artifact > /cache/cargo/libfoo.rmeta && ls /cache")
        .output()
        .expect("run sandbox launcher with cache");

    assert!(
        output.status.success(),
        "sandbox failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("cargo"), "stdout: {stdout}");
    assert_eq!(
        std::fs::read_to_string(cache.join("cargo/libfoo.rmeta"))
            .expect("cache write visible on host"),
        "artifact\n"
    );

    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(cache);
}
