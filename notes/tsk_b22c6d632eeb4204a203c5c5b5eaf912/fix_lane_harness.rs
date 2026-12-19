// Offline logic-replication harness for tsk_b22c6d632eeb4204a203c5c5b5eaf912.
// The sandbox cannot fetch crates (loopback-only, no registry cache), so this
// std-only replica exercises the exact logic added to kongchi-store and
// kongchi-core: ConsoleAuthEvent mapping, record_console_auth_event default
// fill, and KongchiConfig::write_if_missing private-write semantics.
// Run: rustc -O fix_lane_harness.rs -o /tmp/fix_lane_harness && /tmp/fix_lane_harness
use std::path::{Path, PathBuf};

// ---- replica of kongchi-store::model additions ----
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleAuthEvent {
    LoginSuccess,
    LoginFailure,
    Lockout,
    TokenIssued,
    Logout,
    Setup,
}

impl ConsoleAuthEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            ConsoleAuthEvent::LoginSuccess => "auth.login.success",
            ConsoleAuthEvent::LoginFailure => "auth.login.failure",
            ConsoleAuthEvent::Lockout => "auth.lockout",
            ConsoleAuthEvent::TokenIssued => "auth.token_issued",
            ConsoleAuthEvent::Logout => "auth.logout",
            ConsoleAuthEvent::Setup => "auth.setup",
        }
    }
}

pub const CONSOLE_AUTH_EVENT_COLOR: &str = "#888888";

#[derive(Debug, Clone)]
pub struct NewConsoleAudit {
    pub user_id: Option<String>,
    pub user_name: String,
    pub user_color: String,
    pub action: String,
    pub repo: Option<String>,
    pub target: Option<String>,
    pub detail: Option<String>,
    pub status: i64,
}

// ---- replica of Store::record_console_auth_event default fill ----
fn auth_audit_row(
    event: ConsoleAuthEvent,
    user_id: Option<&str>,
    user_name: &str,
    detail: Option<&str>,
    status: i64,
) -> NewConsoleAudit {
    NewConsoleAudit {
        user_id: user_id.map(str::to_owned),
        user_name: user_name.to_owned(),
        user_color: CONSOLE_AUTH_EVENT_COLOR.to_owned(),
        action: event.as_str().to_owned(),
        repo: None,
        target: None,
        detail: detail.map(str::to_owned),
        status,
    }
}

// ---- replica of KongchiConfig::write_if_missing / write ----
fn write_if_missing(config_text: &str, path: &Path) -> std::io::Result<bool> {
    if path.exists() {
        return Ok(false);
    }
    // write(): atomic temp+rename, 0600
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("kongchi.toml");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let temp = path.with_file_name(format!(".{file_name}.{nanos}.tmp"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut file = options.open(&temp)?;
        file.write_all(config_text.as_bytes())?;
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
    Ok(true)
}

fn main() {
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut check = |name: &str, ok: bool, passed: &mut usize, failed: &mut usize| {
        if ok {
            *passed += 1;
            println!("PASS {name}");
        } else {
            *failed += 1;
            println!("FAIL {name}");
        }
    };

    // 1. Event → action-string mapping is exact and unique (WEB-003).
    let events = [
        ConsoleAuthEvent::LoginSuccess,
        ConsoleAuthEvent::LoginFailure,
        ConsoleAuthEvent::Lockout,
        ConsoleAuthEvent::TokenIssued,
        ConsoleAuthEvent::Logout,
        ConsoleAuthEvent::Setup,
    ];
    let expected = [
        "auth.login.success",
        "auth.login.failure",
        "auth.lockout",
        "auth.token_issued",
        "auth.logout",
        "auth.setup",
    ];
    let strings: Vec<&str> = events.iter().map(|e| e.as_str()).collect();
    check(
        "event_action_strings_exact",
        strings == expected,
        &mut passed,
        &mut failed,
    );
    let mut sorted = strings.clone();
    sorted.sort_unstable();
    let before = sorted.len();
    sorted.dedup();
    check(
        "event_action_strings_unique",
        sorted.len() == before && before == 6,
        &mut passed,
        &mut failed,
    );

    // 2. Failed login: user_id stays None, attempted name kept (WEB-003).
    let row = auth_audit_row(
        ConsoleAuthEvent::LoginFailure,
        None,
        "mallory",
        Some("wrong password"),
        401,
    );
    check(
        "failure_row_user_id_null",
        row.user_id.is_none(),
        &mut passed,
        &mut failed,
    );
    check(
        "failure_row_name_detail_status",
        row.user_name == "mallory"
            && row.detail.as_deref() == Some("wrong password")
            && row.status == 401,
        &mut passed,
        &mut failed,
    );
    check(
        "row_defaults_color_and_no_repo_scope",
        row.user_color == CONSOLE_AUTH_EVENT_COLOR
            && row.repo.is_none()
            && row.target.is_none()
            && row.action == "auth.login.failure",
        &mut passed,
        &mut failed,
    );

    // 3. Resolved identity passes through unchanged.
    let row = auth_audit_row(
        ConsoleAuthEvent::LoginSuccess,
        Some("usr_1"),
        "Alice",
        None,
        200,
    );
    check(
        "success_row_identity_passthrough",
        row.user_id.as_deref() == Some("usr_1")
            && row.user_name == "Alice"
            && row.detail.is_none()
            && row.status == 200,
        &mut passed,
        &mut failed,
    );

    // 4. write_if_missing: first write is 0600 + parent dirs created; second
    //    call does not clobber (secrets-at-rest hardening in kongchi-core).
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "fixlane-harness-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let path = dir.join("nested").join("kongchi.toml");
    let first = write_if_missing("[limits]\nmax_agents = 8\n", &path).unwrap();
    check(
        "write_if_missing_first_writes",
        first,
        &mut passed,
        &mut failed,
    );
    check(
        "write_if_missing_content",
        std::fs::read_to_string(&path).unwrap() == "[limits]\nmax_agents = 8\n",
        &mut passed,
        &mut failed,
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        check(
            "write_if_missing_mode_0600",
            mode & 0o777 == 0o600,
            &mut passed,
            &mut failed,
        );
    }
    let second = write_if_missing("[limits]\nmax_agents = 99\n", &path).unwrap();
    check(
        "write_if_missing_second_no_clobber",
        !second && std::fs::read_to_string(&path).unwrap() == "[limits]\nmax_agents = 8\n",
        &mut passed,
        &mut failed,
    );
    std::fs::remove_dir_all(&dir).ok();

    // 5. Atomic-write failure path propagates the error and leaves no temp
    //    litter: a read-only parent dir makes the temp-file create fail.
    let dir2: PathBuf = std::env::temp_dir().join(format!(
        "fixlane-harness2-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir2).unwrap();
    let ro = dir2.join("ro-config");
    std::fs::create_dir(&ro).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
    }
    let err = write_if_missing("x = 1\n", &ro.join("kongchi.toml"));
    check(
        "write_failure_propagates",
        err.is_err(),
        &mut passed,
        &mut failed,
    );
    let litter = std::fs::read_dir(&ro)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".kongchi.toml"))
        .count();
    check(
        "write_failure_no_temp_litter",
        litter == 0,
        &mut passed,
        &mut failed,
    );
    std::fs::remove_dir_all(&dir2).ok();

    println!("\n{} passed, {} failed", passed, failed);
    if failed > 0 {
        std::process::exit(1);
    }
}
