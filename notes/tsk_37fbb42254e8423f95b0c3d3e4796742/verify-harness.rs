// Offline logic-replication harness for the fix-integrations lane
// (run_721735ead27d4d2db61668275d542b78, tsk_37fbb42254e8423f95b0c3d3e4796742).
//
// The task sandbox has no crates registry cache, so `cargo test` cannot
// resolve dependencies. This harness mirrors the NEW pure functions from
// the four owned crates, std-only, compiled with the devshell rustc:
//   - crates/kongchi-mcp/src/validation.rs  (MCP token strength + entropy + generation)
//   - crates/kongchi-mcp/src/lib.rs         (resolve_image_path — SEC-002)
//   - crates/kongchi-git/src/repo.rs        (branch/rev/strategy validators)
//   - crates/kongchi-opencode/src/client.rs (path-segment encoding)
//   - crates/kongchi-nix/src/lib.rs         (validate_system + validate_packages)
//
// Deviation from production: the `uuid` crate is stubbed with a std-only
// PRNG (production uses uuid's CSPRNG); `anyhow` errors are String mirrors.
// Function bodies are copied verbatim from the crate sources.

use std::collections::HashMap;
use std::io::Read as _;

// ---- stubs for external types ------------------------------------------------

mod uuid {
    // Stub for the uuid crate: 32 lowercase hex chars from a std-only PRNG.
    pub struct Uuid(u64);
    pub struct Simple(String);
    impl Uuid {
        pub fn new_v4() -> Uuid {
            use std::time::{SystemTime, UNIX_EPOCH};
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64;
            let mut state = nanos ^ 0x9E3779B97F4A7C15;
            for _ in 0..8 {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
            }
            Uuid(state)
        }
        pub fn simple(self) -> Simple {
            let mut out = String::with_capacity(32);
            let mut state = self.0;
            for _ in 0..32 {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                out.push(char::from(b"0123456789abcdef"[(state >> 33) as usize & 15]));
            }
            Simple(out)
        }
    }
    impl std::fmt::Display for Simple {
        fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
}

enum GitError {
    Command(String),
}
impl GitError {
    fn message(&self) -> String {
        match self {
            GitError::Command(message) => message.clone(),
        }
    }
}
type Result<T> = std::result::Result<T, GitError>;

#[derive(Debug)]
enum ClientError {
    InvalidSession(String),
}

type NixResult<T> = std::result::Result<T, String>;
macro_rules! bail {
    ($($tts:tt)*) => {
        return Err(format!($($tts)*))
    };
}

// ---- kongchi-mcp/src/validation.rs -------------------------------------------

pub const MIN_MCP_TOKEN_CHARS: usize = 32;
pub const MIN_MCP_TOKEN_ENTROPY_PER_CHAR: f64 = 3.0;

pub fn validate_mcp_token_strength(token: &str) -> std::result::Result<(), String> {
    let token = token.trim();
    let chars = token.chars().count();
    if chars < MIN_MCP_TOKEN_CHARS {
        return Err(format!(
            "MCP token must be at least {MIN_MCP_TOKEN_CHARS} characters"
        ));
    }
    let entropy = shannon_entropy_per_char(token);
    if entropy + 1e-9 < MIN_MCP_TOKEN_ENTROPY_PER_CHAR {
        return Err(format!(
            "MCP token is too low-entropy ({entropy:.1} bits/char over {chars} \
             characters); use at least {MIN_MCP_TOKEN_CHARS} random characters \
             (>= {MIN_MCP_TOKEN_ENTROPY_PER_CHAR} bits/char)"
        ));
    }
    Ok(())
}

pub fn generate_mcp_token() -> String {
    let mut token = uuid::Uuid::new_v4().simple().to_string();
    token.push_str(&uuid::Uuid::new_v4().simple().to_string());
    token
}

fn shannon_entropy_per_char(value: &str) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for character in value.chars() {
        *counts.entry(character).or_default() += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    -counts
        .values()
        .map(|count| {
            let probability = *count as f64 / total;
            probability * probability.log2()
        })
        .sum::<f64>()
}

// ---- kongchi-mcp/src/lib.rs (SEC-002) -----------------------------------------

pub const MAX_IMAGE_BYTES: u64 = 4 * 1024 * 1024;

fn resolve_image_path(
    root: &std::path::Path,
    rel: &str,
) -> std::result::Result<std::path::PathBuf, String> {
    let root = root
        .canonicalize()
        .map_err(|error| format!("workspace root {}: {error}", root.display()))?;
    let path = root
        .join(rel)
        .canonicalize()
        .map_err(|error| format!("image {rel}: {error}"))?;
    if !path.starts_with(&root) {
        return Err("image path must stay inside the task workspace".to_owned());
    }
    let metadata = std::fs::metadata(&path).map_err(|error| format!("stat image: {error}"))?;
    if !metadata.is_file() {
        return Err("image path must be a file".to_owned());
    }
    if metadata.len() > MAX_IMAGE_BYTES {
        return Err("image must be under 4 MiB".to_owned());
    }
    Ok(path)
}

/// SEC-002: read an image through a bounded reader. The reader is capped
/// at `MAX_IMAGE_BYTES + 1` bytes, so even a file that grows (or is
/// replaced) after the pre-read `stat` in [`resolve_image_path`] can
/// never buffer more than the cap into daemon memory; callers detect
/// overflow by comparing `bytes.len()` against [`MAX_IMAGE_BYTES`].
fn read_bounded_image(reader: impl std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(MAX_IMAGE_BYTES + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

// ---- kongchi-git/src/repo.rs ---------------------------------------------------

pub fn validate_branch_name(branch: &str) -> Result<()> {
    let invalid =
        |reason: &str| GitError::Command(format!("invalid branch name {branch:?}: {reason}"));
    if branch.is_empty() {
        return Err(invalid("must not be empty"));
    }
    if branch.len() > 255 {
        return Err(invalid("must be 255 bytes or fewer"));
    }
    if branch.starts_with('-') || branch.starts_with('/') {
        return Err(invalid("must not start with '-' or '/'"));
    }
    if branch.ends_with('/') || branch.ends_with('.') {
        return Err(invalid("must not end with '/' or '.'"));
    }
    if branch.ends_with(".lock") {
        return Err(invalid("must not end with '.lock'"));
    }
    if branch.chars().any(|ch| ch.is_control() || ch == ' ') {
        return Err(invalid("must not contain control characters or spaces"));
    }
    if branch.contains('~')
        || branch.contains('^')
        || branch.contains(':')
        || branch.contains('?')
        || branch.contains('*')
        || branch.contains('[')
    {
        return Err(invalid("must not contain any of ~ ^ : ? * ["));
    }
    if branch.contains("..") {
        return Err(invalid("must not contain '..'"));
    }
    if branch.contains("@{") {
        return Err(invalid("must not contain '@{'"));
    }
    if branch.split('/').any(str::is_empty) {
        return Err(invalid("must not contain empty path segments"));
    }
    Ok(())
}

pub fn validate_revision(revision: &str) -> Result<()> {
    let invalid =
        |reason: &str| GitError::Command(format!("invalid revision {revision:?}: {reason}"));
    if revision.is_empty() {
        return Err(invalid("must not be empty"));
    }
    if revision.len() > 255 {
        return Err(invalid("must be 255 bytes or fewer"));
    }
    if revision.starts_with('-') {
        return Err(invalid("must not start with '-'"));
    }
    if revision.chars().any(|ch| ch.is_control() || ch == ' ') {
        return Err(invalid("must not contain control characters or spaces"));
    }
    Ok(())
}

fn validate_merge_strategy(strategy: &str) -> Result<()> {
    if strategy.is_empty()
        || strategy.len() > 64
        || strategy.chars().any(|ch| ch.is_control() || ch == ' ')
    {
        return Err(GitError::Command(format!(
            "invalid merge strategy {strategy:?}: expected a single word of \
             64 characters or fewer"
        )));
    }
    Ok(())
}

// ---- kongchi-opencode/src/client.rs --------------------------------------------

pub fn encode_path_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                encoded.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    encoded
}

pub fn session_path_segment(session_id: &str) -> std::result::Result<String, ClientError> {
    let session_id = session_id.trim();
    if session_id.is_empty() {
        return Err(ClientError::InvalidSession(
            "must not be empty".to_owned(),
        ));
    }
    if session_id.len() > 256 {
        return Err(ClientError::InvalidSession(
            "must be 256 bytes or fewer".to_owned(),
        ));
    }
    Ok(encode_path_segment(session_id))
}

// ---- kongchi-nix/src/lib.rs -----------------------------------------------------

struct NixConfigStub {
    max_packages: usize,
}

fn validate_system(system: &str) -> NixResult<()> {
    if system.is_empty() {
        bail!("nix system must not be empty");
    }
    if system.len() > 64
        || !system
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        bail!("nix system {system:?} must use only letters, digits, '-', '_', and '.'");
    }
    Ok(())
}

fn validate_packages(config: &NixConfigStub, packages: &[String]) -> NixResult<Vec<String>> {
    let mut normalized = Vec::new();
    for raw in packages {
        let value = raw.trim();
        let value = value.strip_prefix("pkgs.").unwrap_or(value);
        if value.is_empty() {
            continue;
        }
        if value.len() > 200 {
            bail!("package selector {value:?} is too long");
        }
        if value.contains('/') || value.contains('"') || value.contains('\'') {
            bail!("package selector {value:?} contains an invalid character");
        }
        let mut segments = 0usize;
        for segment in value.split('.') {
            segments += 1;
            if segment.is_empty() || segment.len() > 64 {
                bail!("package selector {value:?} has an invalid segment");
            }
            let mut chars = segment.chars();
            let Some(first) = chars.next() else {
                bail!("package selector {value:?} has an empty segment");
            };
            if !(first.is_ascii_alphabetic() || first == '_') {
                bail!("package selector {value:?} must start with a letter or underscore");
            }
            if !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
                bail!("package selector {value:?} contains an unsupported character");
            }
        }
        if segments == 0 {
            bail!("package selector {value:?} is empty");
        }
        if value == "builtins" || value.starts_with("builtins.") {
            bail!("package selector {value:?} is not a package");
        }
        if !normalized.contains(&value.to_owned()) {
            normalized.push(value.to_owned());
        }
    }
    normalized.sort();
    if normalized.len() > config.max_packages {
        bail!(
            "at most {} Nix packages may be selected",
            config.max_packages
        );
    }
    Ok(normalized)
}

// ---- harness assertions ---------------------------------------------------------

fn main() {
    let mut failures = 0usize;
    let mut checks = 0usize;
    macro_rules! check {
        ($cond:expr, $label:expr) => {
            checks += 1;
            if !$cond {
                failures += 1;
                println!("FAIL: {}", $label);
            }
        };
    }

    // WEB-006: MCP token strength.
    check!(validate_mcp_token_strength("").is_err(), "empty token rejected");
    check!(validate_mcp_token_strength("x").is_err(), "short token rejected");
    check!(
        validate_mcp_token_strength("password").is_err(),
        "dictionary word rejected"
    );
    check!(
        validate_mcp_token_strength(&"a".repeat(MIN_MCP_TOKEN_CHARS)).is_err(),
        "single-character-class token rejected"
    );
    check!(
        validate_mcp_token_strength("abcabcabcabcabcabcabcabcabcabcab").is_err(),
        "periodic low-entropy token rejected"
    );
    check!(
        validate_mcp_token_strength("0123456789abcdef0123456789abcdef").is_ok(),
        "32-char hex above entropy floor accepted"
    );
    check!(
        validate_mcp_token_strength("Z7rKp2vB9xQm4tLs8nYc6dFg1hJk0wXe").is_ok(),
        "random alphanumeric accepted"
    );
    check!(
        validate_mcp_token_strength("  0123456789abcdef0123456789abcdef\n").is_ok(),
        "whitespace trimmed before checks"
    );
    let token = generate_mcp_token();
    check!(token.len() == 64, "generated token is 64 chars");
    check!(
        token.chars().all(|c| c.is_ascii_hexdigit()),
        "generated token is hex"
    );
    check!(
        validate_mcp_token_strength(&token).is_ok(),
        "generated token passes strength validation"
    );
    // Empirical flakiness guard: 2000 issued tokens must ALL clear the
    // entropy floor (the plug-in estimator varies sample to sample).
    let mut issued_failures = 0usize;
    for _ in 0..2000 {
        if validate_mcp_token_strength(&generate_mcp_token()).is_err() {
            issued_failures += 1;
        }
    }
    check!(
        issued_failures == 0,
        "2000 issued tokens all pass strength validation (got {issued_failures} failures)"
    );
    check!(generate_mcp_token() != token, "generation is not constant");
    check!(
        (shannon_entropy_per_char("aaaa") - 0.0).abs() < 1e-9,
        "entropy of uniform single char is 0"
    );
    check!(
        (shannon_entropy_per_char("ab") - 1.0).abs() < 1e-9,
        "entropy of 2 uniform chars is 1"
    );
    check!(
        (shannon_entropy_per_char("abcd") - 2.0).abs() < 1e-9,
        "entropy of 4 uniform chars is 2"
    );
    check!(
        shannon_entropy_per_char("").abs() < 1e-9,
        "entropy of empty string is 0"
    );

    // SEC-002: image path resolution + size cap.
    let base = std::env::temp_dir().join(format!(
        "kongchi-harness-img-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let root = base.join("workspace");
    std::fs::create_dir_all(root.join("assets")).unwrap();
    std::fs::write(root.join("shot.png"), b"\x89PNG\r\n\x1a\n").unwrap();
    std::fs::write(root.join("assets/logo.png"), b"GIF89a").unwrap();
    std::fs::write(base.join("outside.png"), b"GIF89a").unwrap();
    std::os::unix::fs::symlink(base.join("outside.png"), root.join("link.png")).unwrap();
    let big = std::fs::File::create(root.join("big.png")).unwrap();
    big.set_len(MAX_IMAGE_BYTES + 1).unwrap();
    drop(big);
    check!(
        resolve_image_path(&root, "shot.png").is_ok(),
        "plain image accepted"
    );
    check!(
        resolve_image_path(&root, "assets/logo.png").is_ok(),
        "nested image accepted"
    );
    let error = resolve_image_path(&root, "../outside.png").unwrap_err();
    check!(
        error.contains("inside the task workspace"),
        "parent escape rejected: {error}"
    );
    let error = resolve_image_path(&root, "link.png").unwrap_err();
    check!(
        error.contains("inside the task workspace"),
        "symlink escape rejected: {error}"
    );
    let error = resolve_image_path(&root, "big.png").unwrap_err();
    check!(error.contains("under 4 MiB"), "oversized image rejected: {error}");
    let absolute = base.join("outside.png").display().to_string();
    let error = resolve_image_path(&root, &absolute).unwrap_err();
    check!(
        error.contains("inside the task workspace"),
        "absolute outside path rejected: {error}"
    );
    let error = resolve_image_path(&root, "assets").unwrap_err();
    check!(error.contains("must be a file"), "directory rejected: {error}");
    let _ = std::fs::remove_dir_all(&base);

    // kongchi-mcp: SEC-002 bounded read — independent of the pre-read stat.
    struct EndlessImage;
    impl std::io::Read for EndlessImage {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            for byte in buf.iter_mut() {
                *byte = b'x';
            }
            Ok(buf.len())
        }
    }
    let bytes = read_bounded_image(EndlessImage).unwrap();
    check!(
        bytes.len() == MAX_IMAGE_BYTES as usize + 1,
        &format!(
            "endless reader capped at MAX_IMAGE_BYTES + 1 (got {})",
            bytes.len()
        )
    );
    check!(
        bytes.len() as u64 > MAX_IMAGE_BYTES,
        "overflow detectable by length check"
    );
    let bytes = read_bounded_image(std::io::repeat(b'z').take(MAX_IMAGE_BYTES)).unwrap();
    check!(
        bytes.len() == MAX_IMAGE_BYTES as usize,
        &format!(
            "reader exactly at cap passes through (got {})",
            bytes.len()
        )
    );
    let bytes = read_bounded_image(&b"\x89PNG\r\n\x1a\ntiny"[..]).unwrap();
    check!(bytes == b"\x89PNG\r\n\x1a\ntiny", "small reader passes through");

    // kongchi-git: branch/rev/strategy validators.
    check!(validate_branch_name("main").is_ok(), "simple branch accepted");
    check!(
        validate_branch_name("kongchi/run/run_1").is_ok(),
        "slash branch accepted"
    );
    check!(
        validate_branch_name("feature/v2.1-rc_1").is_ok(),
        "dotted branch accepted"
    );
    check!(validate_branch_name("").is_err(), "empty branch rejected");
    check!(
        validate_branch_name("-force").is_err(),
        "option-like branch rejected"
    );
    check!(
        validate_branch_name("/leading").is_err(),
        "leading slash rejected"
    );
    check!(
        validate_branch_name("trailing/").is_err(),
        "trailing slash rejected"
    );
    check!(
        validate_branch_name("ends.with.dot.").is_err(),
        "trailing dot rejected"
    );
    check!(
        validate_branch_name("name.lock").is_err(),
        ".lock suffix rejected"
    );
    check!(validate_branch_name("with space").is_err(), "space rejected");
    check!(
        validate_branch_name("feature/../x").is_err(),
        "dotdot rejected"
    );
    check!(validate_branch_name("weird~char").is_err(), "tilde rejected");
    check!(
        validate_branch_name("a..b").is_err(),
        "consecutive dots rejected"
    );
    check!(validate_branch_name("x@{y}").is_err(), "at-brace rejected");
    check!(
        validate_branch_name("//double//").is_err(),
        "empty segments rejected"
    );
    check!(
        validate_branch_name(&"x".repeat(256)).is_err(),
        "overlong branch rejected"
    );
    check!(validate_revision("HEAD").is_ok(), "HEAD accepted");
    check!(
        validate_revision("main~2..feature").is_ok(),
        "range revision accepted"
    );
    check!(validate_revision(&"a".repeat(40)).is_ok(), "sha accepted");
    check!(validate_revision("").is_err(), "empty revision rejected");
    check!(
        validate_revision("--force").is_err(),
        "option-like revision rejected"
    );
    check!(
        validate_revision("has space").is_err(),
        "spaced revision rejected"
    );
    check!(
        validate_revision("ctrl\u{1}char").is_err(),
        "control char revision rejected"
    );
    check!(
        validate_revision(&"r".repeat(256)).is_err(),
        "overlong revision rejected"
    );
    check!(validate_merge_strategy("ours").is_ok(), "ours accepted");
    check!(validate_merge_strategy("theirs").is_ok(), "theirs accepted");
    check!(validate_merge_strategy("").is_err(), "empty strategy rejected");
    check!(
        validate_merge_strategy("ours -X patience").is_err(),
        "multi-word strategy rejected"
    );
    check!(
        validate_merge_strategy(&"s".repeat(65)).is_err(),
        "overlong strategy rejected"
    );
    // Error messages carry the validator name (mirrors the entry-point wiring).
    let error = validate_branch_name("-force").unwrap_err().message();
    check!(
        error.contains("invalid branch name"),
        "branch error message labeled"
    );
    let error = validate_revision("--x").unwrap_err().message();
    check!(
        error.contains("invalid revision"),
        "revision error message labeled"
    );

    // kongchi-opencode: path-segment encoding.
    check!(encode_path_segment("ses_1") == "ses_1", "unreserved chars kept");
    check!(
        encode_path_segment("ses-1.2~3") == "ses-1.2~3",
        "unreserved sub-delims kept"
    );
    check!(
        encode_path_segment("../../admin") == "..%2F..%2Fadmin",
        "slash encoded"
    );
    check!(
        encode_path_segment("a b/c?d=e#f") == "a%20b%2Fc%3Fd%3De%23f",
        "space/query/fragment encoded"
    );
    check!(encode_path_segment("é") == "%C3%A9", "utf-8 encoded byte-wise");
    check!(
        session_path_segment("ses_42").unwrap() == "ses_42",
        "session id validated and encoded"
    );
    check!(
        session_path_segment("../../admin").unwrap() == "..%2F..%2Fadmin",
        "dot-segment session id encoded"
    );
    check!(
        session_path_segment("  ses_42\n").unwrap() == "ses_42",
        "whitespace trimmed"
    );
    check!(session_path_segment("").is_err(), "empty session id rejected");
    check!(
        session_path_segment("   ").is_err(),
        "blank session id rejected"
    );
    check!(
        session_path_segment(&"x".repeat(257)).is_err(),
        "overlong session id rejected"
    );

    // kongchi-nix: fail-closed package selection + system string.
    let config = NixConfigStub {
        max_packages: 32,
    };
    check!(
        validate_packages(&config, &["hello world".into()]).is_err(),
        "spaced selector rejected"
    );
    check!(
        validate_packages(&config, &[r#"pkgs."quoted""#.into()]).is_err(),
        "quoted selector rejected"
    );
    check!(
        validate_packages(&config, &["path/like".into()]).is_err(),
        "path-like selector rejected"
    );
    check!(
        validate_packages(&config, &["builtins.foo".into()]).is_err(),
        "builtins selector rejected"
    );
    check!(
        validate_packages(&config, &["-flag".into()]).is_err(),
        "option-like selector rejected"
    );
    check!(
        validate_packages(&config, &["pkgs.hello".into()]).is_ok(),
        "valid selector accepted"
    );
    check!(
        validate_system("x86_64-linux").is_ok(),
        "typical system accepted"
    );
    check!(
        validate_system("aarch64-darwin").is_ok(),
        "darwin system accepted"
    );
    check!(validate_system("").is_err(), "empty system rejected");
    check!(
        validate_system(r#"x86_64-linux"; evil = "#.into()).is_err(),
        "expression-injection system rejected"
    );

    if failures == 0 {
        println!("ALL {checks} CHECKS PASS");
    } else {
        println!("{failures}/{checks} CHECKS FAILED");
        std::process::exit(1);
    }
}