//! Live end-to-end smoke test for the run lifecycle.
//!
//! This test starts the real `kongchi` daemon on a loopback port, creates a
//! throwaway git repository, drives the public HTTP API (create run, add two
//! tasks, dispatch, submit, review, merge, integration gate, land), and uses a
//! loopback fake OpenCode host so no model provider or network access is
//! required. The daemon's own scheduler creates the integration task.
//!
//! Run it with:
//!
//! ```sh
//! KONGCHI_E2E_SMOKE=1 cargo test -p kongchi --test e2e_smoke -- --nocapture --test-threads=1
//! ```
//!
//! or use `scripts/e2e-smoke.sh`, which sets that variable and writes a transcript
//! under `target/e2e-smoke/`. The live test is opt-in so `cargo test -p kongchi`
//! does not spawn a daemon on every run; if it is enabled without a binary it
//! fails instead of silently passing.
//!
//! The fake host simulates one OpenCode session per dispatched task. The test
//! writes the "agent's" files into the real task worktree and then releases the
//! session; the daemon monitor performs the actual submit commit/diff. That
//! exercises the product dispatch, monitor, submit, review, merge, gate, and
//! landing code without spending money.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

static CONTROL_TOKEN: Mutex<Option<String>> = Mutex::new(None);

fn set_control_token(root: &Path) {
    let token = fs::read_to_string(root.join("run/control.token"))
        .expect("daemon wrote its control token")
        .trim()
        .to_owned();
    assert!(!token.is_empty(), "daemon control token was empty");
    *CONTROL_TOKEN.lock().unwrap() = Some(token);
}

fn control_token() -> Option<String> {
    CONTROL_TOKEN.lock().unwrap().clone()
}

// ---------------------------------------------------------------------------
// Minimal JSON value/parser (the crate has no test-only dependencies).
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(items) => items.iter().find(|(name, _)| name == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn at(&self, path: &[&str]) -> Option<&Json> {
        let mut value = self;
        for key in path {
            value = value.get(key)?;
        }
        Some(value)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(value) => Some(value),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            Json::Number(value) => Some(*value),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(text: &'a str) -> Option<Json> {
        let mut parser = Self {
            bytes: text.as_bytes(),
            at: 0,
        };
        let value = parser.value()?;
        parser.skip_ws();
        (parser.at == parser.bytes.len()).then_some(value)
    }

    fn skip_ws(&mut self) {
        while self
            .bytes
            .get(self.at)
            .is_some_and(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.at += 1;
        }
    }

    fn value(&mut self) -> Option<Json> {
        self.skip_ws();
        match *self.bytes.get(self.at)? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => self.string().map(Json::String),
            b't' => self.literal(b"true", Json::Bool(true)),
            b'f' => self.literal(b"false", Json::Bool(false)),
            b'n' => self.literal(b"null", Json::Null),
            _ => self.number(),
        }
    }

    fn object(&mut self) -> Option<Json> {
        self.at += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.at) == Some(&b'}') {
            self.at += 1;
            return Some(Json::Object(items));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            if self.bytes.get(self.at) != Some(&b':') {
                return None;
            }
            self.at += 1;
            let value = self.value()?;
            items.push((key, value));
            self.skip_ws();
            match self.bytes.get(self.at)? {
                b',' => self.at += 1,
                b'}' => {
                    self.at += 1;
                    return Some(Json::Object(items));
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self) -> Option<Json> {
        self.at += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.at) == Some(&b']') {
            self.at += 1;
            return Some(Json::Array(items));
        }
        loop {
            items.push(self.value()?);
            self.skip_ws();
            match self.bytes.get(self.at)? {
                b',' => self.at += 1,
                b']' => {
                    self.at += 1;
                    return Some(Json::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        if self.bytes.get(self.at) != Some(&b'"') {
            return None;
        }
        self.at += 1;
        let mut out = String::new();
        loop {
            let byte = *self.bytes.get(self.at)?;
            self.at += 1;
            match byte {
                b'"' => return Some(out),
                b'\\' => {
                    let escape = *self.bytes.get(self.at)?;
                    self.at += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.hex4()?;
                            out.push(char::from_u32(code)?);
                        }
                        _ => return None,
                    }
                }
                0x00..=0x7f => out.push(byte as char),
                _ => {
                    let start = self.at - 1;
                    let width = utf8_width(byte)?;
                    let end = start + width;
                    let slice = std::str::from_utf8(self.bytes.get(start..end)?).ok()?;
                    out.push_str(slice);
                    self.at = end;
                }
            }
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let byte = *self.bytes.get(self.at)?;
            self.at += 1;
            value = value.checked_mul(16)? + (byte as char).to_digit(16)?;
        }
        Some(value)
    }

    fn literal(&mut self, word: &[u8], value: Json) -> Option<Json> {
        if self.bytes.get(self.at..self.at + word.len())? == word {
            self.at += word.len();
            Some(value)
        } else {
            None
        }
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.at;
        if self.bytes.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) {
            self.at += 1;
        }
        if self.bytes.get(self.at) == Some(&b'.') {
            self.at += 1;
            while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) {
                self.at += 1;
            }
        }
        if matches!(self.bytes.get(self.at), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.bytes.get(self.at), Some(b'+' | b'-')) {
                self.at += 1;
            }
            while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) {
                self.at += 1;
            }
        }
        let text = std::str::from_utf8(self.bytes.get(start..self.at)?).ok()?;
        text.parse::<f64>().ok().map(Json::Number)
    }
}

fn utf8_width(first: u8) -> Option<usize> {
    match first {
        0x00..=0x7f => Some(1),
        0xc2..=0xdf => Some(2),
        0xe0..=0xef => Some(3),
        0xf0..=0xf4 => Some(4),
        _ => None,
    }
}

fn parse_json(text: &str) -> Option<Json> {
    JsonParser::parse(text)
}

fn json_quote(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Tiny HTTP client (loopback only, connection: close, no keep-alive).
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    body: String,
}

fn http(base: &str, method: &str, path: &str, body: Option<&str>) -> std::io::Result<HttpResponse> {
    let address = base
        .strip_prefix("http://")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "http:// only"))?;
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let body = body.unwrap_or("");
    let authorization = control_token()
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    // The console CSRF guard requires an Origin or Sec-Fetch-Site signal on
    // mutations; this token-carrying client sends the same-origin signal.
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{authorization}Content-Type: application/json\r\nSec-Fetch-Site: same-origin\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;

    let header_end = find_bytes(&raw, b"\r\n\r\n").ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "response has no headers")
    })?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad header utf8"))?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad status line"))?;
    let chunked = head.lines().any(|line| {
        line.to_ascii_lowercase().starts_with("transfer-encoding:")
            && line.to_ascii_lowercase().contains("chunked")
    });
    let body_bytes = &raw[header_end + 4..];
    let body = if chunked {
        decode_chunked(body_bytes)?
    } else {
        String::from_utf8_lossy(body_bytes).into_owned()
    };
    Ok(HttpResponse { status, body })
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn decode_chunked(mut input: &[u8]) -> std::io::Result<String> {
    let mut out = Vec::new();
    loop {
        let line_end = find_bytes(input, b"\r\n").ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk header")
        })?;
        let line = std::str::from_utf8(&input[..line_end])
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk"))?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size"))?;
        input = &input[line_end + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short chunk",
            ));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn api(base: &str, method: &str, path: &str, body: Option<&str>) -> HttpResponse {
    http(base, method, path, body).unwrap_or_else(|error| panic!("{method} {path} failed: {error}"))
}

fn api_json(base: &str, method: &str, path: &str, body: Option<&str>) -> (u16, Json) {
    let response = api(base, method, path, body);
    let json = parse_json(&response.body).unwrap_or_else(|| {
        panic!(
            "{method} {path} returned HTTP {} with non-JSON body: {}",
            response.status, response.body
        )
    });
    (response.status, json)
}

fn expect_status(response: &HttpResponse, wanted: u16, context: &str) {
    assert_eq!(
        response.status, wanted,
        "{context}: expected HTTP {wanted}, got {}: {}",
        response.status, response.body
    );
}

// ---------------------------------------------------------------------------
// Fake OpenCode host: one session per dispatched task. Sessions stay "busy"
// until the test releases them, which gives the test time to write the files
// an agent would have written. The daemon monitor then submits for real.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FakeState {
    next: u64,
    prompts: HashMap<String, String>,
    sessions: HashSet<String>,
    released: HashSet<String>,
    deletes: u32,
}

#[derive(Clone)]
struct FakeHost {
    state: Arc<Mutex<FakeState>>,
    base: String,
}

impl FakeHost {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake OpenCode host");
        let base = format!(
            "http://{}",
            listener.local_addr().expect("fake host address")
        );
        let state = Arc::new(Mutex::new(FakeState::default()));
        let state_for_thread = state.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = state_for_thread.clone();
                thread::spawn(move || handle_fake_connection(stream, state));
            }
        });
        Self { state, base }
    }

    fn prompt_for(&self, session_id: &str) -> Option<String> {
        self.state.lock().unwrap().prompts.get(session_id).cloned()
    }

    fn release(&self, session_id: &str) {
        self.state
            .lock()
            .unwrap()
            .released
            .insert(session_id.to_owned());
    }

    fn delete_count(&self) -> u32 {
        self.state.lock().unwrap().deletes
    }

    fn forget(&self, session_id: &str) {
        let mut state = self.state.lock().unwrap();
        state.sessions.remove(session_id);
        state.prompts.remove(session_id);
        state.released.remove(session_id);
    }

    fn session_count(&self) -> usize {
        self.state.lock().unwrap().sessions.len()
    }

    fn created_count(&self) -> u64 {
        self.state.lock().unwrap().next
    }
}

fn handle_fake_connection(mut stream: TcpStream, state: Arc<Mutex<FakeState>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut buffer = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut buffer) {
            Ok(0) => return,
            Ok(count) => {
                raw.extend_from_slice(&buffer[..count]);
                if let Some(end) = find_bytes(&raw, b"\r\n\r\n") {
                    break end;
                }
                if raw.len() > 4 * 1024 * 1024 {
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let content_length = head
        .lines()
        .find_map(|line| {
            line.split_once(':').and_then(|(name, value)| {
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
        })
        .unwrap_or(0);
    let wanted = header_end + 4 + content_length;
    while raw.len() < wanted {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => raw.extend_from_slice(&buffer[..count]),
            Err(_) => break,
        }
    }

    let first = head.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
    let body = std::str::from_utf8(&raw[header_end + 4..raw.len().min(wanted)]).unwrap_or("");

    let (status, reason, payload) = route_fake(method, path, body, &state);
    let bytes = payload.as_bytes();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(bytes);
}

fn route_fake(
    method: &str,
    path: &str,
    body: &str,
    state: &Arc<Mutex<FakeState>>,
) -> (u16, &'static str, String) {
    if method == "POST" && path == "/api/session" {
        let mut state = state.lock().unwrap();
        state.next += 1;
        let id = format!("ses_{}", state.next);
        state.sessions.insert(id.clone());
        return (201, "Created", format!("{{\"data\":{{\"id\":\"{id}\"}}}}"));
    }

    let rest = match path.strip_prefix("/api/session/") {
        Some(rest) => rest,
        None => return (404, "Not Found", "{\"error\":\"not found\"}".into()),
    };
    let (session_id, action) = match rest.split_once('/') {
        Some((id, action)) => (id, Some(action)),
        None => (rest, None),
    };

    match (method, action) {
        ("POST", Some("prompt")) => {
            let text = parse_json(body)
                .and_then(|value| value.get("text").and_then(Json::as_str).map(str::to_owned))
                .unwrap_or_default();
            let mut state = state.lock().unwrap();
            if !state.sessions.contains(session_id) {
                return (404, "Not Found", "{\"error\":\"unknown session\"}".into());
            }
            state.prompts.insert(session_id.to_owned(), text);
            (200, "OK", "{\"data\":{}}".into())
        }
        ("GET", None) => {
            let state = state.lock().unwrap();
            if !state.sessions.contains(session_id) {
                return (404, "Not Found", "{\"error\":\"unknown session\"}".into());
            }
            if state.released.contains(session_id) {
                (
                    200,
                    "OK",
                    "{\"data\":{\"cost\":0.0,\"time\":{\"idle\":20,\"updated\":10}}}".into(),
                )
            } else {
                (
                    200,
                    "OK",
                    "{\"data\":{\"cost\":0.0,\"time\":{\"idle\":0,\"updated\":10}}}".into(),
                )
            }
        }
        ("GET", Some("message")) => (
            200,
            "OK",
            "{\"data\":[{\"type\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"smoke change ready\"}]}]}".into(),
        ),
        ("DELETE", None) => {
            let mut state = state.lock().unwrap();
            state.sessions.remove(session_id);
            state.prompts.remove(session_id);
            state.deletes += 1;
            (204, "No Content", String::new())
        }
        _ => (404, "Not Found", "{\"error\":\"not found\"}".into()),
    }
}

// ---------------------------------------------------------------------------
// Test workspace, git repo, daemon child.
// ---------------------------------------------------------------------------

struct SmokeRoot {
    path: PathBuf,
    keep: bool,
}

impl SmokeRoot {
    fn create() -> Self {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        let path = std::env::temp_dir()
            .join("opencode")
            .join(format!("kongchi-e2e-smoke-{stamp}-{}", std::process::id()));
        fs::create_dir_all(&path).expect("create smoke root");
        let keep = std::env::var("KONGCHI_SMOKE_KEEP").is_ok_and(|value| value != "0");
        Self { path, keep }
    }
}

impl Drop for SmokeRoot {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

struct Daemon {
    child: Child,
    base: String,
}

impl Daemon {
    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn kongchi_binary() -> Option<PathBuf> {
    std::env::var_os("KONGCHI_BIN")
        .map(PathBuf::from)
        .or_else(|| option_env!("CARGO_BIN_EXE_kongchi").map(PathBuf::from))
        .filter(|path| path.is_file())
}

fn free_loopback_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind free port")
        .local_addr()
        .expect("free port address")
        .port()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args([
            "-c",
            "user.name=Kongchi Smoke",
            "-c",
            "user.email=smoke@kongchi.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap_or_else(|error| panic!("git {args:?}: {error}"));
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn make_repo(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    fs::create_dir_all(repo.join(".kongchi")).expect("create repo");
    git(&repo, &["init", "-q", "-b", "smoke-base"]);
    fs::write(repo.join("README.md"), "smoke repo\n").expect("write readme");
    fs::write(
        repo.join(".kongchi/repo.toml"),
        "base_branch = \"smoke-base\"\nchecks = [\"true\"]\npaths = [\"**\"]\ndeny_paths = [\".git/**\", \".kongchi/**\"]\n",
    )
    .expect("write repo config");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "initial"]);
    fs::canonicalize(&repo).expect("canonicalize smoke repo")
}

fn write_config(root: &Path) {
    let config = r#"[server]
bind = "127.0.0.1:8787"

[broker]
bind = "127.0.0.1:0"

[opencode]
external = true

[scheduler]
enabled = true
interval_secs = 1
max_concurrent = 8
auto_review = false
auto_merge = false
require_redteam_for_landing = false
require_integration_for_landing = true
"#;
    let config_dir = root.join("config");
    fs::create_dir_all(&config_dir).expect("create config dir");
    fs::write(config_dir.join("kongchi.toml"), config).expect("write config");
}

fn start_daemon(root: &Path, repo: &Path) -> Daemon {
    let binary = kongchi_binary().expect(
        "Kongchi binary not found; set KONGCHI_BIN or run through cargo test so \
         CARGO_BIN_EXE_kongchi is available",
    );
    let port = free_loopback_port();
    let base = format!("http://127.0.0.1:{port}");
    let log_dir = root.join("logs");
    fs::create_dir_all(&log_dir).expect("create log dir");
    let stdout = fs::File::create(log_dir.join("daemon.stdout.log")).expect("daemon stdout");
    let stderr = fs::File::create(log_dir.join("daemon.stderr.log")).expect("daemon stderr");
    let child = Command::new(&binary)
        .arg("daemon")
        .arg("--bind")
        .arg(format!("127.0.0.1:{port}"))
        .env("KONGCHI_CONFIG_DIR", root.join("config"))
        .env("KONGCHI_DATA_DIR", root.join("data"))
        .env("KONGCHI_CACHE_DIR", root.join("cache"))
        .env("KONGCHI_RUNTIME_DIR", root.join("run"))
        .env("RUST_LOG", "kongchi=info")
        .current_dir(repo)
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("start kongchi daemon");
    let daemon = Daemon { child, base };

    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(60) {
        if let Ok(response) = http(&daemon.base, "GET", "/health", None) {
            if response.status == 200 {
                set_control_token(root);
                return daemon;
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    let stderr_log = fs::read_to_string(log_dir.join("daemon.stderr.log")).unwrap_or_default();
    let stdout_log = fs::read_to_string(log_dir.join("daemon.stdout.log")).unwrap_or_default();
    panic!(
        "daemon did not become healthy at {} within 60s\nstdout:\n{}\nstderr:\n{}",
        daemon.base, stdout_log, stderr_log
    );
}

fn daemon_logs(root: &Path) -> String {
    let stderr = fs::read_to_string(root.join("logs/daemon.stderr.log")).unwrap_or_default();
    let stdout = fs::read_to_string(root.join("logs/daemon.stdout.log")).unwrap_or_default();
    format!("stdout:\n{stdout}\nstderr:\n{stderr}")
}

fn wait_for<F>(what: &str, timeout: Duration, mut check: F)
where
    F: FnMut() -> bool,
{
    let started = Instant::now();
    while started.elapsed() < timeout {
        if check() {
            return;
        }
        thread::sleep(Duration::from_millis(200));
    }
    panic!("timed out after {:?} waiting for {what}", timeout);
}

fn get_task(base: &str, task_id: &str) -> Json {
    let (status, value) = api_json(base, "GET", &format!("/api/v1/tasks/{task_id}"), None);
    assert_eq!(status, 200, "get task {task_id}: {value:?}");
    value
}

fn task_state(base: &str, task_id: &str) -> String {
    get_task(base, task_id)
        .get("state")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_owned()
}

fn wait_task_state(base: &str, task_id: &str, wanted: &str, timeout: Duration) {
    wait_for(
        &format!("task {task_id} to reach {wanted}"),
        timeout,
        || task_state(base, task_id) == wanted,
    );
}

fn list_tasks(base: &str, run_id: &str) -> Vec<Json> {
    let (status, value) = api_json(base, "GET", &format!("/api/v1/runs/{run_id}/tasks"), None);
    assert_eq!(status, 200, "list tasks: {value:?}");
    value.as_array().unwrap_or(&[]).to_vec()
}

fn get_run(base: &str, run_id: &str) -> Json {
    let (status, value) = api_json(base, "GET", &format!("/api/v1/runs/{run_id}"), None);
    assert_eq!(status, 200, "get run {run_id}: {value:?}");
    value
}

fn run_state(base: &str, run_id: &str) -> String {
    get_run(base, run_id)
        .get("state")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_owned()
}

fn archive_get(base: &str, repo: &Path) -> Json {
    let path = format!(
        "/api/v1/ui/archive?repo={}",
        url_encode(&repo.to_string_lossy())
    );
    let (status, value) = api_json(base, "GET", &path, None);
    assert_eq!(status, 200, "archive GET: {value:?}");
    value
}

fn restore_archive(base: &str, kind: &str, id: &str) -> HttpResponse {
    let body = format!(
        "{{\"kind\":{},\"id\":{}}}",
        json_quote(kind),
        json_quote(id)
    );
    api(base, "POST", "/api/v1/ui/archive", Some(&body))
}

fn url_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn create_run(base: &str, repo: &Path, goal: &str) -> Json {
    let body = format!(
        "{{\"goal\":{},\"repo\":{},\"base_branch\":\"smoke-base\",\"mode\":\"auto\",\"risk\":\"low\",\"budget_usd\":1.0}}",
        json_quote(goal),
        json_quote(&repo.to_string_lossy())
    );
    let (status, value) = api_json(base, "POST", "/api/v1/runs", Some(&body));
    assert_eq!(status, 201, "create run: {value:?}");
    value
}

fn add_task(base: &str, run_id: &str, title: &str) -> Json {
    add_task_full(base, run_id, title, &[], &[], 50, 1.0)
}

fn add_task_full(
    base: &str,
    run_id: &str,
    title: &str,
    files: &[&str],
    depends_on: &[&str],
    priority: i64,
    budget_usd: f64,
) -> Json {
    let files = files
        .iter()
        .map(|path| json_quote(path))
        .collect::<Vec<_>>()
        .join(",");
    let depends_on = depends_on
        .iter()
        .map(|task_id| json_quote(task_id))
        .collect::<Vec<_>>()
        .join(",");
    let body = format!(
        "{{\"title\":{},\"role\":\"implementer\",\"risk\":\"low\",\"priority\":{priority},\"budget_usd\":{budget_usd},\"files\":[{files}],\"depends_on\":[{depends_on}]}}",
        json_quote(title)
    );
    let (status, value) = api_json(
        base,
        "POST",
        &format!("/api/v1/runs/{run_id}/tasks"),
        Some(&body),
    );
    assert_eq!(status, 201, "add task: {value:?}");
    let task_id = value
        .get("id")
        .and_then(Json::as_str)
        .expect("created task id")
        .to_owned();
    // `create_task` stores new tasks as draft. The console Add task flow PATCHes
    // them to ready, so the smoke test must do the same before dispatching.
    let (promote_status, promoted) = api_json(
        base,
        "PATCH",
        &format!("/api/v1/tasks/{task_id}"),
        Some("{\"state\":\"ready\"}"),
    );
    assert_eq!(
        promote_status, 200,
        "promote task {task_id} to ready: {promoted:?}"
    );
    assert_eq!(
        promoted.get("state").and_then(Json::as_str),
        Some("ready"),
        "task {task_id} was not promoted to ready: {promoted:?}"
    );
    promoted
}

fn write_note(base: &str, repo: &Path, path: &str, title: &str, body: &str) {
    let body = format!(
        "{{\"repo\":{},\"path\":{},\"title\":{},\"body\":{},\"tags\":[\"smoke\"]}}",
        json_quote(&repo.to_string_lossy()),
        json_quote(path),
        json_quote(title),
        json_quote(body)
    );
    let (status, value) = api_json(base, "PUT", "/api/v1/ui/repos/notes", Some(&body));
    assert_eq!(status, 200, "write note {path}: {value:?}");
}

fn try_dispatch(base: &str, task_id: &str, fake: &FakeHost) -> HttpResponse {
    let body = format!(
        "{{\"server\":{},\"agent\":\"kongchi-implementer\",\"model\":\"deepseek/deepseek-flash\"}}",
        json_quote(&fake.base)
    );
    api(
        base,
        "POST",
        &format!("/api/v1/tasks/{task_id}/dispatch"),
        Some(&body),
    )
}

fn dispatch(base: &str, task_id: &str, fake: &FakeHost) -> Json {
    dispatch_with_prompt(base, task_id, fake, None)
}

fn dispatch_with_prompt(base: &str, task_id: &str, fake: &FakeHost, prompt: Option<&str>) -> Json {
    let prompt_field = prompt
        .map(|text| format!(",\"prompt\":{}", json_quote(text)))
        .unwrap_or_default();
    let body = format!(
        "{{\"server\":{},\"agent\":\"kongchi-implementer\",\"model\":\"deepseek/deepseek-flash\"{prompt_field}}}",
        json_quote(&fake.base)
    );
    let (status, value) = api_json(
        base,
        "POST",
        &format!("/api/v1/tasks/{task_id}/dispatch"),
        Some(&body),
    );
    assert_eq!(status, 202, "dispatch {task_id}: {value:?}");
    value
}

fn write_agent_file(worktree: &str, name: &str, contents: &str) {
    let path = Path::new(worktree).join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .unwrap_or_else(|error| panic!("create {}: {error}", parent.display()));
    }
    fs::write(&path, contents)
        .unwrap_or_else(|error| panic!("write {name} in {worktree}: {error}"));
}

fn approve_task(base: &str, task_id: &str) {
    let changeset = api_json(
        base,
        "GET",
        &format!("/api/v1/tasks/{task_id}/changeset"),
        None,
    );
    assert_eq!(
        changeset.0, 200,
        "changeset for {task_id}: {:?}",
        changeset.1
    );
    let head_sha = changeset
        .1
        .get("head_sha")
        .and_then(Json::as_str)
        .expect("changeset head_sha")
        .to_owned();
    let review_body = format!(
        "{{\"head_sha\":{},\"reviewer\":\"smoke-reviewer\",\"verdict\":\"approve\",\"confidence\":1.0,\"notes\":\"smoke\",\"findings\":[]}}",
        json_quote(&head_sha)
    );
    let (review_status, review) = api_json(
        base,
        "POST",
        &format!("/api/v1/tasks/{task_id}/reviews"),
        Some(&review_body),
    );
    assert_eq!(review_status, 201, "review {task_id}: {review:?}");
    assert_eq!(
        review.get("verdict").and_then(Json::as_str),
        Some("approve"),
        "review verdict"
    );
    // With auto_merge disabled, the scheduler may hand the approved task to a
    // human before this helper observes it. Both states accept an explicit merge.
    wait_for(
        "task review to settle in an approved state",
        Duration::from_secs(10),
        || {
            matches!(
                task_state(base, task_id).as_str(),
                "approved" | "awaiting_human_merge"
            )
        },
    );
}

fn approve_and_merge(base: &str, task_id: &str) {
    approve_task(base, task_id);
    let (merge_status, merge) = api_json(
        base,
        "POST",
        &format!("/api/v1/tasks/{task_id}/merge"),
        None,
    );
    // The merge is accepted immediately and the integration gate runs in the
    // background; the task must end up merged once the gate finishes.
    assert_eq!(merge_status, 202, "merge {task_id}: {merge:?}");
    assert_eq!(
        merge
            .get("task")
            .and_then(|task| task.get("state"))
            .and_then(Json::as_str),
        Some("merging"),
        "merge response"
    );
    wait_for(
        "task to finish merging",
        Duration::from_secs(120),
        || task_state(base, task_id) == "merged",
    );
}

fn print_step(number: &str, text: &str) {
    println!("[{number}] {text}");
}

// ---------------------------------------------------------------------------
// The live test.
// ---------------------------------------------------------------------------

const E2E_SMOKE_ENV: &str = "KONGCHI_E2E_SMOKE";

fn e2e_smoke_enabled() -> bool {
    std::env::var(E2E_SMOKE_ENV).is_ok_and(|value| matches!(value.as_str(), "1" | "true" | "yes"))
}

#[test]
fn e2e_smoke_full_run_lifecycle() {
    if !e2e_smoke_enabled() {
        eprintln!(
            "SKIP e2e_smoke_full_run_lifecycle: live daemon test is opt-in; \
             set {E2E_SMOKE_ENV}=1 (scripts/e2e-smoke.sh does this)."
        );
        return;
    }
    let Some(_) = kongchi_binary() else {
        panic!(
            "{E2E_SMOKE_ENV}=1 but the Kongchi binary is unavailable; \
             run through `cargo test -p kongchi --test e2e_smoke` or set KONGCHI_BIN."
        );
    };

    let root = SmokeRoot::create();
    println!("smoke root: {}", root.path.display());
    let repo = make_repo(&root.path);
    write_config(&root.path);
    let fake = FakeHost::start();
    println!("fake OpenCode host: {}", fake.base);
    let daemon = start_daemon(&root.path, &repo);
    let base = daemon.base.clone();
    println!("daemon: {base}");

    print_step("1", "create run on scratch branch smoke-base");
    let run = create_run(
        &base,
        &repo,
        "SMOKE-GOAL: prove create-run, tasks, gate, submit, landing",
    );
    let run_id = run
        .get("id")
        .and_then(Json::as_str)
        .expect("run id")
        .to_owned();
    assert_eq!(
        run.get("state").and_then(Json::as_str),
        Some("running"),
        "new run state: {run:?}"
    );
    assert_eq!(
        run.get("base_branch").and_then(Json::as_str),
        Some("smoke-base"),
        "run base branch: {run:?}"
    );
    println!("    run {run_id} state={:?}", run.get("state"));
    write_note(
        &base,
        &repo,
        &format!("plans/{run_id}"),
        "Smoke plan",
        "SMOKE-PLAN-MARKER: create two disjoint files, merge, integrate, land.\n",
    );

    print_step("2", "add two implementer tasks");
    let task_one = add_task(&base, &run_id, "SMOKE-TASK-ONE add alpha.txt");
    let task_two = add_task(&base, &run_id, "SMOKE-TASK-TWO add beta.txt");
    let task_one_id = task_one
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let task_two_id = task_two
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_note(
        &base,
        &repo,
        &format!("tasks/{task_one_id}/spec"),
        "One spec",
        "SMOKE-SPEC-ONE: create alpha.txt with the word alpha.\n",
    );
    write_note(
        &base,
        &repo,
        &format!("tasks/{task_two_id}/spec"),
        "Two spec",
        "SMOKE-SPEC-TWO: create beta.txt with the word beta.\n",
    );
    let tasks = list_tasks(&base, &run_id);
    assert_eq!(tasks.len(), 2, "tasks after add: {tasks:?}");
    assert!(
        tasks
            .iter()
            .all(|task| task.get("role").and_then(Json::as_str) == Some("implementer")),
        "tasks: {tasks:?}"
    );
    assert!(
        tasks
            .iter()
            .all(|task| task.get("state").and_then(Json::as_str) == Some("ready")),
        "tasks: {tasks:?}"
    );
    assert!(
        tasks
            .iter()
            .all(|task| task.get("role").and_then(Json::as_str) != Some("integrator")),
        "integrator must not exist before both implementers merge: {tasks:?}"
    );
    println!("    tasks {task_one_id}, {task_two_id}");

    print_step(
        "3",
        "dispatch both implementers against the loopback fake host",
    );
    let dispatch_one = dispatch(&base, &task_one_id, &fake);
    let dispatch_two = dispatch(&base, &task_two_id, &fake);
    let session_one = dispatch_one
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let session_two = dispatch_two
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let worktree_one = dispatch_one
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let worktree_two = dispatch_two
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    assert_eq!(task_state(&base, &task_one_id), "running");
    assert_eq!(task_state(&base, &task_two_id), "running");

    print_step(
        "4",
        "verify plan and only this task's spec reached each prompt",
    );
    let prompt_one = fake.prompt_for(&session_one).expect("task one prompt");
    let prompt_two = fake.prompt_for(&session_two).expect("task two prompt");
    assert!(
        prompt_one.contains("SMOKE-PLAN-MARKER"),
        "task one prompt did not include the run plan: {prompt_one}"
    );
    assert!(
        prompt_one.contains("SMOKE-SPEC-ONE"),
        "task one prompt did not include its own spec: {prompt_one}"
    );
    assert!(
        !prompt_one.contains("SMOKE-SPEC-TWO"),
        "task one prompt leaked task two's spec: {prompt_one}"
    );
    assert!(
        prompt_two.contains("SMOKE-PLAN-MARKER"),
        "task two prompt did not include the run plan: {prompt_two}"
    );
    assert!(
        prompt_two.contains("SMOKE-SPEC-TWO"),
        "task two prompt did not include its own spec: {prompt_two}"
    );
    assert!(
        !prompt_two.contains("SMOKE-SPEC-ONE"),
        "task two prompt leaked task one's spec: {prompt_two}"
    );
    println!(
        "    prompts bounded: one={} bytes two={} bytes",
        prompt_one.len(),
        prompt_two.len()
    );

    print_step("5", "write agent files and let the daemon monitor submit");
    write_agent_file(&worktree_one, "alpha.txt", "alpha\n");
    write_agent_file(&worktree_two, "beta.txt", "beta\n");
    fake.release(&session_one);
    fake.release(&session_two);
    wait_task_state(&base, &task_one_id, "submitted", Duration::from_secs(60));
    wait_task_state(&base, &task_two_id, "submitted", Duration::from_secs(60));
    println!("    changesets accepted by the product submit path");

    print_step("6", "review and merge both implementers");
    approve_and_merge(&base, &task_one_id);
    approve_and_merge(&base, &task_two_id);
    println!("    both implementer branches merged into the run branch");

    print_step(
        "7",
        "integration gate: exactly one integrator, no duplicates",
    );
    wait_for(
        "the integration task to be queued",
        Duration::from_secs(30),
        || {
            list_tasks(&base, &run_id)
                .iter()
                .filter(|task| task.get("role").and_then(Json::as_str) == Some("integrator"))
                .count()
                == 1
        },
    );
    let tasks = list_tasks(&base, &run_id);
    let integrator = tasks
        .iter()
        .find(|task| task.get("role").and_then(Json::as_str) == Some("integrator"))
        .expect("integrator task")
        .clone();
    let integrator_id = integrator
        .get("id")
        .and_then(Json::as_str)
        .expect("integrator id")
        .to_owned();
    let integrator_created = integrator
        .get("created_at")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_owned();
    for task in &tasks {
        if task.get("role").and_then(Json::as_str) == Some("implementer") {
            let created = task.get("created_at").and_then(Json::as_str).unwrap_or("");
            assert!(
                created <= integrator_created.as_str(),
                "integrator was created before an implementer: {tasks:?}"
            );
        }
    }
    println!(
        "    integrator {integrator_id} state={:?}",
        integrator.get("state")
    );

    let retry = api(&base, "POST", &format!("/api/v1/runs/{run_id}/land"), None);
    assert_eq!(
        retry.status, 409,
        "landing with a pending integrator: {}",
        retry.body
    );
    assert!(
        retry.body.contains(&integrator_id),
        "landing conflict should name the integrator: {}",
        retry.body
    );
    let after_retry = list_tasks(&base, &run_id)
        .iter()
        .filter(|task| task.get("role").and_then(Json::as_str) == Some("integrator"))
        .count();
    assert_eq!(after_retry, 1, "landing retry duplicated the integrator");

    print_step("8", "run the integrator and land the run");
    // The scheduler dispatches integrators with the same agent name but the
    // dedicated integrator prompt. Mirror that here through the public dispatch
    // prompt field, because the loopback fake host is not a configured scheduler
    // host. The assertion below proves the integration instructions reach it.
    let integration_prompt = format!(
        "You are Kongchi's final integrator for run {run_id}. Task {integrator_id}: \
         wire entry points and verify the assembled run. Verify the assembled product, \
         not individual files. Read plans/{run_id} and the task handoff notes. Fix only \
         the wiring and missing glue; do not redesign systems. Run the repository's full \
         checks and all selftests. Write what you verified and changed to note \
         tasks/{integrator_id}/handoff, then submit."
    );
    let integration_dispatch =
        dispatch_with_prompt(&base, &integrator_id, &fake, Some(&integration_prompt));
    let integration_session = integration_dispatch
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let received_integration_prompt = fake
        .prompt_for(&integration_session)
        .expect("integrator prompt");
    assert!(
        received_integration_prompt.contains("final integrator")
            && received_integration_prompt.contains("Verify the assembled product"),
        "integrator instructions did not reach the dispatched session: {received_integration_prompt}"
    );
    let integration_worktree = integration_dispatch
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_agent_file(
        &integration_worktree,
        "INTEGRATION.md",
        "integration verified\n",
    );
    fake.release(&integration_session);
    wait_task_state(&base, &integrator_id, "submitted", Duration::from_secs(60));
    approve_and_merge(&base, &integrator_id);

    let landing = api(&base, "POST", &format!("/api/v1/runs/{run_id}/land"), None);
    expect_status(&landing, 200, "land run");
    let landing_json = parse_json(&landing.body).expect("landing JSON");
    assert_eq!(
        landing_json.at(&["run", "state"]).and_then(Json::as_str),
        Some("done"),
        "landing response: {landing_json:?}"
    );
    assert_eq!(
        landing_json.get("target_branch").and_then(Json::as_str),
        Some("smoke-base"),
        "landing response: {landing_json:?}"
    );
    let landed_head = landing_json
        .get("landed_head")
        .and_then(Json::as_str)
        .expect("landed head")
        .to_owned();
    assert_eq!(
        git(&repo, &["rev-parse", "smoke-base"]),
        landed_head,
        "target branch head after landing"
    );
    assert_eq!(git(&repo, &["show", "smoke-base:alpha.txt"]), "alpha");
    assert_eq!(git(&repo, &["show", "smoke-base:beta.txt"]), "beta");
    assert_eq!(
        git(&repo, &["show", "smoke-base:INTEGRATION.md"]),
        "integration verified"
    );
    let (_, run_after) = api_json(&base, "GET", &format!("/api/v1/runs/{run_id}"), None);
    assert_eq!(
        run_after.get("state").and_then(Json::as_str),
        Some("done"),
        "run state after landing: {run_after:?}"
    );
    println!("    landed {run_id} at {landed_head}; all three files present on smoke-base");

    print_step(
        "9",
        "edge case: cancel one task on a second run, landing stays truthful",
    );
    let edge_run = create_run(
        &base,
        &repo,
        "SMOKE-EDGE: cancelled task must not report landed",
    );
    let edge_run_id = edge_run
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let edge_one = add_task(&base, &edge_run_id, "SMOKE-EDGE-TASK-ONE");
    let edge_two = add_task(&base, &edge_run_id, "SMOKE-EDGE-TASK-TWO");
    let edge_one_id = edge_one
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let edge_two_id = edge_two
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let cancelled = api(
        &base,
        "PATCH",
        &format!("/api/v1/tasks/{edge_two_id}"),
        Some("{\"state\":\"cancelled\"}"),
    );
    expect_status(&cancelled, 200, "cancel the second edge task");
    let blocked = api(
        &base,
        "POST",
        &format!("/api/v1/runs/{edge_run_id}/land"),
        None,
    );
    assert_ne!(
        blocked.status, 200,
        "landing must not succeed while another task is unfinished: {}",
        blocked.body
    );
    let (_, edge_after) = api_json(&base, "GET", &format!("/api/v1/runs/{edge_run_id}"), None);
    assert_ne!(
        edge_after.get("state").and_then(Json::as_str),
        Some("done"),
        "run falsely reported done after a cancelled/unfinished task: {edge_after:?}"
    );
    println!(
        "    edge run {edge_run_id} stayed {:?}; landing returned {} ({})",
        edge_after.get("state").and_then(Json::as_str),
        blocked.status,
        blocked.body.trim()
    );

    print_step("10", "cancel-and-merge observation (audit area C overlap)");
    let cancelled_one = api(
        &base,
        "PATCH",
        &format!("/api/v1/tasks/{edge_one_id}"),
        Some("{\"state\":\"cancelled\"}"),
    );
    expect_status(&cancelled_one, 200, "cancel the first edge task");
    let edge_three = add_task(&base, &edge_run_id, "SMOKE-EDGE-TASK-THREE");
    let edge_three_id = edge_three
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let three_dispatch = dispatch(&base, &edge_three_id, &fake);
    let three_session = three_dispatch
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let three_worktree = three_dispatch
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_agent_file(&three_worktree, "edge.txt", "edge\n");
    fake.release(&three_session);
    wait_task_state(&base, &edge_three_id, "submitted", Duration::from_secs(60));
    approve_and_merge(&base, &edge_three_id);
    let edge_landing = api(
        &base,
        "POST",
        &format!("/api/v1/runs/{edge_run_id}/land"),
        None,
    );
    let (_, edge_landing_run) =
        api_json(&base, "GET", &format!("/api/v1/runs/{edge_run_id}"), None);
    let edge_terminal = edge_landing_run
        .get("state")
        .and_then(Json::as_str)
        .unwrap_or("<missing>")
        .to_owned();
    let edge_false_landing = edge_landing.status == 200 || edge_terminal == "done";
    if edge_false_landing {
        let warning = format!(
            "multi-task run {edge_run_id} landed as {edge_terminal} with one merged + two \
             cancelled tasks and no integrator (HTTP {}): {}",
            edge_landing.status,
            edge_landing.body.trim()
        );
        println!("    WARN: {warning}");
        if std::env::var("KONGCHI_E2E_STRICT_EDGE").is_ok_and(|value| value == "1") {
            panic!("{warning}");
        }
    } else {
        println!(
            "    OK: gate refused the cancelled/merged mix with HTTP {} (run state \
             {edge_terminal}): {}",
            edge_landing.status,
            edge_landing.body.trim()
        );
    }

    wait_for(
        "all agent sessions to be deleted",
        Duration::from_secs(10),
        || fake.delete_count() >= 4,
    );
    assert!(
        fake.delete_count() >= 4,
        "expected the monitor to delete every agent session, saw {} deletions\n{}",
        fake.delete_count(),
        daemon_logs(&root.path)
    );
    if edge_false_landing {
        println!(
            "RESULT: happy path PASS; edge WARN. Run {run_id} landed truthfully, but edge \
             run {edge_run_id} was observed in state {edge_terminal} after a false landing. \
             That is the area C gate defect recorded above, not an area F pass."
        );
    } else {
        println!(
            "PASS: run {run_id} landed truthfully; edge run {edge_run_id} did not falsely \
             report done"
        );
    }
    println!("logs: {}", root.path.join("logs").display());
}

// ---------------------------------------------------------------------------
// Gauntlet: dependencies, scope retention, crash recovery, target movement,
// archive behavior, and a cancel/merge race.
// ---------------------------------------------------------------------------

const E2E_GAUNTLET_ENV: &str = "KONGCHI_E2E_GAUNTLET";

fn e2e_gauntlet_enabled() -> bool {
    std::env::var(E2E_GAUNTLET_ENV)
        .is_ok_and(|value| matches!(value.as_str(), "1" | "true" | "yes"))
}

#[test]
fn e2e_gauntlet_dependencies_crash_archive_race() {
    if !e2e_gauntlet_enabled() {
        eprintln!(
            "SKIP e2e_gauntlet_dependencies_crash_archive_race: opt-in; set {E2E_GAUNTLET_ENV}=1."
        );
        return;
    }
    let Some(_) = kongchi_binary() else {
        panic!(
            "{E2E_GAUNTLET_ENV}=1 but the Kongchi binary is unavailable; run through \
             cargo test or set KONGCHI_BIN."
        );
    };

    let root = SmokeRoot::create();
    println!("gauntlet root: {}", root.path.display());
    let repo = make_repo(&root.path);
    write_config(&root.path);
    let fake = FakeHost::start();
    println!("fake OpenCode host: {}", fake.base);
    let mut daemon = start_daemon(&root.path, &repo);
    let mut base = daemon.base.clone();
    println!("daemon: {base}");

    print_step("G1", "dependency chain and overlapping scope");
    let chain_run = create_run(&base, &repo, "GAUNTLET-CHAIN: dependencies + shared scope");
    let chain_run_id = chain_run
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_note(
        &base,
        &repo,
        &format!("plans/{chain_run_id}"),
        "Gauntlet chain",
        "GAUNTLET-CHAIN: create shared/one.txt, shared/two.txt, other/three.txt in order.\n",
    );
    let chain_one = add_task_full(
        &base,
        &chain_run_id,
        "GAUNTLET-CHAIN one",
        &["shared"],
        &[],
        60,
        1.0,
    );
    let chain_one_id = chain_one
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let chain_two = add_task_full(
        &base,
        &chain_run_id,
        "GAUNTLET-CHAIN two",
        &["shared"],
        &[&chain_one_id],
        50,
        1.0,
    );
    let chain_two_id = chain_two
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let chain_three = add_task_full(
        &base,
        &chain_run_id,
        "GAUNTLET-CHAIN three",
        &["other"],
        &[&chain_two_id],
        40,
        1.0,
    );
    let chain_three_id = chain_three
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();

    let sessions_before = fake.session_count();
    let premature = try_dispatch(&base, &chain_two_id, &fake);
    assert_eq!(
        premature.status, 409,
        "dependent task dispatched before its dependency merged: {}",
        premature.body
    );
    assert_eq!(
        fake.session_count(),
        sessions_before,
        "a refused dependency dispatch created an agent session"
    );
    println!("    premature dependent dispatch refused with 409");

    let one = dispatch(&base, &chain_one_id, &fake);
    let one_session = one
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let one_worktree = one
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_agent_file(&one_worktree, "shared/one.txt", "one\n");
    fake.release(&one_session);
    wait_task_state(&base, &chain_one_id, "submitted", Duration::from_secs(60));
    approve_and_merge(&base, &chain_one_id);

    let two = dispatch(&base, &chain_two_id, &fake);
    let two_session = two
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let two_worktree = two
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_agent_file(&two_worktree, "shared/two.txt", "two\n");
    fake.release(&two_session);
    wait_task_state(&base, &chain_two_id, "submitted", Duration::from_secs(60));
    approve_and_merge(&base, &chain_two_id);

    let three = dispatch(&base, &chain_three_id, &fake);
    let three_session = three
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let three_worktree = three
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_agent_file(&three_worktree, "other/three.txt", "three\n");
    fake.release(&three_session);
    wait_task_state(&base, &chain_three_id, "submitted", Duration::from_secs(60));
    approve_and_merge(&base, &chain_three_id);
    wait_for(
        "one integration task after the chain merges",
        Duration::from_secs(30),
        || {
            list_tasks(&base, &chain_run_id)
                .iter()
                .filter(|task| task.get("role").and_then(Json::as_str) == Some("integrator"))
                .count()
                == 1
        },
    );
    println!("    chain merged and exactly one integrator was queued");

    print_step(
        "G2",
        "blocked changeset retains scope; cancelled dependency stays unmet",
    );
    let retain_run = create_run(&base, &repo, "GAUNTLET-RETAIN: blocked scope + dependency");
    let retain_run_id = retain_run
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let blocker = add_task_full(
        &base,
        &retain_run_id,
        "GAUNTLET-RETAIN blocker",
        &["retained"],
        &[],
        70,
        1.0,
    );
    let blocker_id = blocker.get("id").and_then(Json::as_str).unwrap().to_owned();
    let waiter = add_task_full(
        &base,
        &retain_run_id,
        "GAUNTLET-RETAIN waiter",
        &["retained"],
        &[],
        60,
        1.0,
    );
    let waiter_id = waiter.get("id").and_then(Json::as_str).unwrap().to_owned();
    let dependent = add_task_full(
        &base,
        &retain_run_id,
        "GAUNTLET-RETAIN dependent",
        &["dependency"],
        &[&blocker_id],
        50,
        1.0,
    );
    let dependent_id = dependent
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();

    let blocker_dispatch = dispatch(&base, &blocker_id, &fake);
    let blocker_session = blocker_dispatch
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let blocker_worktree = blocker_dispatch
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_agent_file(&blocker_worktree, "retained/blocker.txt", "blocked\n");
    fake.release(&blocker_session);
    wait_task_state(&base, &blocker_id, "submitted", Duration::from_secs(60));
    let block = api(
        &base,
        "PATCH",
        &format!("/api/v1/tasks/{blocker_id}"),
        Some("{\"state\":\"blocked\"}"),
    );
    expect_status(&block, 200, "block the task with an unmerged changeset");

    let sessions_before = fake.session_count();
    let scope_refused = try_dispatch(&base, &waiter_id, &fake);
    assert_eq!(
        scope_refused.status, 409,
        "overlapping task dispatched while a blocked task retained scope: {}",
        scope_refused.body
    );
    let dependency_refused = try_dispatch(&base, &dependent_id, &fake);
    assert_eq!(
        dependency_refused.status, 409,
        "dependent task dispatched while its dependency was blocked: {}",
        dependency_refused.body
    );
    assert_eq!(
        fake.session_count(),
        sessions_before,
        "refused scope/dependency dispatch created an agent session"
    );

    let cancel_blocker = api(
        &base,
        "PATCH",
        &format!("/api/v1/tasks/{blocker_id}"),
        Some("{\"state\":\"cancelled\"}"),
    );
    expect_status(&cancel_blocker, 200, "cancel the blocking task");
    let waiter_dispatch = dispatch(&base, &waiter_id, &fake);
    let waiter_session = waiter_dispatch
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let waiter_worktree = waiter_dispatch
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_agent_file(&waiter_worktree, "retained/waiter.txt", "waited\n");
    fake.release(&waiter_session);
    wait_task_state(&base, &waiter_id, "submitted", Duration::from_secs(60));
    approve_and_merge(&base, &waiter_id);
    let dependent_after = try_dispatch(&base, &dependent_id, &fake);
    assert_eq!(
        dependent_after.status, 409,
        "cancelled dependency satisfied an explicit dependency edge: {}",
        dependent_after.body
    );
    let cancel_dependent = api(
        &base,
        "PATCH",
        &format!("/api/v1/tasks/{dependent_id}"),
        Some("{\"state\":\"cancelled\"}"),
    );
    expect_status(&cancel_dependent, 200, "cancel the dependent task");
    println!("    blocked scope retained; cancel released it; cancelled dependency stayed unmet");

    print_step(
        "G2b",
        "concurrent overlapping dispatch claims exactly one task",
    );
    let scope_race_run = create_run(&base, &repo, "GAUNTLET-SCOPE-RACE: concurrent claim");
    let scope_race_run_id = scope_race_run
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let scope_left = add_task_full(
        &base,
        &scope_race_run_id,
        "GAUNTLET-SCOPE-RACE left",
        &["scope-race"],
        &[],
        60,
        1.0,
    );
    let scope_left_id = scope_left
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let scope_right = add_task_full(
        &base,
        &scope_race_run_id,
        "GAUNTLET-SCOPE-RACE right",
        &["scope-race"],
        &[],
        50,
        1.0,
    );
    let scope_right_id = scope_right
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let claim_barrier = Arc::new(Barrier::new(2));
    let left_barrier = claim_barrier.clone();
    let left_base = base.clone();
    let left_fake = fake.clone();
    let left_id = scope_left_id.clone();
    let left = thread::spawn(move || {
        left_barrier.wait();
        try_dispatch(&left_base, &left_id, &left_fake).status
    });
    let right_barrier = claim_barrier.clone();
    let right_base = base.clone();
    let right_fake = fake.clone();
    let right_id = scope_right_id.clone();
    let right = thread::spawn(move || {
        right_barrier.wait();
        try_dispatch(&right_base, &right_id, &right_fake).status
    });
    let left_status = left.join().expect("left dispatch thread");
    let right_status = right.join().expect("right dispatch thread");
    let claimed = usize::from(left_status == 202) + usize::from(right_status == 202);
    assert_eq!(
        claimed, 1,
        "overlapping concurrent dispatch claimed {claimed} tasks: left={left_status}, right={right_status}"
    );
    for task_id in [&scope_left_id, &scope_right_id] {
        let cancel = api(
            &base,
            "PATCH",
            &format!("/api/v1/tasks/{task_id}"),
            Some("{\"state\":\"cancelled\"}"),
        );
        expect_status(&cancel, 200, "cancel scope-race task");
    }
    println!(
        "    concurrent overlapping dispatch: left={left_status}, right={right_status}, exactly one claimed"
    );

    print_step("G3", "kill the daemon during a running session and recover");
    let crash_run = create_run(&base, &repo, "GAUNTLET-CRASH: recovery after SIGKILL");
    let crash_run_id = crash_run
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let crash_task = add_task_full(
        &base,
        &crash_run_id,
        "GAUNTLET-CRASH task",
        &["crash"],
        &[],
        50,
        1.0,
    );
    let crash_task_id = crash_task
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let crash_dispatch = dispatch(&base, &crash_task_id, &fake);
    let crash_session = crash_dispatch
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let crash_worktree = crash_dispatch
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_agent_file(&crash_worktree, "crash/pending.txt", "pending\n");
    assert_eq!(task_state(&base, &crash_task_id), "running");
    fake.forget(&crash_session);
    let sessions_before_restart = fake.session_count();

    daemon.stop();
    daemon = start_daemon(&root.path, &repo);
    base = daemon.base.clone();
    wait_for(
        "recovery to stop the orphaned running task",
        Duration::from_secs(30),
        || {
            matches!(
                task_state(&base, &crash_task_id).as_str(),
                "blocked" | "ready" | "cancelled"
            )
        },
    );
    assert_eq!(
        fake.session_count(),
        sessions_before_restart,
        "recovery dispatched a new agent session for a dead host session"
    );
    println!(
        "    daemon restarted; orphan task {crash_task_id} is {} with no new session",
        task_state(&base, &crash_task_id)
    );

    print_step(
        "G4",
        "move the target branch during a run; land adapts and preserves both sides",
    );
    let move_run = create_run(&base, &repo, "GAUNTLET-MOVE: target branch movement");
    let move_run_id = move_run
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let move_task = add_task_full(
        &base,
        &move_run_id,
        "GAUNTLET-MOVE task",
        &["land"],
        &[],
        50,
        1.0,
    );
    let move_task_id = move_task
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let move_dispatch = dispatch(&base, &move_task_id, &fake);
    let move_session = move_dispatch
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let move_worktree = move_dispatch
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_agent_file(&move_worktree, "land/move.txt", "move\n");
    fake.release(&move_session);
    wait_task_state(&base, &move_task_id, "submitted", Duration::from_secs(60));
    approve_and_merge(&base, &move_task_id);
    let old_head = git(&repo, &["rev-parse", "smoke-base"]);
    fs::write(repo.join("external.txt"), "external\n").expect("write external file");
    git(&repo, &["add", "external.txt"]);
    git(&repo, &["commit", "-q", "-m", "move the target branch"]);
    let moved_head = git(&repo, &["rev-parse", "smoke-base"]);
    assert_ne!(old_head, moved_head);
    // The target keeps moving while a run is in flight, so landing adapts:
    // it fast-forwards or creates a merge commit joining the two instead of
    // refusing (see advance_target_branch and its unit tests).
    let landing = api(
        &base,
        "POST",
        &format!("/api/v1/runs/{move_run_id}/land"),
        None,
    );
    expect_status(&landing, 200, "land after the target branch moved");
    assert_eq!(
        run_state(&base, &move_run_id),
        "done",
        "a successful landing must mark the run done"
    );
    // The landing merge joins the external commit and the run's work.
    assert_eq!(
        git(&repo, &["show", "smoke-base:external.txt"]),
        "external",
        "the external commit was lost by the landing merge"
    );
    assert_eq!(
        git(&repo, &["show", "smoke-base:land/move.txt"]),
        "move",
        "the run's file was lost by the landing merge"
    );
    println!("    moved target landed via merge; both sides preserved");

    print_step(
        "G5",
        "archive visibility and destructive-delete restore refusal",
    );
    let gone = api(
        &base,
        "DELETE",
        &format!("/api/v1/runs/{move_run_id}"),
        Some("{}"),
    );
    expect_status(&gone, 200, "delete a landed run");
    let missing = api(&base, "GET", &format!("/api/v1/runs/{move_run_id}"), None);
    assert_eq!(
        missing.status, 404,
        "deleted run still visible: {}",
        missing.body
    );
    let archive = archive_get(&base, &repo);
    let archived_run = archive
        .get("runs")
        .and_then(Json::as_array)
        .unwrap_or(&[])
        .iter()
        .any(|entry| entry.at(&["run", "id"]).and_then(Json::as_str) == Some(move_run_id.as_str()));
    assert!(
        archived_run,
        "deleted run missing from the archive: {archive:?}"
    );
    let restore = restore_archive(&base, "run", &move_run_id);
    assert_eq!(
        restore.status, 409,
        "destructive-delete run was restored: {}",
        restore.body
    );
    let still_missing = api(&base, "GET", &format!("/api/v1/runs/{move_run_id}"), None);
    assert_eq!(
        still_missing.status, 404,
        "refused restore made the run visible"
    );
    println!("    archive listed the deleted run; restore was refused");

    print_step("G6", "race cancel against merge");
    let race_run = create_run(&base, &repo, "GAUNTLET-RACE: cancel versus merge");
    let race_run_id = race_run
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let race_task = add_task_full(
        &base,
        &race_run_id,
        "GAUNTLET-RACE task",
        &["race"],
        &[],
        50,
        1.0,
    );
    let race_task_id = race_task
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let race_dispatch = dispatch(&base, &race_task_id, &fake);
    let race_session = race_dispatch
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let race_worktree = race_dispatch
        .at(&["worktree", "path"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    write_agent_file(&race_worktree, "race/result.txt", "race\n");
    fake.release(&race_session);
    wait_task_state(&base, &race_task_id, "submitted", Duration::from_secs(60));
    approve_task(&base, &race_task_id);

    let barrier = Arc::new(Barrier::new(2));
    let cancel_base = base.clone();
    let cancel_task_id = race_task_id.clone();
    let cancel_barrier = barrier.clone();
    let cancel = thread::spawn(move || {
        cancel_barrier.wait();
        api(
            &cancel_base,
            "PATCH",
            &format!("/api/v1/tasks/{cancel_task_id}"),
            Some("{\"state\":\"cancelled\"}"),
        )
        .status
    });
    barrier.wait();
    let merge = api(
        &base,
        "POST",
        &format!("/api/v1/tasks/{race_task_id}/merge"),
        None,
    );
    let cancel_status = cancel.join().expect("cancel thread");
    let successes = usize::from(cancel_status == 200) + usize::from(merge.status == 200);
    assert_eq!(
        successes, 1,
        "cancel/merge race was not atomic: cancel={cancel_status}, merge={}; {}",
        merge.status, merge.body
    );
    let final_state = task_state(&base, &race_task_id);
    assert!(
        matches!(final_state.as_str(), "merged" | "cancelled"),
        "cancel/merge race left task in {final_state}"
    );
    println!(
        "    race resolved atomically: cancel={cancel_status}, merge={}, state={final_state}",
        merge.status
    );

    print_step(
        "G7",
        "no-change implementer submits intact work without blind retry",
    );
    let noop_run = create_run(&base, &repo, "GAUNTLET-NOOP: no-change finish");
    let noop_run_id = noop_run
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let noop_task = add_task_full(
        &base,
        &noop_run_id,
        "GAUNTLET-NOOP task",
        &["noop"],
        &[],
        50,
        1.0,
    );
    let noop_task_id = noop_task
        .get("id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let created_before = fake.created_count();
    let noop_dispatch = dispatch(&base, &noop_task_id, &fake);
    let noop_session = noop_dispatch
        .get("session_id")
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    assert_eq!(fake.created_count(), created_before + 1);
    fake.release(&noop_session);
    // A no-change finish is a valid submission: the intact worktree becomes a
    // changeset and the task enters verification (submit_work treats a clean
    // worktree as a submission outcome, not a failure). It must not cycle
    // back into a new agent session.
    wait_task_state(&base, &noop_task_id, "submitted", Duration::from_secs(30));
    thread::sleep(Duration::from_secs(3));
    assert_eq!(
        task_state(&base, &noop_task_id),
        "submitted",
        "no-change task left the submitted state"
    );
    assert_eq!(
        fake.created_count(),
        created_before + 1,
        "no-change task was retried with a new agent session"
    );
    println!("    no-change finish submitted intact work without a retry");

    println!(
        "PASS: gauntlet completed; logs: {}",
        root.path.join("logs").display()
    );
}

// ---------------------------------------------------------------------------
// Harness self-tests (run without the Kongchi binary).
// ---------------------------------------------------------------------------

#[test]
fn json_parser_round_trips_daemon_shapes() {
    let value = parse_json(
        "{\"data\":{\"id\":\"ses_1\",\"time\":{\"idle\":20},\"arr\":[1,true,null,\"x\\n\"]}}",
    )
    .expect("parse");
    assert_eq!(
        value.at(&["data", "id"]).and_then(Json::as_str),
        Some("ses_1")
    );
    assert_eq!(
        value.at(&["data", "time", "idle"]).and_then(Json::as_f64),
        Some(20.0)
    );
    assert_eq!(
        value
            .at(&["data", "arr"])
            .and_then(Json::as_array)
            .map(|a| a.len()),
        Some(4)
    );
    assert_eq!(
        value
            .at(&["data", "arr"])
            .and_then(Json::as_array)
            .and_then(|items| items[3].as_str()),
        Some("x\n")
    );
    assert!(parse_json("{\"bad\": }").is_none());
}

#[test]
fn fake_host_answers_the_daemon_client_shape() {
    let fake = FakeHost::start();
    let created = api(&fake.base, "POST", "/api/session", Some("{}"));
    assert_eq!(created.status, 201);
    let value = parse_json(&created.body).expect("session JSON");
    let session = value
        .at(&["data", "id"])
        .and_then(Json::as_str)
        .unwrap()
        .to_owned();
    let prompt = api(
        &fake.base,
        "POST",
        &format!("/api/session/{session}/prompt"),
        Some("{\"text\":\"hello\\nworld\",\"delivery\":\"queue\"}"),
    );
    assert_eq!(prompt.status, 200);
    assert_eq!(fake.prompt_for(&session).as_deref(), Some("hello\nworld"));
    let busy = parse_json(&api(&fake.base, "GET", &format!("/api/session/{session}"), None).body)
        .expect("busy JSON");
    assert_eq!(
        busy.at(&["data", "time", "idle"]).and_then(Json::as_f64),
        Some(0.0)
    );
    fake.release(&session);
    let idle = parse_json(&api(&fake.base, "GET", &format!("/api/session/{session}"), None).body)
        .expect("idle JSON");
    assert_eq!(
        idle.at(&["data", "time", "idle"]).and_then(Json::as_f64),
        Some(20.0)
    );
    let deleted = api(
        &fake.base,
        "DELETE",
        &format!("/api/session/{session}"),
        None,
    );
    assert_eq!(deleted.status, 204);
    assert_eq!(fake.delete_count(), 1);
}
