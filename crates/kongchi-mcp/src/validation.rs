//! Self-contained validation helpers for MCP tool arguments.
//!
//! Every cap here is enforced at the MCP boundary, before arguments reach
//! the store or a spawned process, so malformed, oversized, or
//! non-finite values are rejected with an explicit parameter error instead
//! of failing opaquely downstream or silently disabling a policy (e.g. a
//! budget cap that never trips against infinity).
//!
//! The helpers are deliberately dependency-free (no new crates): they use
//! only `serde_json` and `std`, and callers map the `String` errors onto
//! their own error types (`McpError::invalid_params` or the messaging
//! string errors).

use serde_json::Value;

/// Operator-bridge message body cap, mirroring `user_message`.
pub const MAX_OPERATOR_BODY_CHARS: usize = 4_000;
/// Serialized `data` payload cap for operator messages, mirroring the
/// note-body limit (`NOTE_BODY_MAX_BYTES` in the store).
pub const MAX_OPERATOR_DATA_BYTES: usize = 8 * 1024;
/// Agent-message body cap, mirroring `Messaging::send` (16 KiB).
pub const MAX_AGENT_BODY_BYTES: usize = 16 * 1024;
/// Shell command cap; oversized commands fail opaquely at spawn time
/// (ARG_MAX) without this boundary check.
pub const MAX_SHELL_COMMAND_BYTES: usize = 64 * 1024;
/// Sanity ceiling for run/task budgets in USD.
pub const MAX_BUDGET_USD: f64 = 10_000.0;
/// Scheduling priority ceiling; negative or astronomically high values
/// silently distort scheduler order.
pub const MAX_PRIORITY: i64 = 1_000;
/// Evidence display-name cap (MC-05); names are rendered in human and
/// reviewer views.
pub const MAX_EVIDENCE_NAME_CHARS: usize = 200;
/// Documented message-kind vocabulary (MC-07).
pub const MESSAGE_KINDS: [&str; 4] = ["note", "question", "answer", "handoff"];

/// Reject a string longer than `max` characters.
pub fn check_max_chars(value: &str, max: usize, field: &str) -> Result<(), String> {
    if value.chars().count() > max {
        Err(format!("{field} must be {max} characters or fewer"))
    } else {
        Ok(())
    }
}

/// Reject a string longer than `max` bytes.
pub fn check_max_bytes(value: &str, max: usize, field: &str) -> Result<(), String> {
    if value.len() > max {
        Err(format!("{field} exceeds {max} bytes"))
    } else {
        Ok(())
    }
}

/// MC-01: operator-message body cap.
pub fn validate_operator_body(body: &str) -> Result<(), String> {
    check_max_chars(body, MAX_OPERATOR_BODY_CHARS, "operator message body")
}

/// MC-01: the structured `data` payload must be bounded and contain no
/// non-finite numbers. serde_json 1.0.154 rejects overflow float
/// literals (e.g. `1e400`) at parse time with `NumberOutOfRange`, and
/// programmatic non-finite floats collapse to `Value::Null` via
/// `Number::from_f64`; `check_finite_numbers` additionally guards
/// programmatically-built values (nested included) so a non-finite
/// number can never be stored verbatim.
pub fn validate_operator_data(data: &Value) -> Result<(), String> {
    let serialized = serde_json::to_string(data)
        .map_err(|error| format!("data could not be serialized: {error}"))?;
    check_max_bytes(&serialized, MAX_OPERATOR_DATA_BYTES, "data payload")?;
    check_finite_numbers(data, "data")
}

/// MC-03: budgets must be finite, non-negative, and within a sane ceiling;
/// `f64::max` passes `inf` through, which silently disables budget checks.
pub fn validate_budget_usd(budget: f64) -> Result<(), String> {
    if !budget.is_finite() {
        return Err("budget_usd must be a finite number".into());
    }
    if budget < 0.0 {
        return Err("budget_usd must not be negative".into());
    }
    if budget > MAX_BUDGET_USD {
        return Err(format!(
            "budget_usd must be {MAX_BUDGET_USD} USD or less (use 0 to disable the cap)"
        ));
    }
    Ok(())
}

/// MC-04: risk allowlist, matching `run_create` and the daemon HTTP path.
pub fn validate_risk(risk: &str) -> Result<(), String> {
    match risk {
        "low" | "medium" | "high" => Ok(()),
        _ => Err("risk must be low, medium, or high".into()),
    }
}

/// MC-04: bound scheduling priority to a sane range.
pub fn validate_priority(priority: i64) -> i64 {
    priority.clamp(0, MAX_PRIORITY)
}

/// MC-06/MC-07: keep the message-kind vocabulary controlled so downstream
/// kind-branching consumers see a fixed set of values.
pub fn validate_message_kind(kind: &str) -> Result<(), String> {
    if MESSAGE_KINDS.contains(&kind) {
        Ok(())
    } else {
        Err("kind must be one of: note, question, answer, handoff".into())
    }
}

/// V2-11 (PA-04): note-path ownership namespace for agent sessions. The
/// `tasks/` and `plans/` namespaces are reserved per owner: an agent may
/// write `tasks/<own-task-id>/...` and `plans/<own-run-id>/...` (which
/// covers each task's own `handoff`/`spec` notes), so one agent cannot
/// forge or overwrite another task's handoff. Every other prefix is shared
/// knowledge (e.g. `build/`, `design/`, `notes/`) and stays open. Operator
/// and human sessions keep full freedom and skip this check at the call
/// site.
pub fn validate_note_path_namespace(
    path: &str,
    task_id: Option<&str>,
    run_id: Option<&str>,
) -> Result<(), String> {
    let mut segments = path.split('/');
    match (segments.next(), segments.next()) {
        (Some("tasks"), Some(owner)) => match task_id {
            Some(task_id) if owner == task_id => Ok(()),
            _ => Err(format!(
                "note path {path} must live under tasks/<your task id>/ \
                 (the tasks/ namespace is reserved per task)"
            )),
        },
        (Some("plans"), Some(owner)) => match run_id {
            Some(run_id) if owner == run_id => Ok(()),
            _ => Err(format!(
                "note path {path} must live under plans/<your run id>/ \
                 (the plans/ namespace is reserved per run)"
            )),
        },
        // Shared prefixes and top-level note names stay open.
        _ => Ok(()),
    }
}

/// MC-05: evidence display names are rendered in human/reviewer views, so
/// keep them short, map whitespace control characters (\t, \n, \r, \u{000C})
/// to spaces to preserve word separation, strip any other control
/// characters, and trim. Falls back to `image` when nothing usable remains.
pub fn sanitize_evidence_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|character| match character {
            '\t' | '\n' | '\r' | '\u{000C}' => ' ',
            other => other,
        })
        .filter(|character| !character.is_control())
        .take(MAX_EVIDENCE_NAME_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "image".to_owned()
    } else {
        cleaned.to_owned()
    }
}

/// MC-08: bound shell commands at the MCP boundary so oversized commands
/// are rejected with an explicit parameter error instead of failing at
/// spawn time with an opaque OS-level error.
pub fn validate_shell_command(command: &str) -> Result<(), String> {
    check_max_bytes(command, MAX_SHELL_COMMAND_BYTES, "shell command")
}

/// WEB-006 (audit pass #2): minimum length for MCP bearer tokens. The
/// token is the sole boundary for `/mcp` and `/api/v1/mcp/sessions`
/// (machine clients bypass browser CSRF signals by design), so weak
/// tokens must be rejected at issuance/startup rather than brute-forced
/// on the LAN.
pub const MIN_MCP_TOKEN_CHARS: usize = 32;
/// Minimum Shannon entropy per character for MCP bearer tokens: 3.0
/// bits/char, i.e. at least 8 equally-used distinct characters (a
/// periodic "abcdefgh..." token scores exactly log2(8) = 3.0; shorter
/// patterns score lower and are rejected). WEB-006 asks for ~32
/// characters or >= 128 bits; the plug-in entropy estimator
/// underestimates finite samples by ~(m-1)/(2n ln 2) bits/char, so a
/// 3.0 floor over the 32-character minimum corresponds to >= ~105 true
/// bits even in the worst case, and genuinely random tokens (true
/// entropy 4.0+ bits/char) measure ~3.6-4.0 and pass with margin.
pub const MIN_MCP_TOKEN_ENTROPY_PER_CHAR: f64 = 3.0;

/// WEB-006: validate the strength of an MCP bearer token before it is
/// accepted for the daemon's MCP endpoints. Enforces a length floor and
/// a Shannon-entropy floor so short or low-entropy tokens (`"x"`,
/// `"password"`, `"abcabc..."`) cannot guard `/mcp`. Surrounding
/// whitespace is trimmed before the checks.
pub fn validate_mcp_token_strength(token: &str) -> Result<(), String> {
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

/// Generate a strong MCP bearer token for daemon issuance: 2x UUIDv4 hex
/// (64 characters, ~244 bits), matching the console control-token
/// pattern. Pairs with [`validate_mcp_token_strength`].
pub fn generate_mcp_token() -> String {
    let mut token = uuid::Uuid::new_v4().simple().to_string();
    token.push_str(&uuid::Uuid::new_v4().simple().to_string());
    token
}

/// Shannon entropy per character of `value`, in bits. Measures character
/// diversity, not positional randomness; it is a cheap floor, not a
/// proof of randomness, which is why the length floor also applies.
fn shannon_entropy_per_char(value: &str) -> f64 {
    let mut counts: std::collections::HashMap<char, usize> = std::collections::HashMap::new();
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

fn check_finite_numbers(value: &Value, field: &str) -> Result<(), String> {
    match value {
        Value::Number(number) => {
            if let Some(float) = number.as_f64() {
                if !float.is_finite() {
                    return Err(format!("{field} contains a non-finite number"));
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                check_finite_numbers(item, field)?;
            }
            Ok(())
        }
        Value::Object(entries) => {
            for item in entries.values() {
                check_finite_numbers(item, field)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// SHA-256 of `bytes`, hex-encoded. Pure `std` implementation so the MCP
/// crate can fill the evidence `output_sha256` field without adding a
/// dependency (supply-chain lane constraint: no new crates).
pub fn sha256_hex(bytes: &[u8]) -> String {
    const ROUND_CONSTANTS: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    // Explicit u32 annotation: the compression loop's rotate/wrapping_add
    // chain otherwise leaves the destructured words as ambiguous integers.
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    // Pad: 0x80, then zeros until 56 mod 64, then the 64-bit big-endian
    // bit length.
    let mut message = bytes.to_vec();
    let bit_length = (bytes.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_length.to_be_bytes());

    for block in message.chunks(64) {
        let mut schedule = [0u32; 64];
        for (index, chunk) in block.chunks(4).enumerate() {
            schedule[index] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for index in 16..64 {
            let previous = schedule[index - 15];
            let second_last = schedule[index - 2];
            let sigma0 = previous.rotate_right(7) ^ previous.rotate_right(18) ^ (previous >> 3);
            let sigma1 =
                second_last.rotate_right(17) ^ second_last.rotate_right(19) ^ (second_last >> 10);
            schedule[index] = schedule[index - 16]
                .wrapping_add(sigma0)
                .wrapping_add(schedule[index - 7])
                .wrapping_add(sigma1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for index in 0..64 {
            let big_sigma1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(big_sigma1)
                .wrapping_add(choose)
                .wrapping_add(ROUND_CONSTANTS[index])
                .wrapping_add(schedule[index]);
            let big_sigma0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = big_sigma0.wrapping_add(majority);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    state.iter().map(|word| format!("{word:08x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // A multi-block message (> 64 bytes) exercises the padding loop.
        let long = "a".repeat(1_000_000);
        assert_eq!(sha256_hex(long.as_bytes()).len(), 64);
    }

    #[test]
    fn budget_rejects_non_finite_and_absurd_values() {
        assert!(validate_budget_usd(f64::INFINITY).is_err());
        assert!(validate_budget_usd(f64::NAN).is_err());
        assert!(validate_budget_usd(-1.0).is_err());
        // `1e400` is out of f64 literal range; overflow via in-range
        // operands still exercises the infinity-rejection path.
        let absurd = 1e308_f64 * 1e10_f64;
        assert!(validate_budget_usd(absurd).is_err());
        assert!(validate_budget_usd(MAX_BUDGET_USD + 1.0).is_err());
        assert!(validate_budget_usd(0.0).is_ok());
        assert!(validate_budget_usd(0.45).is_ok());
        assert!(validate_budget_usd(MAX_BUDGET_USD).is_ok());
    }

    #[test]
    fn risk_and_kind_allowlists() {
        assert!(validate_risk("low").is_ok());
        assert!(validate_risk("medium").is_ok());
        assert!(validate_risk("high").is_ok());
        assert!(validate_risk("URGENT!!").is_err());
        assert!(validate_risk("").is_err());

        for kind in MESSAGE_KINDS {
            assert!(validate_message_kind(kind).is_ok());
        }
        assert!(validate_message_kind("bug").is_err());
        assert!(validate_message_kind("Note").is_err());
    }

    #[test]
    fn priority_is_clamped() {
        assert_eq!(validate_priority(-5), 0);
        assert_eq!(validate_priority(50), 50);
        assert_eq!(validate_priority(9_000_000_000_000_000_000), MAX_PRIORITY);
    }

    #[test]
    fn note_path_namespace_reserves_tasks_and_plans_per_owner() {
        // V2-11: an agent may use its own task/run namespaces and any
        // shared prefix, but not another task's or run's namespace.
        let task = Some("tsk_agent");
        let run = Some("run_1");
        assert!(validate_note_path_namespace("tasks/tsk_agent/handoff", task, run).is_ok());
        assert!(validate_note_path_namespace("tasks/tsk_agent/spec", task, run).is_ok());
        assert!(validate_note_path_namespace("plans/run_1/plan", task, run).is_ok());
        assert!(validate_note_path_namespace("build/commands", task, run).is_ok());
        assert!(validate_note_path_namespace("notes/tsk_agent/scratch", task, run).is_ok());
        assert!(validate_note_path_namespace("tasks/tsk_inTEGRATOR/handoff", task, run).is_err());
        assert!(validate_note_path_namespace("plans/run_other/plan", task, run).is_err());
        // A bare top-level note name is shared and stays open.
        assert!(validate_note_path_namespace("tasks", task, run).is_ok());
        // Without an owning task/run, every reserved-namespace path fails.
        assert!(validate_note_path_namespace("tasks/tsk_agent/handoff", None, None).is_err());
        assert!(validate_note_path_namespace("plans/run_1/plan", None, None).is_err());
    }

    #[test]
    fn evidence_name_is_sanitized() {
        assert_eq!(sanitize_evidence_name("  my\tchart\u{7}  "), "my chart");
        assert_eq!(sanitize_evidence_name(""), "image");
        assert_eq!(sanitize_evidence_name("\u{0001}\u{0002}"), "image");
        let long = "x".repeat(500);
        assert_eq!(
            sanitize_evidence_name(&long).chars().count(),
            MAX_EVIDENCE_NAME_CHARS
        );
    }

    #[test]
    fn operator_data_caps_and_rejects_non_finite_numbers() {
        let small = json!({ "files": ["a.rs", "b.rs"], "tests": "pass" });
        assert!(validate_operator_data(&small).is_ok());

        let huge = json!({ "blob": "x".repeat(MAX_OPERATOR_DATA_BYTES) });
        assert!(validate_operator_data(&huge).is_err());

        // serde_json 1.0.154 rejects overflow float literals at parse
        // time (ErrorCode::NumberOutOfRange: "number out of range"), so
        // `1e400` never reaches the store; in-range exponents parse
        // fine, and the finite-number recursion traverses nested values
        // without false positives. Underflow collapses to 0.0 rather
        // than erroring.
        assert!(serde_json::from_str::<Value>(r#"{"cost": 1e400}"#).is_err());
        let overflowed: Value = serde_json::from_str(r#"{"cost": 1e300}"#).unwrap();
        assert!(validate_operator_data(&overflowed).is_ok());
        let nested: Value = serde_json::from_str(r#"{"deep": {"list": [1, 2.5e99, -3]}}"#).unwrap();
        assert!(validate_operator_data(&nested).is_ok());
        let underflowed: Value = serde_json::from_str(r#"{"tiny": 1e-400}"#).unwrap();
        assert_eq!(underflowed, json!({ "tiny": 0.0 }));
        assert!(validate_operator_data(&underflowed).is_ok());
        // Programmatic non-finite floats (overflowing f64 math) collapse
        // to Value::Null via Number::from_f64, staying within the
        // validator's bounded/finite contract.
        let programmatic: Value = json!({ "cost": 1e308_f64 * 1e10_f64 });
        assert_eq!(programmatic, json!({ "cost": null }));
        assert!(validate_operator_data(&programmatic).is_ok());
    }

    #[test]
    fn body_and_command_caps() {
        assert!(validate_operator_body(&"x".repeat(MAX_OPERATOR_BODY_CHARS)).is_ok());
        assert!(validate_operator_body(&"x".repeat(MAX_OPERATOR_BODY_CHARS + 1)).is_err());
        assert!(check_max_bytes(
            &"y".repeat(MAX_SHELL_COMMAND_BYTES),
            MAX_SHELL_COMMAND_BYTES,
            "shell command"
        )
        .is_ok());
        assert!(validate_shell_command(&"z".repeat(MAX_SHELL_COMMAND_BYTES + 1)).is_err());
        assert!(check_max_bytes(
            &"w".repeat(MAX_AGENT_BODY_BYTES + 1),
            MAX_AGENT_BODY_BYTES,
            "message body"
        )
        .is_err());
    }

    #[test]
    fn mcp_token_strength_rejects_weak_and_accepts_strong_tokens() {
        // WEB-006: short tokens are rejected regardless of content.
        assert!(validate_mcp_token_strength("").is_err());
        assert!(validate_mcp_token_strength("x").is_err());
        assert!(validate_mcp_token_strength("password").is_err());
        assert!(
            validate_mcp_token_strength(&"a".repeat(MIN_MCP_TOKEN_CHARS)).is_err(),
            "single-character-class token has zero entropy"
        );
        // Periodic low-diversity tokens are rejected even at full length.
        assert!(validate_mcp_token_strength("abcabcabcabcabcabcabcabcabcabcab").is_err());
        // 32-char hex (UUID-simple shape) uses 16 distinct characters and
        // measures 4.0 bits/char, above the 3.0 floor.
        assert!(validate_mcp_token_strength("0123456789abcdef0123456789abcdef").is_ok());
        // Random-looking alphanumeric passes.
        assert!(validate_mcp_token_strength("Z7rKp2vB9xQm4tLs8nYc6dFg1hJk0wXe").is_ok());
        // Surrounding whitespace is trimmed before the checks.
        assert!(validate_mcp_token_strength("  0123456789abcdef0123456789abcdef\n").is_ok());
    }

    #[test]
    fn generated_mcp_token_is_strong_hex() {
        // Loop: the plug-in entropy estimator varies sample to sample, so
        // every issued token must clear the floor, not just one.
        for _ in 0..8 {
            let token = generate_mcp_token();
            assert_eq!(token.len(), 64);
            assert!(token.chars().all(|character| character.is_ascii_hexdigit()));
            validate_mcp_token_strength(&token).unwrap();
        }
        // Issuance is random: two tokens differ.
        assert_ne!(generate_mcp_token(), generate_mcp_token());
    }

    #[test]
    fn shannon_entropy_floor_matches_documented_values() {
        // Uniform over k distinct characters => log2(k) bits/char.
        assert!((shannon_entropy_per_char("aaaa") - 0.0).abs() < 1e-9);
        assert!((shannon_entropy_per_char("ab") - 1.0).abs() < 1e-9);
        assert!((shannon_entropy_per_char("abcd") - 2.0).abs() < 1e-9);
        assert!(shannon_entropy_per_char("").abs() < 1e-9);
    }
}
