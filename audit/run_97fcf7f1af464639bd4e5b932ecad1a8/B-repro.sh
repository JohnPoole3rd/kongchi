#!/bin/sh
# Reproduce area B's truncation defect using the functions from daemon.rs.
# Run from the repository root with rustc on PATH.
set -eu
src=crates/kongchi/src/commands/daemon.rs
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
awk '/^fn head_text\(/,/^fn run_context_prompt\(/' "$src" | sed '$d' >"$tmp/repro.rs"
cat >>"$tmp/repro.rs" <<'RS'

fn old_head_text(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[truncated at {max} bytes]", &value[..end])
}

fn fence_lines(text: &str) -> usize {
    text.lines()
        .filter(|line| line.trim_start().starts_with("```"))
        .count()
}

fn main() {
    let body = format!(
        "# Plan\n\n```rust\n{}\n```\n\n## Tail\n",
        "let value = 1;\n".repeat(1000)
    );
    let old = old_head_text(&body, 6000);
    let new = head_text(&body, 6000);
    println!(
        "old: fence_lines={} even={} closed_marker={}",
        fence_lines(&old),
        fence_lines(&old) % 2 == 0,
        old.contains("closed an open code fence")
    );
    println!(
        "new: fence_lines={} even={} closed_marker={}",
        fence_lines(&new),
        fence_lines(&new) % 2 == 0,
        new.contains("closed an open code fence")
    );
    assert_eq!(fence_lines(&old) % 2, 1);
    assert_eq!(fence_lines(&new) % 2, 0);
    assert!(new.contains("```\n[truncated at 6000 bytes; closed an open code fence]"));

    let utf8 = "é".repeat(4000);
    let cut = head_text(&utf8, 6001);
    assert!(cut.starts_with(&"é".repeat(3000)));
    assert!(cut.contains("[truncated at 6000 bytes]"));
    assert!(!cut.contains('\u{fffd}'));

    let complete = format!("```\ncode\n```\n\n{}", "plain text\n".repeat(1000));
    let cut = head_text(&complete, 6000);
    assert_eq!(fence_lines(&cut), 2);
    assert!(!cut.contains("closed an open code fence"));

    let tilde = format!("~~~\n{}\n~~~\n", "x".repeat(7000));
    let cut = head_text(&tilde, 100);
    assert!(cut.contains("~~~\n[truncated at"));
    assert_eq!(cut.matches("~~~").count() % 2, 0);

    println!("all checks passed");
}
RS
rustc --edition 2021 -o "$tmp/repro" "$tmp/repro.rs"
"$tmp/repro"
