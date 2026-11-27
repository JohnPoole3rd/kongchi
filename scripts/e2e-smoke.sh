#!/usr/bin/env bash
# Replayable end-to-end smoke test for the run lifecycle.
#
# Builds the workspace binary, then runs `crates/kongchi/tests/e2e_smoke.rs`.
# That test starts the daemon on loopback with a throwaway config/data dir,
# creates a scratch git repo, drives the public HTTP API, and uses a loopback
# fake OpenCode host (no provider, no secrets, no external network).
#
# Prerequisites: cargo/rustc (or `nix develop`), git, and a writable temp dir.
# The transcript is written under target/e2e-smoke/ by default.
#
# Usage:
#   scripts/e2e-smoke.sh
#   E2E_SMOKE_LOG_DIR=/tmp/smoke scripts/e2e-smoke.sh
#   KONGCHI_SMOKE_KEEP=0 scripts/e2e-smoke.sh   # delete the temp repo

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

for tool in cargo git; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: $tool is required by the e2e smoke test" >&2
        echo "       run inside 'nix develop' or add it to PATH" >&2
        exit 127
    fi
done

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
log_dir="${E2E_SMOKE_LOG_DIR:-$repo_root/target/e2e-smoke}"
mkdir -p "$log_dir"
log="$log_dir/$stamp.log"

export KONGCHI_SMOKE_KEEP="${KONGCHI_SMOKE_KEEP:-1}"

echo "e2e smoke transcript: $log"
set +e
cargo test -p kongchi --test e2e_smoke -- --nocapture --test-threads=1 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
set -e

if [ "$status" -eq 0 ]; then
    echo "e2e smoke: PASS"
else
    echo "e2e smoke: FAIL (exit $status)" >&2
fi
exit "$status"
