#!/usr/bin/env bash
# Crash-and-chaos gauntlet for the run lifecycle.
#
# This is deterministic and spends no model money: a loopback fake OpenCode
# host stands in for agents while the real daemon, scheduler, git worktrees,
# store, HTTP API, and landing code run.
#
# Usage:
#   scripts/e2e-gauntlet.sh
#   E2E_GAUNTLET_LOG_DIR=/tmp/gauntlet scripts/e2e-gauntlet.sh
#   KONGCHI_SMOKE_KEEP=0 scripts/e2e-gauntlet.sh

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

for tool in cargo git; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: $tool is required by the e2e gauntlet" >&2
        echo "       run inside 'nix develop' or add it to PATH" >&2
        exit 127
    fi
done

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
log_dir="${E2E_GAUNTLET_LOG_DIR:-$repo_root/target/e2e-gauntlet}"
mkdir -p "$log_dir"
log="$log_dir/$stamp.log"

export KONGCHI_E2E_GAUNTLET=1
export KONGCHI_SMOKE_KEEP="${KONGCHI_SMOKE_KEEP:-1}"

echo "e2e gauntlet transcript: $log"
set +e
cargo test -p kongchi --test e2e_smoke e2e_gauntlet -- --nocapture --test-threads=1 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
set -e

if [ "$status" -eq 0 ] && grep -q "SKIP e2e_gauntlet" "$log"; then
    echo "e2e gauntlet: SKIP (the live test did not run)" >&2
    exit 1
fi

if [ "$status" -eq 0 ]; then
    echo "e2e gauntlet: PASS"
else
    echo "e2e gauntlet: FAIL (exit $status)" >&2
fi
exit "$status"
