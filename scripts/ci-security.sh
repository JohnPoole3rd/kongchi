#!/usr/bin/env bash
# Dependency advisory gate for the Kongchi workspace.
#
# Verifies dependency CVE / supply-chain status against the committed
# Cargo.lock using the two tools the repo flake devshell provides
# (flake.nix):
#
#   cargo audit  — rustsec advisory DB (needs network egress)
#   cargo deny   — bans / licenses / sources / advisories
#                  (.github/cargo-deny.toml)
#
# Usage:
#   scripts/ci-security.sh           # run both checks
#   scripts/ci-security.sh audit     # cargo audit only
#   scripts/ci-security.sh deny      # cargo deny only
#
#   KONGCHI_CI_SECURITY_MODE=warn    # (default) a failing check — missing
#                                    # tool, advisory-DB fetch failure, or
#                                    # real finding — is reported as a
#                                    # warning and does not break the build.
#   KONGCHI_CI_SECURITY_MODE=strict  # any check failure fails the run.
#   KONGCHI_CI_SECURITY_TIMEOUT_SECS # per-check wall-clock cap (default 600);
#                                    # a hung advisory-DB fetch degrades to a
#                                    # warning instead of stalling the job.
#
# Rationale: cargo audit/deny need network access to the advisory DB, so on
# offline or egress-restricted CI runners the checks can fail for reasons
# unrelated to the code. Warn mode keeps the gate informative without
# hard-breaking the build; flip to strict once the baseline is clean. This
# mirrors the graduated gating style of .github/cargo-deny.toml (warn now,
# tighten later).
#
# Each check also runs under a wall-clock timeout
# (KONGCHI_CI_SECURITY_TIMEOUT_SECS, default 600) so a hanging advisory-DB
# fetch degrades to a warning instead of stalling the job into a hard
# timeout break.
#
# Prerequisites: cargo plus cargo-audit/cargo-deny — available inside
# 'nix develop' (the repo devshell), e.g. CI runs:
#   nix develop -c scripts/ci-security.sh

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

what="${1:-all}"
mode="${KONGCHI_CI_SECURITY_MODE:-warn}"
timeout_secs="${KONGCHI_CI_SECURITY_TIMEOUT_SECS:-600}"

case "$what" in
    audit|deny|all) ;;
    *)
        echo "error: unknown check '$what' (expected: audit, deny, or all)" >&2
        exit 2
        ;;
esac

case "$mode" in
    warn|strict) ;;
    *)
        echo "error: unknown mode '$mode' (expected: warn or strict)" >&2
        exit 2
        ;;
esac

case "$timeout_secs" in
    ''|*[!0-9]*)
        echo "error: KONGCHI_CI_SECURITY_TIMEOUT_SECS must be a positive integer (got '$timeout_secs')" >&2
        exit 2
        ;;
esac

# run_check <tool-binary> <command...>
# Runs one check; in warn mode any failure degrades to a warning.
run_check() {
    local tool="$1"; shift

    if ! command -v "$tool" >/dev/null 2>&1; then
        if [ "$mode" = "strict" ]; then
            echo "error: $tool not found — install it or run inside 'nix develop'" >&2
            return 1
        fi
        echo "warning: $tool not found — skipping (KONGCHI_CI_SECURITY_MODE=strict would require it)" >&2
        return 0
    fi

    echo "--- $tool ---"
    local status=0
    if command -v timeout >/dev/null 2>&1; then
        # Wall-clock guard: a hanging advisory-DB fetch must not stall the
        # job into a hard CI timeout; timeout(1) exit 124 is treated as a
        # check failure (warn-degradable like any other).
        timeout "$timeout_secs" "$@" || status=$?
        if [ "$status" -eq 124 ]; then
            echo "warning: $tool exceeded ${timeout_secs}s (possible hung advisory-DB fetch)" >&2
        fi
    else
        "$@" || status=$?
    fi
    if [ "$status" -eq 0 ]; then
        echo "ok: $tool passed"
        return 0
    fi

    if [ "$mode" = "strict" ]; then
        echo "error: $tool check failed (exit $status)" >&2
        return 1
    fi
    echo "warning: $tool check failed (exit $status) — warn mode: not blocking." >&2
    echo "         If this was an advisory-DB/network fetch failure, re-run" >&2
    echo "         once egress is available; real findings are printed above." >&2
    return 0
}

deny_cmd=(cargo deny --config .github/cargo-deny.toml check)

case "$what" in
    audit)
        run_check cargo-audit cargo audit
        ;;
    deny)
        run_check cargo-deny "${deny_cmd[@]}"
        ;;
    all)
        run_check cargo-audit cargo audit
        run_check cargo-deny "${deny_cmd[@]}"
        ;;
esac

echo "ci-security: done (mode=$mode, checks=$what)"