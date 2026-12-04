#!/usr/bin/env bash
# UI/API soak for the console.
#
# Starts a throwaway daemon, seeds two repositories with runs/tasks/notes/
# archived rows, then drives the real console with Playwright/Chromium.
#
# Run inside a shell with node, chromium, playwright-core, cargo, and curl:
#   PLAYWRIGHT_CORE=$(nix eval --raw nixpkgs#playwright-driver.outPath) \
#   CHROMIUM_BIN=$(command -v chromium) bash scripts/ui-soak.sh
#
# The helper below re-execs in the right Nix shell if you just run the script.

set -euo pipefail

if [ -z "${KONGCHI_UI_SOAK_IN_NIX:-}" ]; then
    exec nix shell \
        nixpkgs#nodejs nixpkgs#chromium nixpkgs#playwright-driver \
        nixpkgs#cargo nixpkgs#rustc nixpkgs#gcc nixpkgs#curl nixpkgs#git \
        -c env KONGCHI_UI_SOAK_IN_NIX=1 \
        bash -lc 'PLAYWRIGHT_CORE=$(nix eval --raw nixpkgs#playwright-driver.outPath) CHROMIUM_BIN=$(command -v chromium) bash "$0" "$@"' "$0" "$@"
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

# Console assets are compiled into the binary; rebuild so the soak always
# exercises the current app.js rather than a stale binary.
cargo build -p kongchi

root="${KONGCHI_UI_SOAK_ROOT:-$(mktemp -d /tmp/opencode/kongchi-ui-soak-XXXXXXXX)}"
keep="${KONGCHI_UI_SOAK_KEEP:-1}"
mkdir -p "$root/config" "$root/data" "$root/cache" "$root/run" "$root/logs" "$root/repo-a" "$root/repo-b"

make_repo() {
    local repo="$1"
    git -C "$repo" init -q -b main
    mkdir -p "$repo/.kongchi"
    printf '# UI soak %s\n' "$(basename "$repo")" > "$repo/README.md"
    printf 'base_branch = "main"\nchecks = ["true"]\n' > "$repo/.kongchi/repo.toml"
    git -C "$repo" add -A
    git -C "$repo" -c user.name='Kongchi UI' -c user.email='ui@kongchi.invalid' commit -q -m initial
}

make_repo "$root/repo-a"
make_repo "$root/repo-b"

port=$((24000 + RANDOM % 12000))
base="http://127.0.0.1:$port"
cat > "$root/config/kongchi.toml" <<EOF
[server]
bind = "127.0.0.1:$port"

[broker]
bind = "127.0.0.1:0"

[opencode]
external = true

[scheduler]
enabled = false
auto_review = false
auto_merge = false
EOF

KONGCHI_CONFIG_DIR="$root/config" KONGCHI_DATA_DIR="$root/data" \
KONGCHI_CACHE_DIR="$root/cache" KONGCHI_RUNTIME_DIR="$root/run" \
RUST_LOG=kongchi=info \
target/debug/kongchi daemon --bind "127.0.0.1:$port" \
    > "$root/logs/daemon.stdout.log" 2> "$root/logs/daemon.stderr.log" &
daemon_pid=$!
cleanup() {
    kill "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null || true
    if [ "$keep" = "0" ]; then
        rm -rf "$root"
    else
        echo "ui soak root: $root" >&2
    fi
}
trap cleanup EXIT

for _ in $(seq 1 300); do
    if curl -fsS "$base/health" >/dev/null 2>&1; then
        break
    fi
    if ! kill -0 "$daemon_pid" 2>/dev/null; then
        echo "daemon exited early; see $root/logs/daemon.stderr.log" >&2
        cat "$root/logs/daemon.stderr.log" >&2 || true
        exit 1
    fi
    sleep 0.2
done
curl -fsS "$base/health" >/dev/null

echo "ui soak daemon: $base"
echo "ui soak root: $root"
KONGCHI_RUNTIME_DIR="$root/run" UI_SOAK_SCREENSHOT="${UI_SOAK_SCREENSHOT:-$root/console.png}" \
    node scripts/ui-soak.mjs "$base" "$root/repo-a" "$root/repo-b"
