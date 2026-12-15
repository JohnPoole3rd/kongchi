# tests/fixtures

Sandbox-path fixtures for the Kongchi repo. Kept here (not at repo root) so the
Nix store copy via `cleanSourceWith` in `flake.nix` carries controlled names.

| Fixture | Purpose |
|---|---|
| `double-dot-name.txt` | zero-byte file with a minimal double-dot name (`a..b` style) |
| `weird-double-dot-name.txt` | zero-byte file with a weirder double-dot name |
| `space-in-name.txt` | zero-byte file exercising space-in-name handling |
| `var-symlink` | absolute symlink → `/var` (absolute-target handling) |
| `escaping-symlink` | relative symlink → `../../../../../etc/passwd`; from two levels below the repo root this escapes the tree by three levels, preserving the original root-level `../../../etc/passwd` geometry |

Relocated from repo root 2026-12-15 (audit finding V2-60 / SP-07).
