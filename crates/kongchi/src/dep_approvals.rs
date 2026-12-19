//! Dependency-list extraction and diffing for per-changeset approval.
//!
//! A changeset that adds, changes, or removes a *declared* dependency needs a
//! human decision before verification fetches it, mirroring the devshell and
//! Nix-env approval flows. The extraction functions parse manifest *content*
//! only (no filesystem, git, clock, or network access); [`collect_diff`] wires
//! them to a repository and worktree.
//!
//! Diffs are keyed by manifest path and dependency name, so the same package
//! declared in two manifests is two entries. Lockfile-only resolution churn
//! (e.g. `cargo update`) never triggers a request: only manifest edits do,
//! because that is where dependency intent is declared.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use kongchi_git::Repo;

/// One declared dependency: its name plus the version constraint written in
/// the manifest. The constraint is `None` when the manifest declares none
/// (e.g. a path dependency or `*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepEntry {
    pub name: String,
    pub version: Option<String>,
}

/// A version change for one dependency between the base and head manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepChange {
    pub name: String,
    pub from: Option<String>,
    pub to: Option<String>,
}

/// The dependency delta of one manifest file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestDepDiff {
    pub manifest: String,
    pub added: Vec<DepEntry>,
    pub changed: Vec<DepChange>,
    pub removed: Vec<DepEntry>,
}

/// All manifest diffs of one changeset, ordered by manifest path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepDiff {
    pub manifests: Vec<ManifestDepDiff>,
}

impl DepDiff {
    /// True when the changeset declares no dependency changes at all, in
    /// which case no approval request is needed.
    pub fn is_empty(&self) -> bool {
        self.manifests.iter().all(|manifest| {
            manifest.added.is_empty() && manifest.changed.is_empty() && manifest.removed.is_empty()
        })
    }
}

/// The manifest filename that decides how a file's dependencies are parsed.
/// Mirrors the build cache's manifest set, plus `requirements*.txt`, the most
/// common pip declaration beyond `pyproject.toml`. Matching is by basename
/// and case-sensitive, like [`crate::check_commands`].
fn manifest_kind(path: &str) -> Option<&'static str> {
    let name = path.rsplit(['/', '\\']).next()?;
    match name {
        "Cargo.toml" => Some("cargo"),
        "package.json" => Some("npm"),
        "pyproject.toml" => Some("pyproject"),
        "setup.py" => Some("setup-py"),
        "Pipfile" => Some("pipfile"),
        "go.mod" => Some("go"),
        "Gemfile" => Some("gemfile"),
        // Flat requirements naming only (`requirements.txt`,
        // `dev-requirements.txt`, ...), matching the basename convention of
        // the check markers.
        _ if name.contains("requirements") && name.ends_with(".txt") => Some("requirements"),
        _ => None,
    }
}

/// Extract the declared dependencies of one manifest file, dispatching on
/// its name. A manifest that cannot be parsed yields an empty list rather
/// than an error: an unparseable manifest reads as "no declared deps", which
/// the diff then reports as a full removal requiring approval (fail closed).
pub fn extract_for_manifest(path: &str, content: &str) -> Vec<DepEntry> {
    match manifest_kind(path) {
        Some("cargo") => extract_cargo(content),
        Some("npm") => extract_npm(content),
        Some("pyproject") => extract_pyproject(content),
        Some("setup-py") => extract_setup_py(content),
        Some("pipfile") => extract_pipfile(content),
        Some("go") => extract_go_mod(content),
        Some("gemfile") => extract_gemfile(content),
        Some("requirements") => extract_requirements_txt(content),
        _ => Vec::new(),
    }
}

/// Cargo: the dependency sections of a `Cargo.toml`, including the workspace
/// and per-target variants. A string value is the version; a table value's
/// `version` key is. The first section that declares a name wins.
fn extract_cargo(content: &str) -> Vec<DepEntry> {
    let Ok(doc) = toml::from_str::<toml::Table>(content) else {
        return Vec::new();
    };
    let mut deps = BTreeMap::new();
    let mut sections: Vec<&toml::Value> = Vec::new();
    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(section) = doc.get(key) {
            sections.push(section);
        }
    }
    if let Some(workspace) = doc.get("workspace").and_then(toml::Value::as_table) {
        if let Some(section) = workspace.get("dependencies") {
            sections.push(section);
        }
    }
    if let Some(targets) = doc.get("target").and_then(toml::Value::as_table) {
        for cfg in targets.values() {
            if let Some(table) = cfg.as_table() {
                for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
                    if let Some(section) = table.get(key) {
                        sections.push(section);
                    }
                }
            }
        }
    }
    for section in sections {
        let Some(table) = section.as_table() else {
            continue;
        };
        for (name, value) in table {
            if deps.contains_key(name.as_str()) {
                continue;
            }
            let version = match value {
                toml::Value::String(text) => Some(text.clone()),
                toml::Value::Table(table) => table
                    .get("version")
                    .and_then(toml::Value::as_str)
                    .map(String::from),
                _ => None,
            };
            deps.insert(
                name.clone(),
                DepEntry {
                    name: name.clone(),
                    version,
                },
            );
        }
    }
    deps.values().cloned().collect()
}

/// npm: the dependency objects of a `package.json`. Version ranges are the
/// object values; a non-string value (e.g. a link spec) reads as no version.
fn extract_npm(content: &str) -> Vec<DepEntry> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let mut deps = BTreeMap::new();
    for key in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        let Some(table) = value.get(key).and_then(serde_json::Value::as_object) else {
            continue;
        };
        for (name, version) in table {
            if deps.contains_key(name.as_str()) {
                continue;
            }
            deps.insert(
                name.clone(),
                DepEntry {
                    name: name.clone(),
                    version: version.as_str().map(String::from),
                },
            );
        }
    }
    deps.values().cloned().collect()
}

/// PEP 508: `pyproject.toml` `[project]` dependencies and optional
/// dependency groups.
fn extract_pyproject(content: &str) -> Vec<DepEntry> {
    let Ok(doc) = toml::from_str::<toml::Table>(content) else {
        return Vec::new();
    };
    let Some(project) = doc.get("project").and_then(toml::Value::as_table) else {
        // No `[project]` table: nothing declared in this format.
        return Vec::new();
    };
    let mut deps = BTreeMap::new();
    if let Some(array) = project.get("dependencies").and_then(toml::Value::as_array) {
        for entry in array {
            if let Some(text) = entry.as_str() {
                insert_pep508(&mut deps, text);
            }
        }
    }
    if let Some(groups) = project
        .get("optional-dependencies")
        .and_then(toml::Value::as_table)
    {
        for entries in groups.values() {
            if let Some(array) = entries.as_array() {
                for entry in array {
                    if let Some(text) = entry.as_str() {
                        insert_pep508(&mut deps, text);
                    }
                }
            }
        }
    }
    deps.values().cloned().collect()
}

/// Best-effort scan of a `setup.py` `install_requires` list for quoted
/// requirement strings. Full Python parsing is out of scope; a malformed
/// script simply yields fewer (or no) declared deps, which the diff reports
/// as a change requiring approval.
fn extract_setup_py(content: &str) -> Vec<DepEntry> {
    let mut deps = BTreeMap::new();
    let Some(start) = content.find("install_requires") else {
        return Vec::new();
    };
    let Some(open) = content[start..].find('[') else {
        return Vec::new();
    };
    let Some(close) = content[start + open..].find(']') else {
        return Vec::new();
    };
    let list = &content[start + open + 1..start + open + close];
    for word in list.split(',') {
        let word = word.trim().trim_matches(|c| c == '\'' || c == '"');
        if !word.is_empty() {
            insert_pep508(&mut deps, word);
        }
    }
    deps.values().cloned().collect()
}

/// `Pipfile` `[dependencies]` and `[dev-packages]` tables. A `*` version is
/// kept verbatim as the declared constraint.
fn extract_pipfile(content: &str) -> Vec<DepEntry> {
    let Ok(doc) = toml::from_str::<toml::Table>(content) else {
        return Vec::new();
    };
    let mut deps = BTreeMap::new();
    for key in ["dependencies", "dev-packages"] {
        if let Some(table) = doc.get(key).and_then(toml::Value::as_table) {
            for (name, version) in table {
                if deps.contains_key(name.as_str()) {
                    continue;
                }
                deps.insert(
                    name.clone(),
                    DepEntry {
                        name: name.clone(),
                        version: version.as_str().map(String::from),
                    },
                );
            }
        }
    }
    deps.values().cloned().collect()
}

/// `requirements*.txt`: one PEP 508 requirement per line. Comments, blank
/// lines, and option lines (`-r`, `-e`, ...) are skipped.
fn extract_requirements_txt(content: &str) -> Vec<DepEntry> {
    let mut deps = BTreeMap::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or(line).trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        insert_pep508(&mut deps, line);
    }
    deps.values().cloned().collect()
}

/// `go.mod`: the `require` block and single-line `require` directives. The
/// module path itself is not a dependency.
fn extract_go_mod(content: &str) -> Vec<DepEntry> {
    let mut deps = BTreeMap::new();
    let mut in_block = false;
    for line in content.lines() {
        let line = line.split("//").next().unwrap_or(line).trim();
        if line.is_empty() {
            continue;
        }
        if in_block {
            if line == ")" {
                in_block = false;
            } else {
                insert_go_require(&mut deps, line);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("require") {
            let rest = rest.trim();
            if rest == "(" {
                in_block = true;
            } else if !rest.is_empty() {
                insert_go_require(&mut deps, rest);
            }
        }
    }
    deps.values().cloned().collect()
}

fn insert_go_require(deps: &mut BTreeMap<String, DepEntry>, line: &str) {
    let mut fields = line.split_whitespace();
    let Some(name) = fields.next() else {
        return;
    };
    let version = fields.next().map(String::from);
    if name.is_empty() || deps.contains_key(name) {
        return;
    }
    deps.insert(
        name.to_string(),
        DepEntry {
            name: name.to_string(),
            version,
        },
    );
}

/// `Gemfile`: `gem "name", "constraint"` lines. The first quoted string is
/// the gem name; every following quoted string that looks like a version
/// constraint joins the declared version. Keyword arguments (`git:`,
/// `require:`, symbols) are ignored.
fn extract_gemfile(content: &str) -> Vec<DepEntry> {
    let mut deps = BTreeMap::new();
    for line in content.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("gem") else {
            continue;
        };
        let words = quoted_strings(rest);
        let Some(name) = words.first().filter(|name| !name.is_empty()) else {
            continue;
        };
        if deps.contains_key(name.as_str()) {
            continue;
        }
        let constraints: Vec<&str> = words[1..]
            .iter()
            .map(String::as_str)
            .filter(|text| looks_like_version_constraint(text))
            .collect();
        deps.insert(
            name.clone(),
            DepEntry {
                name: name.clone(),
                version: if constraints.is_empty() {
                    None
                } else {
                    Some(constraints.join(", "))
                },
            },
        );
    }
    deps.values().cloned().collect()
}

/// Every single- or double-quoted string in `text`, in order. An unterminated
/// quote ends the scan for that string.
fn quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let quote = bytes[index];
        if quote == b'\'' || quote == b'"' {
            if let Some(offset) = bytes[index + 1..].iter().position(|&b| b == quote) {
                let end = index + 1 + offset;
                out.push(text[index + 1..end].to_string());
                index = end + 1;
                continue;
            }
        }
        index += 1;
    }
    out
}

fn looks_like_version_constraint(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '>' | '<' | '=' | '~' | '^'))
}

/// Insert a PEP 508 requirement (`name[extras]>=1.0, <2 ; marker`) into the
/// set, splitting the declared name from its extras and version constraint.
/// The first declaration of a name wins, keeping repeats deterministic.
fn insert_pep508(deps: &mut BTreeMap<String, DepEntry>, text: &str) {
    let text = text.split(';').next().unwrap_or(text).trim();
    let name_len = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
        .unwrap_or(text.len());
    let name = text[..name_len].trim();
    if name.is_empty() {
        return;
    }
    let rest = text[name_len..].trim_start();
    let rest = match rest.strip_prefix('[') {
        Some(stripped) => match stripped.find(']') {
            Some(end) => stripped[end + 1..].trim_start(),
            None => "",
        },
        None => rest,
    };
    deps.entry(name.to_string()).or_insert_with(|| DepEntry {
        name: name.to_string(),
        version: if rest.is_empty() {
            None
        } else {
            Some(rest.to_string())
        },
    });
}

/// Diff two manifest sets (path -> declared deps) into a changeset-level
/// dependency delta. A manifest present on only one side diffs completely:
/// every dep of an added manifest is `added`, every dep of a removed one is
/// `removed`. Manifests with no change are omitted.
pub fn diff_dep_lists(
    base: &BTreeMap<String, Vec<DepEntry>>,
    head: &BTreeMap<String, Vec<DepEntry>>,
) -> DepDiff {
    let mut paths: Vec<&String> = base.keys().chain(head.keys()).collect();
    paths.sort();
    paths.dedup();
    let mut manifests = Vec::new();
    for path in paths {
        let base_entries = base.get(path).map_or(&[][..], Vec::as_slice);
        let head_entries = head.get(path).map_or(&[][..], Vec::as_slice);
        let (added, changed, removed) = diff_entries(base_entries, head_entries);
        if added.is_empty() && changed.is_empty() && removed.is_empty() {
            continue;
        }
        manifests.push(ManifestDepDiff {
            manifest: path.clone(),
            added,
            changed,
            removed,
        });
    }
    DepDiff { manifests }
}

/// Diff two name-unique dep lists, keyed by name.
fn diff_entries(
    base: &[DepEntry],
    head: &[DepEntry],
) -> (Vec<DepEntry>, Vec<DepChange>, Vec<DepEntry>) {
    let base_map: BTreeMap<&str, &DepEntry> = base.iter().map(|e| (e.name.as_str(), e)).collect();
    let head_map: BTreeMap<&str, &DepEntry> = head.iter().map(|e| (e.name.as_str(), e)).collect();
    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut removed = Vec::new();
    for (name, entry) in &head_map {
        match base_map.get(name) {
            None => added.push((*entry).clone()),
            Some(old) if old.version != entry.version => changed.push(DepChange {
                name: (*name).to_string(),
                from: old.version.clone(),
                to: entry.version.clone(),
            }),
            Some(_) => {}
        }
    }
    for (name, entry) in &base_map {
        if !head_map.contains_key(name) {
            removed.push((*entry).clone());
        }
    }
    (added, changed, removed)
}

/// The content identity of a dependency diff: the same delta hashes to the
/// same revision, so re-running verification with unchanged dependency
/// changes reuses one approval instead of re-requesting it. Mirrors the
/// devshell revision identity.
pub fn diff_hash(diff: &DepDiff) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"kongchi-dep-diff-v1\0");
    let json = serde_json::to_string(diff).expect("DepDiff always serializes");
    hasher.update(json.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest.iter() {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Collect the dependency delta of a changeset: the manifests at `base_sha`
/// compared with the worktree's current contents. Read-only — no checkout,
/// no network.
pub fn collect_diff(repo: &Repo, worktree: &Path, base_sha: &str) -> anyhow::Result<DepDiff> {
    let base = collect_side(&repo.list_files_at(base_sha)?, |path| {
        Ok(repo.show_file(base_sha, path)?.unwrap_or_default())
    })?;
    let head = collect_side(&repo.list_files(worktree)?, |path| {
        Ok(std::fs::read_to_string(worktree.join(path))?)
    })?;
    Ok(diff_dep_lists(&base, &head))
}

fn collect_side<F>(paths: &[String], read: F) -> anyhow::Result<BTreeMap<String, Vec<DepEntry>>>
where
    F: Fn(&str) -> anyhow::Result<String>,
{
    let mut lists = BTreeMap::new();
    for path in paths {
        if manifest_kind(path).is_none() {
            continue;
        }
        lists.insert(path.clone(), extract_for_manifest(path, &read(path)?));
    }
    Ok(lists)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, version: Option<&str>) -> DepEntry {
        DepEntry {
            name: name.to_string(),
            version: version.map(String::from),
        }
    }

    #[test]
    fn extracts_declared_dependencies_from_each_manifest_kind() {
        let cargo = extract_for_manifest(
            "Cargo.toml",
            r#"
[package]
name = "app"

[dependencies]
serde = "1.0"
tokio = { version = "1.38", features = ["full"] }

[dev-dependencies]
criterion = "0.5"

[workspace.dependencies]
anyhow = "1"

[target.'cfg(unix)'.dependencies]
libc = "0.2"
"#,
        );
        assert_eq!(
            cargo,
            vec![
                entry("anyhow", Some("1")),
                entry("criterion", Some("0.5")),
                entry("libc", Some("0.2")),
                entry("serde", Some("1.0")),
                entry("tokio", Some("1.38")),
            ]
        );

        let npm = extract_for_manifest(
            "package.json",
            r#"{"dependencies": {"react": "^18.0.0"}, "devDependencies": {"vitest": "^2.0.0"}}"#,
        );
        assert_eq!(
            npm,
            vec![
                entry("react", Some("^18.0.0")),
                entry("vitest", Some("^2.0.0"))
            ]
        );

        let pyproject = extract_for_manifest(
            "pyproject.toml",
            r#"
[project]
dependencies = ["requests[security]>=2.28,<3.0", "click ; python_version >= '3.8'"]

[project.optional-dependencies]
dev = ["pytest>=8.0"]
"#,
        );
        assert_eq!(
            pyproject,
            vec![
                entry("click", None),
                entry("pytest", Some(">=8.0")),
                entry("requests", Some(">=2.28,<3.0")),
            ]
        );

        let requirements = extract_for_manifest(
            "dev-requirements.txt",
            "-r base.txt\n# a comment\nflask>=3.0\n",
        );
        assert_eq!(requirements, vec![entry("flask", Some(">=3.0"))]);

        let pipfile = extract_for_manifest(
            "Pipfile",
            "[dependencies]\nrequests = \"*\"\n\n[dev-packages]\nblack = \">=24.0\"\n",
        );
        assert_eq!(
            pipfile,
            vec![entry("black", Some(">=24.0")), entry("requests", Some("*"))]
        );

        let setup_py = extract_for_manifest(
            "setup.py",
            "from setuptools import setup\nsetup(install_requires=['django>=4.2', 'PyYAML'])\n",
        );
        assert_eq!(
            setup_py,
            vec![entry("PyYAML", None), entry("django", Some(">=4.2"))]
        );

        let go = extract_for_manifest(
            "go.mod",
            "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/a v1.2.3 // indirect\n\tgolang.org/x/text v0.14.0\n)\n\nrequire github.com/b v0.9.0\n",
        );
        assert_eq!(
            go,
            vec![
                entry("github.com/a", Some("v1.2.3")),
                entry("github.com/b", Some("v0.9.0")),
                entry("golang.org/x/text", Some("v0.14.0")),
            ]
        );

        let gemfile = extract_for_manifest(
            "Gemfile",
            "source \"https://rubygems.org\"\n\ngem \"rails\", \"~> 7.1\", \">= 7.1.2\"\ngem 'puma', require: false\ngem \"sidekiq\", git: \"https://example.com/sidekiq.git\"\n",
        );
        assert_eq!(
            gemfile,
            vec![
                entry("puma", None),
                entry("rails", Some("~> 7.1, >= 7.1.2")),
                entry("sidekiq", None),
            ]
        );
    }

    #[test]
    fn diff_reports_added_changed_and_removed() {
        let mut base = BTreeMap::new();
        base.insert(
            "Cargo.toml".to_string(),
            vec![
                entry("serde", Some("1.0")),
                entry("tokio", Some("1.0")),
                entry("old-crate", None),
            ],
        );
        let mut head = BTreeMap::new();
        head.insert(
            "Cargo.toml".to_string(),
            vec![
                entry("serde", Some("1.0")),
                entry("tokio", Some("2.0")),
                entry("new-crate", Some("0.1")),
            ],
        );
        let diff = diff_dep_lists(&base, &head);
        assert_eq!(diff.manifests.len(), 1);
        let manifest = &diff.manifests[0];
        assert_eq!(manifest.manifest, "Cargo.toml");
        assert_eq!(manifest.added, vec![entry("new-crate", Some("0.1"))]);
        assert_eq!(
            manifest.changed,
            vec![DepChange {
                name: "tokio".to_string(),
                from: Some("1.0".to_string()),
                to: Some("2.0".to_string()),
            }]
        );
        assert_eq!(manifest.removed, vec![entry("old-crate", None)]);
    }

    #[test]
    fn manifest_added_or_removed_diffs_completely() {
        let mut base = BTreeMap::new();
        base.insert("Gemfile".to_string(), vec![entry("rails", Some("~> 7.0"))]);
        let mut head = BTreeMap::new();
        head.insert(
            "package.json".to_string(),
            vec![entry("react", Some("^18.0.0"))],
        );
        let diff = diff_dep_lists(&base, &head);
        assert_eq!(
            diff.manifests,
            vec![
                ManifestDepDiff {
                    manifest: "Gemfile".to_string(),
                    added: vec![],
                    changed: vec![],
                    removed: vec![entry("rails", Some("~> 7.0"))],
                },
                ManifestDepDiff {
                    manifest: "package.json".to_string(),
                    added: vec![entry("react", Some("^18.0.0"))],
                    changed: vec![],
                    removed: vec![],
                },
            ]
        );
    }

    #[test]
    fn identical_diffs_hash_to_the_same_revision() {
        let mut base = BTreeMap::new();
        base.insert("go.mod".to_string(), vec![entry("m/x", Some("v1.0.0"))]);
        let mut head = BTreeMap::new();
        head.insert(
            "go.mod".to_string(),
            vec![entry("m/x", Some("v1.0.0")), entry("m/y", None)],
        );
        let diff = diff_dep_lists(&base, &head);
        // The same delta, rebuilt, must hash identically: approval is keyed
        // on the diff's content, not on when or where it was computed.
        let diff_again = diff_dep_lists(&base, &head);
        assert_eq!(diff_hash(&diff), diff_hash(&diff_again));
        // A different delta hashes differently.
        let mut other_head = BTreeMap::new();
        other_head.insert("go.mod".to_string(), vec![entry("m/x", Some("v2.0.0"))]);
        let other = diff_dep_lists(&base, &other_head);
        assert_ne!(diff_hash(&diff), diff_hash(&other));
    }
}
