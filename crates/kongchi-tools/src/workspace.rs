use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Component, Path, PathBuf};

use globset::Glob;
use regex::Regex;
use serde::Serialize;
use walkdir::WalkDir;

use crate::error::{Result, ToolError};

const MAX_READ_BYTES: u64 = 2 * 1024 * 1024;
const MAX_GREP_BYTES: u64 = 2 * 1024 * 1024;
const MAX_WALK_ENTRIES: usize = 20_000;
/// Byte cap for a single `write` payload, so one oversized full-file write
/// cannot buffer an unbounded amount of content in the tool process
/// (resource-limit hardening; mirrors the `MAX_READ_BYTES` bound family).
const MAX_WRITE_BYTES: u64 = 8 * 1024 * 1024;
/// Upper bound on the entries one `list` call returns. Directories larger
/// than this are truncated after the deterministic sort; callers that need
/// more should page with `glob` or narrow the path.
const MAX_LIST_ENTRIES: usize = 10_000;
/// Byte cap for a single path component (filename or directory name),
/// matching the common filesystem limit (red-team B1).
const MAX_PATH_COMPONENT_BYTES: usize = 255;

#[derive(Debug, Clone, Serialize)]
pub struct ReadResult {
    pub path: String,
    pub content: String,
    pub bytes: usize,
    pub total_lines: usize,
    pub offset: usize,
    pub limit: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WriteResult {
    pub path: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ListKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListEntry {
    pub path: String,
    pub name: String,
    pub kind: ListKind,
    pub bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GrepMatch {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub text: String,
}

/// A task workspace rooted at a canonical directory.
#[derive(Debug, Clone)]
pub struct Workspace {
    root: PathBuf,
}

impl Workspace {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = fs::canonicalize(root.into())?;
        if !root.is_dir() {
            return Err(ToolError::NotADirectory(root.display().to_string()));
        }
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Read the exact UTF-8 bytes of a file through the same confined
    /// `openat2` path as [`Workspace::read`]. Unlike `read`, this preserves
    /// CRLF and the trailing newline, so in-place edits can round-trip bytes.
    pub fn read_raw(&self, path: &str) -> Result<String> {
        let rel = self.normalize(path, false)?;
        let mut file = self.open_rel(&rel, libc::O_RDONLY | libc::O_CLOEXEC, 0)?;
        let metadata = file.metadata()?;
        if metadata.len() > MAX_READ_BYTES {
            return Err(ToolError::TooLarge(path.to_owned()));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if bytes.contains(&0) {
            return Err(ToolError::BinaryFile(path.to_owned()));
        }
        String::from_utf8(bytes).map_err(|_| ToolError::BinaryFile(path.to_owned()))
    }

    pub fn read(
        &self,
        path: &str,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<ReadResult> {
        let rel = self.normalize(path, false)?;
        let mut file = self.open_rel(&rel, libc::O_RDONLY | libc::O_CLOEXEC, 0)?;
        let metadata = file.metadata()?;
        if metadata.len() > MAX_READ_BYTES {
            return Err(ToolError::TooLarge(path.to_owned()));
        }

        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if bytes.contains(&0) {
            return Err(ToolError::BinaryFile(path.to_owned()));
        }
        let content =
            String::from_utf8(bytes).map_err(|_| ToolError::BinaryFile(path.to_owned()))?;
        let lines: Vec<&str> = content.lines().collect();
        // Validate the paging arguments instead of silently coercing them
        // (red-team B5): a zero or unbounded limit would otherwise mask
        // caller mistakes with surprising result sets.
        let offset = offset.unwrap_or(0);
        if offset > 1_000_000 {
            return Err(ToolError::InvalidArgument(format!(
                "offset must be 1000000 or fewer, got {offset}"
            )));
        }
        let limit = limit.unwrap_or(2000);
        if !(1..=10_000).contains(&limit) {
            return Err(ToolError::InvalidArgument(format!(
                "limit must be between 1 and 10000, got {limit}"
            )));
        }
        let selected: Vec<&str> = lines.iter().skip(offset).take(limit).copied().collect();
        let truncated = offset + selected.len() < lines.len();
        let selected_content = selected.join("\n");

        Ok(ReadResult {
            path: rel.display().to_string(),
            bytes: selected_content.len(),
            content: selected_content,
            total_lines: lines.len(),
            offset,
            limit,
            truncated,
        })
    }

    pub fn write(&self, path: &str, content: &str) -> Result<WriteResult> {
        let rel = self.normalize(path, false)?;
        if rel == Path::new(".") {
            return Err(ToolError::InvalidPath(path.to_owned()));
        }
        if content.len() as u64 > MAX_WRITE_BYTES {
            return Err(ToolError::TooLarge(path.to_owned()));
        }
        self.ensure_parent_dirs(&rel)?;
        let mut file = self.open_rel(
            &rel,
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
            0o644,
        )?;
        file.write_all(content.as_bytes())?;
        Ok(WriteResult {
            path: rel.display().to_string(),
            bytes: content.len(),
        })
    }

    pub fn list(&self, path: &str) -> Result<Vec<ListEntry>> {
        let rel = self.normalize(path, true)?;
        let dir = self.resolve_dir(&rel)?;
        let mut entries = Vec::new();

        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let absolute = entry.path();
            let relative = absolute
                .strip_prefix(&self.root)
                .map_err(|_| ToolError::OutsideRoot(absolute.display().to_string()))?;
            if is_denied(relative) {
                continue;
            }
            let file_type = entry.file_type()?;
            let kind = if file_type.is_symlink() {
                ListKind::Symlink
            } else if file_type.is_dir() {
                ListKind::Directory
            } else if file_type.is_file() {
                ListKind::File
            } else {
                ListKind::Other
            };
            let bytes = if kind == ListKind::File {
                entry.metadata().ok().map(|m| m.len())
            } else {
                None
            };
            entries.push(ListEntry {
                path: relative.display().to_string(),
                name,
                kind,
                bytes,
            });
        }

        entries.sort_by(|left, right| left.path.cmp(&right.path));
        // Bound the response size for huge directories; the truncation keeps
        // the deterministic lexicographic prefix.
        entries.truncate(MAX_LIST_ENTRIES);
        Ok(entries)
    }

    pub fn delete(&self, path: &str) -> Result<()> {
        let rel = self.normalize(path, false)?;
        if rel == Path::new(".") {
            return Err(ToolError::InvalidPath(path.to_owned()));
        }
        self.ensure_parent_exists_no_symlink(&rel)?;
        let absolute = self.root.join(&rel);
        let metadata = fs::symlink_metadata(&absolute)?;
        if metadata.is_dir() {
            return Err(ToolError::NotAFile(path.to_owned()));
        }
        #[cfg(target_os = "linux")]
        {
            // Delete through a parent handle resolved beneath the workspace
            // without following symlinks, so a race between check and
            // mutation cannot redirect it outside the root.
            let parent = self.open_rel(
                rel.parent().unwrap_or(Path::new(".")),
                libc::O_DIRECTORY | libc::O_CLOEXEC,
                0,
            )?;
            let name = rel
                .file_name()
                .ok_or_else(|| ToolError::InvalidPath(rel.display().to_string()))
                .and_then(|name| {
                    CString::new(name.as_encoded_bytes())
                        .map_err(|_| ToolError::InvalidPath(rel.display().to_string()))
                })?;
            self.unlink_at(&parent, &name)?;
        }
        #[cfg(not(target_os = "linux"))]
        fs::remove_file(absolute)?;
        Ok(())
    }

    pub fn move_path(&self, from: &str, to: &str) -> Result<()> {
        let from = self.normalize(from, false)?;
        let to = self.normalize(to, false)?;
        if from == Path::new(".") || to == Path::new(".") {
            return Err(ToolError::InvalidPath(
                "cannot move the workspace root".into(),
            ));
        }
        self.ensure_parent_exists_no_symlink(&from)?;
        self.ensure_parent_dirs(&to)?;
        let source = self.root.join(&from);
        let destination = self.root.join(&to);
        if fs::symlink_metadata(&source)?.file_type().is_symlink() {
            return Err(ToolError::Symlink(from.display().to_string()));
        }
        if destination.exists() {
            return Err(ToolError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("destination exists: {}", to.display()),
            )));
        }
        #[cfg(target_os = "linux")]
        {
            // Rename between parent handles resolved beneath the workspace
            // without following symlinks.
            let from_parent = self.open_rel(
                from.parent().unwrap_or(Path::new(".")),
                libc::O_DIRECTORY | libc::O_CLOEXEC,
                0,
            )?;
            let to_parent = self.open_rel(
                to.parent().unwrap_or(Path::new(".")),
                libc::O_DIRECTORY | libc::O_CLOEXEC,
                0,
            )?;
            let from_name = from
                .file_name()
                .ok_or_else(|| ToolError::InvalidPath(from.display().to_string()))
                .and_then(|name| {
                    CString::new(name.as_encoded_bytes())
                        .map_err(|_| ToolError::InvalidPath(from.display().to_string()))
                })?;
            let to_name = to
                .file_name()
                .ok_or_else(|| ToolError::InvalidPath(to.display().to_string()))
                .and_then(|name| {
                    CString::new(name.as_encoded_bytes())
                        .map_err(|_| ToolError::InvalidPath(to.display().to_string()))
                })?;
            self.rename_at(&from_parent, &from_name, &to_parent, &to_name)?;
        }
        #[cfg(not(target_os = "linux"))]
        fs::rename(source, destination)?;
        Ok(())
    }

    pub fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        let rel = self.normalize(path, false)?;
        self.ensure_parent_exists_no_symlink(&rel)?;
        let absolute = self.root.join(&rel);
        let metadata = fs::symlink_metadata(&absolute)?;
        if metadata.file_type().is_symlink() {
            return Err(ToolError::Symlink(rel.display().to_string()));
        }
        #[cfg(target_os = "linux")]
        {
            // chmod through a parent handle resolved beneath the workspace
            // without following symlinks.
            let parent = self.open_rel(
                rel.parent().unwrap_or(Path::new(".")),
                libc::O_DIRECTORY | libc::O_CLOEXEC,
                0,
            )?;
            let name = rel
                .file_name()
                .ok_or_else(|| ToolError::InvalidPath(rel.display().to_string()))
                .and_then(|name| {
                    CString::new(name.as_encoded_bytes())
                        .map_err(|_| ToolError::InvalidPath(rel.display().to_string()))
                })?;
            self.fchmod_at(&parent, &name, mode & 0o777)?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut permissions = metadata.permissions();
            permissions.set_mode(mode & 0o777);
            fs::set_permissions(absolute, permissions)?;
        }
        Ok(())
    }

    pub fn glob(&self, pattern: &str, limit: usize) -> Result<Vec<String>> {
        let glob = Glob::new(pattern)?;
        let matcher = glob.compile_matcher();
        let limit = limit.clamp(1, 5000);
        let mut results = Vec::new();
        let mut seen = 0usize;

        for entry in WalkDir::new(&self.root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                entry
                    .path()
                    .strip_prefix(&self.root)
                    .map(|relative| !is_denied(relative))
                    .unwrap_or(false)
            })
        {
            let entry = entry?;
            seen += 1;
            if seen > MAX_WALK_ENTRIES {
                break;
            }
            if entry.file_type().is_dir() {
                continue;
            }
            let relative = entry
                .path()
                .strip_prefix(&self.root)
                .map_err(|_| ToolError::OutsideRoot(entry.path().display().to_string()))?;
            let text = relative.to_string_lossy();
            if matcher.is_match(text.as_ref()) {
                results.push(text.into_owned());
                if results.len() >= limit {
                    break;
                }
            }
        }
        Ok(results)
    }

    pub fn grep(
        &self,
        pattern: &str,
        path: &str,
        include: Option<&str>,
        limit: usize,
    ) -> Result<Vec<GrepMatch>> {
        let regex = Regex::new(pattern)?;
        let include = include
            .map(Glob::new)
            .transpose()?
            .map(|g| g.compile_matcher());
        let limit = limit.clamp(1, 2000);
        let rel = self.normalize(path, true)?;
        let target = self.resolve_existing(&rel)?;
        let mut results = Vec::new();

        let mut consider = |absolute: &Path| -> Result<bool> {
            let relative = absolute
                .strip_prefix(&self.root)
                .map_err(|_| ToolError::OutsideRoot(absolute.display().to_string()))?;
            if is_denied(relative) {
                return Ok(false);
            }
            if let Some(include) = &include {
                if !include.is_match(relative.to_string_lossy().as_ref()) {
                    return Ok(false);
                }
            }
            let metadata = fs::metadata(absolute)?;
            if !metadata.is_file() || metadata.len() > MAX_GREP_BYTES {
                return Ok(false);
            }
            let bytes = fs::read(absolute)?;
            if bytes.contains(&0) {
                return Ok(false);
            }
            let Ok(content) = String::from_utf8(bytes) else {
                return Ok(false);
            };
            for (index, line) in content.lines().enumerate() {
                if let Some(mat) = regex.find(line) {
                    results.push(GrepMatch {
                        path: relative.display().to_string(),
                        line: index + 1,
                        column: mat.start() + 1,
                        text: truncate(line, 300),
                    });
                    if results.len() >= limit {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        };

        if target.is_file() {
            consider(&target)?;
        } else {
            let mut seen = 0usize;
            for entry in WalkDir::new(&target)
                .follow_links(false)
                .into_iter()
                .filter_entry(|entry| {
                    entry
                        .path()
                        .strip_prefix(&self.root)
                        .map(|relative| !is_denied(relative))
                        .unwrap_or(false)
                })
            {
                let entry = entry?;
                seen += 1;
                if seen > MAX_WALK_ENTRIES {
                    break;
                }
                if entry.file_type().is_file() && consider(entry.path())? {
                    break;
                }
            }
        }

        Ok(results)
    }

    fn normalize(&self, value: &str, allow_root: bool) -> Result<PathBuf> {
        let input = Path::new(value);
        if input.is_absolute() {
            return Err(ToolError::InvalidPath(value.to_owned()));
        }

        let mut normalized = PathBuf::new();
        for component in input.components() {
            match component {
                Component::Normal(part) => {
                    validate_path_component(&part.to_string_lossy())?;
                    normalized.push(part);
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(ToolError::InvalidPath(value.to_owned()));
                }
            }
        }

        if normalized.as_os_str().is_empty() {
            if allow_root {
                normalized.push(".");
            } else {
                return Err(ToolError::InvalidPath(value.to_owned()));
            }
        }

        if is_denied(&normalized) {
            return Err(ToolError::Denied(normalized.display().to_string()));
        }
        Ok(normalized)
    }

    fn resolve_existing(&self, rel: &Path) -> Result<PathBuf> {
        let absolute = self.root.join(rel);
        let canonical = fs::canonicalize(&absolute)
            .map_err(|error| map_not_found(error, rel.display().to_string()))?;
        if !canonical.starts_with(&self.root) {
            return Err(ToolError::OutsideRoot(rel.display().to_string()));
        }
        Ok(canonical)
    }

    fn resolve_dir(&self, rel: &Path) -> Result<PathBuf> {
        let canonical = self.resolve_existing(rel)?;
        if !canonical.is_dir() {
            return Err(ToolError::NotADirectory(rel.display().to_string()));
        }
        Ok(canonical)
    }

    fn ensure_parent_dirs(&self, rel: &Path) -> Result<()> {
        let Some(parent) = rel.parent() else {
            return Ok(());
        };
        let mut current = self.root.clone();
        for component in parent.components() {
            let Component::Normal(part) = component else {
                continue;
            };
            current.push(part);
            let relative = current
                .strip_prefix(&self.root)
                .unwrap_or(&current)
                .display()
                .to_string();
            match fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    return Err(ToolError::Symlink(relative));
                }
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => {
                    return Err(ToolError::NotADirectory(relative));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&current)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn ensure_parent_exists_no_symlink(&self, rel: &Path) -> Result<()> {
        let Some(parent) = rel.parent() else {
            return Ok(());
        };
        let mut current = self.root.clone();
        for component in parent.components() {
            let Component::Normal(part) = component else {
                continue;
            };
            current.push(part);
            let relative = current
                .strip_prefix(&self.root)
                .unwrap_or(&current)
                .display()
                .to_string();
            let metadata = fs::symlink_metadata(&current)?;
            if metadata.file_type().is_symlink() {
                return Err(ToolError::Symlink(relative));
            }
            if !metadata.is_dir() {
                return Err(ToolError::NotADirectory(relative));
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn open_rel(&self, rel: &Path, flags: i32, mode: u32) -> Result<File> {
        let root = File::open(&self.root)?;
        let path = CString::new(rel.as_os_str().as_bytes())
            .map_err(|_| ToolError::InvalidPath(rel.display().to_string()))?;
        let how = OpenHow {
            flags: flags as u64,
            mode: mode as u64,
            resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        };
        let fd = unsafe {
            libc::syscall(
                SYS_OPENAT2,
                root.as_raw_fd(),
                path.as_ptr(),
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(unsafe { File::from_raw_fd(fd as i32) })
    }

    #[cfg(not(target_os = "linux"))]
    fn open_rel(&self, _rel: &Path, _flags: i32, _mode: u32) -> Result<File> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "openat2 path safety requires Linux",
        )
        .into())
    }

    /// Delete a name inside an anchored parent directory handle.
    #[cfg(target_os = "linux")]
    fn unlink_at(&self, parent: &File, name: &std::ffi::CStr) -> Result<()> {
        let rc = unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    /// Rename between two anchored parent directory handles.
    #[cfg(target_os = "linux")]
    fn rename_at(
        &self,
        from_parent: &File,
        from_name: &std::ffi::CStr,
        to_parent: &File,
        to_name: &std::ffi::CStr,
    ) -> Result<()> {
        let rc = unsafe {
            libc::renameat(
                from_parent.as_raw_fd(),
                from_name.as_ptr(),
                to_parent.as_raw_fd(),
                to_name.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    /// chmod a name inside an anchored parent without following symlinks.
    #[cfg(target_os = "linux")]
    fn fchmod_at(&self, parent: &File, name: &std::ffi::CStr, mode: u32) -> Result<()> {
        let rc = unsafe {
            libc::fchmodat(
                parent.as_raw_fd(),
                name.as_ptr(),
                mode as libc::mode_t,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
const SYS_OPENAT2: libc::c_long = 437;
#[cfg(target_os = "linux")]
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;

fn is_denied(relative: &Path) -> bool {
    relative.components().any(|component| {
        let Component::Normal(part) = component else {
            return false;
        };
        let part = part.to_string_lossy();
        matches!(
            part.as_ref(),
            ".git" | ".kongchi" | ".opencode" | "opencode.json" | "opencode.jsonc"
        ) || part == ".env"
            || part.starts_with(".env.")
    })
}

fn map_not_found(error: std::io::Error, path: String) -> ToolError {
    if error.kind() == std::io::ErrorKind::NotFound {
        ToolError::NotFound(path)
    } else {
        ToolError::Io(error)
    }
}

/// Reject path components that exceed the common filesystem byte limit or
/// contain control characters, so tool callers cannot create odd filenames
/// (red-team B1).
fn validate_path_component(part: &str) -> Result<()> {
    if part.len() > MAX_PATH_COMPONENT_BYTES {
        return Err(ToolError::InvalidPath(format!(
            "path component exceeds {MAX_PATH_COMPONENT_BYTES} bytes: {part}"
        )));
    }
    if part.chars().any(|ch| ch.is_control()) {
        return Err(ToolError::InvalidPath(format!(
            "path component contains control characters: {part}"
        )));
    }
    Ok(())
}

fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use uuid::Uuid;

    fn workspace() -> (Workspace, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kongchi-tools-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let workspace = Workspace::open(&dir).unwrap();
        (workspace, dir)
    }

    #[test]
    fn writes_reads_lists_and_deletes() {
        let (workspace, dir) = workspace();
        workspace
            .write("src/lib.rs", "line one\nline two\n")
            .unwrap();
        let read = workspace.read("src/lib.rs", None, None).unwrap();
        assert_eq!(read.content, "line one\nline two");
        assert_eq!(read.total_lines, 2);

        let entries = workspace.list("src").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "lib.rs");
        assert_eq!(entries[0].kind, ListKind::File);

        workspace.chmod("src/lib.rs", 0o755).unwrap();
        let mode = fs::metadata(dir.join("src/lib.rs")).unwrap();
        assert_eq!(mode.permissions().mode() & 0o777, 0o755);

        workspace.move_path("src/lib.rs", "src/main.rs").unwrap();
        workspace.delete("src/main.rs").unwrap();
        assert!(!dir.join("src/main.rs").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn mutations_anchor_and_reject_symlink_sources() {
        let (workspace, dir) = workspace();
        // The full lifecycle runs through handles resolved beneath the root,
        // so every mutation stays inside the workspace.
        workspace.write("notes/draft.md", "draft").unwrap();
        workspace
            .move_path("notes/draft.md", "notes/final.md")
            .unwrap();
        assert!(!dir.join("notes/draft.md").exists());
        assert!(dir.join("notes/final.md").exists());
        workspace.chmod("notes/final.md", 0o600).unwrap();
        let mode = fs::metadata(dir.join("notes/final.md")).unwrap();
        assert_eq!(mode.permissions().mode() & 0o777, 0o600);
        workspace.delete("notes/final.md").unwrap();
        assert!(!dir.join("notes/final.md").exists());

        // A symlinked source cannot be moved.
        symlink("/tmp", dir.join("notes/link")).unwrap();
        assert!(matches!(
            workspace.move_path("notes/link", "notes/moved"),
            Err(ToolError::Symlink(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        let (workspace, dir) = workspace();
        assert!(matches!(
            workspace.read("../etc/passwd", None, None),
            Err(ToolError::InvalidPath(_))
        ));
        assert!(matches!(
            workspace.read("/etc/passwd", None, None),
            Err(ToolError::InvalidPath(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_symlink_escapes() {
        let (workspace, dir) = workspace();
        symlink("/etc/passwd", dir.join("escape")).unwrap();
        assert!(workspace.read("escape", None, None).is_err());
        let error = workspace
            .write("escape", "owned")
            .expect_err("symlink write must fail")
            .to_string();
        assert!(
            !error.contains(&dir.to_string_lossy().to_string()),
            "file-tool error leaked the host workspace path: {error}"
        );

        let outside = std::env::temp_dir().join(format!("kongchi-outside-{}", Uuid::new_v4()));
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret"), "secret").unwrap();
        symlink(&outside, dir.join("outside-dir")).unwrap();
        assert!(workspace.read("outside-dir/secret", None, None).is_err());
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(outside);
    }

    #[test]
    fn read_raw_preserves_bytes_and_rejects_escapes() {
        let (workspace, dir) = workspace();
        workspace.write("exact.txt", "alpha\r\nbeta\r\n").unwrap();
        assert_eq!(
            workspace.read_raw("exact.txt").unwrap(),
            "alpha\r\nbeta\r\n"
        );
        symlink("/etc/passwd", dir.join("escape")).unwrap();
        assert!(workspace.read_raw("escape").is_err());
        assert!(workspace.read_raw("../outside.txt").is_err());
        assert!(matches!(
            workspace.read_raw(".git/config"),
            Err(ToolError::Denied(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn globs_and_greps() {
        let (workspace, dir) = workspace();
        workspace.write("src/a.rs", "fn main() {}\n").unwrap();
        workspace.write("src/b.txt", "hello world\n").unwrap();
        workspace.write("docs/readme.md", "hello docs\n").unwrap();

        let files = workspace.glob("src/*.rs", 100).unwrap();
        assert_eq!(files, vec!["src/a.rs"]);

        let matches = workspace.grep("hello", ".", Some("**/*.md"), 100).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path, "docs/readme.md");
        assert_eq!(matches[0].line, 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn write_is_size_capped() {
        let (workspace, dir) = workspace();
        workspace.write("small.txt", "body\n").unwrap();
        assert!(matches!(
            workspace.write("huge.txt", &"x".repeat(MAX_WRITE_BYTES as usize + 1)),
            Err(ToolError::TooLarge(_))
        ));
        // Exactly at the cap is accepted.
        workspace
            .write("edge.txt", &"y".repeat(MAX_WRITE_BYTES as usize))
            .unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn list_truncates_oversized_directories() {
        let (workspace, dir) = workspace();
        for index in 0..(MAX_LIST_ENTRIES + 5) {
            workspace
                .write(&format!("bulk/{index:05}.txt"), "x")
                .unwrap();
        }
        let entries = workspace.list("bulk").unwrap();
        assert_eq!(entries.len(), MAX_LIST_ENTRIES);
        // Truncation keeps the deterministic lexicographic prefix.
        assert_eq!(entries[0].name, "00000.txt");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn denies_git_and_config_paths() {
        let (workspace, dir) = workspace();
        assert!(matches!(
            workspace.write(".git/config", "x"),
            Err(ToolError::Denied(_))
        ));
        assert!(matches!(
            workspace.read(".kongchi/repo.toml", None, None),
            Err(ToolError::Denied(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }
}
