//! Workspace boundary: a model-supplied path must be a plain relative path to
//! an existing real directory inside the canonical root. Not race-free.

use std::ffi::OsStr;
use std::path::{Component, Path};

const MAX_PATH_BYTES: usize = 512;

/// Returns the argv form of `value`: relative to the root (the child's cwd),
/// prefixed with `./` when it would otherwise begin with `-`.
pub fn resolve(root: &Path, value: &str) -> Result<String, String> {
    if value.is_empty() || value.len() > MAX_PATH_BYTES {
        return Err("path must be 1 to 512 bytes".into());
    }
    if value.chars().any(|c| c.is_control() || c == '\\') {
        return Err("path contains control characters or backslashes".into());
    }
    if value.starts_with('/') || value.starts_with('~') {
        return Err("absolute and ~ paths are not allowed".into());
    }
    if value == "." {
        return Ok(".".into());
    }
    // Every component must be a plain name: no empty, ".", ".." parts.
    let parts: Vec<&str> = value.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return Err("path must be normalized and relative, without . or .. parts".into());
    }
    let mut current = root.to_path_buf();
    for (i, part) in parts.iter().enumerate() {
        if !matches!(
            Path::new(part).components().next(),
            Some(Component::Normal(_))
        ) {
            return Err("path component is not a plain name".into());
        }
        current.push(OsStr::new(part));
        let md =
            std::fs::symlink_metadata(&current).map_err(|_| "path does not exist".to_string())?;
        if md.file_type().is_symlink() {
            return Err("symbolic links are not allowed".into());
        }
        if !md.file_type().is_dir() {
            let last = i + 1 == parts.len();
            return Err(if last {
                "path is not a directory"
            } else {
                "path component is not a directory"
            }
            .into());
        }
    }
    let canonical = current
        .canonicalize()
        .map_err(|_| "path cannot be resolved".to_string())?;
    if !canonical.starts_with(root) {
        return Err("path leaves the workspace root".into());
    }
    Ok(if value.starts_with('-') {
        format!("./{value}")
    } else {
        value.to_string()
    })
}
