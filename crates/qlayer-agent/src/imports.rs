//! The import boundary: the only way a file reaches the agent.
//!
//! An artifact is named by an import id (a plain file name), never by a path or URL. The
//! file must be a regular file directly inside the operator's import root; symlinks,
//! subdirectories, traversal and swaps between the check and the read are refused. Reads
//! are bounded.
use qlayer_agent_policy::error::{Denial, ErrorCode, deny};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub struct ImportRoot {
    root: PathBuf,
}

pub fn valid_import_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl ImportRoot {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    /// Reads one selected artifact, at most `max` bytes.
    pub fn read(&self, id: &str, max: usize) -> Result<Vec<u8>, Denial> {
        if !valid_import_id(id) {
            return deny(
                ErrorCode::InvalidInput,
                "an import id is a plain file name of [A-Za-z0-9._-], not a path or URL",
            );
        }
        let path = self.root.join(id);
        let unavailable = |e: std::io::Error| {
            Denial::new(
                ErrorCode::Unavailable,
                format!("import {id:?}: {}", e.kind()),
            )
        };
        let before = fs::symlink_metadata(&path).map_err(unavailable)?;
        if !before.file_type().is_file() {
            return deny(
                ErrorCode::InvalidInput,
                format!("import {id:?} is not a regular file"),
            );
        }
        if before.len() > max as u64 {
            return deny(
                ErrorCode::LimitExceeded,
                format!("import {id:?} exceeds {max} bytes"),
            );
        }
        let file = fs::File::open(&path).map_err(unavailable)?;
        let opened = file.metadata().map_err(unavailable)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // The file opened must be the file checked: a symlink or rename swapped in
            // between the two steps changes the inode.
            if opened.dev() != before.dev() || opened.ino() != before.ino() {
                return deny(
                    ErrorCode::InvalidInput,
                    format!("import {id:?} changed while opening"),
                );
            }
        }
        if !opened.file_type().is_file() {
            return deny(
                ErrorCode::InvalidInput,
                format!("import {id:?} is not a regular file"),
            );
        }
        let mut buf = Vec::new();
        file.take(max as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(unavailable)?;
        if buf.len() > max {
            return deny(
                ErrorCode::LimitExceeded,
                format!("import {id:?} exceeds {max} bytes"),
            );
        }
        Ok(buf)
    }
}
