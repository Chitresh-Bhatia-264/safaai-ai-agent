use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SafaaiError {
    #[error("Target directory does not exist or is not a folder: {0}")]
    InvalidRoot(PathBuf),

    #[error("Refusing to operate on a filesystem root, OS / installed-software folder, or Safaai vault: {0}")]
    ProtectedSystemRoot(PathBuf),

    #[error("Refusing to operate on a symlink / junction target (pass the real folder path instead): {0}")]
    SymlinkRoot(PathBuf),

    #[error("Refusing untrusted journal entry: {0}")]
    UntrustedJournal(String),

    #[error("Blocked by your organization's Safaai policy: {0}")]
    PolicyDenied(String),

    #[error("Safaai policy file is invalid, so Safaai will not run until it is fixed: {0}")]
    PolicyInvalid(String),

    #[error("No Safaai journal found in {0} — nothing to undo yet")]
    JournalNotFound(PathBuf),

    #[error("No undoable run found (requested: {0})")]
    RunNotFound(String),

    #[error("Run '{0}' has already been undone or purged (current status: {1})")]
    RunNotUndoable(String, String),

    #[error("Filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SQLite journal error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("OS Recycle Bin / Trash error: {0}")]
    Trash(#[from] trash::Error),
}

pub type Result<T> = std::result::Result<T, SafaaiError>;
