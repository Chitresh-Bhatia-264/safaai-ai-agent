//! Cleanup Receipts: a sealed, exportable record of exactly what a run changed.
//!
//! When a run finishes, Safaai seals it: every operation (action, original path, new path, size,
//! BLAKE3 digest, whether it was applied) is folded into a length-prefixed BLAKE3 hash chain whose
//! root is stored in the journal. A receipt can later be exported as JSON or Markdown and checked:
//! - `Verified`  — the journal still matches the seal recorded when the run finished;
//! - `Modified`  — journal rows were edited after sealing;
//! - `Unsealed`  — the run predates receipts or was interrupted before it finished.
//!
//! An exported JSON receipt is self-verifying: [`verify_receipt_json`] recomputes the chain from the
//! file's own fields, so any edit to an operation, path, size or digest is detected. For strong
//! tamper evidence against a determined local user, ship receipt roots to a system they cannot edit
//! (the policy `audit_dir` makes this automatic).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, SafaaiError};
use crate::journal::Journal;
use crate::models::format_bytes;

pub const RECEIPT_FORMAT: &str = "safaai-receipt/1";
const CHAIN_CONTEXT: &str = "safaai cleanup receipt v1 2026-12";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReceiptOp {
    pub seq: usize,
    pub action: String,
    pub source: String,
    pub destination: String,
    pub size: u64,
    pub blake3: Option<String>,
    /// Whether the operation took effect when the run finished (`applied` or later `undone`).
    pub applied: bool,
    /// Current status in the journal (`applied`, `undone`, `failed`, `pending`). Not part of the seal.
    pub status: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Integrity {
    Verified,
    Modified,
    Unsealed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActionTotal {
    pub action: String,
    pub applied: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub format: String,
    pub tool_version: String,
    pub run_id: String,
    pub target_root: String,
    pub created_at: String,
    pub expires_at: String,
    pub status: String,
    pub bytes_cleaned: u64,
    pub files_affected: usize,
    /// Filled in only for receipts written to an IT-configured audit directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub totals: Vec<ActionTotal>,
    pub operations: Vec<ReceiptOp>,
    /// Root of the hash chain computed over this receipt's own fields.
    pub receipt_root: String,
    /// Root sealed into the journal when the run finished (absent for unsealed runs).
    pub sealed_root: Option<String>,
    pub integrity: Integrity,
}

/// Outcome of checking an exported receipt file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptCheck {
    /// Every field is consistent with `receipt_root` (and with `sealed_root`, when present).
    Valid { run_id: String, operations: usize },
    /// The file was edited: the recomputed chain does not match.
    Tampered { expected: String, computed: String },
}

fn field(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

/// Computes the receipt chain root. Each link hashes the previous link plus the operation's sealed
/// fields, length-prefixed so that no two different inputs can produce the same byte stream.
pub fn compute_root(
    run_id: &str,
    target_root: &str,
    created_at: &str,
    ops: &[ReceiptOp],
) -> String {
    let mut h = blake3::Hasher::new_derive_key(CHAIN_CONTEXT);
    field(&mut h, b"header");
    field(&mut h, run_id.as_bytes());
    field(&mut h, target_root.as_bytes());
    field(&mut h, created_at.as_bytes());
    let mut link = *h.finalize().as_bytes();

    for op in ops {
        let mut h = blake3::Hasher::new_derive_key(CHAIN_CONTEXT);
        h.update(&link);
        field(&mut h, op.seq.to_string().as_bytes());
        field(&mut h, op.action.as_bytes());
        field(&mut h, op.source.as_bytes());
        field(&mut h, op.destination.as_bytes());
        field(&mut h, op.size.to_string().as_bytes());
        field(&mut h, op.blake3.as_deref().unwrap_or("").as_bytes());
        field(&mut h, if op.applied { b"1" } else { b"0" });
        link = *h.finalize().as_bytes();
    }
    blake3::Hash::from(link).to_hex().to_string()
}

fn totals_for(ops: &[ReceiptOp]) -> Vec<ActionTotal> {
    let mut totals: Vec<ActionTotal> = Vec::new();
    for op in ops.iter().filter(|o| o.applied) {
        match totals.iter_mut().find(|t| t.action == op.action) {
            Some(t) => {
                t.applied += 1;
                t.bytes += op.size;
            }
            None => totals.push(ActionTotal {
                action: op.action.clone(),
                applied: 1,
                bytes: op.size,
            }),
        }
    }
    totals.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.action.cmp(&b.action)));
    totals
}

/// Builds the receipt for `run_id` (or the most recent non-empty run) of `target_root`.
pub fn build_receipt(target_root: &Path, run_id: Option<&str>) -> Result<Receipt> {
    let root = crate::safety::validate_target_root(target_root)?;
    let journal = Journal::open_existing(&root)?;
    let runs = journal.list_runs()?;
    let run_id = match run_id {
        Some(id) => runs
            .into_iter()
            .find(|r| r.run_id == id || r.run_id.starts_with(id))
            .map(|r| r.run_id)
            .ok_or_else(|| SafaaiError::RunNotFound(id.to_string()))?,
        None => runs
            .into_iter()
            .find(|r| r.status != "empty")
            .map(|r| r.run_id)
            .ok_or_else(|| SafaaiError::RunNotFound("latest".to_string()))?,
    };
    receipt_from_journal(&journal, &run_id)
}

pub(crate) fn receipt_from_journal(journal: &Journal, run_id: &str) -> Result<Receipt> {
    let row = journal.receipt_header(run_id)?;
    let operations = journal.receipt_ops(run_id)?;
    let receipt_root = compute_root(&row.run_id, &row.target_root, &row.created_at, &operations);
    let integrity = match &row.sealed_root {
        None => Integrity::Unsealed,
        Some(sealed) if *sealed == receipt_root => Integrity::Verified,
        Some(_) => Integrity::Modified,
    };
    Ok(Receipt {
        format: RECEIPT_FORMAT.to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        run_id: row.run_id,
        target_root: row.target_root,
        created_at: row.created_at,
        expires_at: row.expires_at,
        status: row.status,
        bytes_cleaned: row.bytes_cleaned,
        files_affected: row.files_affected,
        machine: None,
        user: None,
        totals: totals_for(&operations),
        operations,
        receipt_root,
        sealed_root: row.sealed_root,
        integrity,
    })
}

/// Checks an exported JSON receipt by recomputing its chain from the file's own fields.
pub fn verify_receipt_json(text: &str) -> Result<ReceiptCheck> {
    let receipt: Receipt = serde_json::from_str(text)?;
    if receipt.format != RECEIPT_FORMAT {
        return Err(SafaaiError::UntrustedJournal(format!(
            "unsupported receipt format '{}'",
            receipt.format
        )));
    }
    let computed = compute_root(
        &receipt.run_id,
        &receipt.target_root,
        &receipt.created_at,
        &receipt.operations,
    );
    let sealed_ok = receipt
        .sealed_root
        .as_deref()
        .map(|s| s == computed)
        .unwrap_or(true);
    if computed == receipt.receipt_root && sealed_ok {
        Ok(ReceiptCheck::Valid {
            run_id: receipt.run_id,
            operations: receipt.operations.len(),
        })
    } else {
        Ok(ReceiptCheck::Tampered {
            expected: receipt.sealed_root.unwrap_or(receipt.receipt_root),
            computed,
        })
    }
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// Human-readable receipt (for email, tickets or audits).
pub fn render_markdown(r: &Receipt) -> String {
    let integrity = match r.integrity {
        Integrity::Verified => {
            "✅ Verified — journal matches the seal recorded when the run finished"
        }
        Integrity::Modified => "⚠️ MODIFIED — journal rows changed after the run was sealed",
        Integrity::Unsealed => "ℹ️ Unsealed — run predates receipts or was interrupted",
    };
    let mut out = String::new();
    out.push_str(&format!("# Safaai Cleanup Receipt — `{}`\n\n", r.run_id));
    out.push_str("| Field | Value |\n| :-- | :-- |\n");
    out.push_str(&format!("| Folder | `{}` |\n", md_cell(&r.target_root)));
    out.push_str(&format!("| Started | {} |\n", r.created_at));
    out.push_str(&format!("| Quarantine expires | {} |\n", r.expires_at));
    out.push_str(&format!("| Status | {} |\n", r.status));
    out.push_str(&format!(
        "| Space reclaimed | {} |\n",
        format_bytes(r.bytes_cleaned)
    ));
    out.push_str(&format!("| Changes | {} |\n", r.files_affected));
    if let Some(m) = &r.machine {
        out.push_str(&format!("| Machine | {} |\n", md_cell(m)));
    }
    if let Some(u) = &r.user {
        out.push_str(&format!("| User | {} |\n", md_cell(u)));
    }
    out.push_str(&format!("| Integrity | {integrity} |\n"));
    out.push_str(&format!("| Receipt root | `{}` |\n", r.receipt_root));
    out.push_str(&format!("| Safaai | v{} |\n\n", r.tool_version));

    out.push_str("## Totals\n\n| Action | Applied | Size |\n| :-- | --: | --: |\n");
    for t in &r.totals {
        out.push_str(&format!(
            "| {} | {} | {} |\n",
            t.action,
            t.applied,
            format_bytes(t.bytes)
        ));
    }
    out.push_str(
        "\n## Operations\n\n| # | Action | Original | Moved to | Size | Status |\n| --: | :-- | :-- | :-- | --: | :-- |\n",
    );
    for op in &r.operations {
        out.push_str(&format!(
            "| {} | {} | `{}` | `{}` | {} | {} |\n",
            op.seq,
            op.action,
            md_cell(&op.source),
            md_cell(&op.destination),
            format_bytes(op.size),
            op.status
        ));
    }
    out.push_str(&format!(
        "\nRestore everything with `safaai undo \"{}\" --run {}`.\n",
        r.target_root, r.run_id
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(seq: usize, applied: bool) -> ReceiptOp {
        ReceiptOp {
            seq,
            action: "quarantine_duplicate".into(),
            source: format!("C:\\d\\f{seq}.pdf"),
            destination: format!("C:\\q\\{seq:05}__f{seq}.pdf"),
            size: 100 + seq as u64,
            blake3: Some("ab".repeat(32)),
            applied,
            status: if applied {
                "applied".into()
            } else {
                "failed".into()
            },
        }
    }

    #[test]
    fn chain_is_deterministic_and_sensitive_to_every_sealed_field() {
        let ts = "2026-01-01T00:00:00Z";
        let ops = vec![op(1, true), op(2, false)];
        let root = compute_root("r1", "C:\\d", ts, &ops);
        assert_eq!(root, compute_root("r1", "C:\\d", ts, &ops));
        assert_eq!(root.len(), 64);

        let mut changed = ops.clone();
        changed[0].destination.push('x');
        assert_ne!(root, compute_root("r1", "C:\\d", ts, &changed));

        let mut flipped = ops.clone();
        flipped[1].applied = true;
        assert_ne!(root, compute_root("r1", "C:\\d", ts, &flipped));

        // Status is informational (it changes on undo) and deliberately not sealed.
        let mut undone = ops.clone();
        undone[0].status = "undone".into();
        assert_eq!(root, compute_root("r1", "C:\\d", ts, &undone));

        // Length prefixes prevent field-boundary ambiguity.
        assert_ne!(
            compute_root("ab", "c", "t", &[]),
            compute_root("a", "bc", "t", &[])
        );
    }
}
