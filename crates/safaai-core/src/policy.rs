//! Machine-wide IT policy (`policy.toml`) that every Safaai interface obeys.
//!
//! Locations (all that exist are loaded and combined; each one can only add restrictions):
//! - Windows: `C:\ProgramData\Safaai\policy.toml` and `%ProgramData%\Safaai\policy.toml`
//! - macOS:   `/Library/Application Support/Safaai/policy.toml` and `/etc/safaai/policy.toml`
//! - Linux:   `/etc/safaai/policy.toml`
//!
//! Design rules:
//! - **Restrict-only.** Every key narrows what Safaai may do, so a policy file written by an ordinary
//!   user can never unlock anything an administrator's file forbids.
//! - **Fail closed.** Unknown keys, bad syntax or an unreadable file stop Safaai with a clear error
//!   instead of silently ignoring a restriction (e.g. a typo in `allow_free_space`).
//! - **Enforced in the core.** `build_cleanup_plan`, `execute_plan`, `undo_run` and
//!   `purge_expired_quarantine` apply the system policy themselves, so the CLI, TUI, wizard and
//!   dashboard cannot forget to.
//!
//! Example:
//! ```toml
//! allowed_roots = ["%USERPROFILE%\\Downloads", "D:\\Scratch"]
//! denied_roots = ["%USERPROFILE%\\Downloads\\Legal"]
//! min_retention_days = 60
//! allow_free_space = false
//! allow_cache_cleanup = false
//! max_actions_per_run = 2000
//! require_hash_verification = true
//! audit_dir = "\\\\fileserver\\safaai-receipts"
//! ```

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::error::{Result, SafaaiError};
use crate::models::{ActionKind, CleanupPlan, ExecutionOptions, QuarantineStrategy};
use crate::safety::{path_is_within, strip_verbatim};

const MAX_POLICY_BYTES: u64 = 256 * 1024;

/// One policy file. Every field is optional; absent means "no restriction".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// If non-empty, Safaai may only operate on these folders (and their subfolders).
    /// Supports `%VAR%`, `${VAR}` and a leading `~`.
    pub allowed_roots: Vec<String>,
    /// Folders (and subfolders) Safaai must never operate on.
    pub denied_roots: Vec<String>,
    /// Minimum days quarantined items are kept before `purge` may release them.
    pub min_retention_days: Option<u64>,
    /// `false` keeps removed items in the private same-drive quarantine: no Recycle Bin, no
    /// cross-drive evacuation.
    pub allow_free_space: Option<bool>,
    /// `false` disables lossless compression.
    pub allow_compression: Option<bool>,
    /// `false` disables sorting loose files into folders.
    pub allow_organize: Option<bool>,
    /// `false` disables moving rebuildable build caches (`node_modules`, `target`, …).
    pub allow_cache_cleanup: Option<bool>,
    /// `false` disables the `safaai ui` browser dashboard.
    pub allow_dashboard: Option<bool>,
    /// Refuse plans with more changes than this (forces narrower, reviewable runs).
    pub max_actions_per_run: Option<usize>,
    /// `true` re-hashes every file immediately before it is moved.
    pub require_hash_verification: Option<bool>,
    /// Folder (local or UNC share) that receives a JSON Cleanup Receipt for every apply and undo.
    pub audit_dir: Option<String>,
}

impl Policy {
    pub fn from_toml(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| SafaaiError::PolicyInvalid(e.to_string()))
    }
}

/// All policy layers in force on this machine.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EffectivePolicy {
    pub layers: Vec<(PathBuf, Policy)>,
}

static SYSTEM_POLICY: OnceLock<std::result::Result<EffectivePolicy, String>> = OnceLock::new();

impl EffectivePolicy {
    /// No policy (unmanaged machine).
    pub fn none() -> Self {
        Self::default()
    }

    pub fn from_layers(layers: Vec<(PathBuf, Policy)>) -> Self {
        Self { layers }
    }

    /// The policy installed on this machine, loaded once per process. Fails closed on invalid files.
    pub fn system() -> Result<Self> {
        SYSTEM_POLICY
            .get_or_init(|| Self::load_from_paths(&candidate_paths()))
            .clone()
            .map_err(SafaaiError::PolicyInvalid)
    }

    /// Loads every existing file in `paths` (missing files are skipped; unreadable or invalid ones fail).
    pub fn load_from_paths(paths: &[PathBuf]) -> std::result::Result<Self, String> {
        let mut layers = Vec::new();
        for path in paths {
            let meta = match fs::metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("{}: {e}", path.display())),
            };
            if meta.len() > MAX_POLICY_BYTES {
                return Err(format!("{}: file is too large", path.display()));
            }
            let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let policy: Policy =
                toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            layers.push((path.clone(), policy));
        }
        Ok(Self { layers })
    }

    pub fn is_managed(&self) -> bool {
        !self.layers.is_empty()
    }

    fn all_allow(&self, pick: impl Fn(&Policy) -> Option<bool>) -> bool {
        self.layers.iter().all(|(_, p)| pick(p) != Some(false))
    }

    pub fn allows_free_space(&self) -> bool {
        self.all_allow(|p| p.allow_free_space)
    }
    pub fn allows_compression(&self) -> bool {
        self.all_allow(|p| p.allow_compression)
    }
    pub fn allows_organize(&self) -> bool {
        self.all_allow(|p| p.allow_organize)
    }
    pub fn allows_cache_cleanup(&self) -> bool {
        self.all_allow(|p| p.allow_cache_cleanup)
    }
    pub fn allows_dashboard(&self) -> bool {
        self.all_allow(|p| p.allow_dashboard)
    }
    pub fn requires_hash_verification(&self) -> bool {
        self.layers
            .iter()
            .any(|(_, p)| p.require_hash_verification == Some(true))
    }
    pub fn min_retention_days(&self) -> Option<u64> {
        self.layers
            .iter()
            .filter_map(|(_, p)| p.min_retention_days)
            .max()
    }
    pub fn max_actions_per_run(&self) -> Option<usize> {
        self.layers
            .iter()
            .filter_map(|(_, p)| p.max_actions_per_run)
            .min()
    }
    pub fn audit_dirs(&self) -> Vec<PathBuf> {
        self.layers
            .iter()
            .filter_map(|(_, p)| p.audit_dir.as_deref())
            .map(expand_path)
            .collect()
    }

    /// Refuses folders outside `allowed_roots` or inside `denied_roots`, checking both the absolute
    /// path and the real (symlink/junction-resolved) path.
    pub fn check_root(&self, root: &Path) -> Result<()> {
        if !self.is_managed() {
            return Ok(());
        }
        let abs = std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf());
        let real = fs::canonicalize(&abs)
            .map(|p| strip_verbatim(&p))
            .unwrap_or_else(|_| abs.clone());
        let within = |base: &Path| {
            let base_real = fs::canonicalize(base)
                .map(|p| strip_verbatim(&p))
                .unwrap_or_else(|_| base.to_path_buf());
            path_is_within(&abs, base) || path_is_within(&real, &base_real)
        };

        for (source, layer) in &self.layers {
            for denied in layer.denied_roots.iter().map(|d| expand_path(d)) {
                if within(&denied) {
                    return Err(SafaaiError::PolicyDenied(format!(
                        "'{}' is inside a denied folder ({})",
                        abs.display(),
                        source.display()
                    )));
                }
            }
            if !layer.allowed_roots.is_empty()
                && !layer
                    .allowed_roots
                    .iter()
                    .map(|a| expand_path(a))
                    .any(|a| within(&a))
            {
                return Err(SafaaiError::PolicyDenied(format!(
                    "'{}' is not in the folders your organization allows ({})",
                    abs.display(),
                    source.display()
                )));
            }
        }
        Ok(())
    }

    /// Removes actions the policy forbids, keeps plan totals consistent, and enforces the action cap.
    pub fn filter_plan(&self, plan: &mut CleanupPlan) -> Result<()> {
        if !self.is_managed() {
            return Ok(());
        }
        let (comp, org, cache) = (
            self.allows_compression(),
            self.allows_organize(),
            self.allows_cache_cleanup(),
        );
        let before = plan.actions.len();
        plan.actions.retain(|a| match &a.kind {
            // A compression that also moves the file into a category folder is an organize too.
            ActionKind::CompressLossless { category, .. } => comp && (org || category.is_none()),
            ActionKind::OrganizeIntoGroup { .. } => org,
            ActionKind::CleanRebuildableCache { .. } => cache,
            _ => true,
        });

        if plan.actions.len() != before {
            if !org {
                plan.organized_files_count = 0;
                plan.categories.clear();
            }
            if !cache {
                plan.rebuildable_cache_bytes_reclaimable = 0;
                plan.rebuildable_caches_count = 0;
            }
            let (comp_bytes, comp_count) = plan
                .actions
                .iter()
                .filter_map(|a| match &a.kind {
                    ActionKind::CompressLossless { savings_bytes, .. } => Some(*savings_bytes),
                    _ => None,
                })
                .fold((0u64, 0usize), |(b, c), s| (b + s, c + 1));
            plan.compression_bytes_reclaimable = comp_bytes;
            plan.compressed_files_count = comp_count;
            plan.total_bytes_reclaimable = plan
                .duplicate_bytes_reclaimable
                .saturating_add(plan.extracted_archive_bytes_reclaimable)
                .saturating_add(plan.superseded_version_bytes_reclaimable)
                .saturating_add(plan.stale_installer_bytes_reclaimable)
                .saturating_add(plan.rebuildable_cache_bytes_reclaimable)
                .saturating_add(plan.compression_bytes_reclaimable);
        }

        if let Some(max) = self.max_actions_per_run() {
            if plan.actions.len() > max {
                return Err(SafaaiError::PolicyDenied(format!(
                    "this folder needs {} changes but your organization allows at most {max} per run — \
                     pick a smaller folder",
                    plan.actions.len()
                )));
            }
        }
        Ok(())
    }

    /// Tightens execution options: longer retention, forced re-hashing, no free-space strategies.
    pub fn adjust_options(&self, options: &ExecutionOptions) -> ExecutionOptions {
        let mut o = options.clone();
        if let Some(min) = self.min_retention_days() {
            o.retention_days = o.retention_days.max(min);
        }
        if self.requires_hash_verification() {
            o.verify_hashes_before_move = true;
        }
        if !self.allows_free_space() {
            o.quarantine_strategy = QuarantineStrategy::SameDrive;
        }
        o
    }

    /// Plain-language summary of every rule in force (CLI `safaai policy`, dashboard banner).
    pub fn describe(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (source, p) in &self.layers {
            if !p.allowed_roots.is_empty() {
                out.push(format!(
                    "Only these folders: {}",
                    p.allowed_roots.join(", ")
                ));
            }
            if !p.denied_roots.is_empty() {
                out.push(format!(
                    "Never these folders: {}",
                    p.denied_roots.join(", ")
                ));
            }
            if p.audit_dir.is_some() {
                out.push(format!(
                    "Receipts are copied to {} (set by {})",
                    p.audit_dir.as_deref().unwrap_or_default(),
                    source.display()
                ));
            }
        }
        if let Some(d) = self.min_retention_days() {
            out.push(format!("Quarantine is kept at least {d} days"));
        }
        if !self.allows_free_space() {
            out.push("Free-space mode is off: removed items stay in the private quarantine".into());
        }
        if !self.allows_compression() {
            out.push("Compression is off".into());
        }
        if !self.allows_organize() {
            out.push("Sorting files into folders is off".into());
        }
        if !self.allows_cache_cleanup() {
            out.push("Build-cache cleanup is off".into());
        }
        if !self.allows_dashboard() {
            out.push("The browser dashboard is off".into());
        }
        if let Some(m) = self.max_actions_per_run() {
            out.push(format!("At most {m} changes per run"));
        }
        if self.requires_hash_verification() {
            out.push("Every file is re-hashed right before it moves".into());
        }
        out
    }
}

fn candidate_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    {
        paths.push(PathBuf::from(r"C:\ProgramData\Safaai\policy.toml"));
        if let Ok(pd) = std::env::var("ProgramData") {
            paths.push(Path::new(&pd).join("Safaai").join("policy.toml"));
        }
    }
    #[cfg(target_os = "macos")]
    paths.push(PathBuf::from(
        "/Library/Application Support/Safaai/policy.toml",
    ));
    #[cfg(unix)]
    paths.push(PathBuf::from("/etc/safaai/policy.toml"));

    let mut seen = std::collections::HashSet::new();
    paths.retain(|p| seen.insert(crate::safety::path_key(p)));
    paths
}

/// Expands `%VAR%`, `${VAR}` and a leading `~`. Unknown variables are left as-is, so a rule that
/// cannot be resolved never matches an allowed folder (fail closed).
pub fn expand_path(raw: &str) -> PathBuf {
    let mut s = raw.trim().to_string();
    if s == "~" || s.starts_with("~/") || s.starts_with("~\\") {
        if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            s = format!("{}{}", home.to_string_lossy(), &s[1..]);
        }
    }
    s = expand_delimited(&s, "%", "%");
    s = expand_delimited(&s, "${", "}");
    PathBuf::from(s)
}

fn expand_delimited(input: &str, open: &str, close: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find(open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(close) else {
            break;
        };
        let name = &after[..end];
        out.push_str(&rest[..start]);
        match std::env::var(name) {
            Ok(val) if !name.is_empty() && !val.is_empty() => out.push_str(&val),
            _ => {
                out.push_str(open);
                out.push_str(name);
                out.push_str(close);
            }
        }
        rest = &after[end + close.len()..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_example_policy_is_valid() {
        let p = Policy::from_toml(include_str!("../../../docs/policy.example.toml")).unwrap();
        assert_eq!(p.allow_free_space, Some(false));
        assert!(p.audit_dir.is_some());
    }

    #[test]
    fn unknown_keys_and_bad_values_fail_closed() {
        assert!(matches!(
            Policy::from_toml("allow_freespace = false"),
            Err(SafaaiError::PolicyInvalid(_))
        ));
        assert!(matches!(
            Policy::from_toml("min_retention_days = \"thirty\""),
            Err(SafaaiError::PolicyInvalid(_))
        ));
        let p = Policy::from_toml("allow_free_space = false\nmax_actions_per_run = 10").unwrap();
        assert_eq!(p.allow_free_space, Some(false));
        assert_eq!(p.max_actions_per_run, Some(10));
    }

    #[test]
    fn layers_combine_restrictively() {
        let a = Policy {
            min_retention_days: Some(30),
            max_actions_per_run: Some(500),
            ..Default::default()
        };
        let b = Policy {
            min_retention_days: Some(90),
            max_actions_per_run: Some(100),
            allow_free_space: Some(false),
            allow_compression: Some(true),
            ..Default::default()
        };
        let eff = EffectivePolicy::from_layers(vec![("a".into(), a), ("b".into(), b)]);
        assert_eq!(eff.min_retention_days(), Some(90));
        assert_eq!(eff.max_actions_per_run(), Some(100));
        assert!(!eff.allows_free_space());
        assert!(eff.allows_compression());

        let opts = eff.adjust_options(&ExecutionOptions {
            retention_days: 7,
            quarantine_strategy: QuarantineStrategy::OsRecycleBin,
            ..Default::default()
        });
        assert_eq!(opts.retention_days, 90);
        assert_eq!(opts.quarantine_strategy, QuarantineStrategy::SameDrive);
    }

    #[test]
    fn variables_expand_and_unknown_ones_stay_literal() {
        std::env::set_var("SAFAAI_TEST_VAR", "X1");
        assert_eq!(expand_path("%SAFAAI_TEST_VAR%/a"), PathBuf::from("X1/a"));
        assert_eq!(expand_path("${SAFAAI_TEST_VAR}/b"), PathBuf::from("X1/b"));
        assert_eq!(
            expand_path("%SAFAAI_NOPE_VAR%/c"),
            PathBuf::from("%SAFAAI_NOPE_VAR%/c")
        );
    }
}
