use crate::accounts::DEFAULT_ACCOUNT;
use crate::bitwarden::ExtractedSshKey;
use crate::paths::{ensure_private_dir, write_file_atomic};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const MANIFEST_VERSION: u32 = 1;

fn default_account_name() -> String {
    DEFAULT_ACCOUNT.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Manifest {
    pub version: u32,
    pub keys: Vec<SyncedKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncedKey {
    #[serde(default = "default_account_name")]
    pub account: String,
    pub id: String,
    pub name: String,
    pub slug: String,
    /// Relative path inside `keys_dir` (e.g. `github.pub` or `work/github.pub`).
    pub filename: String,
    pub key_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_date: Option<String>,
}

impl SyncedKey {
    pub fn qualified_slug(&self) -> String {
        if self.account == DEFAULT_ACCOUNT {
            self.slug.clone()
        } else {
            format!("{}/{}", self.account, self.slug)
        }
    }
}

#[derive(Debug, Clone)]
pub struct SyncEntryOutcome {
    pub name: String,
    pub filename: String,
}

#[derive(Debug, Clone, Default)]
pub struct SyncReport {
    pub created: Vec<SyncEntryOutcome>,
    pub updated: Vec<SyncEntryOutcome>,
    pub unchanged: Vec<SyncEntryOutcome>,
    pub pruned: Vec<SyncEntryOutcome>,
    pub stale_unpruned: Vec<SyncEntryOutcome>,
    pub renamed: Vec<(String, String, String)>, // (item_name, old_filename, new_filename)
}

#[derive(Debug, Clone)]
pub struct ResolvedKey {
    pub account: String,
    pub path: PathBuf,
    pub qualified_slug: String,
    pub name: String,
    pub fingerprint: Option<String>,
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self {
                version: MANIFEST_VERSION,
                keys: Vec::new(),
            });
        }
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read manifest: {}", path.display()))?;
        let manifest: Self = serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse manifest JSON: {}", path.display()))?;
        Ok(manifest)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let mut to_save = self.clone();
        to_save.version = MANIFEST_VERSION;
        to_save.keys.sort_by(|a, b| {
            a.account
                .cmp(&b.account)
                .then_with(|| a.slug.cmp(&b.slug))
                .then_with(|| a.id.cmp(&b.id))
        });
        let json =
            serde_json::to_string_pretty(&to_save).context("Failed to serialize manifest JSON")?;
        write_file_atomic(path, format!("{json}\n").as_bytes(), 0o600)?;
        Ok(())
    }

    pub fn has_non_default_accounts(&self) -> bool {
        self.keys.iter().any(|k| k.account != DEFAULT_ACCOUNT)
    }
}

/// Convert a Bitwarden item name into a safe, portable filename stem (slug).
pub fn sanitize_slug(name: &str, id: &str) -> String {
    let trimmed = name.trim();
    let without_pub =
        if trimmed.len() >= 4 && trimmed[trimmed.len() - 4..].eq_ignore_ascii_case(".pub") {
            &trimmed[..trimmed.len() - 4]
        } else {
            trimmed
        };

    let mut out = String::with_capacity(without_pub.len());
    let mut last_was_dash = false;

    for ch in without_pub.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
            last_was_dash = false;
        } else if ch == '_' || ch == '.' {
            if ch == '.' && (out.is_empty() || out.ends_with('.')) {
                continue;
            }
            out.push(ch);
            last_was_dash = false;
        } else if !last_was_dash && !out.is_empty() {
            out.push('-');
            last_was_dash = true;
        }
    }

    let cleaned = out.trim_matches(|c| c == '-' || c == '.' || c == '_');
    if cleaned.is_empty()
        || cleaned.eq_ignore_ascii_case("config")
        || cleaned.eq_ignore_ascii_case("manifest")
        || cleaned.eq_ignore_ascii_case("accounts")
        || cleaned.eq_ignore_ascii_case("private")
    {
        format!("key-{}", short_id(id))
    } else {
        cleaned.to_string()
    }
}

fn short_id(id: &str) -> String {
    let alnum: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect::<String>()
        .to_ascii_lowercase();
    if alnum.is_empty() {
        "unknown".to_string()
    } else {
        alnum
    }
}

/// Deterministically assign unique `(slug, filename)` pairs within one account.
/// When multiple items sanitize to the same slug, all colliding items receive a `-<short-id>` suffix.
pub fn assign_slugs<'a>(
    items: &'a [ExtractedSshKey],
    account: &str,
) -> Vec<(&'a ExtractedSshKey, String, String)> {
    let mut base_slugs: Vec<(&ExtractedSshKey, String)> = items
        .iter()
        .map(|item| (item, sanitize_slug(&item.name, &item.id)))
        .collect();

    base_slugs.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.id.cmp(&b.0.id)));

    let mut counts: HashMap<String, usize> = HashMap::new();
    for (_, slug) in &base_slugs {
        *counts.entry(slug.to_lowercase()).or_insert(0) += 1;
    }

    let mut used: HashSet<String> = HashSet::new();
    let mut assigned = Vec::with_capacity(base_slugs.len());

    for (item, base_slug) in base_slugs {
        let mut slug = if counts.get(&base_slug.to_lowercase()).copied().unwrap_or(0) > 1 {
            format!("{}-{}", base_slug, short_id(&item.id))
        } else {
            base_slug
        };

        if used.contains(&slug.to_lowercase()) {
            slug = format!("{}-{}", slug, item.id.to_ascii_lowercase());
        }

        used.insert(slug.to_lowercase());
        let filename = if account == DEFAULT_ACCOUNT {
            format!("{slug}.pub")
        } else {
            format!("{account}/{slug}.pub")
        };
        assigned.push((item, slug, filename));
    }

    assigned
}

/// Synchronize extracted Bitwarden SSH public keys for a single `account` to `keys_dir`
/// and update `manifest_path`. Keys belonging to other accounts are never touched or pruned.
pub fn sync_keys(
    keys_dir: &Path,
    manifest_path: &Path,
    account: &str,
    extracted: &[ExtractedSshKey],
    prune: bool,
    dry_run: bool,
) -> Result<SyncReport> {
    let old_manifest = Manifest::load(manifest_path)?;
    let mut other_account_keys: Vec<SyncedKey> = Vec::new();
    let mut same_account_old: Vec<SyncedKey> = Vec::new();

    for k in old_manifest.keys {
        if k.account == account {
            same_account_old.push(k);
        } else {
            other_account_keys.push(k);
        }
    }

    let old_by_id: HashMap<String, &SyncedKey> =
        same_account_old.iter().map(|k| (k.id.clone(), k)).collect();

    let assigned = assign_slugs(extracted, account);

    let mut report = SyncReport::default();
    let mut new_account_keys = Vec::with_capacity(assigned.len());
    let mut target_filenames: HashSet<String> = HashSet::with_capacity(assigned.len());

    if !dry_run {
        ensure_private_dir(keys_dir)?;
        if account != DEFAULT_ACCOUNT {
            ensure_private_dir(&keys_dir.join(account))?;
        }
    }

    for (item, slug, filename) in assigned {
        let target_path = keys_dir.join(&filename);
        target_filenames.insert(filename.clone());

        if let Some(prev) = old_by_id.get(&item.id)
            && prev.filename != filename
        {
            report
                .renamed
                .push((item.name.clone(), prev.filename.clone(), filename.clone()));
        }

        let outcome = SyncEntryOutcome {
            name: item.name.clone(),
            filename: filename.clone(),
        };

        let existing_content = fs::read_to_string(&target_path).ok();
        match existing_content {
            None => {
                if !dry_run {
                    write_file_atomic(&target_path, item.public_key.as_bytes(), 0o644)?;
                }
                report.created.push(outcome);
            }
            Some(ref current) if current != &item.public_key => {
                if !dry_run {
                    write_file_atomic(&target_path, item.public_key.as_bytes(), 0o644)?;
                }
                report.updated.push(outcome);
            }
            Some(_) => {
                report.unchanged.push(outcome);
            }
        }

        new_account_keys.push(SyncedKey {
            account: account.to_string(),
            id: item.id.clone(),
            name: item.name.clone(),
            slug,
            filename,
            key_type: item.key_type.clone(),
            fingerprint: item.fingerprint.clone(),
            revision_date: item.revision_date.clone(),
        });
    }

    let mut retained_old_keys: Vec<SyncedKey> = Vec::new();
    for old_key in &same_account_old {
        if !target_filenames.contains(&old_key.filename) {
            let old_path = keys_dir.join(&old_key.filename);
            let outcome = SyncEntryOutcome {
                name: old_key.name.clone(),
                filename: old_key.filename.clone(),
            };
            if prune {
                if old_path.exists() {
                    if !dry_run {
                        fs::remove_file(&old_path).with_context(|| {
                            format!("Failed to prune old public key: {}", old_path.display())
                        })?;
                    }
                    report.pruned.push(outcome);
                }
            } else if old_path.exists() {
                report.stale_unpruned.push(outcome);
                if !new_account_keys.iter().any(|k| k.id == old_key.id) {
                    retained_old_keys.push(old_key.clone());
                }
            }
        }
    }

    if !dry_run {
        let mut combined_keys = other_account_keys;
        combined_keys.extend(new_account_keys);
        combined_keys.extend(retained_old_keys);
        let new_manifest = Manifest {
            version: MANIFEST_VERSION,
            keys: combined_keys,
        };
        new_manifest.save(manifest_path)?;
    }

    Ok(report)
}

/// Resolve a user-supplied key selector against the local manifest only (without requiring
/// the `.pub` file to exist on disk).
pub fn resolve_manifest_key<'a>(
    manifest: &'a Manifest,
    selector: &str,
    account_filter: Option<&str>,
) -> Result<Option<&'a SyncedKey>> {
    let sel = selector.trim();
    if sel.is_empty() {
        bail!("Key selector cannot be empty");
    }

    let candidates: Vec<&SyncedKey> = match account_filter {
        Some(acc) => {
            let acc_lower = acc.trim().to_lowercase();
            manifest
                .keys
                .iter()
                .filter(|k| k.account.to_lowercase() == acc_lower)
                .collect()
        }
        None => manifest.keys.iter().collect(),
    };

    // 1. Exact qualified slug (`<account>/<slug>`) or exact relative filename
    if let Some(&k) = candidates
        .iter()
        .find(|k| k.qualified_slug() == sel || k.filename == sel)
    {
        return Ok(Some(k));
    }

    // 2. Exact unqualified slug or `<slug>.pub`
    let slug_matches: Vec<&SyncedKey> = candidates
        .iter()
        .copied()
        .filter(|k| k.slug == sel || format!("{}.pub", k.slug) == sel)
        .collect();
    if slug_matches.len() == 1 {
        return Ok(Some(slug_matches[0]));
    } else if slug_matches.len() > 1 {
        return Err(ambiguous_error(sel, &slug_matches));
    }

    // 3. Exact Bitwarden item name match (case-sensitive, then case-insensitive)
    let exact_name: Vec<&SyncedKey> = candidates
        .iter()
        .copied()
        .filter(|k| k.name == sel)
        .collect();
    if exact_name.len() == 1 {
        return Ok(Some(exact_name[0]));
    } else if exact_name.len() > 1 {
        return Err(ambiguous_error(sel, &exact_name));
    }

    let lower = sel.to_lowercase();
    let ci_matches: Vec<&SyncedKey> = candidates
        .iter()
        .copied()
        .filter(|k| {
            k.qualified_slug().to_lowercase() == lower
                || k.slug.to_lowercase() == lower
                || k.filename.to_lowercase() == lower
                || k.name.to_lowercase() == lower
        })
        .collect();
    if ci_matches.len() == 1 {
        return Ok(Some(ci_matches[0]));
    } else if ci_matches.len() > 1 {
        return Err(ambiguous_error(sel, &ci_matches));
    }

    // 4. Bitwarden item ID (exact or prefix >= 6 chars)
    let exact_id: Vec<&SyncedKey> = candidates
        .iter()
        .copied()
        .filter(|k| k.id.eq_ignore_ascii_case(sel))
        .collect();
    if exact_id.len() == 1 {
        return Ok(Some(exact_id[0]));
    } else if exact_id.len() > 1 {
        return Err(ambiguous_error(sel, &exact_id));
    }

    if sel.len() >= 6 {
        let id_prefix: Vec<&SyncedKey> = candidates
            .iter()
            .copied()
            .filter(|k| k.id.to_lowercase().starts_with(&lower))
            .collect();
        if id_prefix.len() == 1 {
            return Ok(Some(id_prefix[0]));
        } else if id_prefix.len() > 1 {
            return Err(ambiguous_error(sel, &id_prefix));
        }

        // 5. Fingerprint prefix (with or without `SHA256:`)
        let fp_sel = sel.strip_prefix("SHA256:").unwrap_or(sel);
        let fp_matches: Vec<&SyncedKey> = candidates
            .iter()
            .copied()
            .filter(|k| {
                k.fingerprint.as_deref().is_some_and(|fp| {
                    let stripped = fp.strip_prefix("SHA256:").unwrap_or(fp);
                    fp.starts_with(sel) || stripped.starts_with(fp_sel)
                })
            })
            .collect();
        if fp_matches.len() == 1 {
            return Ok(Some(fp_matches[0]));
        } else if fp_matches.len() > 1 {
            return Err(ambiguous_error(sel, &fp_matches));
        }
    }

    Ok(None)
}

/// Resolve a user-supplied key selector against the local manifest and `keys_dir`.
/// Supports qualified `<account>/<slug>` selectors as well as optional `account_filter`.
pub fn resolve_key_selector(
    keys_dir: &Path,
    manifest: &Manifest,
    selector: &str,
    account_filter: Option<&str>,
) -> Result<ResolvedKey> {
    let sel = selector.trim();
    if sel.is_empty() {
        bail!("Key selector cannot be empty");
    }

    if let Some(k) = resolve_manifest_key(manifest, sel, account_filter)? {
        return ensure_exists(ResolvedKey {
            account: k.account.clone(),
            path: keys_dir.join(&k.filename),
            qualified_slug: k.qualified_slug(),
            name: k.name.clone(),
            fingerprint: k.fingerprint.clone(),
        });
    }

    // Fallback: direct `.pub` file inside keys_dir (or account subdir if account_filter is set)
    let base_dir = match account_filter {
        Some(acc) if acc != DEFAULT_ACCOUNT => keys_dir.join(acc.trim().to_lowercase()),
        _ => keys_dir.to_path_buf(),
    };
    let direct_candidates = if sel.ends_with(".pub") {
        vec![base_dir.join(sel)]
    } else {
        vec![base_dir.join(format!("{sel}.pub")), base_dir.join(sel)]
    };

    for candidate in direct_candidates {
        if candidate.is_file() {
            let slug = candidate
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(sel)
                .to_string();
            let account = account_filter
                .map(|s| s.trim().to_lowercase())
                .unwrap_or_else(|| DEFAULT_ACCOUNT.to_string());
            let qualified_slug = if account == DEFAULT_ACCOUNT {
                slug.clone()
            } else {
                format!("{account}/{slug}")
            };
            return Ok(ResolvedKey {
                account,
                path: candidate,
                qualified_slug,
                name: slug,
                fingerprint: None,
            });
        }
    }

    if let Some(acc) = account_filter {
        bail!(
            "No synced public key matched '{}' in account '{}'. Run `pubkeyimporter list --account {}` to see available keys.",
            sel,
            acc,
            acc
        );
    }

    bail!(
        "No synced public key matched '{}'. Run `pubkeyimporter list` to see available keys or `pubkeyimporter sync` to fetch keys from Bitwarden.",
        sel
    );
}

fn ensure_exists(resolved: ResolvedKey) -> Result<ResolvedKey> {
    if !resolved.path.exists() {
        bail!(
            "Key '{}' is in manifest but file does not exist on disk ({}). Run `pubkeyimporter sync` to restore it.",
            resolved.qualified_slug,
            resolved.path.display()
        );
    }
    Ok(resolved)
}

fn ambiguous_error(selector: &str, matches: &[&SyncedKey]) -> anyhow::Error {
    let list = matches
        .iter()
        .map(|k| {
            format!(
                "  - {} (account: '{}', name: '{}', id: {})",
                k.qualified_slug(),
                k.account,
                k.name,
                k.id
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    anyhow::anyhow!(
        "Key selector '{}' matched multiple keys:\n{}\nPlease specify `<account>/<slug>`, `--account <name>`, or the item ID.",
        selector,
        list
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_key(id: &str, name: &str, pubkey: &str) -> ExtractedSshKey {
        ExtractedSshKey {
            id: id.to_string(),
            name: name.to_string(),
            public_key: format!("{pubkey}\n"),
            key_type: "ssh-ed25519".to_string(),
            fingerprint: Some(format!("SHA256:fp-{id}")),
            revision_date: None,
            folder_id: None,
            organization_id: None,
            ssh_hints: None,
        }
    }

    #[test]
    fn test_sanitize_slug() {
        assert_eq!(sanitize_slug("GitHub Personal", "1111"), "github-personal");
        assert_eq!(sanitize_slug("id_ed25519.pub", "1111"), "id_ed25519");
        assert_eq!(
            sanitize_slug("本番 サーバー / Web01", "1111"),
            "本番-サーバー-web01"
        );
        assert_eq!(sanitize_slug("config", "abcd1234-9999"), "key-abcd1234");
        assert_eq!(sanitize_slug("private", "abcd1234-9999"), "key-abcd1234");
        assert_eq!(sanitize_slug("///", "abcd1234-9999"), "key-abcd1234");
    }

    #[test]
    fn test_assign_slugs_handles_collisions_deterministically() {
        let k1 = sample_key("aaaa1111-0000", "Work Key", "ssh-ed25519 AAA1");
        let k2 = sample_key("bbbb2222-0000", "work key", "ssh-ed25519 AAA2");
        let k3 = sample_key("cccc3333-0000", "Unique Key", "ssh-ed25519 AAA3");

        let items = [k2, k3, k1];
        let assigned = assign_slugs(&items, DEFAULT_ACCOUNT);
        let slugs: Vec<&str> = assigned.iter().map(|(_, s, _)| s.as_str()).collect();
        assert_eq!(
            slugs,
            vec!["unique-key", "work-key-aaaa1111", "work-key-bbbb2222"]
        );
    }

    #[test]
    fn test_sync_update_and_prune() {
        let tmp = TempDir::new().unwrap();
        let keys_dir = tmp.path().join("bitwarden");
        let manifest_path = keys_dir.join("manifest.json");

        let k1 = sample_key("11111111-aaaa", "GitHub", "ssh-ed25519 AAAA1");
        let k2 = sample_key("22222222-bbbb", "Prod", "ssh-ed25519 AAAA2");

        let r1 = sync_keys(
            &keys_dir,
            &manifest_path,
            DEFAULT_ACCOUNT,
            &[k1.clone(), k2],
            false,
            false,
        )
        .unwrap();
        assert_eq!(r1.created.len(), 2);
        assert!(keys_dir.join("github.pub").exists());
        assert!(keys_dir.join("prod.pub").exists());

        let k1_updated = sample_key("11111111-aaaa", "GitHub", "ssh-ed25519 AAAA1_NEW");
        let r2 = sync_keys(
            &keys_dir,
            &manifest_path,
            DEFAULT_ACCOUNT,
            std::slice::from_ref(&k1_updated),
            false,
            false,
        )
        .unwrap();
        assert_eq!(r2.updated.len(), 1);
        assert_eq!(r2.stale_unpruned.len(), 1);
        assert!(keys_dir.join("prod.pub").exists());

        let r3 = sync_keys(
            &keys_dir,
            &manifest_path,
            DEFAULT_ACCOUNT,
            std::slice::from_ref(&k1_updated),
            true,
            false,
        )
        .unwrap();
        assert_eq!(r3.unchanged.len(), 1);
        assert_eq!(r3.pruned.len(), 1);
        assert!(!keys_dir.join("prod.pub").exists());
    }

    #[test]
    fn test_multi_account_isolation_and_selector_resolution() {
        let tmp = TempDir::new().unwrap();
        let keys_dir = tmp.path().join("bitwarden");
        let manifest_path = keys_dir.join("manifest.json");

        let personal_gh = sample_key("11111111-aaaa", "GitHub", "ssh-ed25519 PERSONAL_KEY");
        let work_gh = sample_key("22222222-bbbb", "GitHub", "ssh-ed25519 WORK_KEY");
        let work_db = sample_key("33333333-cccc", "Prod DB", "ssh-ed25519 WORK_DB");

        sync_keys(
            &keys_dir,
            &manifest_path,
            "personal",
            std::slice::from_ref(&personal_gh),
            true,
            false,
        )
        .unwrap();
        sync_keys(
            &keys_dir,
            &manifest_path,
            "work",
            &[work_gh.clone(), work_db],
            true,
            false,
        )
        .unwrap();

        assert!(keys_dir.join("personal").join("github.pub").exists());
        assert!(keys_dir.join("work").join("github.pub").exists());
        assert!(keys_dir.join("work").join("prod-db.pub").exists());

        let manifest = Manifest::load(&manifest_path).unwrap();
        assert!(resolve_key_selector(&keys_dir, &manifest, "github", None).is_err());
        let resolved = resolve_key_selector(&keys_dir, &manifest, "work/github", None).unwrap();
        assert_eq!(resolved.account, "work");
        assert_eq!(resolved.path, keys_dir.join("work").join("github.pub"));
        let mk = resolve_manifest_key(&manifest, "work/github", None)
            .unwrap()
            .unwrap();
        assert_eq!(mk.id, "22222222-bbbb");
        let resolved2 =
            resolve_key_selector(&keys_dir, &manifest, "github", Some("personal")).unwrap();
        assert_eq!(resolved2.account, "personal");
        assert_eq!(resolved2.path, keys_dir.join("personal").join("github.pub"));
        let resolved3 = resolve_key_selector(&keys_dir, &manifest, "prod-db", None).unwrap();
        assert_eq!(resolved3.account, "work");
    }
}
