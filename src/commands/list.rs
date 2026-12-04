use crate::cli::ListArgs;
use crate::key_store::Manifest;
use crate::paths::{AppPaths, compact_tilde, normalize_compare_path};
use crate::ssh_config::ManagedSshConfig;
use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Serialize)]
struct KeyListRow {
    account: String,
    slug: String,
    qualified_slug: String,
    name: String,
    key_type: String,
    fingerprint: Option<String>,
    path: String,
    exists: bool,
    bound_hosts: Vec<String>,
}

pub fn run(paths: &AppPaths, args: &ListArgs) -> Result<()> {
    let manifest = Manifest::load(&paths.manifest_path())?;
    let managed = ManagedSshConfig::load(&paths.managed_config).unwrap_or_default();

    let mut hosts_by_path: HashMap<PathBuf, Vec<String>> = HashMap::new();
    for entry in &managed.entries {
        let resolved = normalize_compare_path(&entry.resolved_identity_file());
        hosts_by_path
            .entry(resolved)
            .or_default()
            .push(entry.host.clone());
    }

    let account_filter = paths.account.as_deref().map(|s| s.to_lowercase());
    let show_account_col = manifest.has_non_default_accounts() || account_filter.is_some();

    let mut rows: Vec<KeyListRow> = Vec::new();
    for key in &manifest.keys {
        if let Some(ref filter) = account_filter
            && key.account.to_lowercase() != *filter
        {
            continue;
        }
        let full_path = paths.keys_dir.join(&key.filename);
        let norm_path = normalize_compare_path(&full_path);
        let bound_hosts = hosts_by_path.get(&norm_path).cloned().unwrap_or_default();
        rows.push(KeyListRow {
            account: key.account.clone(),
            slug: key.slug.clone(),
            qualified_slug: key.qualified_slug(),
            name: key.name.clone(),
            key_type: key.key_type.clone(),
            fingerprint: key.fingerprint.clone(),
            path: compact_tilde(&full_path),
            exists: full_path.exists(),
            bound_hosts,
        });
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    if rows.is_empty() {
        if let Some(ref acc) = paths.account {
            println!(
                "No synced SSH public keys found for account '{}' in {}.",
                acc,
                paths.keys_dir.display()
            );
        } else {
            println!(
                "No synced SSH public keys found in {}.",
                paths.keys_dir.display()
            );
        }
        println!("Run `pubkeyimporter sync --unlock` to extract public keys from Bitwarden.");
        return Ok(());
    }

    let key_w = rows
        .iter()
        .map(|r| {
            if show_account_col {
                r.qualified_slug.len()
            } else {
                r.slug.len()
            }
        })
        .max()
        .unwrap_or(4)
        .max(4);
    let type_w = rows
        .iter()
        .map(|r| r.key_type.len())
        .max()
        .unwrap_or(4)
        .max(4);
    let name_w = rows.iter().map(|r| r.name.len()).max().unwrap_or(4).max(4);

    if show_account_col {
        let acc_w = rows
            .iter()
            .map(|r| r.account.len())
            .max()
            .unwrap_or(7)
            .max(7);
        println!(
            "{:<acc_w$}  {:<key_w$}  {:<type_w$}  {:<name_w$}  {:<24}  HOSTS",
            "ACCOUNT", "KEY", "TYPE", "NAME", "FINGERPRINT"
        );
        for row in &rows {
            let fp = row.fingerprint.as_deref().unwrap_or("-");
            let hosts = if row.bound_hosts.is_empty() {
                "-".to_string()
            } else {
                row.bound_hosts.join(", ")
            };
            let missing = if row.exists { "" } else { " [MISSING]" };
            println!(
                "{:<acc_w$}  {:<key_w$}  {:<type_w$}  {:<name_w$}  {:<24}  {}{}",
                row.account, row.qualified_slug, row.key_type, row.name, fp, hosts, missing
            );
        }
    } else {
        println!(
            "{:<key_w$}  {:<type_w$}  {:<name_w$}  {:<24}  HOSTS",
            "SLUG", "TYPE", "NAME", "FINGERPRINT"
        );
        for row in &rows {
            let fp = row.fingerprint.as_deref().unwrap_or("-");
            let hosts = if row.bound_hosts.is_empty() {
                "-".to_string()
            } else {
                row.bound_hosts.join(", ")
            };
            let missing = if row.exists { "" } else { " [MISSING]" };
            println!(
                "{:<key_w$}  {:<type_w$}  {:<name_w$}  {:<24}  {}{}",
                row.slug, row.key_type, row.name, fp, hosts, missing
            );
        }
    }

    Ok(())
}
