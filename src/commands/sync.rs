use crate::accounts::{DEFAULT_ACCOUNT, validate_account_name};
use crate::bitwarden::{ExtractedSshKey, ListFilters, parse_bw_items_json};
use crate::cli::SyncArgs;
use crate::commands::bw_target::{prepare_unlocked_client, resolve_bw_targets};
use crate::key_store::{SyncReport, assign_slugs, sync_keys};
use crate::paths::{AppPaths, compact_tilde, normalize_compare_path};
use crate::ssh_config::{HostEntry, IncludeAction, ManagedSshConfig, ensure_ssh_config_include};
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;

pub fn run(paths: &AppPaths, args: &SyncArgs) -> Result<()> {
    if let Some(ref input_path) = args.input {
        let account = match &paths.account {
            Some(a) if a.eq_ignore_ascii_case(DEFAULT_ACCOUNT) => DEFAULT_ACCOUNT.to_string(),
            Some(a) => validate_account_name(a)?,
            None => DEFAULT_ACCOUNT.to_string(),
        };
        let raw_json = if input_path == "-" {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .context("Failed to read Bitwarden JSON from stdin")?;
            buf
        } else {
            fs::read_to_string(input_path)
                .with_context(|| format!("Failed to read input file: {input_path}"))?
        };
        let (keys, warnings) = parse_bw_items_json(&raw_json)?;
        for warn in &warnings {
            eprintln!("warning: {warn}");
        }
        let report = sync_keys(
            &paths.keys_dir,
            &paths.manifest_path(),
            &account,
            &keys,
            args.prune,
            args.dry_run,
        )?;
        print_account_report(paths, &account, keys.len(), &report, args.dry_run, false);
        if args.auto_bind {
            auto_bind_from_hints(paths, &account, &keys, args.dry_run)?;
        }
        warn_broken_hosts(paths, &report);
        return Ok(());
    }

    let targets = resolve_bw_targets(paths, args.all_accounts, args.session.as_deref())?;
    let multi = targets.len() > 1;
    let mut combined_removed_paths: HashSet<PathBuf> = HashSet::new();

    let filters = ListFilters {
        folder_id: args.folder_id.clone(),
        collection_id: args.collection_id.clone(),
        organization_id: args.organization_id.clone(),
        search: args.search.clone(),
    };

    for target in targets {
        if multi {
            let dir_label = target
                .appdata_dir
                .as_deref()
                .map(compact_tilde)
                .unwrap_or_else(|| "default".to_string());
            println!("=== Account: {} ({}) ===", target.account_name, dir_label);
        }

        let (resolved_account, bw) =
            prepare_unlocked_client(paths, &target, args.unlock, args.no_remote_sync)?;
        let (keys, warnings) = bw.list_ssh_keys(&filters)?;
        for warn in &warnings {
            eprintln!("warning: {warn}");
        }

        let report = sync_keys(
            &paths.keys_dir,
            &paths.manifest_path(),
            &resolved_account,
            &keys,
            args.prune,
            args.dry_run,
        )?;

        for entry in &report.pruned {
            combined_removed_paths.insert(normalize_compare_path(
                &paths.keys_dir.join(&entry.filename),
            ));
        }
        for (_, old_file, _) in &report.renamed {
            combined_removed_paths.insert(normalize_compare_path(&paths.keys_dir.join(old_file)));
        }

        print_account_report(
            paths,
            &resolved_account,
            keys.len(),
            &report,
            args.dry_run,
            multi,
        );

        if args.auto_bind {
            auto_bind_from_hints(paths, &resolved_account, &keys, args.dry_run)?;
        }
    }

    if !combined_removed_paths.is_empty() {
        warn_broken_hosts_for_paths(paths, &combined_removed_paths);
    }

    Ok(())
}

fn auto_bind_from_hints(
    paths: &AppPaths,
    account: &str,
    keys: &[ExtractedSshKey],
    dry_run: bool,
) -> Result<()> {
    let assigned = assign_slugs(keys, account);
    let hinted: Vec<_> = assigned
        .into_iter()
        .filter_map(|(item, _slug, filename)| item.ssh_hints.as_ref().map(|h| (item, filename, h)))
        .collect();

    if hinted.is_empty() {
        return Ok(());
    }

    let prefix = if dry_run { "[dry-run] " } else { "" };
    let mut managed = ManagedSshConfig::load(&paths.managed_config)?;
    let mut added = 0usize;
    let mut updated = 0usize;
    let mut unchanged = 0usize;

    for (item, filename, hints) in hinted {
        let identity_file = compact_tilde(&paths.keys_dir.join(&filename));
        for raw_host in hints.host.split(',') {
            let host = raw_host.trim();
            if host.is_empty() {
                continue;
            }
            let entry = HostEntry {
                host: host.to_string(),
                hostname: hints.hostname.clone(),
                user: hints.user.clone(),
                port: hints.port,
                identity_file: identity_file.clone(),
                identities_only: true,
                identity_agent: hints.identity_agent.clone(),
                extra_options: Vec::new(),
            };

            if let Some(slot) = managed.entries.iter_mut().find(|e| e.host == host) {
                if *slot == entry {
                    unchanged += 1;
                } else {
                    println!(
                        "{prefix}~ auto-bind {} -> {} ({})",
                        entry.host, entry.identity_file, item.name
                    );
                    *slot = entry;
                    updated += 1;
                }
            } else {
                println!(
                    "{prefix}+ auto-bind {} -> {} ({})",
                    entry.host, entry.identity_file, item.name
                );
                managed.entries.push(entry);
                added += 1;
            }
        }
    }

    if !dry_run && (added > 0 || updated > 0) {
        managed.save(&paths.managed_config)?;
        match ensure_ssh_config_include(&paths.ssh_config, &paths.managed_config)? {
            IncludeAction::AlreadyPresent => {}
            IncludeAction::Added => {
                println!(
                    "Added `Include {}` to top of {}",
                    compact_tilde(&paths.managed_config),
                    paths.ssh_config.display()
                );
            }
            IncludeAction::AddedDespiteConditional => {
                println!(
                    "Added `Include {}` to top of {} (warning: a conditional Include also exists later in that file)",
                    compact_tilde(&paths.managed_config),
                    paths.ssh_config.display()
                );
            }
        }
    }

    println!("{prefix}Auto-bind complete: {added} added, {updated} updated, {unchanged} unchanged");

    Ok(())
}

fn print_account_report(
    paths: &AppPaths,
    account: &str,
    total_in_source: usize,
    report: &SyncReport,
    dry_run: bool,
    multi: bool,
) {
    let prefix = if dry_run { "[dry-run] " } else { "" };

    for entry in &report.created {
        println!("{prefix}+ created   {} ({})", entry.filename, entry.name);
    }
    for entry in &report.updated {
        println!("{prefix}~ updated   {} ({})", entry.filename, entry.name);
    }
    for (item_name, old_file, new_file) in &report.renamed {
        println!("{prefix}> renamed   {old_file} -> {new_file} ({item_name})");
    }
    for entry in &report.pruned {
        println!("{prefix}- pruned    {} ({})", entry.filename, entry.name);
    }

    let scope = if account == DEFAULT_ACCOUNT {
        String::new()
    } else {
        format!(" [{account}]")
    };
    println!(
        "{prefix}Sync complete{scope}: {} created, {} updated, {} unchanged, {} pruned (total in source: {})",
        report.created.len(),
        report.updated.len(),
        report.unchanged.len(),
        report.pruned.len(),
        total_in_source
    );
    if !multi {
        println!("Keys directory: {}", paths.keys_dir.display());
    }

    if !report.stale_unpruned.is_empty() {
        eprintln!(
            "\nnote: {} previously synced key file(s) in account '{}' are no longer in Bitwarden:",
            report.stale_unpruned.len(),
            account
        );
        for entry in &report.stale_unpruned {
            eprintln!("  - {} ({})", entry.filename, entry.name);
        }
        eprintln!("Re-run with `--prune` to remove them.");
    }
}

fn warn_broken_hosts(paths: &AppPaths, report: &SyncReport) {
    let mut removed_paths: HashSet<PathBuf> = HashSet::new();
    for entry in &report.pruned {
        removed_paths.insert(normalize_compare_path(
            &paths.keys_dir.join(&entry.filename),
        ));
    }
    for (_, old_file, _) in &report.renamed {
        removed_paths.insert(normalize_compare_path(&paths.keys_dir.join(old_file)));
    }
    if !removed_paths.is_empty() {
        warn_broken_hosts_for_paths(paths, &removed_paths);
    }
}

fn warn_broken_hosts_for_paths(paths: &AppPaths, removed_paths: &HashSet<PathBuf>) {
    if let Ok(managed_cfg) = ManagedSshConfig::load(&paths.managed_config)
        && !managed_cfg.entries.is_empty()
    {
        for host_entry in &managed_cfg.entries {
            let resolved = normalize_compare_path(&host_entry.resolved_identity_file());
            if removed_paths.contains(&resolved) {
                eprintln!(
                    "warning: SSH Host '{}' references '{}', which was pruned or renamed. Update it with `pubkeyimporter bind {} --key <new-slug> --force` or remove it with `pubkeyimporter unbind {}`.",
                    host_entry.host, host_entry.identity_file, host_entry.host, host_entry.host
                );
            }
        }
    }
}
