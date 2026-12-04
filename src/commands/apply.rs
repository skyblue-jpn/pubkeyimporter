use crate::accounts::{AccountUpsertOutcome, AccountsStore};
use crate::bindings::{BindingsConfig, sample_bindings_template};
use crate::cli::{ApplyArgs, BindingsAction, BindingsArgs, BindingsExportArgs, BindingsInitArgs};
use crate::commands::bind::resolve_exported_private_key_path;
use crate::key_store::{Manifest, resolve_key_selector};
use crate::paths::{AppPaths, compact_tilde, ensure_private_dir, expand_tilde, write_file_atomic};
use crate::ssh_config::{HostEntry, IncludeAction, ManagedSshConfig, ensure_ssh_config_include};
use anyhow::{Result, bail};
use std::collections::{BTreeMap, HashMap, HashSet};

pub fn run_bindings(paths: &AppPaths, args: &BindingsArgs) -> Result<()> {
    match &args.action {
        BindingsAction::Init(a) => init_template(paths, a),
        BindingsAction::Export(a) => export_current(paths, a),
        BindingsAction::Apply(a) => run_apply(paths, a),
    }
}

fn init_template(paths: &AppPaths, args: &BindingsInitArgs) -> Result<()> {
    let target = args
        .file
        .as_deref()
        .map(expand_tilde)
        .unwrap_or_else(|| paths.bindings_path());

    if target.exists() && !args.force {
        bail!(
            "Bindings file already exists: {}. Pass `--force` to overwrite.",
            target.display()
        );
    }

    if let Some(parent) = target.parent() {
        ensure_private_dir(parent)?;
    }
    write_file_atomic(&target, sample_bindings_template().as_bytes(), 0o600)?;
    println!("Created bindings template: {}", target.display());
    println!("Edit it and apply with:");
    println!("  pubkeyimporter apply --file {}", compact_tilde(&target));
    Ok(())
}

fn export_current(paths: &AppPaths, args: &BindingsExportArgs) -> Result<()> {
    let cfg = BindingsConfig::export_from_current(paths)?;
    let toml_str = cfg.to_toml_string()?;

    if let Some(ref out_path) = args.output {
        let target = expand_tilde(out_path);
        if target.exists() && !args.force {
            bail!(
                "Output file already exists: {}. Pass `--force` to overwrite.",
                target.display()
            );
        }
        if let Some(parent) = target.parent() {
            ensure_private_dir(parent)?;
        }
        write_file_atomic(&target, toml_str.as_bytes(), 0o600)?;
        println!(
            "Exported {} account(s) and {} host(s) to {}",
            cfg.accounts.len(),
            cfg.hosts.len(),
            target.display()
        );
    } else {
        print!("{toml_str}");
    }

    Ok(())
}

pub fn run_apply(paths: &AppPaths, args: &ApplyArgs) -> Result<()> {
    let file_path = args
        .file
        .as_deref()
        .map(expand_tilde)
        .unwrap_or_else(|| paths.bindings_path());

    if !file_path.exists() {
        bail!(
            "Bindings file not found: {}.\n\
             Create a starter template with `pubkeyimporter bindings init` or export current hosts with `pubkeyimporter bindings export -o {}`.",
            file_path.display(),
            compact_tilde(&file_path)
        );
    }

    let cfg = BindingsConfig::load(&file_path)?;
    let prefix = if args.dry_run { "[dry-run] " } else { "" };

    // 1. Sync declared [[accounts]] into accounts.json
    if !cfg.accounts.is_empty() {
        let mut store = AccountsStore::load(&paths.accounts_path())?;
        let mut acc_added = 0usize;
        let mut acc_updated = 0usize;

        for acc in &cfg.accounts {
            let resolved_dir = expand_tilde(std::path::Path::new(&acc.appdata_dir));
            let existing = store.find(&acc.name).cloned();
            let (profile, outcome) =
                store.upsert(&acc.name, &resolved_dir, acc.session_env.clone(), true)?;

            if existing.as_ref() == Some(&profile) {
                continue;
            }
            match outcome {
                AccountUpsertOutcome::Added => {
                    println!(
                        "{prefix}+ account   {} ({})",
                        profile.name, profile.appdata_dir
                    );
                    acc_added += 1;
                }
                AccountUpsertOutcome::Updated => {
                    println!(
                        "{prefix}~ account   {} ({})",
                        profile.name, profile.appdata_dir
                    );
                    acc_updated += 1;
                }
            }
        }

        if !args.dry_run && (acc_added > 0 || acc_updated > 0) {
            store.save(&paths.accounts_path())?;
        }
    }

    // 2. Resolve all [[hosts]] entries against local manifest
    let manifest = Manifest::load(&paths.manifest_path())?;
    let mut managed = ManagedSshConfig::load(&paths.managed_config)?;
    let existing_by_host: HashMap<String, HostEntry> = managed
        .entries
        .iter()
        .map(|e| (e.host.clone(), e.clone()))
        .collect();

    let mut desired_entries: Vec<HostEntry> = Vec::with_capacity(cfg.hosts.len());
    let mut desired_host_names: HashSet<String> = HashSet::with_capacity(cfg.hosts.len());
    let mut skipped_missing = 0usize;

    for hb in &cfg.hosts {
        let host = hb.host.trim().to_string();
        let account_filter = hb.account.as_deref().or(paths.account.as_deref());

        let resolved =
            match resolve_key_selector(&paths.keys_dir, &manifest, &hb.key, account_filter) {
                Ok(r) => r,
                Err(err) if args.skip_missing => {
                    eprintln!("warning: skipping Host '{}': {}", host, err);
                    skipped_missing += 1;
                    continue;
                }
                Err(err) => {
                    bail!(
                        "Failed to resolve key '{}' for Host '{}': {}",
                        hb.key,
                        host,
                        err
                    );
                }
            };

        let identity_path = if hb.private_key {
            match resolve_exported_private_key_path(paths, &resolved, hb.persistent) {
                Ok(p) => p,
                Err(err) if args.skip_missing => {
                    eprintln!("warning: skipping Host '{}': {}", host, err);
                    skipped_missing += 1;
                    continue;
                }
                Err(err) => return Err(err),
            }
        } else {
            resolved.path.clone()
        };

        // Merge [defaults].options with per-host options (host overrides defaults)
        let mut merged_opts: BTreeMap<String, String> = cfg.defaults.options.clone();
        for (k, v) in &hb.options {
            merged_opts.insert(k.trim().to_string(), v.trim().to_string());
        }

        let entry = HostEntry {
            host: host.clone(),
            hostname: hb
                .hostname
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            user: hb
                .user
                .as_deref()
                .or(cfg.defaults.user.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            port: hb.port.or(cfg.defaults.port),
            identity_file: compact_tilde(&identity_path),
            identities_only: true,
            identity_agent: hb
                .identity_agent
                .as_deref()
                .or(cfg.defaults.identity_agent.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            extra_options: merged_opts.into_iter().collect(),
        };

        desired_host_names.insert(host);
        desired_entries.push(entry);
    }

    // 3. Apply desired entries and compute diff
    let mut added = 0usize;
    let mut updated = 0usize;
    let mut unchanged = 0usize;
    let mut pruned = 0usize;

    for entry in desired_entries {
        match existing_by_host.get(&entry.host) {
            None => {
                println!(
                    "{prefix}+ bound     {} -> {}",
                    entry.host, entry.identity_file
                );
                added += 1;
                managed.entries.push(entry);
            }
            Some(prev) if prev != &entry => {
                println!(
                    "{prefix}~ updated   {} -> {}",
                    entry.host, entry.identity_file
                );
                updated += 1;
                if let Some(slot) = managed.entries.iter_mut().find(|e| e.host == entry.host) {
                    *slot = entry;
                }
            }
            Some(_) => {
                unchanged += 1;
            }
        }
    }

    if args.prune {
        let mut kept = Vec::with_capacity(managed.entries.len());
        for entry in managed.entries {
            if desired_host_names.contains(&entry.host) {
                kept.push(entry);
            } else {
                println!(
                    "{prefix}- pruned    {} (was {})",
                    entry.host, entry.identity_file
                );
                pruned += 1;
            }
        }
        managed.entries = kept;
    }

    if !args.dry_run {
        managed.save(&paths.managed_config)?;
        if !args.no_include {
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
    }

    println!(
        "{prefix}Apply complete ({}): {} added, {} updated, {} unchanged, {} pruned{}",
        compact_tilde(&file_path),
        added,
        updated,
        unchanged,
        pruned,
        if skipped_missing > 0 {
            format!(", {skipped_missing} skipped")
        } else {
            String::new()
        }
    );

    Ok(())
}
