use crate::accounts::{
    AccountsStore, DEFAULT_ACCOUNT, conventional_session_env_for, derive_account_name,
    non_empty_env, validate_account_name,
};
use crate::bitwarden::{BwClient, ExtractedSshKey, ListFilters, parse_bw_items_json};
use crate::cli::SyncArgs;
use crate::key_store::{SyncReport, sync_keys};
use crate::paths::{AppPaths, compact_tilde, normalize_compare_path};
use crate::ssh_config::ManagedSshConfig;
use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;

struct SyncTarget {
    account_name: String,
    appdata_dir: Option<PathBuf>,
    session: Option<String>,
    session_env_hint: String,
    derive_name_from_status: bool,
}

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
        warn_broken_hosts(paths, &report);
        return Ok(());
    }

    let targets = resolve_sync_targets(paths, args)?;
    let multi = targets.len() > 1;
    let mut combined_removed_paths: HashSet<PathBuf> = HashSet::new();

    for target in targets {
        if multi {
            let dir_label = target
                .appdata_dir
                .as_deref()
                .map(compact_tilde)
                .unwrap_or_else(|| "default".to_string());
            println!("=== Account: {} ({}) ===", target.account_name, dir_label);
        }

        let (resolved_account, keys, warnings) = fetch_from_bw(paths, args, &target)?;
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
    }

    if !combined_removed_paths.is_empty() {
        warn_broken_hosts_for_paths(paths, &combined_removed_paths);
    }

    Ok(())
}

fn resolve_sync_targets(paths: &AppPaths, args: &SyncArgs) -> Result<Vec<SyncTarget>> {
    let store = AccountsStore::load(&paths.accounts_path())?;

    if args.all_accounts {
        if store.accounts.is_empty() {
            bail!(
                "No Bitwarden accounts are registered in {}.\n\
                 Register accounts first with:\n  \
                 pubkeyimporter account add personal --appdata-dir \"~/.config/Bitwarden CLI Personal\"",
                paths.accounts_path().display()
            );
        }
        if args.session.is_some() && store.accounts.len() > 1 {
            bail!(
                "`--session` cannot be used when syncing multiple accounts. Use `--unlock` or per-account session env vars (e.g. `BW_SESSION_<NAME>`)."
            );
        }
        let allow_generic = store.accounts.len() == 1;
        return Ok(store
            .accounts
            .iter()
            .map(|acc| {
                let session = args
                    .session
                    .clone()
                    .or_else(|| acc.resolve_session_from_env(allow_generic));
                let hint = acc
                    .session_env
                    .clone()
                    .unwrap_or_else(|| acc.conventional_session_env());
                SyncTarget {
                    account_name: acc.name.clone(),
                    appdata_dir: Some(acc.resolved_appdata_dir()),
                    session,
                    session_env_hint: hint,
                    derive_name_from_status: false,
                }
            })
            .collect());
    }

    if let Some(ref raw_account) = paths.account {
        if raw_account.eq_ignore_ascii_case(DEFAULT_ACCOUNT) {
            return Ok(vec![SyncTarget {
                account_name: DEFAULT_ACCOUNT.to_string(),
                appdata_dir: paths.bw_appdata_dir.clone(),
                session: args.session.clone().or_else(|| non_empty_env("BW_SESSION")),
                session_env_hint: "BW_SESSION".to_string(),
                derive_name_from_status: false,
            }]);
        }

        let acc_name = validate_account_name(raw_account)?;
        if let Some(ref dir) = paths.bw_appdata_dir {
            let conv_env = conventional_session_env_for(&acc_name);
            let session = args
                .session
                .clone()
                .or_else(|| non_empty_env(&conv_env))
                .or_else(|| non_empty_env("BW_SESSION"));
            return Ok(vec![SyncTarget {
                account_name: acc_name,
                appdata_dir: Some(dir.clone()),
                session,
                session_env_hint: conv_env,
                derive_name_from_status: false,
            }]);
        }

        let Some(profile) = store.find(&acc_name) else {
            bail!(
                "Account '{}' is not registered.\n\
                 Register it with:\n  \
                 pubkeyimporter account add {} --appdata-dir \"<path-to-bw-appdata-dir>\"\n\
                 or pass `--bw-appdata-dir <path>` directly.",
                acc_name,
                acc_name
            );
        };

        let session = args
            .session
            .clone()
            .or_else(|| profile.resolve_session_from_env(true));
        let hint = profile
            .session_env
            .clone()
            .unwrap_or_else(|| profile.conventional_session_env());
        return Ok(vec![SyncTarget {
            account_name: profile.name.clone(),
            appdata_dir: Some(profile.resolved_appdata_dir()),
            session,
            session_env_hint: hint,
            derive_name_from_status: false,
        }]);
    }

    if let Some(ref dir) = paths.bw_appdata_dir {
        if let Some(profile) = store.find_by_appdata_dir(dir) {
            let session = args
                .session
                .clone()
                .or_else(|| profile.resolve_session_from_env(true));
            let hint = profile
                .session_env
                .clone()
                .unwrap_or_else(|| profile.conventional_session_env());
            return Ok(vec![SyncTarget {
                account_name: profile.name.clone(),
                appdata_dir: Some(profile.resolved_appdata_dir()),
                session,
                session_env_hint: hint,
                derive_name_from_status: false,
            }]);
        }

        return Ok(vec![SyncTarget {
            account_name: derive_account_name(None, dir),
            appdata_dir: Some(dir.clone()),
            session: args.session.clone().or_else(|| non_empty_env("BW_SESSION")),
            session_env_hint: "BW_SESSION".to_string(),
            derive_name_from_status: true,
        }]);
    }

    if !store.accounts.is_empty() {
        if args.session.is_some() && store.accounts.len() > 1 {
            bail!(
                "`--session` cannot be used when syncing multiple registered accounts. Pass `--account <name>` or use `--unlock` / `BW_SESSION_<NAME>`."
            );
        }
        let allow_generic = store.accounts.len() == 1;
        return Ok(store
            .accounts
            .iter()
            .map(|acc| {
                let session = args
                    .session
                    .clone()
                    .or_else(|| acc.resolve_session_from_env(allow_generic));
                let hint = acc
                    .session_env
                    .clone()
                    .unwrap_or_else(|| acc.conventional_session_env());
                SyncTarget {
                    account_name: acc.name.clone(),
                    appdata_dir: Some(acc.resolved_appdata_dir()),
                    session,
                    session_env_hint: hint,
                    derive_name_from_status: false,
                }
            })
            .collect());
    }

    Ok(vec![SyncTarget {
        account_name: DEFAULT_ACCOUNT.to_string(),
        appdata_dir: None,
        session: args.session.clone().or_else(|| non_empty_env("BW_SESSION")),
        session_env_hint: "BW_SESSION".to_string(),
        derive_name_from_status: false,
    }])
}

fn fetch_from_bw(
    paths: &AppPaths,
    args: &SyncArgs,
    target: &SyncTarget,
) -> Result<(String, Vec<ExtractedSshKey>, Vec<String>)> {
    let mut bw = BwClient::new(
        &paths.bw_bin,
        target.appdata_dir.clone(),
        target.session.clone(),
    );
    let status = bw.status()?;

    let resolved_account = if target.derive_name_from_status {
        if let Some(ref dir) = target.appdata_dir {
            derive_account_name(status.user_email.as_deref(), dir)
        } else {
            target.account_name.clone()
        }
    } else {
        target.account_name.clone()
    };

    let appdata_env_prefix = target
        .appdata_dir
        .as_deref()
        .map(|d| format!("BITWARDENCLI_APPDATA_DIR=\"{}\" ", d.display()))
        .unwrap_or_default();

    match status.status.as_str() {
        "unlocked" => {}
        "locked" => {
            if args.unlock {
                let label = match status.user_email.as_deref() {
                    Some(email) => format!("account '{}' ({})", resolved_account, email),
                    None => format!("account '{}'", resolved_account),
                };
                eprintln!(
                    "Bitwarden vault for {label} is locked. Launching `{} unlock --raw`...",
                    paths.bw_bin
                );
                let session = bw.unlock_interactive()?;
                bw.set_session(session);
            } else {
                bail!(
                    "Bitwarden vault for account '{}' is locked.\n\
                     Unlock it first with:\n  \
                     export {}=\"$({}{} unlock --raw)\"\n\
                     or re-run with `--unlock`.",
                    resolved_account,
                    target.session_env_hint,
                    appdata_env_prefix,
                    paths.bw_bin
                );
            }
        }
        "unauthenticated" => {
            bail!(
                "Bitwarden CLI for account '{}' is not logged in.\nRun `{}{} login` first.",
                resolved_account,
                appdata_env_prefix,
                paths.bw_bin
            );
        }
        other => {
            bail!(
                "Unexpected Bitwarden CLI status for account '{}': '{other}'",
                resolved_account
            );
        }
    }

    if !args.no_remote_sync {
        bw.sync_vault()?;
    }

    let filters = ListFilters {
        folder_id: args.folder_id.clone(),
        collection_id: args.collection_id.clone(),
        organization_id: args.organization_id.clone(),
        search: args.search.clone(),
    };

    let (keys, warnings) = bw.list_ssh_keys(&filters)?;
    Ok((resolved_account, keys, warnings))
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
