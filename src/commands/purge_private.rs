use crate::accounts::DEFAULT_ACCOUNT;
use crate::cli::PurgePrivateArgs;
use crate::key_store::{Manifest, resolve_manifest_key};
use crate::paths::{
    AppPaths, compact_tilde, expand_tilde, normalize_compare_path, secure_delete_file,
};
use crate::secret::scan_private_key_files;
use crate::ssh_config::ManagedSshConfig;
use anyhow::{Result, bail};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub fn run(paths: &AppPaths, args: &PurgePrivateArgs) -> Result<()> {
    if args.keys.is_empty() && !args.all {
        bail!("Specify `--key <selector>` or `--all` to securely wipe exported private keys.");
    }

    let dirs = resolve_purge_dirs(paths, args);
    if dirs.is_empty() {
        println!("No private key directories exist to purge.");
        return Ok(());
    }

    let mut target_files: Vec<PathBuf> = Vec::new();

    if args.all {
        for dir in &dirs {
            for priv_file in scan_private_key_files(dir) {
                target_files.push(priv_file);
            }
        }
    } else {
        let manifest = Manifest::load(&paths.manifest_path()).unwrap_or_default();
        for sel in &args.keys {
            let rel_candidates = resolve_private_rel_candidates(&manifest, sel, paths.account.as_deref())?;
            let mut matched_any = false;
            for dir in &dirs {
                for rel in &rel_candidates {
                    let candidate = dir.join(rel);
                    if candidate.is_file() {
                        target_files.push(candidate);
                        matched_any = true;
                    }
                }
            }
            if !matched_any {
                eprintln!(
                    "note: no exported private key file matched '{}' in target directory(ies)",
                    sel
                );
            }
        }
    }

    // Deduplicate
    let mut seen = HashSet::new();
    target_files.retain(|p| seen.insert(normalize_compare_path(p)));

    if target_files.is_empty() {
        println!("No exported private key files found to purge.");
        return Ok(());
    }

    let prefix = if args.dry_run { "[dry-run] " } else { "" };
    let mut purged_paths = HashSet::new();

    for priv_file in &target_files {
        let companion_pub = PathBuf::from(format!("{}.pub", priv_file.display()));
        if !args.dry_run {
            secure_delete_file(priv_file)?;
            if companion_pub.is_file() {
                let _ = fs::remove_file(&companion_pub);
            }
        }
        println!("{prefix}- wiped  {}", compact_tilde(priv_file));
        purged_paths.insert(normalize_compare_path(priv_file));
    }

    if !args.dry_run {
        for dir in &dirs {
            cleanup_empty_subdirs(dir);
        }
    }

    println!(
        "{prefix}Securely wiped {} private key file(s).",
        target_files.len()
    );

    // Warn if any managed Host entry still points at a purged private key
    if let Ok(managed) = ManagedSshConfig::load(&paths.managed_config) {
        for entry in &managed.entries {
            let resolved = normalize_compare_path(&entry.resolved_identity_file());
            if purged_paths.contains(&resolved) {
                eprintln!(
                    "warning: SSH Host '{}' references purged private key '{}'. Re-bind it to a public key (`pubkeyimporter bind {} --key <slug> --force`) or remove it (`pubkeyimporter unbind {}`).",
                    entry.host, entry.identity_file, entry.host, entry.host
                );
            }
        }
    }

    Ok(())
}

fn resolve_purge_dirs(paths: &AppPaths, args: &PurgePrivateArgs) -> Vec<PathBuf> {
    if let Some(ref custom) = args.dir {
        let p = expand_tilde(custom);
        return if p.exists() { vec![p] } else { vec![] };
    }

    let mut dirs = Vec::new();
    let both = !args.persistent && !args.runtime;

    if (both || args.runtime)
        && let Some(rt) = paths.runtime_private_dir()
        && rt.exists()
    {
        dirs.push(rt);
    }

    if both || args.persistent {
        let pers = paths.persistent_private_dir();
        if pers.exists() {
            dirs.push(pers);
        }
    }

    dirs
}

fn resolve_private_rel_candidates(
    manifest: &Manifest,
    selector: &str,
    account_filter: Option<&str>,
) -> Result<Vec<PathBuf>> {
    if let Some(mk) = resolve_manifest_key(manifest, selector, account_filter)? {
        let rel = if mk.account == DEFAULT_ACCOUNT {
            PathBuf::from(&mk.slug)
        } else {
            PathBuf::from(&mk.account).join(&mk.slug)
        };
        return Ok(vec![rel]);
    }

    let clean = selector.trim().trim_end_matches(".pub");
    let mut candidates = vec![PathBuf::from(clean)];
    if let Some(acc) = account_filter
        && acc != DEFAULT_ACCOUNT
    {
        candidates.insert(0, PathBuf::from(acc.to_lowercase()).join(clean));
    }
    Ok(candidates)
}

fn cleanup_empty_subdirs(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            cleanup_empty_subdirs(&path);
            let _ = fs::remove_dir(&path);
        }
    }
}
