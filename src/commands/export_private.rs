use crate::accounts::DEFAULT_ACCOUNT;
use crate::bitwarden::ListFilters;
use crate::cli::ExportPrivateArgs;
use crate::commands::bw_target::{PrivateFetchRequest, fetch_requested_private_keys};
use crate::paths::{
    AppPaths, compact_tilde, ensure_private_dir, expand_tilde, write_file_atomic,
    write_secret_file_atomic,
};
use crate::secret::encrypt_key_file_interactive;
use anyhow::{Result, bail};
use std::path::PathBuf;

enum ExportTargetKind {
    RuntimeTmpfs,
    Persistent,
    Custom,
}

pub fn run(paths: &AppPaths, args: &ExportPrivateArgs) -> Result<()> {
    let (target_dir, kind) = resolve_export_dir(paths, args)?;

    let req = PrivateFetchRequest {
        key_selectors: &args.keys,
        all: args.all,
        session: args.session.as_deref(),
        unlock: args.unlock,
        all_accounts: args.all_accounts,
        no_remote_sync: args.no_remote_sync,
        filters: ListFilters {
            folder_id: args.folder_id.clone(),
            collection_id: args.collection_id.clone(),
            organization_id: args.organization_id.clone(),
            search: args.search.clone(),
        },
        input: args.input.as_deref(),
    };

    let (fetched, warnings) = fetch_requested_private_keys(paths, &req)?;
    for warn in &warnings {
        eprintln!("warning: {warn}");
    }

    if fetched.is_empty() {
        println!("No matching SSH private keys found.");
        return Ok(());
    }

    ensure_private_dir(&target_dir)?;

    let mut exported = 0usize;
    let mut unencrypted_persistent_count = 0usize;

    for item in fetched {
        let priv_path = if item.account == DEFAULT_ACCOUNT {
            target_dir.join(&item.slug)
        } else {
            target_dir.join(&item.account).join(&item.slug)
        };

        if priv_path.exists() && !args.force {
            bail!(
                "Private key file already exists: {}. Pass `--force` to overwrite.",
                priv_path.display()
            );
        }

        write_secret_file_atomic(&priv_path, item.key.private_key.as_bytes())?;

        // Write companion `.pub` next to the private key if available (helps OpenSSH match certs/identities cleanly)
        if let Some(ref pub_key) = item.key.public_key {
            let pub_path = PathBuf::from(format!("{}.pub", priv_path.display()));
            write_file_atomic(&pub_path, pub_key.as_bytes(), 0o644)?;
        }

        if args.encrypt {
            println!(
                "Setting passphrase for {} ({})...",
                item.qualified_slug(),
                priv_path.display()
            );
            encrypt_key_file_interactive(&priv_path)?;
        } else if !matches!(kind, ExportTargetKind::RuntimeTmpfs)
            && item.key.private_key.is_encrypted() == Some(false)
        {
            unencrypted_persistent_count += 1;
        }

        println!(
            "+ exported {} ({}) -> {} (mode 0600)",
            item.qualified_slug(),
            item.key.name,
            compact_tilde(&priv_path)
        );
        exported += 1;
    }

    let storage_note = match kind {
        ExportTargetKind::RuntimeTmpfs => {
            "ephemeral runtime directory ($XDG_RUNTIME_DIR, typically RAM-backed tmpfs; cleared on logout/reboot)"
        }
        ExportTargetKind::Persistent => "persistent local disk (<keys-dir>/private)",
        ExportTargetKind::Custom => "custom directory",
    };

    println!(
        "Exported {} private key(s) to {} [{}].",
        exported,
        compact_tilde(&target_dir),
        storage_note
    );

    if unencrypted_persistent_count > 0 {
        eprintln!(
            "\nSECURITY WARNING: {} unencrypted private key(s) were written to non-tmpfs storage.",
            unencrypted_persistent_count
        );
        eprintln!("  - Prefer `pubkeyimporter agent-load` (in-memory only, zero disk writes).");
        eprintln!("  - Or pass `--encrypt` to protect exported keys with a local passphrase.");
        eprintln!(
            "  - When finished, securely wipe them with `pubkeyimporter purge-private --all`."
        );
    } else {
        println!(
            "Tip: Securely wipe exported private keys when done with `pubkeyimporter purge-private --all`."
        );
    }

    Ok(())
}

fn resolve_export_dir(
    paths: &AppPaths,
    args: &ExportPrivateArgs,
) -> Result<(PathBuf, ExportTargetKind)> {
    if let Some(ref custom) = args.output_dir {
        return Ok((expand_tilde(custom), ExportTargetKind::Custom));
    }

    if args.persistent {
        return Ok((paths.persistent_private_dir(), ExportTargetKind::Persistent));
    }

    if let Some(runtime_dir) = paths.runtime_private_dir() {
        return Ok((runtime_dir, ExportTargetKind::RuntimeTmpfs));
    }

    bail!(
        "No secure user-only `$XDG_RUNTIME_DIR` (RAM-backed tmpfs) is available on this system.\n\
         To avoid silently writing private keys to persistent disk, `export-private` requires explicit opt-in:\n  \
         1. (Recommended) Load directly into ssh-agent memory with no disk write:\n       \
            pubkeyimporter agent-load --key <slug> --unlock\n  \
         2. Or explicitly opt in to persistent disk export (consider adding `--encrypt`):\n       \
            pubkeyimporter export-private --key <slug> --persistent --encrypt --unlock\n  \
         3. Or specify `--output-dir <path>`."
    );
}
