use crate::cli::BindArgs;
use crate::key_store::{Manifest, ResolvedKey, SyncedKey, resolve_key_selector};
use crate::paths::{AppPaths, compact_tilde};
use crate::ssh_config::{
    HostEntry, IncludeAction, ManagedSshConfig, UpsertOutcome, ensure_ssh_config_include,
};
use anyhow::{Context, Result, bail};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

pub fn run(paths: &AppPaths, args: &BindArgs) -> Result<()> {
    let host = args.host.trim();
    if host.is_empty() || host.contains('\n') || host.contains('\r') {
        bail!("Invalid SSH Host pattern: '{}'", args.host);
    }

    let manifest = Manifest::load(&paths.manifest_path())?;
    let account_filter = paths.account.as_deref();
    let resolved = match &args.key {
        Some(selector) => {
            resolve_key_selector(&paths.keys_dir, &manifest, selector, account_filter)?
        }
        None => select_key_interactively(paths, &manifest, account_filter)?,
    };

    let identity_path = if args.private_key {
        resolve_exported_private_key_path(paths, &resolved, args.persistent)?
    } else {
        resolved.path.clone()
    };

    let extra_options = parse_extra_options(&args.extra_options)?;

    let identity_file = compact_tilde(&identity_path);
    let entry = HostEntry {
        host: host.to_string(),
        hostname: args
            .hostname
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        user: args
            .user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        port: args.port,
        identity_file: identity_file.clone(),
        identities_only: true,
        identity_agent: args
            .identity_agent
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        extra_options,
    };

    let mut managed = ManagedSshConfig::load(&paths.managed_config)?;
    let outcome = managed.upsert(entry.clone(), args.force)?;
    managed.save(&paths.managed_config)?;

    let verb = match outcome {
        UpsertOutcome::Added => "Bound",
        UpsertOutcome::Updated => "Updated binding for",
    };

    let key_kind = if args.private_key {
        "private key"
    } else {
        "public key"
    };

    match resolved.fingerprint {
        Some(ref fp) => println!(
            "{verb} Host '{}' -> {} ({key_kind}: {}, account: {}, {})",
            entry.host, entry.identity_file, resolved.name, resolved.account, fp
        ),
        None => println!(
            "{verb} Host '{}' -> {} ({key_kind}: {}, account: {})",
            entry.host, entry.identity_file, resolved.name, resolved.account
        ),
    }
    println!("Managed config: {}", paths.managed_config.display());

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

    Ok(())
}

pub(crate) fn resolve_exported_private_key_path(
    paths: &AppPaths,
    resolved: &ResolvedKey,
    persistent: bool,
) -> Result<PathBuf> {
    let rel = PathBuf::from(&resolved.qualified_slug);

    if persistent {
        let candidate = paths.persistent_private_dir().join(&rel);
        if candidate.is_file() {
            return Ok(candidate);
        }
        bail!(
            "Exported persistent private key not found at {}.\n\
             Export it first with:\n  \
             pubkeyimporter export-private --key {} --persistent --encrypt --unlock\n\
             (Or prefer `pubkeyimporter agent-load --key {} --unlock` with the standard `.pub` binding.)",
            candidate.display(),
            resolved.qualified_slug,
            resolved.qualified_slug
        );
    }

    // Prefer ephemeral runtime tmpfs first, then fall back to persistent if present
    if let Some(rt_dir) = paths.runtime_private_dir() {
        let rt_candidate = rt_dir.join(&rel);
        if rt_candidate.is_file() {
            return Ok(rt_candidate);
        }
    }
    let pers_candidate = paths.persistent_private_dir().join(&rel);
    if pers_candidate.is_file() {
        return Ok(pers_candidate);
    }

    bail!(
        "No exported private key found for '{}'.\n\
         Export it to RAM-backed tmpfs first:\n  \
         pubkeyimporter export-private --key {} --unlock\n\
         (Or prefer `pubkeyimporter agent-load --key {} --unlock` so you can keep binding `.pub` files without writing private keys.)",
        resolved.qualified_slug,
        resolved.qualified_slug,
        resolved.qualified_slug
    );
}

fn select_key_interactively(
    paths: &AppPaths,
    manifest: &Manifest,
    account_filter: Option<&str>,
) -> Result<ResolvedKey> {
    if !io::stdin().is_terminal() {
        bail!("`--key` is required when stdin is not an interactive terminal");
    }

    let candidates: Vec<&SyncedKey> = match account_filter {
        Some(acc) => {
            let acc_lower = acc.to_lowercase();
            manifest
                .keys
                .iter()
                .filter(|k| k.account.to_lowercase() == acc_lower)
                .collect()
        }
        None => manifest.keys.iter().collect(),
    };

    if candidates.is_empty() {
        bail!(
            "No synced SSH public keys found in {}. Run `pubkeyimporter sync` first.",
            paths.keys_dir.display()
        );
    }

    println!("Select an SSH public key:");
    for (idx, k) in candidates.iter().enumerate() {
        let fp = k.fingerprint.as_deref().unwrap_or("-");
        println!(
            "  [{}] {} ({}, {})",
            idx + 1,
            k.qualified_slug(),
            k.name,
            fp
        );
    }

    print!("Enter number (1-{}): ", candidates.len());
    io::stdout().flush()?;

    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .context("Failed to read selection from stdin")?;
    let trimmed = input.trim();
    let choice: usize = trimmed
        .parse()
        .with_context(|| format!("Invalid selection: '{trimmed}'"))?;
    if choice == 0 || choice > candidates.len() {
        bail!("Selection out of range: expected 1..={}", candidates.len());
    }

    let chosen = candidates[choice - 1];
    resolve_key_selector(
        &paths.keys_dir,
        manifest,
        &chosen.qualified_slug(),
        Some(&chosen.account),
    )
}

fn parse_extra_options(raw: &[String]) -> Result<Vec<(String, String)>> {
    let mut parsed = Vec::with_capacity(raw.len());
    for item in raw {
        let Some((k, v)) = item.split_once('=') else {
            bail!("Invalid `--option` value '{}': expected `Key=Value`", item);
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || val.is_empty() {
            bail!(
                "Invalid `--option` value '{}': both key and value must be non-empty",
                item
            );
        }
        if key.contains('\n') || val.contains('\n') {
            bail!(
                "Invalid `--option` value '{}': newlines are not allowed",
                item
            );
        }
        if key.eq_ignore_ascii_case("Host")
            || key.eq_ignore_ascii_case("IdentityFile")
            || key.eq_ignore_ascii_case("IdentitiesOnly")
            || key.eq_ignore_ascii_case("HostName")
            || key.eq_ignore_ascii_case("User")
            || key.eq_ignore_ascii_case("Port")
            || key.eq_ignore_ascii_case("IdentityAgent")
        {
            bail!(
                "Option '{}' has a dedicated flag or is managed automatically; do not pass it via `--option`.",
                key
            );
        }
        parsed.push((key.to_string(), val.to_string()));
    }
    Ok(parsed)
}
