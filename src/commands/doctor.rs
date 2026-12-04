use crate::accounts::{
    AccountsStore, DEFAULT_ACCOUNT, conventional_session_env_for, non_empty_env,
};
use crate::bitwarden::BwClient;
use crate::key_store::Manifest;
use crate::paths::{AppPaths, compact_tilde, get_permissions_mode, is_wsl};
use crate::secret::{is_key_file_encrypted, scan_private_key_files};
use crate::ssh_config::{
    IncludeState, ManagedSshConfig, check_ssh_config_include, detect_bitwarden_agent_sockets,
};
use anyhow::Result;
use std::path::{Path, PathBuf};

struct DoctorAccountTarget {
    label: String,
    appdata_dir: Option<PathBuf>,
    session: Option<String>,
    session_env_hint: String,
}

pub fn run(paths: &AppPaths) -> Result<()> {
    let mut warnings = 0usize;

    println!("pubkeyimporter doctor\n");

    // 1. Bitwarden CLI status (single or multi-account)
    let targets = resolve_doctor_targets(paths);
    for target in targets {
        let bw = BwClient::new(
            &paths.bw_bin,
            target.appdata_dir.clone(),
            target.session.clone(),
        );
        let dir_suffix = target
            .appdata_dir
            .as_deref()
            .map(|d| format!(" [{}]", compact_tilde(d)))
            .unwrap_or_default();
        let appdata_env_prefix = target
            .appdata_dir
            .as_deref()
            .map(|d| format!("BITWARDENCLI_APPDATA_DIR=\"{}\" ", d.display()))
            .unwrap_or_default();

        match bw.status() {
            Ok(status) => {
                let email = status.user_email.as_deref().unwrap_or("-");
                let mut details = vec![format!("user: {email}")];
                if let Some(ref server) = status.server_url {
                    details.push(format!("server: {server}"));
                }
                if let Some(ref last_sync) = status.last_sync {
                    details.push(format!("last sync: {last_sync}"));
                }
                let detail_str = details.join(", ");

                match status.status.as_str() {
                    "unlocked" => {
                        println!(
                            "[OK]   Bitwarden CLI ({}{}): unlocked ({})",
                            target.label, dir_suffix, detail_str
                        );
                    }
                    "locked" => {
                        println!(
                            "[WARN] Bitwarden CLI ({}{}): locked ({}). Unlock via `export {}=\"$({}{} unlock --raw)\"` or use `sync --unlock`.",
                            target.label,
                            dir_suffix,
                            detail_str,
                            target.session_env_hint,
                            appdata_env_prefix,
                            paths.bw_bin
                        );
                        warnings += 1;
                    }
                    "unauthenticated" => {
                        println!(
                            "[WARN] Bitwarden CLI ({}{}): not logged in. Run `{}{} login`.",
                            target.label, dir_suffix, appdata_env_prefix, paths.bw_bin
                        );
                        warnings += 1;
                    }
                    other => {
                        println!(
                            "[WARN] Bitwarden CLI ({}{}): status '{}'",
                            target.label, dir_suffix, other
                        );
                        warnings += 1;
                    }
                }
            }
            Err(err) => {
                println!(
                    "[WARN] Bitwarden CLI ({}{}): {}",
                    target.label, dir_suffix, err
                );
                warnings += 1;
            }
        }
    }

    // 2. SSH_AUTH_SOCK, Bitwarden agent socket detection, and WSL guidance
    let mut ssh_agent_available = false;
    match std::env::var("SSH_AUTH_SOCK") {
        Ok(sock) if !sock.trim().is_empty() => {
            let exists = Path::new(&sock).exists();
            if exists {
                println!("[OK]   SSH_AUTH_SOCK is set and exists: {}", sock);
                ssh_agent_available = true;
            } else {
                println!(
                    "[WARN] SSH_AUTH_SOCK is set but socket does not exist: {}",
                    sock
                );
                warnings += 1;
            }
        }
        _ => {
            println!("[WARN] SSH_AUTH_SOCK is not set in the current environment.");
            warnings += 1;
        }
    }

    let detected_sockets = detect_bitwarden_agent_sockets();
    if !detected_sockets.is_empty() {
        for sock in &detected_sockets {
            println!(
                "[INFO] Detected Bitwarden SSH agent socket: {}",
                compact_tilde(sock)
            );
        }
    }

    if is_wsl() && detected_sockets.is_empty() {
        println!(
            "[INFO] WSL environment detected without a native Linux Bitwarden SSH agent socket."
        );
        println!("       Recommended secure options (in order of preference):");
        println!(
            "         1. Bridge to Windows Bitwarden SSH Agent (e.g. via `npiperelay` + `socat` or `ssh.exe`)."
        );
        if ssh_agent_available {
            println!("         2. Load keys in-memory into your active ssh-agent (no disk write):");
            println!("              pubkeyimporter agent-load --key <slug> --unlock");
        } else {
            println!(
                "         2. Start a local ssh-agent and load keys in-memory (no disk write):"
            );
            println!(
                "              eval \"$(ssh-agent -s)\" && pubkeyimporter agent-load --key <slug> --unlock"
            );
        }
        println!(
            "         3. Last resort — export to RAM-backed tmpfs with strict 0600 permissions:"
        );
        println!("              pubkeyimporter export-private --key <slug> --unlock");
    }

    // 3. Keys directory & permissions
    if paths.keys_dir.exists() {
        let mode_str = get_permissions_mode(&paths.keys_dir)
            .map(|m| format!("{m:04o}"))
            .unwrap_or_else(|| "n/a".to_string());
        let mode_ok = get_permissions_mode(&paths.keys_dir).is_none_or(|m| m & 0o077 == 0);
        if mode_ok {
            println!(
                "[OK]   Keys directory exists: {} (mode {})",
                paths.keys_dir.display(),
                mode_str
            );
        } else {
            println!(
                "[WARN] Keys directory {} has overly permissive mode {} (recommended: 0700)",
                paths.keys_dir.display(),
                mode_str
            );
            warnings += 1;
        }
    } else {
        println!(
            "[WARN] Keys directory does not exist yet: {} (run `pubkeyimporter init` or `sync`)",
            paths.keys_dir.display()
        );
        warnings += 1;
    }

    // 4. Manifest & synced keys count
    match Manifest::load(&paths.manifest_path()) {
        Ok(manifest) => {
            let missing = manifest
                .keys
                .iter()
                .filter(|k| !paths.keys_dir.join(&k.filename).exists())
                .count();
            if missing == 0 {
                println!(
                    "[OK]   Synced public keys in manifest: {}",
                    manifest.keys.len()
                );
            } else {
                println!(
                    "[WARN] Synced public keys in manifest: {} ({} file(s) missing on disk; run `pubkeyimporter sync`)",
                    manifest.keys.len(),
                    missing
                );
                warnings += 1;
            }
        }
        Err(err) => {
            println!("[WARN] Failed to read manifest: {}", err);
            warnings += 1;
        }
    }

    // 5. Audit any exported private keys (tmpfs & persistent)
    let mut audit_dirs: Vec<(&str, PathBuf, bool)> = Vec::new();
    if let Some(rt_dir) = paths.runtime_private_dir() {
        audit_dirs.push(("ephemeral tmpfs", rt_dir, false));
    }
    audit_dirs.push(("persistent disk", paths.persistent_private_dir(), true));

    let mut total_exported_private = 0usize;
    for (kind_label, dir, is_persistent) in audit_dirs {
        let priv_files = scan_private_key_files(&dir);
        if priv_files.is_empty() {
            continue;
        }
        total_exported_private += priv_files.len();
        println!(
            "[INFO] Exported private keys in {} ({}): {}",
            compact_tilde(&dir),
            kind_label,
            priv_files.len()
        );

        for pf in priv_files {
            if let Some(mode) = get_permissions_mode(&pf)
                && mode & 0o077 != 0
            {
                println!(
                    "[WARN] Private key {} has overly permissive mode {:04o} (must be 0600!)",
                    compact_tilde(&pf),
                    mode
                );
                warnings += 1;
            }
            if is_persistent && is_key_file_encrypted(&pf) == Some(false) {
                println!(
                    "[WARN] Persistent private key {} is UNENCRYPTED on disk. Protect it with `ssh-keygen -p -f {}`, switch to `agent-load`, or wipe it with `pubkeyimporter purge-private --all`.",
                    compact_tilde(&pf),
                    compact_tilde(&pf)
                );
                warnings += 1;
            }
        }
    }
    if total_exported_private == 0 {
        println!("[OK]   No exported private keys on disk (public-key-only posture)");
    }

    // 6. ~/.ssh/config Include check
    match check_ssh_config_include(&paths.ssh_config, &paths.managed_config)? {
        IncludeState::PresentTopLevel => {
            println!(
                "[OK]   {} includes {} at top level",
                paths.ssh_config.display(),
                compact_tilde(&paths.managed_config)
            );
        }
        IncludeState::PresentConditional => {
            println!(
                "[WARN] {} includes {}, but only AFTER a Host/Match block (conditional). Run `pubkeyimporter init` to place it at the top.",
                paths.ssh_config.display(),
                compact_tilde(&paths.managed_config)
            );
            warnings += 1;
        }
        IncludeState::Missing => {
            println!(
                "[WARN] {} does not include {}. Run `pubkeyimporter init` to configure it.",
                paths.ssh_config.display(),
                compact_tilde(&paths.managed_config)
            );
            warnings += 1;
        }
    }

    // 7. Managed SSH host bindings integrity
    match ManagedSshConfig::load(&paths.managed_config) {
        Ok(managed) => {
            let mut broken = Vec::new();
            let mut without_identities_only = Vec::new();
            for entry in &managed.entries {
                if !entry.resolved_identity_file().exists() {
                    broken.push((entry.host.as_str(), entry.identity_file.as_str()));
                }
                if !entry.identities_only {
                    without_identities_only.push(entry.host.as_str());
                }
            }

            if broken.is_empty() && without_identities_only.is_empty() {
                println!(
                    "[OK]   Managed SSH hosts: {} (all IdentityFile paths valid, IdentitiesOnly yes)",
                    managed.entries.len()
                );
            } else {
                for (host, file) in broken {
                    println!(
                        "[WARN] Host '{}' points to missing IdentityFile '{}'",
                        host, file
                    );
                    warnings += 1;
                }
                for host in without_identities_only {
                    println!(
                        "[WARN] Host '{}' does not have `IdentitiesOnly yes` set",
                        host
                    );
                    warnings += 1;
                }
            }
        }
        Err(err) => {
            println!("[WARN] Failed to parse managed SSH config: {}", err);
            warnings += 1;
        }
    }

    println!();
    if warnings == 0 {
        println!("All checks passed.");
    } else {
        println!("Completed with {} warning(s).", warnings);
    }

    Ok(())
}

fn resolve_doctor_targets(paths: &AppPaths) -> Vec<DoctorAccountTarget> {
    let store = AccountsStore::load(&paths.accounts_path()).unwrap_or_default();

    if let Some(ref acc_name) = paths.account {
        if let Some(ref dir) = paths.bw_appdata_dir {
            let conv = conventional_session_env_for(acc_name);
            let session = non_empty_env(&conv).or_else(|| non_empty_env("BW_SESSION"));
            return vec![DoctorAccountTarget {
                label: format!("account:{acc_name}"),
                appdata_dir: Some(dir.clone()),
                session,
                session_env_hint: conv,
            }];
        }
        if let Some(profile) = store.find(acc_name) {
            return vec![DoctorAccountTarget {
                label: format!("account:{}", profile.name),
                appdata_dir: Some(profile.resolved_appdata_dir()),
                session: profile.resolve_session_from_env(true),
                session_env_hint: profile
                    .session_env
                    .clone()
                    .unwrap_or_else(|| profile.conventional_session_env()),
            }];
        }
    }

    if let Some(ref dir) = paths.bw_appdata_dir {
        if let Some(profile) = store.find_by_appdata_dir(dir) {
            return vec![DoctorAccountTarget {
                label: format!("account:{}", profile.name),
                appdata_dir: Some(profile.resolved_appdata_dir()),
                session: profile.resolve_session_from_env(true),
                session_env_hint: profile
                    .session_env
                    .clone()
                    .unwrap_or_else(|| profile.conventional_session_env()),
            }];
        }
        return vec![DoctorAccountTarget {
            label: paths.bw_bin.clone(),
            appdata_dir: Some(dir.clone()),
            session: non_empty_env("BW_SESSION"),
            session_env_hint: "BW_SESSION".to_string(),
        }];
    }

    if !store.accounts.is_empty() {
        let allow_generic = store.accounts.len() == 1;
        return store
            .accounts
            .iter()
            .map(|profile| DoctorAccountTarget {
                label: format!("account:{}", profile.name),
                appdata_dir: Some(profile.resolved_appdata_dir()),
                session: profile.resolve_session_from_env(allow_generic),
                session_env_hint: profile
                    .session_env
                    .clone()
                    .unwrap_or_else(|| profile.conventional_session_env()),
            })
            .collect();
    }

    vec![DoctorAccountTarget {
        label: if paths.account.as_deref() == Some(DEFAULT_ACCOUNT) {
            format!("account:{DEFAULT_ACCOUNT}")
        } else {
            paths.bw_bin.clone()
        },
        appdata_dir: None,
        session: non_empty_env("BW_SESSION"),
        session_env_hint: "BW_SESSION".to_string(),
    }]
}
