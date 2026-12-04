use crate::cli::InitArgs;
use crate::paths::{compact_tilde, ensure_private_dir, AppPaths};
use crate::ssh_config::{
    detect_bitwarden_agent_sockets, ensure_ssh_config_include, IncludeAction, ManagedSshConfig,
};
use anyhow::Result;

pub fn run(paths: &AppPaths, args: &InitArgs) -> Result<()> {
    ensure_private_dir(&paths.keys_dir)?;
    println!("Keys directory ready: {}", paths.keys_dir.display());

    if !paths.managed_config.exists() {
        let empty = ManagedSshConfig::default();
        empty.save(&paths.managed_config)?;
        println!(
            "Created managed SSH config: {}",
            paths.managed_config.display()
        );
    } else {
        println!(
            "Managed SSH config already exists: {}",
            paths.managed_config.display()
        );
    }

    if args.no_include {
        println!(
            "Skipped modifying {} (--no-include). To activate managed hosts, add this at the top of your SSH config:",
            paths.ssh_config.display()
        );
        println!("  Include {}", compact_tilde(&paths.managed_config));
    } else {
        match ensure_ssh_config_include(&paths.ssh_config, &paths.managed_config)? {
            IncludeAction::AlreadyPresent => {
                println!(
                    "Include directive already present at top level of {}",
                    paths.ssh_config.display()
                );
            }
            IncludeAction::Added => {
                println!(
                    "Added `Include {}` to top of {}",
                    compact_tilde(&paths.managed_config),
                    paths.ssh_config.display()
                );
            }
            IncludeAction::AddedDespiteConditional => {
                println!(
                    "Added `Include {}` to top of {} (note: an earlier Include existed inside a Host/Match block; consider removing the conditional one)",
                    compact_tilde(&paths.managed_config),
                    paths.ssh_config.display()
                );
            }
        }
    }

    let sockets = detect_bitwarden_agent_sockets();
    if !sockets.is_empty() {
        println!("\nDetected Bitwarden SSH agent socket(s):");
        for sock in &sockets {
            println!("  {}", compact_tilde(sock));
        }
    }

    println!("\nNext steps:");
    println!("  1. Unlock Bitwarden CLI and sync public keys:");
    println!("       pubkeyimporter sync --unlock");
    println!("  2. List synced keys:");
    println!("       pubkeyimporter list");
    println!("  3. Bind a key to an SSH host:");
    println!("       pubkeyimporter bind github.com --key <slug> --user git");

    Ok(())
}
