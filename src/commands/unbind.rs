use crate::cli::UnbindArgs;
use crate::paths::AppPaths;
use crate::ssh_config::ManagedSshConfig;
use anyhow::{bail, Result};

pub fn run(paths: &AppPaths, args: &UnbindArgs) -> Result<()> {
    let host = args.host.trim();
    let mut managed = ManagedSshConfig::load(&paths.managed_config)?;

    let Some(removed) = managed.remove(host) else {
        bail!(
            "Host '{}' was not found in {}. Run `pubkeyimporter hosts` to list managed hosts.",
            host,
            paths.managed_config.display()
        );
    };

    managed.save(&paths.managed_config)?;
    println!(
        "Removed Host '{}' (was bound to {}) from {}",
        removed.host,
        removed.identity_file,
        paths.managed_config.display()
    );

    Ok(())
}
