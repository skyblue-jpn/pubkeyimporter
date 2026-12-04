use crate::cli::PubkeyArgs;
use crate::key_store::{Manifest, resolve_key_selector};
use crate::paths::AppPaths;
use anyhow::{Context, Result};
use std::fs;

pub fn run(paths: &AppPaths, args: &PubkeyArgs) -> Result<()> {
    let manifest = Manifest::load(&paths.manifest_path())?;
    let resolved = resolve_key_selector(
        &paths.keys_dir,
        &manifest,
        &args.key,
        paths.account.as_deref(),
    )?;

    if args.path {
        println!("{}", resolved.path.display());
        return Ok(());
    }

    let content = fs::read_to_string(&resolved.path).with_context(|| {
        format!(
            "Failed to read public key file: {}",
            resolved.path.display()
        )
    })?;
    let trimmed = content.trim_end_matches(['\r', '\n']);
    println!("{trimmed}");
    Ok(())
}
