use crate::accounts::{AccountUpsertOutcome, AccountsStore};
use crate::cli::{AccountAction, AccountAddArgs, AccountArgs, AccountListArgs, AccountRemoveArgs};
use crate::key_store::Manifest;
use crate::paths::{AppPaths, expand_tilde};
use anyhow::{Result, bail};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct AccountRow {
    name: String,
    appdata_dir: String,
    session_env: String,
    data_json_exists: bool,
    synced_keys: usize,
}

pub fn run(paths: &AppPaths, args: &AccountArgs) -> Result<()> {
    match &args.action {
        AccountAction::Add(a) => add(paths, a),
        AccountAction::List(a) => list(paths, a),
        AccountAction::Remove(a) => remove(paths, a),
    }
}

fn add(paths: &AppPaths, args: &AccountAddArgs) -> Result<()> {
    let resolved_dir = expand_tilde(&args.appdata_dir);
    let mut store = AccountsStore::load(&paths.accounts_path())?;
    let (profile, outcome) = store.upsert(
        &args.name,
        &resolved_dir,
        args.session_env.clone(),
        args.force,
    )?;
    store.save(&paths.accounts_path())?;

    let verb = match outcome {
        AccountUpsertOutcome::Added => "Registered",
        AccountUpsertOutcome::Updated => "Updated",
    };

    let session_env_display = profile
        .session_env
        .clone()
        .unwrap_or_else(|| profile.conventional_session_env());

    println!(
        "{verb} Bitwarden account '{}' (BITWARDENCLI_APPDATA_DIR={}, session env: {})",
        profile.name, profile.appdata_dir, session_env_display
    );

    if !profile.data_json_path().exists() {
        eprintln!(
            "note: {} does not exist yet. Log in to this account first via:\n  BITWARDENCLI_APPDATA_DIR=\"{}\" {} login",
            profile.data_json_path().display(),
            profile.resolved_appdata_dir().display(),
            paths.bw_bin
        );
    }

    Ok(())
}

fn list(paths: &AppPaths, args: &AccountListArgs) -> Result<()> {
    let store = AccountsStore::load(&paths.accounts_path())?;
    let manifest = Manifest::load(&paths.manifest_path()).unwrap_or_default();

    let rows: Vec<AccountRow> = store
        .accounts
        .iter()
        .map(|acc| {
            let synced_keys = manifest
                .keys
                .iter()
                .filter(|k| k.account == acc.name)
                .count();
            let session_env = acc
                .session_env
                .clone()
                .unwrap_or_else(|| acc.conventional_session_env());
            AccountRow {
                name: acc.name.clone(),
                appdata_dir: acc.appdata_dir.clone(),
                session_env,
                data_json_exists: acc.data_json_path().exists(),
                synced_keys,
            }
        })
        .collect();

    if args.json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    if rows.is_empty() {
        println!(
            "No Bitwarden accounts registered in {}.",
            paths.accounts_path().display()
        );
        println!("Register accounts for multi-account login with:");
        println!(
            "  pubkeyimporter account add personal --appdata-dir \"~/.config/Bitwarden CLI Personal\""
        );
        println!(
            "  pubkeyimporter account add work     --appdata-dir \"~/.config/Bitwarden CLI Work\""
        );
        return Ok(());
    }

    let name_w = rows.iter().map(|r| r.name.len()).max().unwrap_or(4).max(4);
    let env_w = rows
        .iter()
        .map(|r| r.session_env.len())
        .max()
        .unwrap_or(11)
        .max(11);
    let dir_w = rows
        .iter()
        .map(|r| r.appdata_dir.len())
        .max()
        .unwrap_or(11)
        .max(11);

    println!(
        "{:<name_w$}  {:<dir_w$}  {:<env_w$}  {:<5}  DATA_JSON",
        "NAME", "APPDATA_DIR", "SESSION_ENV", "KEYS"
    );
    for row in &rows {
        let state = if row.data_json_exists {
            "ok"
        } else {
            "missing"
        };
        println!(
            "{:<name_w$}  {:<dir_w$}  {:<env_w$}  {:<5}  {}",
            row.name, row.appdata_dir, row.session_env, row.synced_keys, state
        );
    }

    Ok(())
}

fn remove(paths: &AppPaths, args: &AccountRemoveArgs) -> Result<()> {
    let mut store = AccountsStore::load(&paths.accounts_path())?;
    let Some(removed) = store.remove(&args.name) else {
        bail!(
            "Account '{}' is not registered. Run `pubkeyimporter account list` to see registered accounts.",
            args.name
        );
    };
    store.save(&paths.accounts_path())?;

    println!(
        "Removed account '{}' (was {}).",
        removed.name, removed.appdata_dir
    );

    if let Ok(manifest) = Manifest::load(&paths.manifest_path()) {
        let remaining = manifest
            .keys
            .iter()
            .filter(|k| k.account == removed.name)
            .count();
        if remaining > 0 {
            println!(
                "note: {} synced public key(s) still remain under {}/{}.",
                remaining,
                paths.keys_dir.display(),
                removed.name
            );
        }
    }

    Ok(())
}
