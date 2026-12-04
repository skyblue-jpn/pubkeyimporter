use crate::accounts::{
    AccountsStore, DEFAULT_ACCOUNT, conventional_session_env_for, derive_account_name,
    non_empty_env, validate_account_name,
};
use crate::bitwarden::{BwClient, ExtractedPrivateSshKey, ListFilters, parse_bw_private_keys_json};
use crate::key_store::{Manifest, SyncedKey, resolve_manifest_key, sanitize_slug};
use crate::paths::AppPaths;
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct BwAccountTarget {
    pub account_name: String,
    pub appdata_dir: Option<PathBuf>,
    pub session: Option<String>,
    pub session_env_hint: String,
    pub derive_name_from_status: bool,
}

/// Resolve one or more Bitwarden account targets based on CLI flags, env vars, and `accounts.json`.
pub fn resolve_bw_targets(
    paths: &AppPaths,
    all_accounts: bool,
    explicit_session: Option<&str>,
) -> Result<Vec<BwAccountTarget>> {
    let store = AccountsStore::load(&paths.accounts_path())?;
    let explicit_session = explicit_session
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if all_accounts {
        if store.accounts.is_empty() {
            bail!(
                "No Bitwarden accounts are registered in {}.\n\
                 Register accounts first with:\n  \
                 pubkeyimporter account add personal --appdata-dir \"~/.config/Bitwarden CLI Personal\"",
                paths.accounts_path().display()
            );
        }
        if explicit_session.is_some() && store.accounts.len() > 1 {
            bail!(
                "`--session` cannot be used when targeting multiple accounts. Use `--unlock` or per-account session env vars (e.g. `BW_SESSION_<NAME>`)."
            );
        }
        let allow_generic = store.accounts.len() == 1;
        return Ok(store
            .accounts
            .iter()
            .map(|acc| {
                let session = explicit_session
                    .clone()
                    .or_else(|| acc.resolve_session_from_env(allow_generic));
                let hint = acc
                    .session_env
                    .clone()
                    .unwrap_or_else(|| acc.conventional_session_env());
                BwAccountTarget {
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
        return Ok(vec![resolve_single_named_target(
            paths,
            &store,
            raw_account,
            explicit_session,
        )?]);
    }

    if let Some(ref dir) = paths.bw_appdata_dir {
        if let Some(profile) = store.find_by_appdata_dir(dir) {
            let session = explicit_session.or_else(|| profile.resolve_session_from_env(true));
            let hint = profile
                .session_env
                .clone()
                .unwrap_or_else(|| profile.conventional_session_env());
            return Ok(vec![BwAccountTarget {
                account_name: profile.name.clone(),
                appdata_dir: Some(profile.resolved_appdata_dir()),
                session,
                session_env_hint: hint,
                derive_name_from_status: false,
            }]);
        }

        return Ok(vec![BwAccountTarget {
            account_name: derive_account_name(None, dir),
            appdata_dir: Some(dir.clone()),
            session: explicit_session.or_else(|| non_empty_env("BW_SESSION")),
            session_env_hint: "BW_SESSION".to_string(),
            derive_name_from_status: true,
        }]);
    }

    if !store.accounts.is_empty() {
        if explicit_session.is_some() && store.accounts.len() > 1 {
            bail!(
                "`--session` cannot be used when targeting multiple registered accounts. Pass `--account <name>` or use `--unlock` / `BW_SESSION_<NAME>`."
            );
        }
        let allow_generic = store.accounts.len() == 1;
        return Ok(store
            .accounts
            .iter()
            .map(|acc| {
                let session = explicit_session
                    .clone()
                    .or_else(|| acc.resolve_session_from_env(allow_generic));
                let hint = acc
                    .session_env
                    .clone()
                    .unwrap_or_else(|| acc.conventional_session_env());
                BwAccountTarget {
                    account_name: acc.name.clone(),
                    appdata_dir: Some(acc.resolved_appdata_dir()),
                    session,
                    session_env_hint: hint,
                    derive_name_from_status: false,
                }
            })
            .collect());
    }

    Ok(vec![BwAccountTarget {
        account_name: DEFAULT_ACCOUNT.to_string(),
        appdata_dir: None,
        session: explicit_session.or_else(|| non_empty_env("BW_SESSION")),
        session_env_hint: "BW_SESSION".to_string(),
        derive_name_from_status: false,
    }])
}

/// Resolve a specific account name into a `BwAccountTarget`.
pub fn resolve_single_named_target(
    paths: &AppPaths,
    store: &AccountsStore,
    raw_account: &str,
    explicit_session: Option<String>,
) -> Result<BwAccountTarget> {
    if raw_account.eq_ignore_ascii_case(DEFAULT_ACCOUNT) {
        return Ok(BwAccountTarget {
            account_name: DEFAULT_ACCOUNT.to_string(),
            appdata_dir: paths.bw_appdata_dir.clone(),
            session: explicit_session.or_else(|| non_empty_env("BW_SESSION")),
            session_env_hint: "BW_SESSION".to_string(),
            derive_name_from_status: false,
        });
    }

    let acc_name = validate_account_name(raw_account)?;
    if let Some(ref dir) = paths.bw_appdata_dir {
        let conv_env = conventional_session_env_for(&acc_name);
        let session = explicit_session
            .or_else(|| non_empty_env(&conv_env))
            .or_else(|| non_empty_env("BW_SESSION"));
        return Ok(BwAccountTarget {
            account_name: acc_name,
            appdata_dir: Some(dir.clone()),
            session,
            session_env_hint: conv_env,
            derive_name_from_status: false,
        });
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

    let session = explicit_session.or_else(|| profile.resolve_session_from_env(true));
    let hint = profile
        .session_env
        .clone()
        .unwrap_or_else(|| profile.conventional_session_env());
    Ok(BwAccountTarget {
        account_name: profile.name.clone(),
        appdata_dir: Some(profile.resolved_appdata_dir()),
        session,
        session_env_hint: hint,
        derive_name_from_status: false,
    })
}

/// Ensure a Bitwarden vault target is logged in and unlocked (optionally prompting interactively),
/// and optionally run `bw sync`.
pub fn prepare_unlocked_client(
    paths: &AppPaths,
    target: &BwAccountTarget,
    unlock: bool,
    no_remote_sync: bool,
) -> Result<(String, BwClient)> {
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
            if unlock {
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

    if !no_remote_sync {
        bw.sync_vault()?;
    }

    Ok((resolved_account, bw))
}

/// Fetched private key together with its resolved account and slug metadata.
pub struct ResolvedPrivateKeyFetch {
    pub account: String,
    pub slug: String,
    pub key: ExtractedPrivateSshKey,
}

impl ResolvedPrivateKeyFetch {
    pub fn qualified_slug(&self) -> String {
        if self.account == DEFAULT_ACCOUNT {
            self.slug.clone()
        } else {
            format!("{}/{}", self.account, self.slug)
        }
    }
}

pub struct PrivateFetchRequest<'a> {
    pub key_selectors: &'a [String],
    pub all: bool,
    pub session: Option<&'a str>,
    pub unlock: bool,
    pub all_accounts: bool,
    pub no_remote_sync: bool,
    pub filters: ListFilters,
    pub input: Option<&'a str>,
}

/// Fetch requested private keys using the least-privilege path:
/// - When `--key` selectors match entries in `manifest.json`, fetches ONLY those specific item IDs
///   via `bw get item <id>` (never pulling unrelated private keys into memory).
/// - When `--all` is specified (or `--input` is used), fetches matching items from the source.
pub fn fetch_requested_private_keys(
    paths: &AppPaths,
    req: &PrivateFetchRequest<'_>,
) -> Result<(Vec<ResolvedPrivateKeyFetch>, Vec<String>)> {
    if req.key_selectors.is_empty() && !req.all {
        bail!(
            "Specify at least one `--key <selector>` (least privilege) or pass `--all` to target all SSH keys."
        );
    }

    if let Some(input_path) = req.input {
        return fetch_private_from_input(paths, req, input_path);
    }

    let manifest = Manifest::load(&paths.manifest_path()).unwrap_or_default();

    if !req.all {
        // Least-privilege path: resolve every selector via manifest.json and call `bw get item <id>`
        let mut selected_manifest_keys: Vec<&SyncedKey> = Vec::new();
        let mut seen_ids: HashSet<(String, String)> = HashSet::new();

        for sel in req.key_selectors {
            let Some(mk) = resolve_manifest_key(&manifest, sel, paths.account.as_deref())? else {
                bail!(
                    "Key '{}' was not found in local manifest ({}).\n\
                     Run `pubkeyimporter sync` first so public key metadata is indexed, or pass `--all`.",
                    sel,
                    paths.manifest_path().display()
                );
            };
            if seen_ids.insert((mk.account.clone(), mk.id.clone())) {
                selected_manifest_keys.push(mk);
            }
        }

        // Group requested items by account so each account is unlocked/synced at most once
        let mut by_account: BTreeMap<String, Vec<&SyncedKey>> = BTreeMap::new();
        for mk in selected_manifest_keys {
            by_account.entry(mk.account.clone()).or_default().push(mk);
        }

        let store = AccountsStore::load(&paths.accounts_path())?;
        if req.session.is_some() && by_account.len() > 1 {
            bail!(
                "`--session` cannot be used when requested keys span multiple accounts. Use `--unlock` or `BW_SESSION_<NAME>`."
            );
        }

        let mut results = Vec::new();
        for (acc_name, items) in by_account {
            let target = resolve_single_named_target(
                paths,
                &store,
                &acc_name,
                req.session.map(str::to_string),
            )?;
            let (resolved_acc, bw) =
                prepare_unlocked_client(paths, &target, req.unlock, req.no_remote_sync)?;

            for mk in items {
                let fetched = bw.get_private_key_item(&mk.id)?;
                results.push(ResolvedPrivateKeyFetch {
                    account: resolved_acc.clone(),
                    slug: mk.slug.clone(),
                    key: fetched,
                });
            }
        }
        return Ok((results, Vec::new()));
    }

    // `--all`: fetch all SSH keys from target account(s)
    let targets = resolve_bw_targets(paths, req.all_accounts, req.session)?;
    let mut results = Vec::new();
    let mut all_warnings = Vec::new();

    for target in targets {
        let (resolved_acc, bw) =
            prepare_unlocked_client(paths, &target, req.unlock, req.no_remote_sync)?;
        let (keys, warnings) = bw.list_private_keys(&req.filters)?;
        all_warnings.extend(warnings);
        let mapped = assign_private_slugs(&manifest, &resolved_acc, keys);
        results.extend(mapped);
    }

    Ok((results, all_warnings))
}

fn fetch_private_from_input(
    paths: &AppPaths,
    req: &PrivateFetchRequest<'_>,
    input_path: &str,
) -> Result<(Vec<ResolvedPrivateKeyFetch>, Vec<String>)> {
    let raw_json = Zeroizing::new(if input_path == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .context("Failed to read Bitwarden JSON from stdin")?;
        buf
    } else {
        fs::read_to_string(input_path)
            .with_context(|| format!("Failed to read input file: {input_path}"))?
    });

    let account = match &paths.account {
        Some(a) if a.eq_ignore_ascii_case(DEFAULT_ACCOUNT) => DEFAULT_ACCOUNT.to_string(),
        Some(a) => validate_account_name(a)?,
        None => DEFAULT_ACCOUNT.to_string(),
    };

    let (keys, warnings) = parse_bw_private_keys_json(&raw_json)?;
    let manifest = Manifest::load(&paths.manifest_path()).unwrap_or_default();
    let all_mapped = assign_private_slugs(&manifest, &account, keys);

    if req.all {
        return Ok((all_mapped, warnings));
    }

    let mut filtered = Vec::new();
    for sel in req.key_selectors {
        let sel_lower = sel.trim().to_lowercase();
        let matches: Vec<usize> = all_mapped
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                item.slug.eq_ignore_ascii_case(sel)
                    || item.qualified_slug().eq_ignore_ascii_case(sel)
                    || item.key.name.eq_ignore_ascii_case(sel)
                    || item.key.id.to_lowercase().starts_with(&sel_lower)
                    || item.key.fingerprint.as_deref().is_some_and(|fp| {
                        let stripped = fp.strip_prefix("SHA256:").unwrap_or(fp);
                        let sel_fp = sel.strip_prefix("SHA256:").unwrap_or(sel);
                        fp.starts_with(sel) || stripped.starts_with(sel_fp)
                    })
            })
            .map(|(i, _)| i)
            .collect();

        if matches.is_empty() {
            bail!("Key '{}' was not found in input JSON", sel);
        }
        if matches.len() > 1 {
            bail!("Key selector '{}' matched multiple keys in input JSON", sel);
        }
        let idx = matches[0];
        if !filtered
            .iter()
            .any(|f: &ResolvedPrivateKeyFetch| f.key.id == all_mapped[idx].key.id)
        {
            let m = &all_mapped[idx];
            filtered.push(ResolvedPrivateKeyFetch {
                account: m.account.clone(),
                slug: m.slug.clone(),
                key: m.key.clone(),
            });
        }
    }

    Ok((filtered, warnings))
}

fn assign_private_slugs(
    manifest: &Manifest,
    account: &str,
    keys: Vec<ExtractedPrivateSshKey>,
) -> Vec<ResolvedPrivateKeyFetch> {
    // Prefer manifest slug for stability; fall back to sanitized slug
    let mut used = HashSet::new();
    let mut out = Vec::with_capacity(keys.len());

    for k in keys {
        let base_slug = manifest
            .keys
            .iter()
            .find(|mk| mk.account == account && mk.id == k.id)
            .map(|mk| mk.slug.clone())
            .unwrap_or_else(|| sanitize_slug(&k.name, &k.id));

        let slug = if used.insert(base_slug.to_lowercase()) {
            base_slug
        } else {
            let short: String =
                k.id.chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .take(8)
                    .collect::<String>()
                    .to_ascii_lowercase();
            let dedup = format!("{base_slug}-{short}");
            used.insert(dedup.to_lowercase());
            dedup
        };

        out.push(ResolvedPrivateKeyFetch {
            account: account.to_string(),
            slug,
            key: k,
        });
    }

    out
}
