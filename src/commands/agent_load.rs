use crate::bitwarden::ListFilters;
use crate::cli::AgentLoadArgs;
use crate::commands::bw_target::{PrivateFetchRequest, fetch_requested_private_keys};
use crate::paths::AppPaths;
use crate::secret::{check_ssh_agent_socket, list_agent_fingerprints, load_into_ssh_agent};
use anyhow::Result;

pub fn run(paths: &AppPaths, args: &AgentLoadArgs) -> Result<()> {
    let sock = check_ssh_agent_socket()?;
    let existing_fps = list_agent_fingerprints()?;

    if args.lifetime == 0 {
        eprintln!(
            "warning: `--lifetime 0` loads key(s) into ssh-agent with no expiration. Consider setting a finite TTL (e.g. `--lifetime 3600`)."
        );
    }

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

    let lifetime = if args.lifetime == 0 {
        None
    } else {
        Some(args.lifetime)
    };

    let mut loaded = 0usize;
    let mut skipped = 0usize;

    for item in fetched {
        if !args.force
            && let Some(ref fp) = item.key.fingerprint
            && existing_fps.contains(fp)
        {
            println!(
                "= skipped {} ({}) — already loaded in ssh-agent ({})",
                item.qualified_slug(),
                item.key.name,
                fp
            );
            skipped += 1;
            continue;
        }

        load_into_ssh_agent(&item.key.private_key, lifetime, args.confirm)?;
        let ttl_label = match lifetime {
            Some(secs) => format!("TTL {secs}s"),
            None => "no TTL".to_string(),
        };
        let confirm_label = if args.confirm { ", confirm" } else { "" };
        println!(
            "+ loaded  {} ({}) into ssh-agent [{}{}]",
            item.qualified_slug(),
            item.key.name,
            ttl_label,
            confirm_label
        );
        loaded += 1;
    }

    println!(
        "Agent load complete: {} loaded, {} skipped (socket: {}, no private key written to disk)",
        loaded, skipped, sock
    );
    println!(
        "Tip: Existing `IdentityFile ~/.ssh/bitwarden/...pub` + `IdentitiesOnly yes` bindings work automatically with ssh-agent."
    );

    Ok(())
}
