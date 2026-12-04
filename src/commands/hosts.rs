use crate::cli::HostsArgs;
use crate::paths::AppPaths;
use crate::ssh_config::{HostEntry, ManagedSshConfig};
use anyhow::Result;
use serde::Serialize;

#[derive(Debug, Serialize)]
struct HostRow {
    #[serde(flatten)]
    entry: HostEntry,
    identity_file_exists: bool,
}

pub fn run(paths: &AppPaths, args: &HostsArgs) -> Result<()> {
    let managed = ManagedSshConfig::load(&paths.managed_config)?;

    let rows: Vec<HostRow> = managed
        .entries
        .into_iter()
        .map(|entry| {
            let exists = entry.resolved_identity_file().exists();
            HostRow {
                entry,
                identity_file_exists: exists,
            }
        })
        .collect();

    if args.json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    if rows.is_empty() {
        println!(
            "No managed SSH hosts found in {}.",
            paths.managed_config.display()
        );
        println!("Run `pubkeyimporter bind <host> --key <slug>` to add a host binding.");
        return Ok(());
    }

    let host_w = rows
        .iter()
        .map(|r| r.entry.host.len())
        .max()
        .unwrap_or(4)
        .max(4);
    let user_w = rows
        .iter()
        .map(|r| r.entry.user.as_deref().unwrap_or("-").len())
        .max()
        .unwrap_or(4)
        .max(4);
    let hn_w = rows
        .iter()
        .map(|r| r.entry.hostname.as_deref().unwrap_or("-").len())
        .max()
        .unwrap_or(8)
        .max(8);

    println!(
        "{:<host_w$}  {:<hn_w$}  {:<user_w$}  {:<5}  IDENTITY_FILE",
        "HOST", "HOSTNAME", "USER", "PORT"
    );
    for row in &rows {
        let hn = row.entry.hostname.as_deref().unwrap_or("-");
        let user = row.entry.user.as_deref().unwrap_or("-");
        let port = row
            .entry
            .port
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());
        let status = if row.identity_file_exists {
            ""
        } else {
            " [MISSING]"
        };
        println!(
            "{:<host_w$}  {:<hn_w$}  {:<user_w$}  {:<5}  {}{}",
            row.entry.host, hn, user, port, row.entry.identity_file, status
        );
    }

    Ok(())
}
