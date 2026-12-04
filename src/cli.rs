use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "pubkeyimporter",
    version,
    about = "Extract SSH public keys from Bitwarden CLI and manage local SSH host bindings",
    long_about = "Extract SSH public keys from Bitwarden CLI (`bw`) to local `.pub` files and manage \
                  SSH `Host` entries with `IdentityFile` + `IdentitiesOnly yes` so OpenSSH only offers \
                  the intended key to Bitwarden's SSH agent (preventing 'Too many authentication failures'). \
                  Supports multiple Bitwarden CLI accounts via `BITWARDENCLI_APPDATA_DIR` and `account` profiles."
)]
pub struct Cli {
    /// Directory to store synced `.pub` files, manifest.json, and accounts.json [default: ~/.ssh/bitwarden]
    #[arg(long, global = true, env = "PUBKEYIMPORTER_KEYS_DIR")]
    pub keys_dir: Option<PathBuf>,

    /// Path to the managed SSH config file [default: <keys-dir>/config]
    #[arg(long, global = true, env = "PUBKEYIMPORTER_MANAGED_CONFIG")]
    pub managed_config: Option<PathBuf>,

    /// Path to your main SSH config file [default: ~/.ssh/config]
    #[arg(long, global = true, env = "PUBKEYIMPORTER_SSH_CONFIG")]
    pub ssh_config: Option<PathBuf>,

    /// Path to the Bitwarden CLI binary
    #[arg(
        long,
        global = true,
        default_value = "bw",
        env = "PUBKEYIMPORTER_BW_BIN"
    )]
    pub bw_bin: String,

    /// Bitwarden CLI appdata directory for multi-account logins (sets BITWARDENCLI_APPDATA_DIR)
    #[arg(long, global = true, env = "BITWARDENCLI_APPDATA_DIR")]
    pub bw_appdata_dir: Option<PathBuf>,

    /// Target Bitwarden account profile name (for multi-account sync/list/bind/doctor)
    #[arg(long, global = true, env = "PUBKEYIMPORTER_ACCOUNT")]
    pub account: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize local keys directory and add `Include` to ~/.ssh/config
    Init(InitArgs),

    /// Manage multiple Bitwarden CLI account profiles (`BITWARDENCLI_APPDATA_DIR`)
    Account(AccountArgs),

    /// Extract and sync SSH public keys from Bitwarden CLI into local `.pub` files
    Sync(SyncArgs),

    /// List locally synced SSH public keys and their bound hosts
    List(ListArgs),

    /// Bind a synced SSH public key to a Host in the managed SSH config
    Bind(BindArgs),

    /// Remove a Host binding from the managed SSH config
    Unbind(UnbindArgs),

    /// List Host bindings in the managed SSH config
    Hosts(HostsArgs),

    /// Check Bitwarden CLI, SSH agent socket, SSH config Include, permissions, and key references
    Doctor,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Do not add `Include` to ~/.ssh/config
    #[arg(long)]
    pub no_include: bool,
}

#[derive(Debug, Args)]
pub struct AccountArgs {
    #[command(subcommand)]
    pub action: AccountAction,
}

#[derive(Debug, Subcommand)]
pub enum AccountAction {
    /// Register a Bitwarden CLI account profile pointing to a `BITWARDENCLI_APPDATA_DIR`
    Add(AccountAddArgs),

    /// List registered Bitwarden CLI accounts
    List(AccountListArgs),

    /// Remove a registered Bitwarden CLI account profile
    Remove(AccountRemoveArgs),
}

#[derive(Debug, Args)]
pub struct AccountAddArgs {
    /// Short account name (e.g. `personal`, `work`)
    pub name: String,

    /// Directory containing Bitwarden CLI `data.json` (`BITWARDENCLI_APPDATA_DIR`)
    #[arg(long)]
    pub appdata_dir: PathBuf,

    /// Optional environment variable name holding this account's session key (default auto-check: BW_SESSION_<NAME>)
    #[arg(long)]
    pub session_env: Option<String>,

    /// Overwrite if an account with the same name is already registered
    #[arg(short, long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct AccountListArgs {
    /// Output accounts as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct AccountRemoveArgs {
    /// Account name to remove
    pub name: String,
}

#[derive(Debug, Args)]
pub struct SyncArgs {
    /// Bitwarden session key (only for single-account sync; otherwise uses BW_SESSION_<NAME> / BW_SESSION)
    #[arg(long)]
    pub session: Option<String>,

    /// Interactively unlock locked Bitwarden vault(s) via `bw unlock --raw`
    #[arg(long)]
    pub unlock: bool,

    /// Sync all registered accounts in accounts.json
    #[arg(long)]
    pub all_accounts: bool,

    /// Skip running `bw sync` against the Bitwarden server before listing items
    #[arg(long)]
    pub no_remote_sync: bool,

    /// Filter Bitwarden items by folder ID
    #[arg(long)]
    pub folder_id: Option<String>,

    /// Filter Bitwarden items by collection ID
    #[arg(long)]
    pub collection_id: Option<String>,

    /// Filter Bitwarden items by organization ID
    #[arg(long)]
    pub organization_id: Option<String>,

    /// Filter Bitwarden items by search query
    #[arg(long)]
    pub search: Option<String>,

    /// Read Bitwarden items JSON from a file path (or `-` for stdin) instead of calling `bw`
    #[arg(long)]
    pub input: Option<String>,

    /// Remove previously synced `.pub` files no longer present in the synced account(s)
    #[arg(long)]
    pub prune: bool,

    /// Preview changes without writing or deleting files
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Output key list as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BindArgs {
    /// SSH Host alias or pattern (e.g. `github.com`, `prod-web`)
    pub host: String,

    /// Synced key selector (`<account>/<slug>`, slug, filename, Bitwarden item name, item ID prefix, or fingerprint prefix).
    /// Omit to select interactively.
    #[arg(short, long)]
    pub key: Option<String>,

    /// SSH HostName (actual domain or IP address)
    #[arg(short = 'H', long)]
    pub hostname: Option<String>,

    /// SSH User
    #[arg(short, long)]
    pub user: Option<String>,

    /// SSH Port
    #[arg(short, long)]
    pub port: Option<u16>,

    /// SSH IdentityAgent socket path (e.g. `~/.bitwarden-ssh-agent.sock`)
    #[arg(long)]
    pub identity_agent: Option<String>,

    /// Extra SSH config option in `Key=Value` format (repeatable)
    #[arg(short = 'o', long = "option", value_name = "KEY=VALUE")]
    pub extra_options: Vec<String>,

    /// Overwrite an existing Host entry with the same name
    #[arg(short, long)]
    pub force: bool,

    /// Do not modify ~/.ssh/config to add `Include`
    #[arg(long)]
    pub no_include: bool,
}

#[derive(Debug, Args)]
pub struct UnbindArgs {
    /// SSH Host alias or pattern to remove
    pub host: String,
}

#[derive(Debug, Args)]
pub struct HostsArgs {
    /// Output host bindings as JSON
    #[arg(long)]
    pub json: bool,
}
