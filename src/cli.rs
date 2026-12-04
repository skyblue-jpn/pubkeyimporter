use clap::{Args, Parser, Subcommand};
use clap_complete::Shell;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "pubkeyimporter",
    version,
    about = "Extract SSH public keys from Bitwarden CLI and manage local SSH host bindings",
    long_about = "Extract SSH public keys from Bitwarden CLI (`bw`) to local `.pub` files and manage \
                  SSH `Host` entries with `IdentityFile` + `IdentitiesOnly yes` so OpenSSH only offers \
                  the intended key to Bitwarden's SSH agent (preventing 'Too many authentication failures'). \
                  Supports declarative batch bindings (`bindings.toml` / `apply`), Bitwarden custom field \
                  auto-binding (`sync --auto-bind`), multi-account logins (`BITWARDENCLI_APPDATA_DIR`), \
                  and secure in-memory `ssh-agent` loading / opt-in private key export for WSL or headless environments."
)]
pub struct Cli {
    /// Directory to store synced `.pub` files, manifest.json, accounts.json, and bindings.toml [default: ~/.ssh/bitwarden]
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

    /// Target Bitwarden account profile name (for multi-account operations)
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

    /// Print a synced SSH public key (or its file path) to stdout
    Pubkey(PubkeyArgs),

    /// Bind a synced SSH public key to a Host in the managed SSH config
    Bind(BindArgs),

    /// Apply declarative batch Host bindings (and optional accounts) from a TOML file (`bindings.toml`)
    Apply(ApplyArgs),

    /// Manage declarative `bindings.toml` files (init, export from current config, apply)
    Bindings(BindingsArgs),

    /// Remove a Host binding from the managed SSH config
    Unbind(UnbindArgs),

    /// List Host bindings in the managed SSH config
    Hosts(HostsArgs),

    /// Inspect how OpenSSH resolves a Host (`ssh -G`) and verify key availability in `ssh-agent`
    CheckHost(CheckHostArgs),

    /// Load SSH private keys directly from Bitwarden into local `ssh-agent` memory (no disk write; recommended for WSL/headless)
    AgentLoad(AgentLoadArgs),

    /// Explicitly export SSH private keys with strict `0600` permissions (defaults to RAM-backed tmpfs; opt-in only)
    ExportPrivate(ExportPrivateArgs),

    /// Securely wipe (zero-overwrite) and delete exported private key files
    PurgePrivate(PurgePrivateArgs),

    /// Generate shell completion scripts (`bash`, `zsh`, `fish`, `elvish`, `powershell`)
    Completions(CompletionsArgs),

    /// Check Bitwarden CLI, SSH agent socket, WSL guidance, SSH config Include, permissions, and key references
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

    /// Automatically bind SSH Hosts declared via Bitwarden custom fields
    /// (`ssh_host`, `ssh_hostname`, `ssh_user`, `ssh_port`, `ssh_identity_agent`)
    #[arg(long)]
    pub auto_bind: bool,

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
pub struct PubkeyArgs {
    /// Synced key selector (`<account>/<slug>`, slug, filename, Bitwarden item name, ID prefix, or fingerprint prefix)
    pub key: String,

    /// Print the `.pub` file path instead of the public key content (useful for `ssh-copy-id -i`)
    #[arg(long)]
    pub path: bool,
}

#[derive(Debug, Args)]
pub struct BindArgs {
    /// SSH Host alias or pattern (e.g. `github.com`, `prod-web`)
    pub host: String,

    /// Synced key selector (`<account>/<slug>`, slug, filename, Bitwarden item name, item ID prefix, or fingerprint prefix).
    /// Omit to select interactively.
    #[arg(short, long)]
    pub key: Option<String>,

    /// Point `IdentityFile` to an exported local private key file instead of `.pub`
    /// (only needed when no SSH agent is used)
    #[arg(long)]
    pub private_key: bool,

    /// With `--private-key`, look up the key in the persistent `<keys-dir>/private` directory instead of tmpfs
    #[arg(long, requires = "private_key")]
    pub persistent: bool,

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
pub struct ApplyArgs {
    /// Path to declarative bindings TOML file [default: <keys-dir>/bindings.toml]
    #[arg(short, long, env = "PUBKEYIMPORTER_BINDINGS")]
    pub file: Option<PathBuf>,

    /// Remove managed SSH Host entries not present in the TOML file
    #[arg(long)]
    pub prune: bool,

    /// Warn and skip host entries whose key is not synced yet instead of aborting
    #[arg(long)]
    pub skip_missing: bool,

    /// Preview changes without modifying accounts.json or SSH config files
    #[arg(long)]
    pub dry_run: bool,

    /// Do not modify ~/.ssh/config to add `Include`
    #[arg(long)]
    pub no_include: bool,
}

#[derive(Debug, Args)]
pub struct BindingsArgs {
    #[command(subcommand)]
    pub action: BindingsAction,
}

#[derive(Debug, Subcommand)]
pub enum BindingsAction {
    /// Generate a starter `bindings.toml` template
    Init(BindingsInitArgs),

    /// Export current accounts and managed SSH hosts into a `bindings.toml` snapshot
    Export(BindingsExportArgs),

    /// Apply a `bindings.toml` file (same as `pubkeyimporter apply`)
    Apply(ApplyArgs),
}

#[derive(Debug, Args)]
pub struct BindingsInitArgs {
    /// Output path for the template [default: <keys-dir>/bindings.toml]
    #[arg(short = 'o', long)]
    pub file: Option<PathBuf>,

    /// Overwrite if the file already exists
    #[arg(short, long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct BindingsExportArgs {
    /// Write exported TOML to this file instead of stdout
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Overwrite `--output` if it already exists
    #[arg(short, long)]
    pub force: bool,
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

#[derive(Debug, Args)]
pub struct CheckHostArgs {
    /// SSH Host alias or hostname to verify with `ssh -G`
    pub host: String,
}

#[derive(Debug, Args)]
pub struct AgentLoadArgs {
    /// Key selector(s) to load (repeatable: `<account>/<slug>`, slug, name, ID prefix, or fingerprint prefix)
    #[arg(short, long = "key")]
    pub keys: Vec<String>,

    /// Load all SSH keys from the target Bitwarden account(s)
    #[arg(long)]
    pub all: bool,

    /// Key lifetime in seconds inside `ssh-agent` (`0` for no expiration)
    #[arg(short = 't', long, default_value_t = 3600)]
    pub lifetime: u64,

    /// Require confirmation before each use (`ssh-add -c`)
    #[arg(short = 'c', long)]
    pub confirm: bool,

    /// Reload keys even if their fingerprint is already present in `ssh-agent`
    #[arg(short, long)]
    pub force: bool,

    /// Bitwarden session key (single-account only)
    #[arg(long)]
    pub session: Option<String>,

    /// Interactively unlock locked Bitwarden vault(s) via `bw unlock --raw`
    #[arg(long)]
    pub unlock: bool,

    /// Target all registered accounts in accounts.json
    #[arg(long)]
    pub all_accounts: bool,

    /// Skip running `bw sync` before fetching keys
    #[arg(long)]
    pub no_remote_sync: bool,

    /// Filter Bitwarden items by folder ID (when using `--all`)
    #[arg(long)]
    pub folder_id: Option<String>,

    /// Filter Bitwarden items by collection ID (when using `--all`)
    #[arg(long)]
    pub collection_id: Option<String>,

    /// Filter Bitwarden items by organization ID (when using `--all`)
    #[arg(long)]
    pub organization_id: Option<String>,

    /// Filter Bitwarden items by search query (when using `--all`)
    #[arg(long)]
    pub search: Option<String>,

    /// Read Bitwarden items JSON from a file path (or `-` for stdin) instead of calling `bw`
    #[arg(long)]
    pub input: Option<String>,
}

#[derive(Debug, Args)]
pub struct ExportPrivateArgs {
    /// Key selector(s) to export (repeatable: `<account>/<slug>`, slug, name, ID prefix, or fingerprint prefix)
    #[arg(short, long = "key")]
    pub keys: Vec<String>,

    /// Export all SSH keys from the target Bitwarden account(s)
    #[arg(long)]
    pub all: bool,

    /// Export to persistent storage (`<keys-dir>/private`) instead of RAM-backed `$XDG_RUNTIME_DIR` tmpfs
    #[arg(long, conflicts_with = "output_dir")]
    pub persistent: bool,

    /// Explicit directory to export private keys into (created with `0700` permissions)
    #[arg(long)]
    pub output_dir: Option<PathBuf>,

    /// Interactively encrypt each exported private key with a passphrase via `ssh-keygen -p`
    #[arg(long)]
    pub encrypt: bool,

    /// Overwrite existing exported private key files
    #[arg(short, long)]
    pub force: bool,

    /// Bitwarden session key (single-account only)
    #[arg(long)]
    pub session: Option<String>,

    /// Interactively unlock locked Bitwarden vault(s) via `bw unlock --raw`
    #[arg(long)]
    pub unlock: bool,

    /// Target all registered accounts in accounts.json
    #[arg(long)]
    pub all_accounts: bool,

    /// Skip running `bw sync` before fetching keys
    #[arg(long)]
    pub no_remote_sync: bool,

    /// Filter Bitwarden items by folder ID (when using `--all`)
    #[arg(long)]
    pub folder_id: Option<String>,

    /// Filter Bitwarden items by collection ID (when using `--all`)
    #[arg(long)]
    pub collection_id: Option<String>,

    /// Filter Bitwarden items by organization ID (when using `--all`)
    #[arg(long)]
    pub organization_id: Option<String>,

    /// Filter Bitwarden items by search query (when using `--all`)
    #[arg(long)]
    pub search: Option<String>,

    /// Read Bitwarden items JSON from a file path (or `-` for stdin) instead of calling `bw`
    #[arg(long)]
    pub input: Option<String>,
}

#[derive(Debug, Args)]
pub struct PurgePrivateArgs {
    /// Specific key selector(s) to purge (repeatable)
    #[arg(short, long = "key")]
    pub keys: Vec<String>,

    /// Purge all exported private keys in the selected directory(ies)
    #[arg(long)]
    pub all: bool,

    /// Target only persistent `<keys-dir>/private`
    #[arg(long, conflicts_with = "dir")]
    pub persistent: bool,

    /// Target only ephemeral `$XDG_RUNTIME_DIR/pubkeyimporter/private`
    #[arg(long, conflicts_with = "dir")]
    pub runtime: bool,

    /// Target a custom export directory
    #[arg(long)]
    pub dir: Option<PathBuf>,

    /// Preview which files would be securely wiped without deleting them
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Target shell (`bash`, `zsh`, `fish`, `elvish`, `powershell`)
    #[arg(value_enum)]
    pub shell: Shell,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn test_cli_debug_assert() {
        Cli::command().debug_assert();
    }
}
