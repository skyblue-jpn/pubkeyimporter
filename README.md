# pubkeyimporter

English | [日本語](README.ja.md)

A Rust CLI tool that extracts SSH public keys (`type: 5` SSH Key items) from [Bitwarden CLI (`bw`)](https://bitwarden.com/help/cli/) to local `.pub` files and manages SSH `Host` bindings (`IdentityFile` + `IdentitiesOnly yes`).

Also supports declarative batch bindings (`bindings.toml` / `apply`), Bitwarden custom-field auto-binding (`sync --auto-bind`), Bitwarden CLI's official [multi-account login (`BITWARDENCLI_APPDATA_DIR`)](https://bitwarden.com/help/cli/#log-in-to-multiple-accounts), OpenSSH resolution diagnostics (`check-host`), shell completions (`completions`), and secure in-memory `ssh-agent` loading / opt-in private key export for **WSL** and headless environments where Bitwarden Desktop's SSH Agent is unavailable.

## Why?

When using Bitwarden's SSH Agent feature, all SSH keys stored in your vault are exposed through the agent. Once you store more than a handful of keys, SSH authentication hits the server's `MaxAuthTries` limit (typically 6) and fails with:

```text
Received disconnect from ...: Too many authentication failures
```

You can prevent this without storing private keys on disk by keeping **only the public keys (`.pub`) locally** and binding each host in your SSH config:

```sshconfig
Host github.com
    IdentityFile ~/.ssh/bitwarden/github-personal.pub
    IdentitiesOnly yes
```

With `IdentitiesOnly yes` and `IdentityFile` pointing to the `.pub` file, OpenSSH asks Bitwarden's SSH Agent to sign using only that exact matching key.

## Security Design

- **Public-key-only by default:** During `sync`, `sshKey.privateKey` is never deserialized or retained in memory.
- **Zeroized opt-in private key handling:** Opt-in private key commands (`agent-load`, `export-private`) wrap private key material and CLI output buffers in `zeroize::Zeroizing`, redact `Debug` output, and use least-privilege `bw get item <id>` calls when `--key` is specified (never pulling unrelated private keys).
- **TOCTOU-safe strict permissions & atomic writes:** Key directories (`~/.ssh/bitwarden`, per-account subdirectories, and private key directories) are `0700`; temporary files are created directly with target mode (`0600` for secrets, managed SSH config, `manifest.json`, `accounts.json`, `bindings.toml`; `0644` for `.pub` files) before atomic `rename`.
- **Fail-safe ephemeral private key export:** `export-private` defaults to RAM-backed `$XDG_RUNTIME_DIR/pubkeyimporter/private` (verified user-only `0700`) and refuses to silently write to persistent disk unless `--persistent` or `--output-dir` is explicitly given. Supports interactive passphrase encryption (`--encrypt` via `ssh-keygen -p`) and zero-overwrite deletion (`purge-private`).
- **Non-destructive `~/.ssh/config` integration:** Host entries live in `~/.ssh/bitwarden/config`, and `pubkeyimporter` idempotently inserts `Include ~/.ssh/bitwarden/config` at the top of `~/.ssh/config`.
- **Multi-account isolation:** Named accounts store keys in separate subdirectories (`~/.ssh/bitwarden/<account>/<slug>.pub`) so key names never collide and `--prune` never touches other accounts.

## Prerequisites

- [Bitwarden CLI (`bw`)](https://bitwarden.com/help/cli/) installed and logged in (`bw login`)
- Bitwarden SSH Agent enabled (`SSH_AUTH_SOCK` or `IdentityAgent`), or local `ssh-agent` on WSL / headless Linux
- Rust / Cargo (to build from source)

## Installation

```bash
cargo install --path .
```

Or build a release binary:

```bash
cargo build --release
# Output: target/release/pubkeyimporter
```

## Quickstart (Single Account)

### 1. Initialize (`init`)

Creates `~/.ssh/bitwarden/` and `~/.ssh/bitwarden/config`, and adds `Include ~/.ssh/bitwarden/config` to the top of `~/.ssh/config`.

```bash
pubkeyimporter init
```

### 2. Sync Public Keys from Bitwarden (`sync`)

```bash
# Interactively unlock Bitwarden via `bw unlock --raw` and sync
pubkeyimporter sync --unlock

# Or use an existing BW_SESSION environment variable
export BW_SESSION="$(bw unlock --raw)"
pubkeyimporter sync
```

Useful options:

- `--prune`: Remove local `.pub` files for keys deleted from Bitwarden
- `--auto-bind`: Automatically create/update SSH `Host` bindings from Bitwarden item custom fields (see [Auto-Binding via Bitwarden Custom Fields](#auto-binding-via-bitwarden-custom-fields))
- `--dry-run`: Preview changes without writing or deleting files
- `--no-remote-sync`: Skip running `bw sync` before listing items
- `--folder-id <ID>` / `--collection-id <ID>` / `--organization-id <ID>` / `--search <QUERY>`: Filter Bitwarden items
- `--input <PATH>`: Read Bitwarden JSON from a file or stdin (`-`) instead of calling `bw` (e.g., `bw list items | pubkeyimporter sync --input -`)

### 3. List & Print Synced Public Keys (`list` / `pubkey`)

```bash
pubkeyimporter list
pubkeyimporter list --json

# Print a public key directly to stdout (great for clipboard copy)
pubkeyimporter pubkey github-personal | pbcopy    # macOS
pubkeyimporter pubkey github-personal | wl-copy   # Wayland

# Print the `.pub` file path (great for `ssh-copy-id -i`)
ssh-copy-id -i "$(pubkeyimporter pubkey --path prod-server)" user@203.0.113.10
```

### 4. Bind a Public Key to an SSH Host (`bind`)

Adds a `Host` entry to `~/.ssh/bitwarden/config` with `IdentityFile` and `IdentitiesOnly yes`.

```bash
# Select a key by slug, filename, Bitwarden item name, ID prefix, or fingerprint prefix
pubkeyimporter bind github.com \
  --key github-personal \
  --hostname github.com \
  --user git

# Specify port, IdentityAgent, and extra SSH options
pubkeyimporter bind prod-web \
  --key prod-server \
  --hostname 203.0.113.10 \
  --user deploy \
  --port 2222 \
  --identity-agent ~/.bitwarden-ssh-agent.sock \
  -o ProxyJump=bastion

# Omit --key on an interactive terminal to choose from synced keys
pubkeyimporter bind staging-web --hostname 10.0.1.20 --user deploy

# Overwrite an existing Host entry
pubkeyimporter bind github.com --key github-work --user git --force
```

### 5. Declarative Batch Bindings (`bindings.toml` / `apply`)

Manage all your SSH `Host` bindings (and optional Bitwarden multi-account profiles) in a single version-controllable TOML file (dotfiles-friendly; contains zero secrets).

```bash
# Generate a starter template at ~/.ssh/bitwarden/bindings.toml
pubkeyimporter bindings init

# Or export your existing accounts & managed hosts into a bindings.toml snapshot
pubkeyimporter bindings export -o ~/.ssh/bitwarden/bindings.toml

# Preview changes before applying
pubkeyimporter apply --dry-run

# Apply all bindings idempotently
pubkeyimporter apply

# Also remove managed hosts not listed in bindings.toml
pubkeyimporter apply --prune

# Skip hosts whose keys are not yet synced instead of failing
pubkeyimporter apply --skip-missing
```

Example `bindings.toml`:

```toml
version = 1

[defaults]
identity_agent = "~/.bitwarden-ssh-agent.sock"

[defaults.options]
ServerAliveInterval = "60"

[[accounts]]
name = "personal"
appdata_dir = "~/.config/Bitwarden CLI Personal"

[[accounts]]
name = "work"
appdata_dir = "~/.config/Bitwarden CLI Work"

[[hosts]]
host = "github-personal"
hostname = "github.com"
user = "git"
account = "personal"
key = "github"

[[hosts]]
host = "prod-bastion"
hostname = "203.0.113.50"
user = "deploy"
port = 2222
key = "work/prod-bastion"

[hosts.options]
ForwardAgent = "yes"
```

### 6. Auto-Binding via Bitwarden Custom Fields (`sync --auto-bind`)

You can also store SSH host metadata directly on Bitwarden SSH Key items as Custom Fields:

| Custom Field Name    | Meaning                                                   | Example                        |
| -------------------- | --------------------------------------------------------- | ------------------------------ |
| `ssh_host`           | SSH `Host` alias(es) (comma-separated for multiple hosts) | `github.com` or `gh, gist`     |
| `ssh_hostname`       | SSH `HostName`                                            | `github.com` or `203.0.113.10` |
| `ssh_user`           | SSH `User`                                                | `git` or `deploy`              |
| `ssh_port`           | SSH `Port`                                                | `2222`                         |
| `ssh_identity_agent` | SSH `IdentityAgent`                                       | `~/.bitwarden-ssh-agent.sock`  |

Then run:

```bash
pubkeyimporter sync --unlock --auto-bind
```

### 7. Inspect, Verify & Remove Host Bindings (`hosts` / `check-host` / `unbind`)

```bash
pubkeyimporter hosts
pubkeyimporter hosts --json

# Verify how OpenSSH resolves a Host (`ssh -G`) and confirm the key is loaded in ssh-agent
pubkeyimporter check-host github.com

pubkeyimporter unbind github.com
```

### 8. Diagnostics & Shell Completions (`doctor` / `completions`)

```bash
# Check Bitwarden CLI, SSH agent socket, WSL guidance, SSH config Include, permissions, and key references
pubkeyimporter doctor

# Generate shell completions (`bash`, `zsh`, `fish`, `elvish`, `powershell`)
pubkeyimporter completions bash > ~/.local/share/bash-completion/completions/pubkeyimporter
pubkeyimporter completions zsh  > ~/.zfunc/_pubkeyimporter
pubkeyimporter completions fish > ~/.config/fish/completions/pubkeyimporter.fish
```

## WSL & Headless Environments (Without Bitwarden SSH Agent)

In WSL or headless Linux environments where Bitwarden Desktop's SSH Agent socket is unavailable, choose from the following options **in order of security**:

### 1. Bridge to Windows Bitwarden SSH Agent (Best on WSL, if possible)

Use Windows `ssh.exe` or forward the Windows Bitwarden SSH Agent named pipe into WSL via `npiperelay` + `socat`, keeping all private keys inside Bitwarden Desktop on Windows.

### 2. In-Memory `ssh-agent` Loading (`agent-load`) — Recommended Diskless Fallback

Pipes only the requested private key(s) from Bitwarden directly into a local `ssh-agent`'s memory via `ssh-add -` with a finite TTL (default: `3600s` / 1 hour). **Zero private key bytes are written to disk**, and your existing `IdentityFile ~/.ssh/bitwarden/<slug>.pub` + `IdentitiesOnly yes` bindings continue to work seamlessly.

```bash
# Start a local ssh-agent if not already running
eval "$(ssh-agent -s)"

# Load only the specific key(s) you need into ssh-agent memory (TTL 1h by default)
pubkeyimporter agent-load --key github-personal --unlock

# Customize TTL (e.g. 30 minutes) and require confirmation on each use (`ssh-add -c`)
pubkeyimporter agent-load --key prod-server --lifetime 1800 --confirm --unlock

# Load all keys (if needed)
pubkeyimporter agent-load --all --unlock
```

### 3. Opt-In Private Key File Export (`export-private` & `purge-private`) — Last Resort

If a tool cannot use `ssh-agent` and strictly requires a private key file:

```bash
# Default: exports with 0600 permissions to RAM-backed tmpfs ($XDG_RUNTIME_DIR/pubkeyimporter/private)
# Automatically disappears on logout/reboot/WSL shutdown!
pubkeyimporter export-private --key prod-server --unlock

# Bind a host directly to the exported private key file (only when not using ssh-agent)
pubkeyimporter bind prod-web --key prod-server --private-key --hostname 203.0.113.10 --user deploy

# If persistent disk storage is unavoidable, explicitly opt in AND encrypt with a local passphrase:
pubkeyimporter export-private --key prod-server --persistent --encrypt --unlock
pubkeyimporter bind prod-web --key prod-server --private-key --persistent --force

# Securely wipe (zero-overwrite + delete) exported private keys when finished
pubkeyimporter purge-private --key prod-server
pubkeyimporter purge-private --all
```

> **Note:** On copy-on-write filesystems or SSDs, zero-overwriting is best-effort. Prefer `agent-load` (in-memory only) or RAM-backed `$XDG_RUNTIME_DIR` tmpfs whenever possible.

## Multi-Account Usage

Following Bitwarden CLI's [Log in to multiple accounts](https://bitwarden.com/help/cli/#log-in-to-multiple-accounts) guide (using separate `BITWARDENCLI_APPDATA_DIR` directories per account), `pubkeyimporter` supports two workflows:

### Option A: Register Account Profiles (Recommended)

```bash
# 1. Register each account's BITWARDENCLI_APPDATA_DIR
pubkeyimporter account add personal --appdata-dir "~/.config/Bitwarden CLI Personal"
pubkeyimporter account add work     --appdata-dir "~/.config/Bitwarden CLI Work"
pubkeyimporter account list

# 2. Sync all registered accounts in one command (prompts to unlock each locked vault)
pubkeyimporter sync --unlock --prune

# Or export per-account session env vars (default convention: BW_SESSION_<ACCOUNT_UPPER>)
export BW_SESSION_PERSONAL="$(BITWARDENCLI_APPDATA_DIR=~/.config/Bitwarden\ CLI\ Personal bw unlock --raw)"
export BW_SESSION_WORK="$(BITWARDENCLI_APPDATA_DIR=~/.config/Bitwarden\ CLI\ Work bw unlock --raw)"
pubkeyimporter sync --prune

# Sync only a single account (other accounts' keys are never pruned)
pubkeyimporter --account work sync --unlock --prune

# 3. Keys are isolated under per-account subdirectories:
#   ~/.ssh/bitwarden/personal/github.pub
#   ~/.ssh/bitwarden/work/github.pub
pubkeyimporter list
pubkeyimporter --account work list

# 4. Bind hosts using `<account>/<slug>` or `--account` (or batch-apply via `bindings.toml`)
pubkeyimporter bind github-personal --key personal/github --hostname github.com --user git
pubkeyimporter bind github-work     --account work --key github --hostname github.com --user git

# 5. Works with agent-load / export-private too (fetches only the target account's item)
pubkeyimporter agent-load --key work/github --unlock

# 6. Check all registered accounts at once
pubkeyimporter doctor
```

### Option B: Ad-Hoc `BITWARDENCLI_APPDATA_DIR`

You can also pass `BITWARDENCLI_APPDATA_DIR` (or `--bw-appdata-dir`) directly without registering profiles. `pubkeyimporter` automatically derives an account namespace from `bw status`'s `userEmail` (or directory name) so keys and `--prune` remain isolated per account:

```bash
BITWARDENCLI_APPDATA_DIR="~/.config/Bitwarden CLI Personal" pubkeyimporter sync --unlock --prune
BITWARDENCLI_APPDATA_DIR="~/.config/Bitwarden CLI Work"     pubkeyimporter sync --unlock --prune

# Optionally specify an explicit account namespace
BITWARDENCLI_APPDATA_DIR="~/.config/Bitwarden CLI Work" pubkeyimporter --account work sync --unlock
```

## Global Options & Environment Variables

| Option                    | Environment Variable            | Default                                   |
| ------------------------- | ------------------------------- | ----------------------------------------- |
| `--keys-dir <PATH>`       | `PUBKEYIMPORTER_KEYS_DIR`       | `~/.ssh/bitwarden`                        |
| `--managed-config <PATH>` | `PUBKEYIMPORTER_MANAGED_CONFIG` | `<keys-dir>/config`                       |
| `--ssh-config <PATH>`     | `PUBKEYIMPORTER_SSH_CONFIG`     | `~/.ssh/config`                           |
| `--bw-bin <BIN>`          | `PUBKEYIMPORTER_BW_BIN`         | `bw`                                      |
| `--bw-appdata-dir <PATH>` | `BITWARDENCLI_APPDATA_DIR`      | _(Bitwarden CLI default)_                 |
| `--account <NAME>`        | `PUBKEYIMPORTER_ACCOUNT`        | _(all registered accounts, or `default`)_ |
| `apply --file <PATH>`     | `PUBKEYIMPORTER_BINDINGS`       | `<keys-dir>/bindings.toml`                |
