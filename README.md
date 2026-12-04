# pubkeyimporter

English | [日本語](README.ja.md)

A Rust CLI tool that extracts SSH public keys (`type: 5` SSH Key items) from [Bitwarden CLI (`bw`)](https://bitwarden.com/help/cli/) to local `.pub` files and manages SSH `Host` bindings (`IdentityFile` + `IdentitiesOnly yes`).

Also supports Bitwarden CLI's official [multi-account login (`BITWARDENCLI_APPDATA_DIR`)](https://bitwarden.com/help/cli/#log-in-to-multiple-accounts).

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

- **`sshKey.privateKey` is never deserialized or retained.** Private key material is completely ignored when parsing Bitwarden JSON and is never written to disk.
- Strict permissions and atomic writes: key directories (`~/.ssh/bitwarden` and per-account subdirectories) are created with `0700`, managed SSH config / `manifest.json` / `accounts.json` with `0600`, and `.pub` files with `0644`.
- Non-destructive `~/.ssh/config` integration: host entries live in `~/.ssh/bitwarden/config`, and `pubkeyimporter` idempotently inserts `Include ~/.ssh/bitwarden/config` at the top of `~/.ssh/config` without modifying your existing `Host` blocks.
- Multi-account isolation: named accounts store keys in separate subdirectories (`~/.ssh/bitwarden/<account>/<slug>.pub`) and are tracked per account in `manifest.json`, preventing filename collisions and preventing `--prune` from removing another account's keys.

## Prerequisites

- [Bitwarden CLI (`bw`)](https://bitwarden.com/help/cli/) installed and logged in (`bw login`)
- Bitwarden SSH Agent enabled (`SSH_AUTH_SOCK` or `IdentityAgent`)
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
- `--dry-run`: Preview changes without writing or deleting files
- `--no-remote-sync`: Skip running `bw sync` before listing items
- `--folder-id <ID>` / `--collection-id <ID>` / `--organization-id <ID>` / `--search <QUERY>`: Filter Bitwarden items
- `--input <PATH>`: Read Bitwarden JSON from a file or stdin (`-`) instead of calling `bw` (e.g., `bw list items | pubkeyimporter sync --input -`)

### 3. List Synced Public Keys (`list`)

```bash
pubkeyimporter list
pubkeyimporter list --json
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

### 5. Inspect & Remove Host Bindings (`hosts` / `unbind`)

```bash
pubkeyimporter hosts
pubkeyimporter hosts --json
pubkeyimporter unbind github.com
```

### 6. Diagnostics (`doctor`)

Checks Bitwarden CLI login/lock status, `SSH_AUTH_SOCK`, `~/.ssh/config` `Include` placement, directory permissions, and broken `IdentityFile` references.

```bash
pubkeyimporter doctor
```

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

# 4. Bind hosts using `<account>/<slug>` or `--account`
pubkeyimporter bind github-personal --key personal/github --hostname github.com --user git
pubkeyimporter bind github-work     --account work --key github --hostname github.com --user git

# 5. Check all registered accounts at once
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
