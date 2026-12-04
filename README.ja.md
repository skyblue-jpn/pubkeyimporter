# pubkeyimporter

[English](README.md) | 日本語

Bitwarden CLI (`bw`) から SSH 公開鍵（`type: 5` の SSH Key アイテム）を抽出し、ローカルに `.pub` ファイルとして同期・管理するとともに、SSH config への `Host` 紐付けを行う Rust 製 CLI ツールです。

TOML による宣言的な一括バインド（`bindings.toml` / `apply`）、Bitwarden カスタムフィールドからの自動バインド（`sync --auto-bind`）、Bitwarden CLI 公式の [マルチアカウントログイン（`BITWARDENCLI_APPDATA_DIR`）](https://bitwarden.com/help/cli/#log-in-to-multiple-accounts)、OpenSSH 解決・エージェント検証（`check-host`）、シェル補完（`completions`）、および Bitwarden Desktop の SSH Agent が利用できない **WSL / ヘッドレス環境** 向けのオンメモリ `ssh-agent` ロード・オプトイン秘密鍵エクスポート機能を備えています。

## なぜ必要か

Bitwarden の SSH Agent 機能を利用すると、保管庫内の全 SSH 鍵がエージェント経由で提示されます。鍵の数が増えると、SSH 接続時にサーバー側の試行回数上限（`MaxAuthTries`、通常 6 回）を超えてしまい、以下のような認証エラーが発生します。

```text
Received disconnect from ...: Too many authentication failures
```

これを防ぐには、**公開鍵（`.pub`）だけをローカルに配置**し、`~/.ssh/config` で対象ホストに対して以下を指定します。

```sshconfig
Host github.com
    IdentityFile ~/.ssh/bitwarden/github-personal.pub
    IdentitiesOnly yes
```

`IdentitiesOnly yes` と `.pub` の `IdentityFile` を組み合わせることで、OpenSSH は指定された公開鍵に一致する鍵だけを Bitwarden SSH Agent に問い合わせるようになります。秘密鍵をローカルに保存する必要はありません。

## セキュリティ設計

- **デフォルトでは公開鍵のみを扱う:** 通常の `sync` では `sshKey.privateKey` はデシリアライズすら行わず完全に無視します。
- **オプトイン秘密鍵のゼロ化と最小権限取得:** `agent-load` / `export-private` では秘密鍵や `bw` 出力バッファを `zeroize::Zeroizing` でラップしてスコープ終了時にメモリをゼロクリアし、`Debug` 出力も `[REDACTED]` でマスクします。`--key` 指定時は `bw get item <id>` で必要な1鍵のみ取得します。
- **TOCTOU を防ぐ厳格なパーミッションとアトミック書き込み:** 鍵ディレクトリは `0700`、秘密鍵・管理用 config・`manifest.json`・`accounts.json`・`bindings.toml` は一時ファイル作成時点から `0600` で作成してアトミックに `rename` します（`.pub` は `0644`）。
- **フェイルセーフな揮発性 `tmpfs` 出力:** `export-private` はデフォルトで RAM 上の `$XDG_RUNTIME_DIR/pubkeyimporter/private`（所有者限定 `0700` を検証済み）にのみ書き出し、`--persistent` または `--output-dir` を明示しない限り永続ディスクへは書き出しません。対話的パスフレーズ暗号化（`--encrypt`）やゼロ上書き削除（`purge-private`）も提供します。
- **既存の `~/.ssh/config` を壊さない統合:** 管理用 SSH config は `~/.ssh/bitwarden/config` に分離し、`~/.ssh/config` 先頭に `Include` を冪等に追加します。
- **マルチアカウント分離:** アカウント別サブディレクトリ（`~/.ssh/bitwarden/<account>/<slug>.pub`）に分離し、同名鍵の衝突や `--prune` による他アカウント鍵の誤削除を防ぎます。

## 前提条件

- [Bitwarden CLI (`bw`)](https://bitwarden.com/help/cli/) がインストールされ、`bw login` 済みであること
- Bitwarden の SSH Agent が有効化されていること（`SSH_AUTH_SOCK` または `IdentityAgent`）、または WSL / ヘッドレス環境ではローカルの `ssh-agent`
- Rust / Cargo（ビルド用）

## インストール

```bash
cargo install --path .
```

またはリリースバイナリをビルド：

```bash
cargo build --release
# 生成先: target/release/pubkeyimporter
```

## 使い方（シングルアカウント）

### 1. 初期セットアップ (`init`)

`~/.ssh/bitwarden/` と `~/.ssh/bitwarden/config` を作成し、`~/.ssh/config` の先頭に `Include ~/.ssh/bitwarden/config` を追加します。

```bash
pubkeyimporter init
```

### 2. Bitwarden から公開鍵を抽出・同期 (`sync`)

```bash
# 対話的に bw unlock を行って同期する場合
pubkeyimporter sync --unlock

# すでに BW_SESSION を設定している場合
export BW_SESSION="$(bw unlock --raw)"
pubkeyimporter sync
```

よく使うオプション：

- `--prune`: Bitwarden 側から削除された鍵に対応するローカルの `.pub` ファイルを削除
- `--auto-bind`: Bitwarden アイテムのカスタムフィールドから SSH `Host` 紐付けを自動生成・更新（後述）
- `--dry-run`: ファイルを変更せず差分のみプレビュー
- `--no-remote-sync`: 事前の `bw sync` をスキップ
- `--folder-id <ID>` / `--collection-id <ID>` / `--organization-id <ID>` / `--search <QUERY>`: Bitwarden アイテムの絞り込み
- `--input <PATH>`: `bw` を呼ばず JSON ファイルまたは標準入力（`-`）から読み込み（例: `bw list items | pubkeyimporter sync --input -`）

### 3. 同期済み公開鍵の一覧・出力 (`list` / `pubkey`)

```bash
pubkeyimporter list
pubkeyimporter list --json

# 公開鍵の中身を標準出力に表示（クリップボードコピー等に便利）
pubkeyimporter pubkey github-personal | pbcopy    # macOS
pubkeyimporter pubkey github-personal | wl-copy   # Wayland

# `.pub` ファイルパスを表示（`ssh-copy-id -i` 等に便利）
ssh-copy-id -i "$(pubkeyimporter pubkey --path prod-server)" user@203.0.113.10
```

### 4. SSH Host と公開鍵の紐付け (`bind`)

```bash
pubkeyimporter bind github.com \
  --key github-personal \
  --hostname github.com \
  --user git

pubkeyimporter bind prod-web \
  --key prod-server \
  --hostname 203.0.113.10 \
  --user deploy \
  --port 2222 \
  --identity-agent ~/.bitwarden-ssh-agent.sock \
  -o ProxyJump=bastion

# --key を省略すると対話形式で同期済みの鍵から選択可能
pubkeyimporter bind staging-web --hostname 10.0.1.20 --user deploy

# 既存 Host エントリを上書き更新する場合
pubkeyimporter bind github.com --key github-work --user git --force
```

### 5. 宣言的な一括バインド設定 (`bindings.toml` / `apply`)

複数の SSH `Host` 紐付け（およびマルチアカウント定義）を 1 つの TOML ファイルで宣言的に管理し、一括適用できます。秘密情報を含まないため dotfiles リポジトリでの管理にも最適です。

```bash
# ひな型を ~/.ssh/bitwarden/bindings.toml に生成
pubkeyimporter bindings init

# 現在のアカウント設定と管理中 Host から bindings.toml をエクスポート
pubkeyimporter bindings export -o ~/.ssh/bitwarden/bindings.toml

# 差分をドライランで確認
pubkeyimporter apply --dry-run

# 一括適用（冪等）
pubkeyimporter apply

# bindings.toml に記載のない管理中 Host もまとめて削除
pubkeyimporter apply --prune

# 未同期の鍵を参照する Host があっても警告してスキップし続行
pubkeyimporter apply --skip-missing
```

`bindings.toml` の記述例：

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

### 6. Bitwarden カスタムフィールドによる自動バインド (`sync --auto-bind`)

Bitwarden の SSH Key アイテム側に以下のカスタムフィールドを設定しておくと、`sync --auto-bind` だけで自動的に SSH `Host` 設定が作成・更新されます。

| カスタムフィールド名 | 内容                                              | 例                             |
| -------------------- | ------------------------------------------------- | ------------------------------ |
| `ssh_host`           | SSH `Host` エイリアス（カンマ区切りで複数指定可） | `github.com` や `gh, gist`     |
| `ssh_hostname`       | SSH `HostName`                                    | `github.com` や `203.0.113.10` |
| `ssh_user`           | SSH `User`                                        | `git` や `deploy`              |
| `ssh_port`           | SSH `Port`                                        | `2222`                         |
| `ssh_identity_agent` | SSH `IdentityAgent`                               | `~/.bitwarden-ssh-agent.sock`  |

```bash
pubkeyimporter sync --unlock --auto-bind
```

### 7. 管理中 Host の確認・接続前チェック・削除 (`hosts` / `check-host` / `unbind`)

```bash
pubkeyimporter hosts
pubkeyimporter hosts --json

# `ssh -G` の実解決結果と、対応する鍵が ssh-agent にロードされているか検証
pubkeyimporter check-host github.com

pubkeyimporter unbind github.com
```

### 8. 環境診断・シェル補完 (`doctor` / `completions`)

```bash
# bw の状態、SSH_AUTH_SOCK、WSL 向けガイダンス、Include 配置、権限、参照切れ Host を一括診断
pubkeyimporter doctor

# シェル補完スクリプトを生成 (`bash`, `zsh`, `fish`, `elvish`, `powershell`)
pubkeyimporter completions bash > ~/.local/share/bash-completion/completions/pubkeyimporter
pubkeyimporter completions zsh  > ~/.zfunc/_pubkeyimporter
pubkeyimporter completions fish > ~/.config/fish/completions/pubkeyimporter.fish
```

## WSL / ヘッドレス環境（Bitwarden SSH Agent が使えない場合）

WSL や GUI のない Linux サーバーなど Bitwarden Desktop の SSH Agent が直接使えない環境では、**セキュリティ優先度順に**以下の方法を選べます。

### 1. Windows 側 Bitwarden SSH Agent へブリッジする（WSL で可能なら最優先）

Windows の `ssh.exe` を利用するか、`npiperelay` + `socat` で Windows 側 Bitwarden SSH Agent の名前付きパイプを WSL に転送すれば、秘密鍵を一切 WSL 側に渡さずに運用できます。

### 2. ローカル `ssh-agent` へオンメモリ注入 (`agent-load`) — 推奨（ディスク書き込みゼロ）

Bitwarden から必要な秘密鍵だけを `ssh-add -` の標準入力パイプ経由でローカル `ssh-agent` のメモリ上へ直接ロードします（デフォルト TTL: `3600` 秒 = 1 時間）。**秘密鍵はディスクに 1 バイトも書かれず**、既存の `IdentityFile ~/.ssh/bitwarden/<slug>.pub` + `IdentitiesOnly yes` の設定がそのまま動作します。

```bash
# ローカル ssh-agent が未起動の場合
eval "$(ssh-agent -s)"

# 必要な鍵だけをオンメモリで ssh-agent へロード（デフォルト TTL 1時間）
pubkeyimporter agent-load --key github-personal --unlock

# TTL を 30 分にし、利用毎の確認（ssh-add -c）を有効化
pubkeyimporter agent-load --key prod-server --lifetime 1800 --confirm --unlock

# 全鍵をロードする場合
pubkeyimporter agent-load --all --unlock
```

### 3. 明示的オプトインの秘密鍵ファイル出力 (`export-private` / `purge-private`) — 最終手段

`ssh-agent` を使えないツール等でどうしても秘密鍵ファイルが必要な場合のみ利用します。

```bash
# デフォルト: RAM 上の tmpfs ($XDG_RUNTIME_DIR/pubkeyimporter/private) へ 0600 で書き出し
# ログアウト・再起動・WSL シャットダウン時に自動消滅します
pubkeyimporter export-private --key prod-server --unlock

# ssh-agent を使わず秘密鍵ファイルを直接 Host へ紐付ける場合
pubkeyimporter bind prod-web --key prod-server --private-key --hostname 203.0.113.10 --user deploy

# 永続ディスクへの保存が避けられない場合は --persistent と --encrypt（ローカルパスフレーズ暗号化）を併用
pubkeyimporter export-private --key prod-server --persistent --encrypt --unlock
pubkeyimporter bind prod-web --key prod-server --private-key --persistent --force

# 使用後はゼロ上書きしてから安全削除
pubkeyimporter purge-private --key prod-server
pubkeyimporter purge-private --all
```

> **注意:** Copy-on-Write ファイルシステムや SSD ではゼロ上書きによる完全消去はベストエフォートになります。可能な限り `agent-load`（オンメモリ）または RAM 上の `$XDG_RUNTIME_DIR`（tmpfs）を利用してください。

## マルチアカウント利用方法

[Bitwarden CLI 公式ドキュメント](https://bitwarden.com/help/cli/#log-in-to-multiple-accounts)の通り、`BITWARDENCLI_APPDATA_DIR` をアカウントごとに分けてログインしている環境で、以下の2通りの方法が使えます。

### 方法 A: アカウントプロファイルを登録して一括管理する（推奨）

```bash
# 1. 各アカウントの BITWARDENCLI_APPDATA_DIR を登録
pubkeyimporter account add personal --appdata-dir "~/.config/Bitwarden CLI Personal"
pubkeyimporter account add work     --appdata-dir "~/.config/Bitwarden CLI Work"
pubkeyimporter account list

# 2. 登録済み全アカウントを一括同期（ロック中アカウントごとに unlock を促します）
pubkeyimporter sync --unlock --prune

# セッション環境変数（デフォルト規約: BW_SESSION_<ACCOUNT_UPPER>）を使う場合
export BW_SESSION_PERSONAL="$(BITWARDENCLI_APPDATA_DIR=~/.config/Bitwarden\ CLI\ Personal bw unlock --raw)"
export BW_SESSION_WORK="$(BITWARDENCLI_APPDATA_DIR=~/.config/Bitwarden\ CLI\ Work bw unlock --raw)"
pubkeyimporter sync --prune

# 特定アカウントのみ同期する場合（他アカウントの鍵は削除されません）
pubkeyimporter --account work sync --unlock --prune

# 3. 公開鍵はアカウント別ディレクトリに配置される
#   ~/.ssh/bitwarden/personal/github.pub
#   ~/.ssh/bitwarden/work/github.pub
pubkeyimporter list
pubkeyimporter --account work list

# 4. Host に紐付け（`<account>/<slug>` または `--account` で指定、または `bindings.toml` で一括適用）
pubkeyimporter bind github-personal --key personal/github --hostname github.com --user git
pubkeyimporter bind github-work     --account work --key github --hostname github.com --user git

# 5. agent-load / export-private でもアカウント指定が可能（対象アカウントの1鍵のみ取得）
pubkeyimporter agent-load --key work/github --unlock

# 6. 全登録アカウントのステータスをまとめて診断
pubkeyimporter doctor
```

### 方法 B: `BITWARDENCLI_APPDATA_DIR` を都度指定する

```bash
BITWARDENCLI_APPDATA_DIR="~/.config/Bitwarden CLI Personal" pubkeyimporter sync --unlock --prune
BITWARDENCLI_APPDATA_DIR="~/.config/Bitwarden CLI Work"     pubkeyimporter sync --unlock --prune

# 明示的に名前空間を付けたい場合
BITWARDENCLI_APPDATA_DIR="~/.config/Bitwarden CLI Work" pubkeyimporter --account work sync --unlock
```

## グローバルオプション / 環境変数

| オプション                | 環境変数                        | デフォルト                                         |
| ------------------------- | ------------------------------- | -------------------------------------------------- |
| `--keys-dir <PATH>`       | `PUBKEYIMPORTER_KEYS_DIR`       | `~/.ssh/bitwarden`                                 |
| `--managed-config <PATH>` | `PUBKEYIMPORTER_MANAGED_CONFIG` | `<keys-dir>/config`                                |
| `--ssh-config <PATH>`     | `PUBKEYIMPORTER_SSH_CONFIG`     | `~/.ssh/config`                                    |
| `--bw-bin <BIN>`          | `PUBKEYIMPORTER_BW_BIN`         | `bw`                                               |
| `--bw-appdata-dir <PATH>` | `BITWARDENCLI_APPDATA_DIR`      | （未指定時は `bw` デフォルト）                     |
| `--account <NAME>`        | `PUBKEYIMPORTER_ACCOUNT`        | （未指定時は登録済み全アカウントまたは `default`） |
| `apply --file <PATH>`     | `PUBKEYIMPORTER_BINDINGS`       | `<keys-dir>/bindings.toml`                         |
