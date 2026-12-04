# pubkeyimporter

[English](README.md) | 日本語

Bitwarden CLI (`bw`) から SSH 公開鍵（`type: 5` の SSH Key アイテム）を抽出し、ローカルに `.pub` ファイルとして同期・管理するとともに、SSH config への `Host` 紐付けを行う Rust 製 CLI ツールです。

Bitwarden CLI 公式の [マルチアカウントログイン（`BITWARDENCLI_APPDATA_DIR`）](https://bitwarden.com/help/cli/#log-in-to-multiple-accounts) にも対応しています。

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

- Bitwarden から取得した JSON のうち **`sshKey.privateKey` はデシリアライズせず完全に無視** します。秘密鍵がメモリ構造体に保持されたりディスクに書き出されたりすることはありません。
- 鍵保存ディレクトリ（`~/.ssh/bitwarden` およびアカウント別サブディレクトリ）は `0700`、管理用 SSH config・マニフェスト・アカウント設定は `0600`、`.pub` ファイルは `0644` でアトミックに書き出します。
- 管理用 SSH config は `~/.ssh/bitwarden/config` に分離し、`~/.ssh/config` の先頭に `Include ~/.ssh/bitwarden/config` を追加する方式のため、既存の `~/.ssh/config` を壊しません。
- マルチアカウント利用時はアカウントごとにサブディレクトリ（`~/.ssh/bitwarden/<account>/<slug>.pub`）と `manifest.json` 内のアカウント属性を分離するため、別アカウント間の同名鍵の衝突や、`--prune` による他アカウント鍵の誤削除が起きません。

## 前提条件

- [Bitwarden CLI (`bw`)](https://bitwarden.com/help/cli/) がインストールされ、`bw login` 済みであること
- Bitwarden の SSH Agent が有効化されていること（`SSH_AUTH_SOCK` または `IdentityAgent`）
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
- `--dry-run`: ファイルを変更せず差分のみプレビュー
- `--no-remote-sync`: 事前の `bw sync` をスキップ
- `--folder-id <ID>` / `--collection-id <ID>` / `--organization-id <ID>` / `--search <QUERY>`: Bitwarden アイテムの絞り込み
- `--input <PATH>`: `bw` を呼ばず JSON ファイルまたは標準入力（`-`）から読み込み（例: `bw list items | pubkeyimporter sync --input -`）

### 3. 同期済み公開鍵の一覧 (`list`)

```bash
pubkeyimporter list
pubkeyimporter list --json
```

### 4. SSH Host と公開鍵の紐付け (`bind`)

同期した公開鍵を指定して `~/.ssh/bitwarden/config` に `Host` エントリを追加します（自動的に `IdentitiesOnly yes` が設定されます）。

```bash
# スラッグ / ファイル名 / アイテム名 / IDプレフィックス / フィンガープリントで指定可能
pubkeyimporter bind github.com \
  --key github-personal \
  --hostname github.com \
  --user git

# ポートや IdentityAgent、追加オプションを指定する例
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

### 5. 管理中 Host の確認・削除 (`hosts` / `unbind`)

```bash
pubkeyimporter hosts
pubkeyimporter hosts --json
pubkeyimporter unbind github.com
```

### 6. 環境診断 (`doctor`)

`bw` のログイン/ロック状態、`SSH_AUTH_SOCK`、`~/.ssh/config` の `Include` 配置、ディレクトリ権限、参照切れの `Host` エントリを一括チェックします。

```bash
pubkeyimporter doctor
```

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

# 4. Host に紐付け（`<account>/<slug>` または `--account` で指定）
pubkeyimporter bind github-personal --key personal/github --hostname github.com --user git
pubkeyimporter bind github-work     --account work --key github --hostname github.com --user git

# 5. 全登録アカウントのステータスをまとめて診断
pubkeyimporter doctor
```

### 方法 B: `BITWARDENCLI_APPDATA_DIR` を都度指定する

アカウント登録を行わず、公式ドキュメント同様に環境変数や `--bw-appdata-dir` を直接指定して実行することもできます。この場合、`bw status` のメールアドレス（またはディレクトリ名）からアカウント名前空間が自動生成されるため、アカウント間で鍵ファイルや `--prune` が衝突しません。

```bash
BITWARDENCLI_APPDATA_DIR="~/.config/Bitwarden CLI Personal" pubkeyimporter sync --unlock --prune
BITWARDENCLI_APPDATA_DIR="~/.config/Bitwarden CLI Work"     pubkeyimporter sync --unlock --prune

# 明示的に名前空間を付けたい場合
BITWARDENCLI_APPDATA_DIR="~/.config/Bitwarden CLI Work" pubkeyimporter --account work sync --unlock
```

## グローバルオプション / 環境変数

| オプション | 環境変数 | デフォルト |
| --- | --- | --- |
| `--keys-dir <PATH>` | `PUBKEYIMPORTER_KEYS_DIR` | `~/.ssh/bitwarden` |
| `--managed-config <PATH>` | `PUBKEYIMPORTER_MANAGED_CONFIG` | `<keys-dir>/config` |
| `--ssh-config <PATH>` | `PUBKEYIMPORTER_SSH_CONFIG` | `~/.ssh/config` |
| `--bw-bin <BIN>` | `PUBKEYIMPORTER_BW_BIN` | `bw` |
| `--bw-appdata-dir <PATH>` | `BITWARDENCLI_APPDATA_DIR` | （未指定時は `bw` デフォルト） |
| `--account <NAME>` | `PUBKEYIMPORTER_ACCOUNT` | （未指定時は登録済み全アカウントまたは `default`） |
