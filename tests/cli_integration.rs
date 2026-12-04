use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tempfile::TempDir;

fn cmd_in(home: &Path) -> Command {
    let mut cmd = assert_cmd::cargo::cargo_bin_cmd!("pubkeyimporter");
    cmd.env("HOME", home);
    cmd.env_remove("PUBKEYIMPORTER_KEYS_DIR");
    cmd.env_remove("PUBKEYIMPORTER_MANAGED_CONFIG");
    cmd.env_remove("PUBKEYIMPORTER_SSH_CONFIG");
    cmd.env_remove("PUBKEYIMPORTER_BW_BIN");
    cmd.env_remove("PUBKEYIMPORTER_ACCOUNT");
    cmd.env_remove("BITWARDENCLI_APPDATA_DIR");
    cmd.env_remove("BW_SESSION");
    cmd.env_remove("BW_SESSION_PERSONAL");
    cmd.env_remove("BW_SESSION_WORK");
    cmd
}

const SAMPLE_BW_JSON: &str = r#"[
    {
        "id": "11111111-aaaa-bbbb-cccc-000000000001",
        "type": 1,
        "name": "Not an SSH Key"
    },
    {
        "id": "22222222-aaaa-bbbb-cccc-000000000002",
        "type": 5,
        "name": "GitHub Personal",
        "revisionDate": "2026-06-09T20:49:41.420Z",
        "sshKey": {
            "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPER_SECRET_NEVER_WRITE\n-----END OPENSSH PRIVATE KEY-----",
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGitHubPersonalMockKey user@github",
            "keyFingerprint": "SHA256:githubPersonalFp123456"
        }
    },
    {
        "id": "33333333-aaaa-bbbb-cccc-000000000003",
        "type": 5,
        "name": "Prod Server",
        "sshKey": {
            "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nANOTHER_SECRET\n-----END OPENSSH PRIVATE KEY-----",
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIProdServerMockKey deploy@prod",
            "keyFingerprint": "SHA256:prodServerFp987654"
        }
    },
    {
        "id": "44444444-aaaa-bbbb-cccc-000000000004",
        "type": 5,
        "name": "Trashed Key",
        "deletedDate": "2026-06-10T00:00:00.000Z",
        "sshKey": {
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITrashedKey"
        }
    }
]"#;

#[test]
fn test_full_workflow_and_openssh_verification() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let input_file = home.join("bw_items.json");
    fs::write(&input_file, SAMPLE_BW_JSON).unwrap();

    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let ssh_config = ssh_dir.join("config");
    fs::write(
        &ssh_config,
        "Host existing-box\n    HostName 10.0.0.5\n    User ubuntu\n",
    )
    .unwrap();

    // 1. init
    cmd_in(home)
        .args(["init"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Added `Include ~/.ssh/bitwarden/config`",
        ));

    // 2. sync --dry-run creates no .pub files
    cmd_in(home)
        .args(["sync", "--input", input_file.to_str().unwrap(), "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "[dry-run] + created   github-personal.pub",
        ));
    assert!(
        !ssh_dir
            .join("bitwarden")
            .join("github-personal.pub")
            .exists()
    );

    // 3. real sync
    cmd_in(home)
        .args(["sync", "--input", input_file.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "2 created, 0 updated, 0 unchanged, 0 pruned",
        ));

    let gh_pub = ssh_dir.join("bitwarden").join("github-personal.pub");
    let prod_pub = ssh_dir.join("bitwarden").join("prod-server.pub");
    assert!(gh_pub.exists());
    assert!(prod_pub.exists());
    assert!(!ssh_dir.join("bitwarden").join("trashed-key.pub").exists());

    // Verify private key material was never written anywhere in keys_dir
    for entry in fs::read_dir(ssh_dir.join("bitwarden")).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            let content = fs::read_to_string(p).unwrap();
            assert!(!content.contains("SUPER_SECRET_NEVER_WRITE"));
            assert!(!content.contains("ANOTHER_SECRET"));
        }
    }

    // 4. list --json
    cmd_in(home)
        .args(["list", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"slug\": \"github-personal\""))
        .stdout(predicate::str::contains("\"slug\": \"prod-server\""));

    // 5. bind github.com
    cmd_in(home)
        .args([
            "bind",
            "github.com",
            "--key",
            "github-personal",
            "--hostname",
            "github.com",
            "--user",
            "git",
            "--identity-agent",
            "~/.bitwarden-ssh-agent.sock",
            "-o",
            "ForwardAgent=no",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Bound Host 'github.com'"));

    // Duplicate bind without --force must fail
    cmd_in(home)
        .args(["bind", "github.com", "--key", "prod-server"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Pass `--force` to overwrite it"));

    // Duplicate bind with --force succeeds
    cmd_in(home)
        .args([
            "bind",
            "github.com",
            "--key",
            "github-personal",
            "--hostname",
            "github.com",
            "--user",
            "git",
            "--port",
            "22",
            "--force",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Updated binding for Host 'github.com'",
        ));

    // Verify real OpenSSH `ssh -F <config> -G github.com`
    let ssh_out = std::process::Command::new("ssh")
        .env("HOME", home)
        .args(["-F", ssh_config.to_str().unwrap(), "-G", "github.com"])
        .output()
        .expect("ssh binary should be available");
    assert!(ssh_out.status.success());
    let resolved = String::from_utf8_lossy(&ssh_out.stdout);
    assert!(
        resolved.contains("identitiesonly yes\n"),
        "ssh -G output:\n{resolved}"
    );
    assert!(
        resolved.contains("identityfile ~/.ssh/bitwarden/github-personal.pub\n"),
        "ssh -G output:\n{resolved}"
    );
    assert!(resolved.contains("user git\n"));

    // 6. hosts
    cmd_in(home)
        .args(["hosts"])
        .assert()
        .success()
        .stdout(predicate::str::contains("github.com"))
        .stdout(predicate::str::contains(
            "~/.ssh/bitwarden/github-personal.pub",
        ));

    // 7. sync via stdin (`--input -`) with only prod-server and `--prune` warns about broken host
    let reduced_json = r#"[
        {
            "id": "33333333-aaaa-bbbb-cccc-000000000003",
            "type": 5,
            "name": "Prod Server",
            "sshKey": {
                "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIProdServerMockKey deploy@prod",
                "keyFingerprint": "SHA256:prodServerFp987654"
            }
        }
    ]"#;
    cmd_in(home)
        .args(["sync", "--input", "-", "--prune"])
        .write_stdin(reduced_json)
        .assert()
        .success()
        .stdout(predicate::str::contains("- pruned    github-personal.pub"))
        .stderr(predicate::str::contains(
            "warning: SSH Host 'github.com' references '~/.ssh/bitwarden/github-personal.pub'",
        ));
    assert!(!gh_pub.exists());

    // 8. unbind github.com
    cmd_in(home)
        .args(["unbind", "github.com"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Removed Host 'github.com'"));

    cmd_in(home)
        .args(["hosts"])
        .assert()
        .success()
        .stdout(predicate::str::contains("No managed SSH hosts found"));
}

#[test]
fn test_mock_bw_cli_and_doctor() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let mock_bw = home.join("mock-bw");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
case "${{1:-}}" in
  status)
    if [[ -n "${{BW_SESSION:-}}" ]]; then
      echo '{{"status":"unlocked","userEmail":"alice@example.com"}}'
    else
      echo '{{"status":"locked","userEmail":"alice@example.com"}}'
    fi
    ;;
  sync)
    echo "Syncing complete."
    ;;
  list)
    cat <<'EOF'
{SAMPLE_BW_JSON}
EOF
    ;;
  *)
    echo "unexpected args: $*" >&2
    exit 1
    ;;
esac
"#
    );
    fs::write(&mock_bw, script).unwrap();
    fs::set_permissions(&mock_bw, fs::Permissions::from_mode(0o755)).unwrap();

    cmd_in(home)
        .args(["--bw-bin", mock_bw.to_str().unwrap(), "sync"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Bitwarden vault for account 'default' is locked",
        ))
        .stderr(predicate::str::contains("--unlock"));

    cmd_in(home)
        .env("BW_SESSION", "dummy-session-token")
        .args(["--bw-bin", mock_bw.to_str().unwrap(), "sync"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "2 created, 0 updated, 0 unchanged, 0 pruned",
        ));

    cmd_in(home)
        .args([
            "bind",
            "prod",
            "--key",
            "prodServerFp",
            "--hostname",
            "203.0.113.10",
            "--user",
            "deploy",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Bound Host 'prod'"));

    cmd_in(home)
        .env("BW_SESSION", "dummy-session-token")
        .args(["--bw-bin", mock_bw.to_str().unwrap(), "doctor"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "unlocked (user: alice@example.com)",
        ))
        .stdout(predicate::str::contains(
            "Synced public keys in manifest: 2",
        ))
        .stdout(predicate::str::contains("Managed SSH hosts: 1"));
}

fn create_multi_account_mock_bw(
    home: &Path,
    personal_dir: &Path,
    work_dir: &Path,
) -> std::path::PathBuf {
    fs::create_dir_all(personal_dir).unwrap();
    fs::write(personal_dir.join("data.json"), "{}").unwrap();
    fs::create_dir_all(work_dir).unwrap();
    fs::write(work_dir.join("data.json"), "{}").unwrap();

    let mock_bw = home.join("mock-bw-multi");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
APPDIR="${{BITWARDENCLI_APPDATA_DIR:-}}"
SESSION="${{BW_SESSION:-}}"

if [[ "$APPDIR" == "{personal}" ]]; then
  case "${{1:-}}" in
    status)
      if [[ "$SESSION" == "tok-personal" ]]; then
        echo '{{"status":"unlocked","userEmail":"alice@personal.example.com"}}'
      else
        echo '{{"status":"locked","userEmail":"alice@personal.example.com"}}'
      fi
      ;;
    sync)
      echo "Synced personal"
      ;;
    list)
      cat <<'EOF'
[
  {{
    "id": "aaaa1111-1111-1111-1111-111111111111",
    "type": 5,
    "name": "GitHub",
    "sshKey": {{
      "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPersonalGHKey alice@personal",
      "keyFingerprint": "SHA256:personalGhFp111111"
    }}
  }}
]
EOF
      ;;
  esac
elif [[ "$APPDIR" == "{work}" ]]; then
  case "${{1:-}}" in
    status)
      if [[ "$SESSION" == "tok-work" ]]; then
        echo '{{"status":"unlocked","userEmail":"alice@work.example.com"}}'
      else
        echo '{{"status":"locked","userEmail":"alice@work.example.com"}}'
      fi
      ;;
    sync)
      echo "Synced work"
      ;;
    list)
      cat <<'EOF'
[
  {{
    "id": "bbbb2222-2222-2222-2222-222222222222",
    "type": 5,
    "name": "GitHub",
    "sshKey": {{
      "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWorkGHKey alice@work",
      "keyFingerprint": "SHA256:workGhFp222222"
    }}
  }},
  {{
    "id": "cccc3333-3333-3333-3333-333333333333",
    "type": 5,
    "name": "Corp Bastion",
    "sshKey": {{
      "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICorpBastionKey alice@work",
      "keyFingerprint": "SHA256:corpBastionFp333333"
    }}
  }}
]
EOF
      ;;
  esac
else
  echo '{{"status":"unauthenticated"}}'
fi
"#,
        personal = personal_dir.display(),
        work = work_dir.display()
    );
    fs::write(&mock_bw, script).unwrap();
    fs::set_permissions(&mock_bw, fs::Permissions::from_mode(0o755)).unwrap();
    mock_bw
}

#[test]
fn test_registered_multi_account_sync_bind_prune_and_doctor() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let personal_dir = home.join(".config").join("Bitwarden CLI Personal");
    let work_dir = home.join(".config").join("Bitwarden CLI Work");
    let mock_bw = create_multi_account_mock_bw(home, &personal_dir, &work_dir);

    // Register both accounts
    cmd_in(home)
        .args([
            "account",
            "add",
            "personal",
            "--appdata-dir",
            personal_dir.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Registered Bitwarden account 'personal'",
        ));

    cmd_in(home)
        .args([
            "account",
            "add",
            "work",
            "--appdata-dir",
            work_dir.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Registered Bitwarden account 'work'",
        ));

    cmd_in(home)
        .args(["account", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("personal"))
        .stdout(predicate::str::contains("work"))
        .stdout(predicate::str::contains("BW_SESSION_PERSONAL"))
        .stdout(predicate::str::contains("BW_SESSION_WORK"));

    // Sync ALL registered accounts in one command using per-account session env vars
    cmd_in(home)
        .env("BW_SESSION_PERSONAL", "tok-personal")
        .env("BW_SESSION_WORK", "tok-work")
        .args(["--bw-bin", mock_bw.to_str().unwrap(), "sync"])
        .assert()
        .success()
        .stdout(predicate::str::contains("=== Account: personal"))
        .stdout(predicate::str::contains("=== Account: work"))
        .stdout(predicate::str::contains("+ created   personal/github.pub"))
        .stdout(predicate::str::contains("+ created   work/github.pub"))
        .stdout(predicate::str::contains(
            "+ created   work/corp-bastion.pub",
        ));

    let keys_dir = home.join(".ssh").join("bitwarden");
    assert!(keys_dir.join("personal").join("github.pub").exists());
    assert!(keys_dir.join("work").join("github.pub").exists());
    assert!(keys_dir.join("work").join("corp-bastion.pub").exists());

    // Unqualified `github` is ambiguous across personal and work
    cmd_in(home)
        .args(["bind", "gh-ambiguous", "--key", "github"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("personal/github"))
        .stderr(predicate::str::contains("work/github"));

    // Qualified `work/github` and `--account personal --key github` both succeed
    cmd_in(home)
        .args([
            "bind",
            "github-work",
            "--key",
            "work/github",
            "--hostname",
            "github.com",
            "--user",
            "git",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("~/.ssh/bitwarden/work/github.pub"));

    cmd_in(home)
        .args([
            "bind",
            "github-personal",
            "--account",
            "personal",
            "--key",
            "github",
            "--hostname",
            "github.com",
            "--user",
            "git",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "~/.ssh/bitwarden/personal/github.pub",
        ));

    // Verify OpenSSH resolves the right per-account `.pub` key for each Host
    let ssh_config = home.join(".ssh").join("config");
    let ssh_out = std::process::Command::new("ssh")
        .env("HOME", home)
        .args(["-F", ssh_config.to_str().unwrap(), "-G", "github-work"])
        .output()
        .unwrap();
    assert!(ssh_out.status.success());
    let resolved = String::from_utf8_lossy(&ssh_out.stdout);
    assert!(resolved.contains("identityfile ~/.ssh/bitwarden/work/github.pub\n"));
    assert!(resolved.contains("identitiesonly yes\n"));

    // Syncing ONLY work with `--prune` must NOT delete personal keys
    cmd_in(home)
        .env("BW_SESSION_WORK", "tok-work")
        .args([
            "--bw-bin",
            mock_bw.to_str().unwrap(),
            "--account",
            "work",
            "sync",
            "--prune",
        ])
        .assert()
        .success();
    assert!(keys_dir.join("personal").join("github.pub").exists());
    assert!(keys_dir.join("work").join("github.pub").exists());

    // List filtered by account
    cmd_in(home)
        .args(["--account", "personal", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("personal/github"))
        .stdout(predicate::str::contains("work/github").not());

    // Doctor checks BOTH registered accounts
    cmd_in(home)
        .env("BW_SESSION_PERSONAL", "tok-personal")
        .env("BW_SESSION_WORK", "tok-work")
        .args(["--bw-bin", mock_bw.to_str().unwrap(), "doctor"])
        .assert()
        .success()
        .stdout(predicate::str::contains("account:personal"))
        .stdout(predicate::str::contains("alice@personal.example.com"))
        .stdout(predicate::str::contains("account:work"))
        .stdout(predicate::str::contains("alice@work.example.com"))
        .stdout(predicate::str::contains(
            "Synced public keys in manifest: 3",
        ));

    // Remove account
    cmd_in(home)
        .args(["account", "remove", "work"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Removed account 'work'"));
}

#[test]
fn test_adhoc_bitwardencli_appdata_dir_multi_account() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let personal_dir = home.join(".config").join("Bitwarden CLI Personal");
    let work_dir = home.join(".config").join("Bitwarden CLI Work");
    let mock_bw = create_multi_account_mock_bw(home, &personal_dir, &work_dir);

    // Official Bitwarden multi-account pattern: just set BITWARDENCLI_APPDATA_DIR directly!
    cmd_in(home)
        .env("BITWARDENCLI_APPDATA_DIR", &personal_dir)
        .env("BW_SESSION", "tok-personal")
        .args(["--bw-bin", mock_bw.to_str().unwrap(), "sync", "--prune"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "+ created   alice-personal.example.com/github.pub",
        ));

    cmd_in(home)
        .env("BITWARDENCLI_APPDATA_DIR", &work_dir)
        .env("BW_SESSION", "tok-work")
        .args(["--bw-bin", mock_bw.to_str().unwrap(), "sync", "--prune"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "+ created   alice-work.example.com/github.pub",
        ));

    let keys_dir = home.join(".ssh").join("bitwarden");
    // Both accounts' keys coexist cleanly without overwriting or pruning each other!
    assert!(
        keys_dir
            .join("alice-personal.example.com")
            .join("github.pub")
            .exists()
    );
    assert!(
        keys_dir
            .join("alice-work.example.com")
            .join("github.pub")
            .exists()
    );
}
