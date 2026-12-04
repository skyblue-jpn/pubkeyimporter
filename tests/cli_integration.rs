use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

fn cmd_in(home: &Path) -> Command {
    let mut cmd = assert_cmd::cargo::cargo_bin_cmd!("pubkeyimporter");
    cmd.env("HOME", home);
    cmd.env_remove("PUBKEYIMPORTER_KEYS_DIR");
    cmd.env_remove("PUBKEYIMPORTER_MANAGED_CONFIG");
    cmd.env_remove("PUBKEYIMPORTER_SSH_CONFIG");
    cmd.env_remove("PUBKEYIMPORTER_BW_BIN");
    cmd.env_remove("PUBKEYIMPORTER_ACCOUNT");
    cmd.env_remove("PUBKEYIMPORTER_BINDINGS");
    cmd.env_remove("BITWARDENCLI_APPDATA_DIR");
    cmd.env_remove("BW_SESSION");
    cmd.env_remove("BW_SESSION_PERSONAL");
    cmd.env_remove("BW_SESSION_WORK");
    cmd.env_remove("XDG_RUNTIME_DIR");
    cmd.env_remove("SSH_AUTH_SOCK");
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

    cmd_in(home)
        .args(["bind", "gh-ambiguous", "--key", "github"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("personal/github"))
        .stderr(predicate::str::contains("work/github"));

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

    cmd_in(home)
        .args(["--account", "personal", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("personal/github"))
        .stdout(predicate::str::contains("work/github").not());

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

fn generate_real_keypair(dir: &Path, name: &str) -> (String, String, String) {
    let key_path = dir.join(name);
    let status = std::process::Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-C", "wsl@test", "-f"])
        .arg(&key_path)
        .arg("-q")
        .status()
        .unwrap();
    assert!(status.success());

    let priv_pem = fs::read_to_string(&key_path).unwrap();
    let pub_key = fs::read_to_string(format!("{}.pub", key_path.display())).unwrap();
    let fp_out = std::process::Command::new("ssh-keygen")
        .args(["-lf", &format!("{}.pub", key_path.display())])
        .output()
        .unwrap();
    let fp = String::from_utf8_lossy(&fp_out.stdout)
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_string();

    (priv_pem, pub_key, fp)
}

#[test]
fn test_wsl_agent_load_and_secure_private_export_purge() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let gen_dir = home.join("gen");
    fs::create_dir_all(&gen_dir).unwrap();

    let (priv_pem, pub_key, fp) = generate_real_keypair(&gen_dir, "wsl_ed25519");
    let item_json = serde_json::json!({
        "id": "99999999-aaaa-bbbb-cccc-000000000009",
        "type": 5,
        "name": "WSL Dev Key",
        "sshKey": {
            "privateKey": priv_pem,
            "publicKey": pub_key.trim(),
            "keyFingerprint": fp
        }
    });
    let list_json = serde_json::json!([item_json]);
    let item_file = home.join("bw_item.json");
    let list_file = home.join("bw_list.json");
    fs::write(&item_file, serde_json::to_string(&item_json).unwrap()).unwrap();
    fs::write(&list_file, serde_json::to_string(&list_json).unwrap()).unwrap();

    // Mock bw that tracks whether `get item` was used (least privilege)
    let mock_bw = home.join("mock-bw-wsl");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
case "${{1:-}}" in
  status)
    echo '{{"status":"unlocked","userEmail":"wsl@example.com"}}'
    ;;
  sync)
    echo "Synced"
    ;;
  list)
    cat "{list_file}"
    ;;
  get)
    if [[ "${{2:-}}" == "item" && "${{3:-}}" == "99999999-aaaa-bbbb-cccc-000000000009" ]]; then
      cat "{item_file}"
    else
      echo "unexpected get args: $*" >&2
      exit 1
    fi
    ;;
  *)
    echo "unexpected args: $*" >&2
    exit 1
    ;;
esac
"#,
        list_file = list_file.display(),
        item_file = item_file.display(),
    );
    fs::write(&mock_bw, script).unwrap();
    fs::set_permissions(&mock_bw, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Sync public key only first
    cmd_in(home)
        .env("BW_SESSION", "tok-wsl")
        .args(["--bw-bin", mock_bw.to_str().unwrap(), "sync"])
        .assert()
        .success();

    // 2. Start isolated ssh-agent and test in-memory `agent-load`
    let agent_sock = home.join("test-agent.sock");
    let mut agent = std::process::Command::new("ssh-agent")
        .args(["-D", "-a"])
        .arg(&agent_sock)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    for _ in 0..40 {
        if agent_sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(agent_sock.exists(), "ssh-agent socket did not appear");

    // Load key into ssh-agent memory with 120s TTL (uses `bw get item <id>`)
    cmd_in(home)
        .env("BW_SESSION", "tok-wsl")
        .env("SSH_AUTH_SOCK", &agent_sock)
        .args([
            "--bw-bin",
            mock_bw.to_str().unwrap(),
            "agent-load",
            "--key",
            "wsl-dev-key",
            "--lifetime",
            "120",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("+ loaded  wsl-dev-key"))
        .stdout(predicate::str::contains("no private key written to disk"));

    // Verify ssh-add -l shows our fingerprint
    let add_l = std::process::Command::new("ssh-add")
        .arg("-l")
        .env("SSH_AUTH_SOCK", &agent_sock)
        .output()
        .unwrap();
    assert!(add_l.status.success());
    assert!(String::from_utf8_lossy(&add_l.stdout).contains(&fp));

    // Re-running agent-load skips already-loaded fingerprint
    cmd_in(home)
        .env("BW_SESSION", "tok-wsl")
        .env("SSH_AUTH_SOCK", &agent_sock)
        .args([
            "--bw-bin",
            mock_bw.to_str().unwrap(),
            "agent-load",
            "--key",
            "wsl-dev-key",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("= skipped wsl-dev-key"));

    let _ = agent.kill();
    let _ = agent.wait();

    // Verify no private key directory was created by sync or agent-load
    assert!(!home.join(".ssh").join("bitwarden").join("private").exists());

    // 3. Fail-safe: export-private without XDG_RUNTIME_DIR and without --persistent must refuse
    cmd_in(home)
        .env("BW_SESSION", "tok-wsl")
        .args([
            "--bw-bin",
            mock_bw.to_str().unwrap(),
            "export-private",
            "--key",
            "wsl-dev-key",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "No secure user-only `$XDG_RUNTIME_DIR`",
        ));

    // 4. With secure 0700 XDG_RUNTIME_DIR, export-private defaults to ephemeral runtime dir with 0600
    let runtime_dir = home.join("run-user");
    fs::create_dir_all(&runtime_dir).unwrap();
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();

    cmd_in(home)
        .env("BW_SESSION", "tok-wsl")
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .args([
            "--bw-bin",
            mock_bw.to_str().unwrap(),
            "export-private",
            "--key",
            "wsl-dev-key",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("+ exported wsl-dev-key"))
        .stdout(predicate::str::contains("mode 0600"));

    let rt_priv = runtime_dir
        .join("pubkeyimporter")
        .join("private")
        .join("wsl-dev-key");
    assert!(rt_priv.is_file());
    assert_eq!(
        fs::metadata(&rt_priv).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 5. Persistent export warns about unencrypted private key on disk
    cmd_in(home)
        .env("BW_SESSION", "tok-wsl")
        .args([
            "--bw-bin",
            mock_bw.to_str().unwrap(),
            "export-private",
            "--key",
            "wsl-dev-key",
            "--persistent",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("SECURITY WARNING"));

    let pers_priv = home
        .join(".ssh")
        .join("bitwarden")
        .join("private")
        .join("wsl-dev-key");
    assert!(pers_priv.is_file());
    assert_eq!(
        fs::metadata(&pers_priv).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 6. Bind host directly to persistent exported private key
    cmd_in(home)
        .args([
            "bind",
            "wsl-box",
            "--key",
            "wsl-dev-key",
            "--private-key",
            "--persistent",
            "--hostname",
            "10.0.0.42",
            "--user",
            "dev",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "~/.ssh/bitwarden/private/wsl-dev-key",
        ));

    // 7. Doctor detects unencrypted persistent private key and WSL guidance (simulated via WSL_DISTRO_NAME)
    cmd_in(home)
        .env("BW_SESSION", "tok-wsl")
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .env("WSL_DISTRO_NAME", "Ubuntu")
        .args(["--bw-bin", mock_bw.to_str().unwrap(), "doctor"])
        .assert()
        .success()
        .stdout(predicate::str::contains("WSL environment detected"))
        .stdout(predicate::str::contains("UNENCRYPTED on disk"));

    // 8. Purge-private securely wipes both runtime and persistent copies and warns about wsl-box
    cmd_in(home)
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .args(["purge-private", "--all"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Securely wiped 2 private key file(s)",
        ))
        .stderr(predicate::str::contains(
            "warning: SSH Host 'wsl-box' references purged private key",
        ));

    assert!(!rt_priv.exists());
    assert!(!pers_priv.exists());
}

#[test]
fn test_declarative_bindings_apply_prune_skip_missing_and_export() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    // 1. bindings init creates template & refuses overwrite without --force
    cmd_in(home)
        .args(["bindings", "init"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Created bindings template:"));

    let default_bindings = home.join(".ssh").join("bitwarden").join("bindings.toml");
    assert!(default_bindings.is_file());

    cmd_in(home)
        .args(["bindings", "init"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Pass `--force` to overwrite"));

    // 2. Sync keys into two accounts (`personal` and `work`) via --input
    let personal_json = r#"[
        {
            "id": "aaaa1111-1111-1111-1111-111111111111",
            "type": 5,
            "name": "GitHub",
            "sshKey": {
                "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPersonalKey alice@personal",
                "keyFingerprint": "SHA256:personalKeyFp"
            }
        }
    ]"#;
    let work_json = r#"[
        {
            "id": "bbbb2222-2222-2222-2222-222222222222",
            "type": 5,
            "name": "GitHub",
            "sshKey": {
                "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWorkKey alice@work",
                "keyFingerprint": "SHA256:workKeyFp"
            }
        },
        {
            "id": "cccc3333-3333-3333-3333-333333333333",
            "type": 5,
            "name": "Prod Bastion",
            "sshKey": {
                "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBastionKey deploy@work",
                "keyFingerprint": "SHA256:bastionKeyFp"
            }
        }
    ]"#;

    cmd_in(home)
        .args(["--account", "personal", "sync", "--input", "-"])
        .write_stdin(personal_json)
        .assert()
        .success();

    cmd_in(home)
        .args(["--account", "work", "sync", "--input", "-"])
        .write_stdin(work_json)
        .assert()
        .success();

    // 3. Write declarative bindings.toml with [defaults], [[accounts]], and [[hosts]]
    let personal_appdata = home.join(".config").join("bw-personal");
    let work_appdata = home.join(".config").join("bw-work");
    let toml_content = format!(
        r#"version = 1

[defaults]
identity_agent = "~/.bitwarden-ssh-agent.sock"

[defaults.options]
ServerAliveInterval = "60"

[[accounts]]
name = "personal"
appdata_dir = "{personal}"

[[accounts]]
name = "work"
appdata_dir = "{work}"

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
"#,
        personal = personal_appdata.display(),
        work = work_appdata.display()
    );
    fs::write(&default_bindings, &toml_content).unwrap();

    // 4. Dry-run previews without creating managed config
    let managed_config = home.join(".ssh").join("bitwarden").join("config");
    cmd_in(home)
        .args(["apply", "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains("[dry-run] + account   personal"))
        .stdout(predicate::str::contains(
            "[dry-run] + bound     github-personal -> ~/.ssh/bitwarden/personal/github.pub",
        ))
        .stdout(predicate::str::contains(
            "[dry-run] + bound     prod-bastion -> ~/.ssh/bitwarden/work/prod-bastion.pub",
        ));
    assert!(!managed_config.exists());

    // 5. Real apply
    cmd_in(home)
        .args(["apply"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "2 added, 0 updated, 0 unchanged, 0 pruned",
        ))
        .stdout(predicate::str::contains(
            "Added `Include ~/.ssh/bitwarden/config`",
        ));

    // Verify accounts were registered
    cmd_in(home)
        .args(["account", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("personal"))
        .stdout(predicate::str::contains("work"));

    // Verify OpenSSH resolution merges [defaults] + per-host options
    let ssh_config = home.join(".ssh").join("config");
    let ssh_out = std::process::Command::new("ssh")
        .env("HOME", home)
        .args(["-F", ssh_config.to_str().unwrap(), "-G", "prod-bastion"])
        .output()
        .unwrap();
    assert!(ssh_out.status.success());
    let resolved = String::from_utf8_lossy(&ssh_out.stdout);
    assert!(resolved.contains("hostname 203.0.113.50\n"));
    assert!(resolved.contains("user deploy\n"));
    assert!(resolved.contains("port 2222\n"));
    assert!(resolved.contains("identitiesonly yes\n"));
    assert!(resolved.contains("identityfile ~/.ssh/bitwarden/work/prod-bastion.pub\n"));
    assert!(
        resolved
            .lines()
            .any(|l| l.starts_with("identityagent ") && l.ends_with(".bitwarden-ssh-agent.sock")),
        "ssh -G output:\n{resolved}"
    );
    assert!(resolved.contains("serveraliveinterval 60\n"));
    assert!(resolved.contains("forwardagent yes\n"));

    // 6. Re-running apply is idempotent
    cmd_in(home)
        .args(["apply"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "0 added, 0 updated, 2 unchanged, 0 pruned",
        ));

    // 7. Manual extra bind is pruned by `apply --prune`
    cmd_in(home)
        .args([
            "bind",
            "temp-host",
            "--key",
            "work/github",
            "--hostname",
            "github.com",
        ])
        .assert()
        .success();

    cmd_in(home)
        .args(["apply", "--prune"])
        .assert()
        .success()
        .stdout(predicate::str::contains("- pruned    temp-host"))
        .stdout(predicate::str::contains(
            "0 added, 0 updated, 2 unchanged, 1 pruned",
        ));

    // 8. Missing key fails by default, succeeds with --skip-missing
    let with_missing =
        format!("{toml_content}\n[[hosts]]\nhost = \"missing-host\"\nkey = \"does-not-exist\"\n");
    let missing_file = home.join("with_missing.toml");
    fs::write(&missing_file, with_missing).unwrap();

    cmd_in(home)
        .args(["apply", "--file", missing_file.to_str().unwrap()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Failed to resolve key"));

    cmd_in(home)
        .args([
            "apply",
            "--file",
            missing_file.to_str().unwrap(),
            "--skip-missing",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "warning: skipping Host 'missing-host'",
        ))
        .stdout(predicate::str::contains("1 skipped"));

    // 9. bindings export produces a valid snapshot that can be re-applied cleanly
    let exported_path = home.join("exported.toml");
    cmd_in(home)
        .args([
            "bindings",
            "export",
            "--output",
            exported_path.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Exported 2 account(s) and 2 host(s)",
        ));

    let exported_toml = fs::read_to_string(&exported_path).unwrap();
    assert!(exported_toml.contains("host = \"github-personal\""));
    assert!(exported_toml.contains("key = \"personal/github\""));
    assert!(exported_toml.contains("host = \"prod-bastion\""));
    assert!(exported_toml.contains("key = \"work/prod-bastion\""));

    cmd_in(home)
        .args([
            "bindings",
            "apply",
            "--file",
            exported_path.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "0 added, 0 updated, 2 unchanged, 0 pruned",
        ));
}

#[test]
fn test_sync_auto_bind_pubkey_check_host_and_completions() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let gen_dir = home.join("gen");
    fs::create_dir_all(&gen_dir).unwrap();

    let (priv_pem, pub_key, fp) = generate_real_keypair(&gen_dir, "auto_ed25519");
    let bw_json = serde_json::json!([
        {
            "id": "55555555-aaaa-bbbb-cccc-000000000005",
            "type": 5,
            "name": "Auto GitHub Key",
            "sshKey": {
                "privateKey": priv_pem,
                "publicKey": pub_key.trim(),
                "keyFingerprint": fp
            },
            "fields": [
                { "name": "ssh_host", "value": "gh-auto, gist-auto" },
                { "name": "ssh_hostname", "value": "github.com" },
                { "name": "ssh_user", "value": "git" },
                { "name": "ssh_port", "value": "22" }
            ]
        }
    ]);
    let json_path = home.join("bw_auto.json");
    fs::write(&json_path, serde_json::to_string(&bw_json).unwrap()).unwrap();

    // 1. sync --auto-bind creates `.pub` and automatically binds both hosts from custom fields
    cmd_in(home)
        .args([
            "sync",
            "--input",
            json_path.to_str().unwrap(),
            "--auto-bind",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("+ created   auto-github-key.pub"))
        .stdout(predicate::str::contains("+ auto-bind gh-auto ->"))
        .stdout(predicate::str::contains("+ auto-bind gist-auto ->"))
        .stdout(predicate::str::contains(
            "Auto-bind complete: 2 added, 0 updated, 0 unchanged",
        ));

    // 2. pubkey prints exact public key content and --path prints file path
    cmd_in(home)
        .args(["pubkey", "auto-github-key"])
        .assert()
        .success()
        .stdout(predicate::str::contains(pub_key.trim()));

    let expected_pub_path = home
        .join(".ssh")
        .join("bitwarden")
        .join("auto-github-key.pub");
    cmd_in(home)
        .args(["pubkey", "--path", "auto-github-key"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            expected_pub_path.to_str().unwrap(),
        ));

    // 3. check-host against isolated ssh-agent before and after agent-load
    let agent_sock = home.join("check-agent.sock");
    let mut agent = std::process::Command::new("ssh-agent")
        .args(["-D", "-a"])
        .arg(&agent_sock)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    for _ in 0..40 {
        if agent_sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(agent_sock.exists());

    // Before loading private key: warns that .pub is not loaded in ssh-agent
    cmd_in(home)
        .env("SSH_AUTH_SOCK", &agent_sock)
        .args(["check-host", "gh-auto"])
        .assert()
        .success()
        .stdout(predicate::str::contains("IdentitiesOnly: yes [OK]"))
        .stdout(predicate::str::contains("NOT loaded in ssh-agent"))
        .stdout(predicate::str::contains("Verdict: [WARN]"));

    // Load key into ssh-agent in memory via --input
    cmd_in(home)
        .env("SSH_AUTH_SOCK", &agent_sock)
        .args([
            "agent-load",
            "--input",
            json_path.to_str().unwrap(),
            "--key",
            "auto-github-key",
            "--lifetime",
            "120",
        ])
        .assert()
        .success();

    // After loading: check-host reports [OK: loaded in ssh-agent] and Verdict: [OK]
    cmd_in(home)
        .env("SSH_AUTH_SOCK", &agent_sock)
        .args(["check-host", "gh-auto"])
        .assert()
        .success()
        .stdout(predicate::str::contains(&fp))
        .stdout(predicate::str::contains("[OK: loaded in ssh-agent]"))
        .stdout(predicate::str::contains("Verdict: [OK]"));

    let _ = agent.kill();
    let _ = agent.wait();

    // 4. completions generates valid scripts
    cmd_in(home)
        .args(["completions", "bash"])
        .assert()
        .success()
        .stdout(predicate::str::contains("pubkeyimporter"))
        .stdout(predicate::str::contains("check-host"));

    cmd_in(home)
        .args(["completions", "zsh"])
        .assert()
        .success()
        .stdout(predicate::str::contains("#compdef pubkeyimporter"));
}
