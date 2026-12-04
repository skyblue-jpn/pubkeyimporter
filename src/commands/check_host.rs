use crate::cli::CheckHostArgs;
use crate::paths::{AppPaths, compact_tilde, expand_tilde};
use crate::secret::list_agent_fingerprints;
use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Default)]
struct ResolvedSshConfig {
    hostname: Option<String>,
    user: Option<String>,
    port: Option<String>,
    identities_only: Option<String>,
    identity_agent: Option<String>,
    identity_files: Vec<String>,
}

enum AgentStatus {
    Connected {
        fingerprints: HashSet<String>,
        socket_label: String,
    },
    Disabled,
    Unavailable(String),
}

pub fn run(paths: &AppPaths, args: &CheckHostArgs) -> Result<()> {
    let host = args.host.trim();
    if host.is_empty() || host.contains('\n') || host.contains('\r') {
        bail!("Invalid SSH host: '{}'", args.host);
    }

    let mut cmd = Command::new("ssh");
    let using_custom_config = paths.ssh_config.exists();
    if using_custom_config {
        cmd.arg("-F").arg(&paths.ssh_config);
    }
    cmd.args(["-G", host]);

    let output = cmd
        .output()
        .context("Failed to execute `ssh -G`. Is OpenSSH client installed?")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("`ssh -G {}` failed: {}", host, stderr.trim());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let resolved = parse_ssh_g_output(&stdout);

    println!("Host:           {host}");
    if using_custom_config {
        println!("SSH config:     {}", compact_tilde(&paths.ssh_config));
    } else {
        println!(
            "SSH config:     {} (not found; using OpenSSH defaults)",
            compact_tilde(&paths.ssh_config)
        );
    }
    println!(
        "HostName:       {}",
        resolved.hostname.as_deref().unwrap_or("-")
    );
    println!(
        "User:           {}",
        resolved.user.as_deref().unwrap_or("-")
    );
    println!(
        "Port:           {}",
        resolved.port.as_deref().unwrap_or("-")
    );

    let mut warnings: Vec<String> = Vec::new();

    let id_only = resolved.identities_only.as_deref().unwrap_or("no");
    if id_only.eq_ignore_ascii_case("yes") {
        println!("IdentitiesOnly: yes [OK]");
    } else {
        println!("IdentitiesOnly: {id_only} [WARN]");
        warnings.push(
            "IdentitiesOnly is not `yes` — OpenSSH may offer unrelated keys from ssh-agent and hit `Too many authentication failures`."
                .to_string(),
        );
    }

    let agent_label = resolved
        .identity_agent
        .as_deref()
        .unwrap_or("SSH_AUTH_SOCK (default)");
    println!("IdentityAgent:  {agent_label}");

    let agent_status = query_agent(resolved.identity_agent.as_deref());
    match &agent_status {
        AgentStatus::Connected {
            fingerprints,
            socket_label,
        } => {
            println!(
                "Agent status:   connected ({}, {} key(s) loaded)",
                socket_label,
                fingerprints.len()
            );
        }
        AgentStatus::Disabled => {
            println!("Agent status:   disabled (`IdentityAgent none`)");
        }
        AgentStatus::Unavailable(reason) => {
            println!("Agent status:   unavailable ({reason})");
        }
    }

    println!("\nIdentityFile(s):");
    let mut usable_identities = 0usize;
    let mut existing_pub_without_agent = false;

    if resolved.identity_files.is_empty() {
        println!("  (none)");
        warnings.push("No IdentityFile resolved for this host.".to_string());
    } else {
        for raw_file in &resolved.identity_files {
            let expanded = expand_tilde(Path::new(raw_file));
            if !expanded.exists() {
                println!("  - {raw_file}  [MISSING]");
                continue;
            }

            let is_pub = expanded
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pub"));
            let fp = key_fingerprint(&expanded);

            match (&agent_status, &fp) {
                (AgentStatus::Connected { fingerprints, .. }, Some(fp_str)) => {
                    if fingerprints.contains(fp_str) {
                        usable_identities += 1;
                        println!("  - {raw_file}  ({fp_str})  [OK: loaded in ssh-agent]");
                    } else if is_pub {
                        existing_pub_without_agent = true;
                        println!(
                            "  - {raw_file}  ({fp_str})  [WARN: .pub exists, NOT loaded in ssh-agent]"
                        );
                    } else {
                        usable_identities += 1;
                        println!(
                            "  - {raw_file}  ({fp_str})  [OK: local private key file (not in ssh-agent)]"
                        );
                    }
                }
                (AgentStatus::Connected { .. }, None) => {
                    println!(
                        "  - {raw_file}  [WARN: file exists, could not compute fingerprint via `ssh-keygen -lf`]"
                    );
                }
                (AgentStatus::Disabled, _) | (AgentStatus::Unavailable(_), _) => {
                    let fp_disp = fp.as_deref().map(|f| format!(" ({f})")).unwrap_or_default();
                    if is_pub {
                        existing_pub_without_agent = true;
                        println!(
                            "  - {raw_file}{fp_disp}  [WARN: .pub exists, ssh-agent unavailable]"
                        );
                    } else {
                        usable_identities += 1;
                        println!("  - {raw_file}{fp_disp}  [OK: local private key file]");
                    }
                }
            }
        }
    }

    if usable_identities == 0 {
        if existing_pub_without_agent {
            warnings.push(
                "A `.pub` IdentityFile exists, but its matching private key was not found in ssh-agent. Ensure Bitwarden SSH agent is unlocked or run `pubkeyimporter agent-load --key <slug> --unlock`."
                    .to_string(),
            );
        } else {
            warnings.push(
                "No existing IdentityFile matched an available key. Bind one with `pubkeyimporter bind <host> --key <slug>`."
                    .to_string(),
            );
        }
    }

    println!();
    if warnings.is_empty() {
        println!("Verdict: [OK] Host '{host}' is ready for SSH authentication.");
    } else {
        println!(
            "Verdict: [WARN] Found {} potential issue(s) for Host '{host}':",
            warnings.len()
        );
        for w in &warnings {
            println!("  - {w}");
        }
    }

    Ok(())
}

fn parse_ssh_g_output(stdout: &str) -> ResolvedSshConfig {
    let mut cfg = ResolvedSshConfig::default();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some((key, val)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        match key.to_ascii_lowercase().as_str() {
            "hostname" => {
                if cfg.hostname.is_none() {
                    cfg.hostname = Some(val.to_string());
                }
            }
            "user" => {
                if cfg.user.is_none() {
                    cfg.user = Some(val.to_string());
                }
            }
            "port" => {
                if cfg.port.is_none() {
                    cfg.port = Some(val.to_string());
                }
            }
            "identitiesonly" => {
                if cfg.identities_only.is_none() {
                    cfg.identities_only = Some(val.to_string());
                }
            }
            "identityagent" => {
                if cfg.identity_agent.is_none() {
                    cfg.identity_agent = Some(val.to_string());
                }
            }
            "identityfile" => {
                cfg.identity_files.push(val.to_string());
            }
            _ => {}
        }
    }
    cfg
}

fn query_agent(identity_agent: Option<&str>) -> AgentStatus {
    match identity_agent {
        Some(a) if a.eq_ignore_ascii_case("none") => return AgentStatus::Disabled,
        Some(a) if !a.eq_ignore_ascii_case("SSH_AUTH_SOCK") && !a.trim().is_empty() => {
            let sock_path = expand_tilde(Path::new(a));
            if !sock_path.exists() {
                return AgentStatus::Unavailable(format!(
                    "socket '{}' does not exist",
                    sock_path.display()
                ));
            }
            match list_agent_fingerprints_for_socket(&sock_path) {
                Ok(fingerprints) => {
                    return AgentStatus::Connected {
                        fingerprints,
                        socket_label: compact_tilde(&sock_path),
                    };
                }
                Err(err) => return AgentStatus::Unavailable(err.to_string()),
            }
        }
        _ => {}
    }

    let sock = std::env::var("SSH_AUTH_SOCK")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let Some(sock) = sock else {
        return AgentStatus::Unavailable("SSH_AUTH_SOCK is not set".to_string());
    };

    match list_agent_fingerprints() {
        Ok(fingerprints) => AgentStatus::Connected {
            fingerprints,
            socket_label: sock,
        },
        Err(err) => AgentStatus::Unavailable(err.to_string()),
    }
}

fn list_agent_fingerprints_for_socket(sock: &Path) -> Result<HashSet<String>> {
    let output = Command::new("ssh-add")
        .arg("-l")
        .env("SSH_AUTH_SOCK", sock)
        .output()
        .context("Failed to execute `ssh-add -l`")?;

    match output.status.code() {
        Some(0) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut fps = HashSet::new();
            for line in stdout.lines() {
                if let Some(fp) = line.split_whitespace().nth(1) {
                    fps.insert(fp.to_string());
                }
            }
            Ok(fps)
        }
        Some(1) => Ok(HashSet::new()),
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("{}", stderr.trim());
        }
    }
}

fn key_fingerprint(path: &Path) -> Option<String> {
    let output = Command::new("ssh-keygen")
        .args(["-lf"])
        .arg(path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ssh_g_output() {
        let sample = "\
user git
hostname github.com
port 22
identitiesonly yes
identityagent ~/.bitwarden-ssh-agent.sock
identityfile ~/.ssh/bitwarden/github.pub
identityfile ~/.ssh/id_ed25519
";
        let parsed = parse_ssh_g_output(sample);
        assert_eq!(parsed.user.as_deref(), Some("git"));
        assert_eq!(parsed.hostname.as_deref(), Some("github.com"));
        assert_eq!(parsed.port.as_deref(), Some("22"));
        assert_eq!(parsed.identities_only.as_deref(), Some("yes"));
        assert_eq!(
            parsed.identity_agent.as_deref(),
            Some("~/.bitwarden-ssh-agent.sock")
        );
        assert_eq!(
            parsed.identity_files,
            vec!["~/.ssh/bitwarden/github.pub", "~/.ssh/id_ed25519"]
        );
    }
}
