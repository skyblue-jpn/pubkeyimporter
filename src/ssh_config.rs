use crate::paths::{
    compact_tilde, ensure_private_dir, expand_tilde, format_ssh_path, get_permissions_mode,
    write_file_atomic,
};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

const MANAGED_HEADER: &str = "\
# Managed by pubkeyimporter.
# Use `pubkeyimporter bind`, `pubkeyimporter unbind`, and `pubkeyimporter hosts` to manage entries.
";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostEntry {
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub identity_file: String,
    pub identities_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_agent: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra_options: Vec<(String, String)>,
}

impl HostEntry {
    /// Resolve `identity_file` (expanding `~/` if present) into a concrete filesystem path.
    pub fn resolved_identity_file(&self) -> PathBuf {
        expand_tilde(Path::new(&self.identity_file))
    }
}

#[derive(Debug, Clone, Default)]
pub struct ManagedSshConfig {
    pub entries: Vec<HostEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpsertOutcome {
    Added,
    Updated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncludeState {
    PresentTopLevel,
    PresentConditional,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncludeAction {
    AlreadyPresent,
    Added,
    AddedDespiteConditional,
}

impl ManagedSshConfig {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read managed SSH config: {}", path.display()))?;
        Self::parse(&content)
    }

    pub fn parse(content: &str) -> Result<Self> {
        let mut entries = Vec::new();
        let mut current: Option<HostEntry> = None;

        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let Some((key, raw_val)) = split_ssh_directive(line) else {
                bail!(
                    "Invalid SSH config directive on line {}: '{}'",
                    idx + 1,
                    line
                );
            };
            let val = unquote_ssh_value(raw_val);

            if key.eq_ignore_ascii_case("Host") {
                if let Some(entry) = current.take() {
                    entries.push(entry);
                }
                current = Some(HostEntry {
                    host: val,
                    hostname: None,
                    user: None,
                    port: None,
                    identity_file: String::new(),
                    identities_only: false,
                    identity_agent: None,
                    extra_options: Vec::new(),
                });
                continue;
            }

            let Some(ref mut entry) = current else {
                // Ignore any unexpected top-level directives gracefully
                continue;
            };

            if key.eq_ignore_ascii_case("HostName") {
                entry.hostname = Some(val);
            } else if key.eq_ignore_ascii_case("User") {
                entry.user = Some(val);
            } else if key.eq_ignore_ascii_case("Port") {
                let port: u16 = val.parse().with_context(|| {
                    format!("Invalid Port '{}' on line {}", val, idx + 1)
                })?;
                entry.port = Some(port);
            } else if key.eq_ignore_ascii_case("IdentityFile") {
                entry.identity_file = val;
            } else if key.eq_ignore_ascii_case("IdentitiesOnly") {
                entry.identities_only = val.eq_ignore_ascii_case("yes");
            } else if key.eq_ignore_ascii_case("IdentityAgent") {
                entry.identity_agent = Some(val);
            } else {
                entry.extra_options.push((key.to_string(), val));
            }
        }

        if let Some(entry) = current {
            entries.push(entry);
        }

        Ok(Self { entries })
    }

    pub fn render(&self) -> String {
        let mut out = String::from(MANAGED_HEADER);
        for entry in &self.entries {
            out.push('\n');
            out.push_str(&format!("Host {}\n", entry.host));
            if let Some(ref hostname) = entry.hostname {
                out.push_str(&format!("    HostName {}\n", hostname));
            }
            if let Some(ref user) = entry.user {
                out.push_str(&format!("    User {}\n", user));
            }
            if let Some(port) = entry.port {
                out.push_str(&format!("    Port {}\n", port));
            }
            if let Some(ref agent) = entry.identity_agent {
                out.push_str(&format!("    IdentityAgent {}\n", format_ssh_path(agent)));
            }
            if !entry.identity_file.is_empty() {
                out.push_str(&format!(
                    "    IdentityFile {}\n",
                    format_ssh_path(&entry.identity_file)
                ));
            }
            if entry.identities_only {
                out.push_str("    IdentitiesOnly yes\n");
            }
            for (k, v) in &entry.extra_options {
                out.push_str(&format!("    {} {}\n", k, v));
            }
        }
        out
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let rendered = self.render();
        write_file_atomic(path, rendered.as_bytes(), 0o600)?;
        Ok(())
    }

    /// Add a new Host entry or update an existing one (when `force == true`).
    pub fn upsert(&mut self, entry: HostEntry, force: bool) -> Result<UpsertOutcome> {
        if let Some(existing) = self.entries.iter_mut().find(|e| e.host == entry.host) {
            if !force {
                bail!(
                    "Host '{}' already exists in managed SSH config (using {}). Pass `--force` to overwrite it.",
                    existing.host,
                    existing.identity_file
                );
            }
            *existing = entry;
            Ok(UpsertOutcome::Updated)
        } else {
            self.entries.push(entry);
            Ok(UpsertOutcome::Added)
        }
    }

    /// Remove a Host entry by exact host pattern. Returns the removed entry if found.
    pub fn remove(&mut self, host: &str) -> Option<HostEntry> {
        if let Some(pos) = self.entries.iter().position(|e| e.host == host) {
            Some(self.entries.remove(pos))
        } else {
            None
        }
    }
}

/// Check whether `ssh_config` includes `managed_config` at top level.
pub fn check_ssh_config_include(ssh_config: &Path, managed_config: &Path) -> Result<IncludeState> {
    if !ssh_config.exists() {
        return Ok(IncludeState::Missing);
    }

    let content = fs::read_to_string(ssh_config)
        .with_context(|| format!("Failed to read SSH config: {}", ssh_config.display()))?;

    let ssh_dir = ssh_config
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let target_norm = normalize_compare_path(managed_config);

    let mut seen_host_or_match = false;
    let mut found_conditional = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = split_ssh_directive(line) else {
            continue;
        };

        if key.eq_ignore_ascii_case("Host") || key.eq_ignore_ascii_case("Match") {
            seen_host_or_match = true;
            continue;
        }

        if key.eq_ignore_ascii_case("Include") {
            for token in split_ssh_tokens(val) {
                let candidate = resolve_include_path(&token, &ssh_dir);
                if normalize_compare_path(&candidate) == target_norm {
                    if !seen_host_or_match {
                        return Ok(IncludeState::PresentTopLevel);
                    } else {
                        found_conditional = true;
                    }
                }
            }
        }
    }

    if found_conditional {
        Ok(IncludeState::PresentConditional)
    } else {
        Ok(IncludeState::Missing)
    }
}

/// Ensure `ssh_config` has a top-level `Include` pointing to `managed_config`.
pub fn ensure_ssh_config_include(
    ssh_config: &Path,
    managed_config: &Path,
) -> Result<IncludeAction> {
    let state = check_ssh_config_include(ssh_config, managed_config)?;
    if state == IncludeState::PresentTopLevel {
        return Ok(IncludeAction::AlreadyPresent);
    }

    if let Some(parent) = ssh_config.parent() {
        ensure_private_dir(parent)?;
    }

    let existing_mode = get_permissions_mode(ssh_config).unwrap_or(0o600);
    let existing_content = if ssh_config.exists() {
        fs::read_to_string(ssh_config)
            .with_context(|| format!("Failed to read SSH config: {}", ssh_config.display()))?
    } else {
        String::new()
    };

    let include_target = format_ssh_path(&compact_tilde(managed_config));
    let prefix = format!("# Added by pubkeyimporter\nInclude {include_target}\n");

    let new_content = if existing_content.is_empty() {
        prefix
    } else {
        format!("{prefix}\n{existing_content}")
    };

    write_file_atomic(ssh_config, new_content.as_bytes(), existing_mode)?;

    if state == IncludeState::PresentConditional {
        Ok(IncludeAction::AddedDespiteConditional)
    } else {
        Ok(IncludeAction::Added)
    }
}

/// Split an SSH config directive line into `(keyword, rest)`.
fn split_ssh_directive(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Directives may separate keyword and value by whitespace or '='
    let split_idx = trimmed.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = trimmed[..split_idx].trim();
    let rest = trimmed[split_idx..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    if key.is_empty() || rest.is_empty() {
        return None;
    }
    Some((key, rest))
}

fn unquote_ssh_value(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].replace("\\\"", "\"")
    } else {
        trimmed.to_string()
    }
}

fn split_ssh_tokens(val: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in val.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn resolve_include_path(token: &str, ssh_dir: &Path) -> PathBuf {
    let expanded = expand_tilde(Path::new(token));
    if expanded.is_absolute() {
        expanded
    } else {
        ssh_dir.join(expanded)
    }
}

fn normalize_compare_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    // Canonicalize existing parent if leaf does not exist yet
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    path.to_path_buf()
}

/// Detect known Bitwarden Desktop SSH agent socket paths that exist on this machine.
pub fn detect_bitwarden_agent_sockets() -> Vec<PathBuf> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };

    let candidates = [
        home.join(".bitwarden-ssh-agent.sock"),
        home.join(".var/app/com.bitwarden.desktop/data/.bitwarden-ssh-agent.sock"),
        home.join("snap/bitwarden/current/.bitwarden-ssh-agent.sock"),
        home.join("Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock"),
    ];

    candidates.into_iter().filter(|p| p.exists()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_managed_config_roundtrip() {
        let mut cfg = ManagedSshConfig::default();
        cfg.upsert(
            HostEntry {
                host: "github.com".to_string(),
                hostname: Some("github.com".to_string()),
                user: Some("git".to_string()),
                port: None,
                identity_file: "~/.ssh/bitwarden/github.pub".to_string(),
                identities_only: true,
                identity_agent: Some("~/.bitwarden-ssh-agent.sock".to_string()),
                extra_options: vec![("ForwardAgent".to_string(), "no".to_string())],
            },
            false,
        )
        .unwrap();

        cfg.upsert(
            HostEntry {
                host: "prod-web".to_string(),
                hostname: Some("203.0.113.10".to_string()),
                user: Some("deploy".to_string()),
                port: Some(2222),
                identity_file: "/tmp/my dir/prod.pub".to_string(),
                identities_only: true,
                identity_agent: None,
                extra_options: vec![],
            },
            false,
        )
        .unwrap();

        let rendered = cfg.render();
        let reparsed = ManagedSshConfig::parse(&rendered).unwrap();
        assert_eq!(reparsed.entries, cfg.entries);
    }

    #[test]
    fn test_ensure_include_idempotent_and_top_level() {
        let tmp = TempDir::new().unwrap();
        let ssh_dir = tmp.path().join(".ssh");
        let ssh_config = ssh_dir.join("config");
        let managed = ssh_dir.join("bitwarden").join("config");

        fs::create_dir_all(&ssh_dir).unwrap();
        fs::write(&ssh_config, "Host existing\n    HostName 10.0.0.1\n").unwrap();

        let action1 = ensure_ssh_config_include(&ssh_config, &managed).unwrap();
        assert_eq!(action1, IncludeAction::Added);

        let content = fs::read_to_string(&ssh_config).unwrap();
        let inc_pos = content.find("Include ").unwrap();
        let host_pos = content.find("Host existing").unwrap();
        assert!(inc_pos < host_pos, "Include must be placed before existing Host blocks");

        // Second call is a no-op
        let action2 = ensure_ssh_config_include(&ssh_config, &managed).unwrap();
        assert_eq!(action2, IncludeAction::AlreadyPresent);
    }

    #[test]
    fn test_conditional_include_detected() {
        let tmp = TempDir::new().unwrap();
        let ssh_dir = tmp.path().join(".ssh");
        let ssh_config = ssh_dir.join("config");
        let managed = ssh_dir.join("bitwarden").join("config");

        fs::create_dir_all(&ssh_dir).unwrap();
        fs::write(
            &ssh_config,
            format!("Host foo\n    HostName 1.2.3.4\nInclude {}\n", managed.display()),
        )
        .unwrap();

        let state = check_ssh_config_include(&ssh_config, &managed).unwrap();
        assert_eq!(state, IncludeState::PresentConditional);
    }
}
