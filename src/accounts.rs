use crate::paths::{
    compact_tilde, ensure_private_dir, expand_tilde, normalize_compare_path, write_file_atomic,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const ACCOUNTS_VERSION: u32 = 1;
pub const DEFAULT_ACCOUNT: &str = "default";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AccountsStore {
    pub version: u32,
    pub accounts: Vec<AccountProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountProfile {
    pub name: String,
    pub appdata_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_env: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountUpsertOutcome {
    Added,
    Updated,
}

impl AccountProfile {
    pub fn resolved_appdata_dir(&self) -> PathBuf {
        expand_tilde(Path::new(&self.appdata_dir))
    }

    pub fn data_json_path(&self) -> PathBuf {
        self.resolved_appdata_dir().join("data.json")
    }

    /// Conventional account-specific session env var, e.g. `work` -> `BW_SESSION_WORK`.
    pub fn conventional_session_env(&self) -> String {
        conventional_session_env_for(&self.name)
    }

    /// Resolve a Bitwarden session token from environment variables for this account.
    pub fn resolve_session_from_env(&self, allow_generic_bw_session: bool) -> Option<String> {
        if let Some(ref custom_env) = self.session_env
            && let Some(val) = non_empty_env(custom_env)
        {
            return Some(val);
        }

        if let Some(val) = non_empty_env(&self.conventional_session_env()) {
            return Some(val);
        }

        if allow_generic_bw_session {
            return non_empty_env("BW_SESSION");
        }

        None
    }
}

pub fn conventional_session_env_for(account_name: &str) -> String {
    let suffix: String = account_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("BW_SESSION_{suffix}")
}

pub fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

impl AccountsStore {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self {
                version: ACCOUNTS_VERSION,
                accounts: Vec::new(),
            });
        }
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read accounts file: {}", path.display()))?;
        let store: Self = serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse accounts JSON: {}", path.display()))?;
        Ok(store)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let mut to_save = self.clone();
        to_save.version = ACCOUNTS_VERSION;
        to_save.accounts.sort_by(|a, b| a.name.cmp(&b.name));
        let json =
            serde_json::to_string_pretty(&to_save).context("Failed to serialize accounts JSON")?;
        write_file_atomic(path, format!("{json}\n").as_bytes(), 0o600)?;
        Ok(())
    }

    pub fn find(&self, name: &str) -> Option<&AccountProfile> {
        let lower = name.trim().to_lowercase();
        self.accounts.iter().find(|a| a.name == lower)
    }

    pub fn find_by_appdata_dir(&self, dir: &Path) -> Option<&AccountProfile> {
        let target = normalize_compare_path(dir);
        self.accounts
            .iter()
            .find(|a| normalize_compare_path(&a.resolved_appdata_dir()) == target)
    }

    pub fn upsert(
        &mut self,
        name: &str,
        appdata_dir: &Path,
        session_env: Option<String>,
        force: bool,
    ) -> Result<(AccountProfile, AccountUpsertOutcome)> {
        let normalized_name = validate_account_name(name)?;
        let compact_dir = compact_tilde(appdata_dir);
        let session_env = session_env
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let profile = AccountProfile {
            name: normalized_name.clone(),
            appdata_dir: compact_dir,
            session_env,
        };

        if let Some(existing) = self.accounts.iter_mut().find(|a| a.name == normalized_name) {
            if !force {
                bail!(
                    "Account '{}' is already registered (appdata_dir: {}). Pass `--force` to update it.",
                    existing.name,
                    existing.appdata_dir
                );
            }
            *existing = profile.clone();
            Ok((profile, AccountUpsertOutcome::Updated))
        } else {
            self.accounts.push(profile.clone());
            Ok((profile, AccountUpsertOutcome::Added))
        }
    }

    pub fn remove(&mut self, name: &str) -> Option<AccountProfile> {
        let lower = name.trim().to_lowercase();
        if let Some(pos) = self.accounts.iter().position(|a| a.name == lower) {
            Some(self.accounts.remove(pos))
        } else {
            None
        }
    }
}

/// Validate and normalize a user-chosen account name.
pub fn validate_account_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Account name cannot be empty");
    }

    let lower = trimmed.to_lowercase();
    if matches!(
        lower.as_str(),
        "default" | "config" | "manifest" | "accounts" | "private" | "." | ".."
    ) {
        bail!("Account name '{}' is reserved", trimmed);
    }

    if lower.contains("..")
        || lower.starts_with('.')
        || lower.ends_with('.')
        || lower.starts_with('-')
        || lower.ends_with('-')
    {
        bail!(
            "Invalid account name '{}': cannot start/end with '.' or '-' or contain '..'",
            trimmed
        );
    }

    if !lower
        .chars()
        .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        bail!(
            "Invalid account name '{}': only alphanumeric characters, '-', '_', and '.' are allowed",
            trimmed
        );
    }

    Ok(lower)
}

/// Derive a safe account namespace for ad-hoc `BITWARDENCLI_APPDATA_DIR` usage.
pub fn derive_account_name(user_email: Option<&str>, appdata_dir: &Path) -> String {
    let source = user_email
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            appdata_dir
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "account".to_string());

    let mut out = String::with_capacity(source.len());
    let mut last_dash = false;
    for ch in source.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
            last_dash = false;
        } else if ch == '_' || ch == '.' {
            if ch == '.' && (out.is_empty() || out.ends_with('.')) {
                continue;
            }
            out.push(ch);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }

    let cleaned = out.trim_matches(|c| c == '-' || c == '.' || c == '_');
    if cleaned.is_empty()
        || matches!(
            cleaned,
            "default" | "config" | "manifest" | "accounts" | "private"
        )
    {
        "account".to_string()
    } else {
        cleaned.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_validate_account_name() {
        assert_eq!(validate_account_name("Personal").unwrap(), "personal");
        assert_eq!(
            validate_account_name("work-corp_01").unwrap(),
            "work-corp_01"
        );
        assert!(validate_account_name("default").is_err());
        assert!(validate_account_name("config").is_err());
        assert!(validate_account_name("private").is_err());
        assert!(validate_account_name("../evil").is_err());
        assert!(validate_account_name("bad/name").is_err());
    }

    #[test]
    fn test_derive_account_name() {
        assert_eq!(
            derive_account_name(Some("alice@work.example.com"), Path::new("/tmp/bw")),
            "alice-work.example.com"
        );
        assert_eq!(
            derive_account_name(None, Path::new("/home/u/.config/Bitwarden CLI Work")),
            "bitwarden-cli-work"
        );
    }

    #[test]
    fn test_accounts_store_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let store_path = tmp.path().join("accounts.json");
        let work_dir = tmp.path().join("bw-work");

        let mut store = AccountsStore::load(&store_path).unwrap();
        let (_, outcome) = store
            .upsert("work", &work_dir, Some("BW_SESSION_WORK".into()), false)
            .unwrap();
        assert_eq!(outcome, AccountUpsertOutcome::Added);
        store.save(&store_path).unwrap();

        let reloaded = AccountsStore::load(&store_path).unwrap();
        let found = reloaded.find("work").unwrap();
        assert_eq!(found.session_env.as_deref(), Some("BW_SESSION_WORK"));
        assert!(reloaded.find_by_appdata_dir(&work_dir).is_some());
    }
}
