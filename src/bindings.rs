use crate::accounts::AccountsStore;
use crate::key_store::Manifest;
use crate::paths::{AppPaths, normalize_compare_path};
use crate::ssh_config::ManagedSshConfig;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

/// Declarative TOML configuration for batch host bindings and Bitwarden multi-account profiles.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BindingsConfig {
    #[serde(default, skip_serializing_if = "BindingDefaults::is_empty")]
    pub defaults: BindingDefaults,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<AccountBinding>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<HostBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BindingDefaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_agent: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
}

impl BindingDefaults {
    fn is_empty(&self) -> bool {
        self.user.is_none()
            && self.port.is_none()
            && self.identity_agent.is_none()
            && self.options.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountBinding {
    pub name: String,
    pub appdata_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_env: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostBinding {
    pub host: String,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_agent: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub private_key: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub persistent: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl BindingsConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read bindings config: {}", path.display()))?;
        let cfg: Self = toml::from_str(&content)
            .with_context(|| format!("Failed to parse TOML bindings config: {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let mut seen_hosts = std::collections::HashSet::new();
        for (idx, h) in self.hosts.iter().enumerate() {
            let host = h.host.trim();
            if host.is_empty() || host.contains('\n') || host.contains('\r') {
                bail!("Invalid `hosts[{}].host`: '{}'", idx, h.host);
            }
            if !seen_hosts.insert(host.to_string()) {
                bail!("Duplicate host '{}' in bindings config", host);
            }
            if h.key.trim().is_empty() {
                bail!("Empty `key` for host '{}' in bindings config", host);
            }
            for k in h.options.keys() {
                validate_extra_option_key(k)?;
            }
        }
        for k in self.defaults.options.keys() {
            validate_extra_option_key(k)?;
        }
        Ok(())
    }

    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self).context("Failed to serialize bindings config to TOML")
    }

    /// Build a `BindingsConfig` snapshot from the currently configured accounts and managed SSH hosts.
    pub fn export_from_current(paths: &AppPaths) -> Result<Self> {
        let accounts_store = AccountsStore::load(&paths.accounts_path()).unwrap_or_default();
        let manifest = Manifest::load(&paths.manifest_path()).unwrap_or_default();
        let managed = ManagedSshConfig::load(&paths.managed_config)?;

        let mut pub_path_to_key: HashMap<PathBuf, String> = HashMap::new();
        let mut priv_rt_to_key: HashMap<PathBuf, String> = HashMap::new();
        let mut priv_pers_to_key: HashMap<PathBuf, String> = HashMap::new();

        let rt_priv_dir = paths.runtime_private_dir();
        let pers_priv_dir = paths.persistent_private_dir();

        for k in &manifest.keys {
            let qslug = k.qualified_slug();
            pub_path_to_key.insert(
                normalize_compare_path(&paths.keys_dir.join(&k.filename)),
                qslug.clone(),
            );
            if let Some(ref rt) = rt_priv_dir {
                priv_rt_to_key.insert(normalize_compare_path(&rt.join(&qslug)), qslug.clone());
            }
            priv_pers_to_key.insert(normalize_compare_path(&pers_priv_dir.join(&qslug)), qslug);
        }

        let accounts: Vec<AccountBinding> = accounts_store
            .accounts
            .into_iter()
            .map(|a| AccountBinding {
                name: a.name,
                appdata_dir: a.appdata_dir,
                session_env: a.session_env,
            })
            .collect();

        let mut hosts = Vec::with_capacity(managed.entries.len());
        for entry in managed.entries {
            let norm_id = normalize_compare_path(&entry.resolved_identity_file());
            let (key, private_key, persistent) = if let Some(qslug) = pub_path_to_key.get(&norm_id)
            {
                (qslug.clone(), false, false)
            } else if let Some(qslug) = priv_rt_to_key.get(&norm_id) {
                (qslug.clone(), true, false)
            } else if let Some(qslug) = priv_pers_to_key.get(&norm_id) {
                (qslug.clone(), true, true)
            } else {
                // Fallback to file stem if the key isn't indexed in manifest
                let stem = entry
                    .resolved_identity_file()
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&entry.identity_file)
                    .to_string();
                let is_priv = !entry.identity_file.ends_with(".pub");
                (stem, is_priv, is_priv)
            };

            let options: BTreeMap<String, String> = entry.extra_options.into_iter().collect();

            hosts.push(HostBinding {
                host: entry.host,
                key,
                account: None,
                hostname: entry.hostname,
                user: entry.user,
                port: entry.port,
                identity_agent: entry.identity_agent,
                private_key,
                persistent,
                options,
            });
        }

        Ok(Self {
            defaults: BindingDefaults::default(),
            accounts,
            hosts,
        })
    }
}

pub fn validate_extra_option_key(key: &str) -> Result<()> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        bail!("Invalid SSH option key: '{}'", key);
    }
    if trimmed.eq_ignore_ascii_case("Host")
        || trimmed.eq_ignore_ascii_case("IdentityFile")
        || trimmed.eq_ignore_ascii_case("IdentitiesOnly")
        || trimmed.eq_ignore_ascii_case("HostName")
        || trimmed.eq_ignore_ascii_case("User")
        || trimmed.eq_ignore_ascii_case("Port")
        || trimmed.eq_ignore_ascii_case("IdentityAgent")
    {
        bail!(
            "Option '{}' has a dedicated field or is managed automatically; do not specify it inside `options`.",
            trimmed
        );
    }
    Ok(())
}

/// Starter template for `pubkeyimporter bindings init`.
pub fn sample_bindings_template() -> &'static str {
    r#"# Declarative SSH host bindings for pubkeyimporter.
# Apply with:
#   pubkeyimporter apply
#   pubkeyimporter apply --prune      # also remove managed hosts not listed here
#   pubkeyimporter apply --dry-run    # preview changes

# Optional defaults inherited by every [[hosts]] entry unless overridden.
[defaults]
# identity_agent = "~/.bitwarden-ssh-agent.sock"
# options = { ServerAliveInterval = "60", ServerAliveCountMax = "3" }

# Optional Bitwarden CLI multi-account profiles (`BITWARDENCLI_APPDATA_DIR`).
# [[accounts]]
# name = "personal"
# appdata_dir = "~/.config/Bitwarden CLI Personal"
#
# [[accounts]]
# name = "work"
# appdata_dir = "~/.config/Bitwarden CLI Work"
# session_env = "BW_SESSION_WORK"

# Host-to-key bindings (batch `pubkeyimporter bind`).
[[hosts]]
host = "github.com"
hostname = "github.com"
user = "git"
key = "github-personal"

# Example with multi-account key, custom port, and extra OpenSSH options:
# [[hosts]]
# host = "prod-web"
# hostname = "203.0.113.10"
# user = "deploy"
# port = 2222
# key = "work/prod-server"
# options = { ProxyJump = "bastion", ForwardAgent = "no" }
"#
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_sample_template_and_roundtrip() {
        let cfg: BindingsConfig = toml::from_str(sample_bindings_template()).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.hosts.len(), 1);
        assert_eq!(cfg.hosts[0].host, "github.com");
        assert_eq!(cfg.hosts[0].key, "github-personal");

        let rendered = cfg.to_toml_string().unwrap();
        let reparsed: BindingsConfig = toml::from_str(&rendered).unwrap();
        assert_eq!(reparsed.hosts, cfg.hosts);
    }

    #[test]
    fn test_duplicate_host_rejected() {
        let raw = r#"
[[hosts]]
host = "dup"
key = "k1"

[[hosts]]
host = "dup"
key = "k2"
"#;
        let cfg: BindingsConfig = toml::from_str(raw).unwrap();
        assert!(cfg.validate().is_err());
    }
}
