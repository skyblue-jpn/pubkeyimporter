use crate::secret::PrivateKeyMaterial;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// Bitwarden item type ID for native SSH Key items.
pub const BITWARDEN_SSH_KEY_ITEM_TYPE: u8 = 5;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BwStatus {
    pub status: String,
    pub server_url: Option<String>,
    pub last_sync: Option<String>,
    pub user_email: Option<String>,
}

/// Optional SSH Host binding metadata extracted from Bitwarden item custom fields
/// (`ssh_host`, `ssh_hostname`, `ssh_user`, `ssh_port`, `ssh_identity_agent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHostHints {
    pub host: String,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_agent: Option<String>,
}

/// Raw Bitwarden custom field entry.
#[derive(Debug, Clone, Deserialize)]
struct RawBwField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

/// Raw Bitwarden item deserialized for public-key-only operations (`sync`).
///
/// Security note: `sshKey.privateKey` is intentionally omitted from this struct
/// so private key material is never retained in memory during public key sync.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwItem {
    id: String,
    #[serde(rename = "type")]
    item_type: u8,
    name: String,
    #[serde(default)]
    deleted_date: Option<String>,
    #[serde(default)]
    revision_date: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    organization_id: Option<String>,
    #[serde(default)]
    ssh_key: Option<RawBwSshKey>,
    #[serde(default)]
    fields: Option<Vec<RawBwField>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwSshKey {
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    key_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawBwExport {
    items: Vec<RawBwItem>,
}

/// Separate raw structs used ONLY by explicit opt-in private key commands
/// (`agent-load` and `export-private`).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwSecretItem {
    id: String,
    #[serde(rename = "type")]
    item_type: u8,
    name: String,
    #[serde(default)]
    deleted_date: Option<String>,
    #[serde(default)]
    ssh_key: Option<RawBwSecretSshKey>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBwSecretSshKey {
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    key_fingerprint: Option<String>,
}

#[derive(Deserialize)]
struct RawBwSecretExport {
    items: Vec<RawBwSecretItem>,
}

/// Cleaned SSH public key record extracted from a Bitwarden vault item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedSshKey {
    pub id: String,
    pub name: String,
    pub public_key: String,
    pub key_type: String,
    pub fingerprint: Option<String>,
    pub revision_date: Option<String>,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub ssh_hints: Option<SshHostHints>,
}

/// SSH key item including zeroized private key material (opt-in commands only).
#[derive(Debug, Clone)]
pub struct ExtractedPrivateSshKey {
    pub id: String,
    pub name: String,
    pub private_key: PrivateKeyMaterial,
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ListFilters {
    pub folder_id: Option<String>,
    pub collection_id: Option<String>,
    pub organization_id: Option<String>,
    pub search: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BwClient {
    bin: String,
    appdata_dir: Option<PathBuf>,
    session: Option<Zeroizing<String>>,
}

impl BwClient {
    pub fn new(
        bin: impl Into<String>,
        appdata_dir: Option<PathBuf>,
        session: Option<String>,
    ) -> Self {
        let session = session.filter(|s| !s.trim().is_empty()).map(Zeroizing::new);
        Self {
            bin: bin.into(),
            appdata_dir,
            session,
        }
    }

    pub fn set_session(&mut self, session: String) {
        self.session = Some(Zeroizing::new(session));
    }

    fn base_cmd(&self, include_session: bool) -> Command {
        let mut cmd = Command::new(&self.bin);
        if let Some(ref dir) = self.appdata_dir {
            cmd.env("BITWARDENCLI_APPDATA_DIR", dir);
        }
        if include_session {
            if let Some(ref session) = self.session {
                cmd.env("BW_SESSION", session.as_str());
            } else {
                cmd.env_remove("BW_SESSION");
            }
        } else {
            cmd.env_remove("BW_SESSION");
        }
        cmd
    }

    /// Run `bw status` and parse the vault status JSON.
    pub fn status(&self) -> Result<BwStatus> {
        let output = self
            .base_cmd(true)
            .args(["status", "--nointeraction"])
            .output()
            .with_context(|| {
                format!(
                    "Failed to execute `{}`. Is Bitwarden CLI installed and in your PATH?",
                    self.bin
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("`{} status` failed: {}", self.bin, stderr.trim());
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        serde_json::from_str::<BwStatus>(stdout.trim()).with_context(|| {
            format!(
                "Failed to parse `{} status` JSON output: {}",
                self.bin,
                stdout.trim()
            )
        })
    }

    /// Interactively unlock the Bitwarden vault via `bw unlock --raw`.
    /// Stdin and stderr are inherited so Bitwarden handles password input directly.
    pub fn unlock_interactive(&self) -> Result<String> {
        let output = self
            .base_cmd(false)
            .args(["unlock", "--raw"])
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit())
            .stdout(Stdio::piped())
            .output()
            .with_context(|| format!("Failed to execute `{} unlock --raw`", self.bin))?;

        if !output.status.success() {
            bail!(
                "Bitwarden vault unlock failed (exit code {:?})",
                output.status.code()
            );
        }

        let session = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if session.is_empty() {
            bail!(
                "`{} unlock --raw` returned an empty session token",
                self.bin
            );
        }
        Ok(session)
    }

    /// Pull latest vault state from the Bitwarden server via `bw sync`.
    pub fn sync_vault(&self) -> Result<()> {
        let mut cmd = self.base_cmd(true);
        cmd.args(["sync", "--nointeraction"]);
        if let Some(ref session) = self.session {
            cmd.args(["--session", session.as_str()]);
        }

        let output = cmd
            .output()
            .with_context(|| format!("Failed to execute `{} sync`", self.bin))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            bail!("`{} sync` failed: {}", self.bin, detail);
        }

        Ok(())
    }

    /// Fetch items via `bw list items` and extract all active SSH public keys.
    /// Private key fields are never deserialized.
    pub fn list_ssh_keys(
        &self,
        filters: &ListFilters,
    ) -> Result<(Vec<ExtractedSshKey>, Vec<String>)> {
        let mut cmd = self.base_cmd(true);
        cmd.args(["list", "items", "--nointeraction"]);
        if let Some(ref session) = self.session {
            cmd.args(["--session", session.as_str()]);
        }
        apply_list_filters(&mut cmd, filters);

        let output = cmd
            .output()
            .with_context(|| format!("Failed to execute `{} list items`", self.bin))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            bail!("`{} list items` failed: {}", self.bin, detail);
        }

        let stdout = String::from_utf8(output.stdout)
            .context("`bw list items` output was not valid UTF-8")?;

        parse_bw_items_json(&stdout)
    }

    /// Fetch a single SSH key item (including private key) by Bitwarden item ID.
    /// Least-privilege path: avoids pulling unrelated private keys into memory.
    pub fn get_private_key_item(&self, item_id: &str) -> Result<ExtractedPrivateSshKey> {
        let mut cmd = self.base_cmd(true);
        cmd.args(["get", "item", item_id, "--nointeraction"]);
        if let Some(ref session) = self.session {
            cmd.args(["--session", session.as_str()]);
        }

        let output = cmd
            .output()
            .with_context(|| format!("Failed to execute `{} get item {}`", self.bin, item_id))?;

        let stdout_bytes = Zeroizing::new(output.stdout);
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "`{} get item {}` failed: {}",
                self.bin,
                item_id,
                stderr.trim()
            );
        }

        let stdout = Zeroizing::new(
            String::from_utf8(stdout_bytes.to_vec())
                .context("`bw get item` output was not valid UTF-8")?,
        );

        let (mut keys, warnings) = parse_bw_private_keys_json(&stdout)?;
        if let Some(key) = keys.pop() {
            Ok(key)
        } else if let Some(warn) = warnings.first() {
            bail!("{warn}")
        } else {
            bail!("Bitwarden item '{}' is not an active SSH key item", item_id)
        }
    }

    /// Fetch SSH key items including private keys via `bw list items`.
    /// Only used by opt-in commands (`agent-load`, `export-private`).
    pub fn list_private_keys(
        &self,
        filters: &ListFilters,
    ) -> Result<(Vec<ExtractedPrivateSshKey>, Vec<String>)> {
        let mut cmd = self.base_cmd(true);
        cmd.args(["list", "items", "--nointeraction"]);
        if let Some(ref session) = self.session {
            cmd.args(["--session", session.as_str()]);
        }
        apply_list_filters(&mut cmd, filters);

        let output = cmd
            .output()
            .with_context(|| format!("Failed to execute `{} list items`", self.bin))?;

        let stdout_bytes = Zeroizing::new(output.stdout);
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("`{} list items` failed: {}", self.bin, stderr.trim());
        }

        let stdout = Zeroizing::new(
            String::from_utf8(stdout_bytes.to_vec())
                .context("`bw list items` output was not valid UTF-8")?,
        );

        parse_bw_private_keys_json(&stdout)
    }
}

fn apply_list_filters(cmd: &mut Command, filters: &ListFilters) {
    if let Some(ref folder_id) = filters.folder_id {
        cmd.args(["--folderid", folder_id]);
    }
    if let Some(ref collection_id) = filters.collection_id {
        cmd.args(["--collectionid", collection_id]);
    }
    if let Some(ref organization_id) = filters.organization_id {
        cmd.args(["--organizationid", organization_id]);
    }
    if let Some(ref search) = filters.search {
        cmd.args(["--search", search]);
    }
}

/// Parse JSON from `bw list items` (array) or `bw export --format json` (`{"items": [...]}`)
/// and extract active SSH public keys (`type == 5`).
///
/// Returns `(extracted_keys, warnings)`.
pub fn parse_bw_items_json(json_str: &str) -> Result<(Vec<ExtractedSshKey>, Vec<String>)> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let raw_items: Vec<RawBwItem> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).context("Failed to parse Bitwarden items JSON array")?
    } else if trimmed.starts_with('{') {
        let export: RawBwExport = serde_json::from_str(trimmed)
            .context("Failed to parse Bitwarden JSON object (expected `items` array)")?;
        export.items
    } else {
        bail!("Unexpected Bitwarden JSON input (expected array or object)");
    };

    let mut keys = Vec::new();
    let mut warnings = Vec::new();

    for item in raw_items {
        if item.item_type != BITWARDEN_SSH_KEY_ITEM_TYPE {
            continue;
        }
        if item.deleted_date.is_some() {
            continue;
        }

        let Some(ssh_key) = item.ssh_key else {
            warnings.push(format!(
                "Skipping SSH key item '{}' ({}): missing `sshKey` field",
                item.name, item.id
            ));
            continue;
        };

        let Some(raw_pub) = ssh_key.public_key else {
            warnings.push(format!(
                "Skipping SSH key item '{}' ({}): missing `sshKey.publicKey`",
                item.name, item.id
            ));
            continue;
        };

        let normalized = normalize_public_key(&raw_pub);
        if normalized.is_empty() {
            warnings.push(format!(
                "Skipping SSH key item '{}' ({}): empty public key",
                item.name, item.id
            ));
            continue;
        }

        let parts: Vec<&str> = normalized.split_whitespace().collect();
        if parts.len() < 2 {
            warnings.push(format!(
                "Skipping SSH key item '{}' ({}): malformed public key (expected `<type> <base64>`)",
                item.name, item.id
            ));
            continue;
        }

        let key_type = parts[0].to_string();
        if !is_known_ssh_key_type(&key_type) {
            warnings.push(format!(
                "SSH key item '{}' ({}) has uncommon key type '{}'; importing anyway",
                item.name, item.id, key_type
            ));
        }

        let ssh_hints = parse_ssh_hints(item.fields.as_deref(), &item.name, &mut warnings);

        keys.push(ExtractedSshKey {
            id: item.id,
            name: item.name,
            public_key: format!("{normalized}\n"),
            key_type,
            fingerprint: ssh_key
                .key_fingerprint
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            revision_date: item.revision_date,
            folder_id: item.folder_id,
            organization_id: item.organization_id,
            ssh_hints,
        });
    }

    Ok((keys, warnings))
}

fn parse_ssh_hints(
    fields: Option<&[RawBwField]>,
    item_name: &str,
    warnings: &mut Vec<String>,
) -> Option<SshHostHints> {
    let fields = fields?;
    let mut host: Option<String> = None;
    let mut hostname: Option<String> = None;
    let mut user: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut identity_agent: Option<String> = None;

    for f in fields {
        let Some(name) = f.name.as_deref().map(str::trim) else {
            continue;
        };
        let Some(val) = f.value.as_deref().map(str::trim).filter(|v| !v.is_empty()) else {
            continue;
        };

        let key = name.to_ascii_lowercase().replace('-', "_");
        match key.as_str() {
            "ssh_host" => host = Some(val.to_string()),
            "ssh_hostname" => hostname = Some(val.to_string()),
            "ssh_user" => user = Some(val.to_string()),
            "ssh_port" => match val.parse::<u16>() {
                Ok(p) => port = Some(p),
                Err(_) => warnings.push(format!(
                    "Ignoring invalid custom field `ssh_port={}` on item '{}'",
                    val, item_name
                )),
            },
            "ssh_identity_agent" => identity_agent = Some(val.to_string()),
            _ => {}
        }
    }

    host.map(|h| SshHostHints {
        host: h,
        hostname,
        user,
        port,
        identity_agent,
    })
}

/// Parse JSON from `bw list items`, `bw export --format json`, or a single `bw get item`
/// and extract active SSH keys INCLUDING zeroized private key material.
pub fn parse_bw_private_keys_json(
    json_str: &str,
) -> Result<(Vec<ExtractedPrivateSshKey>, Vec<String>)> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let raw_items: Vec<RawBwSecretItem> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).context("Failed to parse Bitwarden items JSON array")?
    } else if trimmed.starts_with('{') {
        if let Ok(export) = serde_json::from_str::<RawBwSecretExport>(trimmed) {
            export.items
        } else {
            let single: RawBwSecretItem = serde_json::from_str(trimmed)
                .context("Failed to parse Bitwarden item JSON object")?;
            vec![single]
        }
    } else {
        bail!("Unexpected Bitwarden JSON input (expected array or object)");
    };

    let mut keys = Vec::new();
    let mut warnings = Vec::new();

    for item in raw_items {
        if item.item_type != BITWARDEN_SSH_KEY_ITEM_TYPE {
            continue;
        }
        if item.deleted_date.is_some() {
            continue;
        }

        let Some(ssh_key) = item.ssh_key else {
            warnings.push(format!(
                "Skipping SSH key item '{}' ({}): missing `sshKey` field",
                item.name, item.id
            ));
            continue;
        };

        let Some(raw_priv) = ssh_key.private_key else {
            warnings.push(format!(
                "Skipping SSH key item '{}' ({}): missing `sshKey.privateKey`",
                item.name, item.id
            ));
            continue;
        };

        let private_key = match PrivateKeyMaterial::from_raw(raw_priv) {
            Ok(pk) => pk,
            Err(err) => {
                warnings.push(format!(
                    "Skipping SSH key item '{}' ({}): {}",
                    item.name, item.id, err
                ));
                continue;
            }
        };

        let public_key = ssh_key
            .public_key
            .map(|p| normalize_public_key(&p))
            .filter(|p| !p.is_empty())
            .map(|p| format!("{p}\n"));

        keys.push(ExtractedPrivateSshKey {
            id: item.id,
            name: item.name,
            private_key,
            public_key,
            fingerprint: ssh_key
                .key_fingerprint
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        });
    }

    Ok((keys, warnings))
}

fn normalize_public_key(raw: &str) -> String {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_known_ssh_key_type(key_type: &str) -> bool {
    key_type.starts_with("ssh-")
        || key_type.starts_with("ecdsa-sha2-")
        || key_type.starts_with("sk-ssh-")
        || key_type.starts_with("sk-ecdsa-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bw_items_filters_type5_and_deleted() {
        let json = r#"[
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "type": 1,
                "name": "Regular Login"
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "type": 5,
                "name": "GitHub Key",
                "deletedDate": null,
                "revisionDate": "2026-06-09T20:49:41.420Z",
                "fields": [
                    { "name": "ssh_host", "value": "github.com" },
                    { "name": "ssh_user", "value": "git" },
                    { "name": "ssh_port", "value": "22" }
                ],
                "sshKey": {
                    "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----",
                    "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData user@example.com\r\n",
                    "keyFingerprint": "SHA256:abcdef123456"
                }
            },
            {
                "id": "33333333-3333-3333-3333-333333333333",
                "type": 5,
                "name": "Deleted Key",
                "deletedDate": "2026-06-10T00:00:00.000Z",
                "sshKey": {
                    "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDeleted"
                }
            },
            {
                "id": "44444444-4444-4444-4444-444444444444",
                "type": 5,
                "name": "Broken Key",
                "sshKey": {
                    "publicKey": "not-a-valid-key"
                }
            }
        ]"#;

        let (keys, warnings) = parse_bw_items_json(json).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "GitHub Key");
        assert_eq!(keys[0].key_type, "ssh-ed25519");
        assert_eq!(
            keys[0].public_key,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData user@example.com\n"
        );
        assert_eq!(keys[0].fingerprint.as_deref(), Some("SHA256:abcdef123456"));
        let hints = keys[0].ssh_hints.as_ref().unwrap();
        assert_eq!(hints.host, "github.com");
        assert_eq!(hints.user.as_deref(), Some("git"));
        assert_eq!(hints.port, Some(22));
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("Broken Key"));
    }

    #[test]
    fn test_parse_bw_export_object_format() {
        let json = r#"{
            "encrypted": false,
            "items": [
                {
                    "id": "aaaa1111-1111-1111-1111-111111111111",
                    "type": 5,
                    "name": "Prod Bastion",
                    "sshKey": {
                        "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExportKey",
                        "keyFingerprint": "SHA256:exportfp"
                    }
                }
            ]
        }"#;

        let (keys, warnings) = parse_bw_items_json(json).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "Prod Bastion");
        assert!(keys[0].ssh_hints.is_none());
    }

    #[test]
    fn test_parse_single_private_key_item() {
        let json = r#"{
            "id": "22222222-2222-2222-2222-222222222222",
            "type": 5,
            "name": "Single Key",
            "sshKey": {
                "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\r\nBODY\r\n-----END OPENSSH PRIVATE KEY-----",
                "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISingle",
                "keyFingerprint": "SHA256:singlefp"
            }
        }"#;

        let (keys, warnings) = parse_bw_private_keys_json(json).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "Single Key");
        assert!(keys[0].private_key.as_bytes().ends_with(b"\n"));
        assert!(!format!("{:?}", keys[0]).contains("BODY"));
    }
}
