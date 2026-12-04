use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::path::PathBuf;
use std::process::{Command, Stdio};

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

/// Raw Bitwarden item deserialized from `bw list items`.
///
/// Security note: `sshKey.privateKey` is intentionally omitted from this struct
/// so private key material is never retained in memory or written to disk.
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
    session: Option<String>,
}

impl BwClient {
    pub fn new(
        bin: impl Into<String>,
        appdata_dir: Option<PathBuf>,
        session: Option<String>,
    ) -> Self {
        let session = session.filter(|s| !s.trim().is_empty());
        Self {
            bin: bin.into(),
            appdata_dir,
            session,
        }
    }

    pub fn set_session(&mut self, session: String) {
        self.session = Some(session);
    }

    fn base_cmd(&self, include_session: bool) -> Command {
        let mut cmd = Command::new(&self.bin);
        if let Some(ref dir) = self.appdata_dir {
            cmd.env("BITWARDENCLI_APPDATA_DIR", dir);
        }
        if include_session {
            if let Some(ref session) = self.session {
                cmd.env("BW_SESSION", session);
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
            cmd.args(["--session", session]);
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
    pub fn list_ssh_keys(
        &self,
        filters: &ListFilters,
    ) -> Result<(Vec<ExtractedSshKey>, Vec<String>)> {
        let mut cmd = self.base_cmd(true);
        cmd.args(["list", "items", "--nointeraction"]);
        if let Some(ref session) = self.session {
            cmd.args(["--session", session]);
        }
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
    }
}
