use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// In-memory SSH private key wrapper backed by `Zeroizing<String>`.
///
/// The key bytes are zeroed when dropped, and `Debug` output is always redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateKeyMaterial {
    inner: Zeroizing<String>,
}

impl fmt::Debug for PrivateKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKeyMaterial([REDACTED])")
    }
}

impl PrivateKeyMaterial {
    /// Validate and normalize raw private key text (LF line endings, trailing newline).
    pub fn from_raw(raw: String) -> Result<Self> {
        let mut raw = Zeroizing::new(raw);
        let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
        let trimmed = normalized.trim();
        if trimmed.is_empty() {
            bail!("Private key is empty");
        }
        if !trimmed.contains("BEGIN ") || !trimmed.contains("PRIVATE KEY") {
            bail!("Invalid private key format (missing `BEGIN ... PRIVATE KEY` header)");
        }
        let mut final_key = Zeroizing::new(String::with_capacity(trimmed.len() + 1));
        final_key.push_str(trimmed);
        final_key.push('\n');
        raw.clear();
        Ok(Self { inner: final_key })
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }

    /// Inspect the private key header to determine whether it is passphrase-encrypted.
    /// Returns `Some(true)` if encrypted, `Some(false)` if unencrypted, `None` if unknown.
    pub fn is_encrypted(&self) -> Option<bool> {
        detect_private_key_encrypted(&self.inner)
    }
}

/// Inspect a private key file on disk to determine whether it is passphrase-encrypted.
pub fn is_key_file_encrypted(path: &Path) -> Option<bool> {
    let content = Zeroizing::new(fs::read_to_string(path).ok()?);
    detect_private_key_encrypted(&content)
}

/// Parse OpenSSH `openssh-key-v1` header or PEM headers to detect encryption.
pub fn detect_private_key_encrypted(pem: &str) -> Option<bool> {
    let first_line = pem.lines().find(|l| !l.trim().is_empty())?.trim();

    if first_line == "-----BEGIN ENCRYPTED PRIVATE KEY-----" {
        return Some(true);
    }
    if pem.contains("Proc-Type: 4,ENCRYPTED") || pem.contains("DEK-Info:") {
        return Some(true);
    }

    if first_line == "-----BEGIN OPENSSH PRIVATE KEY-----" {
        // Collect base64 body lines (only need the first ~128 base64 chars for magic + ciphername)
        let mut b64 = String::new();
        for line in pem.lines().skip(1) {
            let trimmed = line.trim();
            if trimmed.starts_with("-----END ") {
                break;
            }
            b64.push_str(trimmed);
            if b64.len() >= 128 {
                break;
            }
        }
        let decoded = Zeroizing::new(decode_base64_prefix(&b64)?);
        const MAGIC: &[u8] = b"openssh-key-v1\0";
        if decoded.len() < MAGIC.len() + 4 || !decoded.starts_with(MAGIC) {
            return None;
        }
        let rest = &decoded[MAGIC.len()..];
        let cipher_len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if rest.len() < 4 + cipher_len {
            return None;
        }
        let cipher = std::str::from_utf8(&rest[4..4 + cipher_len]).ok()?;
        return Some(cipher != "none");
    }

    if first_line.starts_with("-----BEGIN ") && first_line.ends_with("PRIVATE KEY-----") {
        // Unencrypted legacy PEM (no ENCRYPTED header found above)
        return Some(false);
    }

    None
}

fn decode_base64_prefix(input: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        vals.push(v);
    }

    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            break;
        }
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if chunk.len() >= 3 {
            out.push((chunk[1] << 4) | (chunk[2] >> 2));
        }
        if chunk.len() == 4 {
            out.push((chunk[2] << 6) | chunk[3]);
        }
    }
    Some(out)
}

/// Verify that `SSH_AUTH_SOCK` is set and points to an existing socket path.
pub fn check_ssh_agent_socket() -> Result<String> {
    let sock = std::env::var("SSH_AUTH_SOCK")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let Some(sock) = sock else {
        bail!(
            "SSH_AUTH_SOCK is not set.\n\
             Start a local ssh-agent first:\n  \
             eval \"$(ssh-agent -s)\"\n\
             Then re-run `pubkeyimporter agent-load`."
        );
    };

    if !Path::new(&sock).exists() {
        bail!(
            "SSH_AUTH_SOCK points to '{}' which does not exist.\n\
             Start a fresh ssh-agent with `eval \"$(ssh-agent -s)\"`.",
            sock
        );
    }

    Ok(sock)
}

/// Query currently loaded SSH key fingerprints (`SHA256:...`) from `ssh-add -l`.
pub fn list_agent_fingerprints() -> Result<HashSet<String>> {
    let output = Command::new("ssh-add")
        .arg("-l")
        .output()
        .context("Failed to execute `ssh-add -l`. Is OpenSSH client installed?")?;

    // ssh-add exit codes: 0 = keys listed, 1 = agent has no identities, 2 = cannot connect
    match output.status.code() {
        Some(0) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut fps = HashSet::new();
            for line in stdout.lines() {
                // Typical format: `256 SHA256:... comment (ED25519)`
                if let Some(fp) = line.split_whitespace().nth(1) {
                    fps.insert(fp.to_string());
                }
            }
            Ok(fps)
        }
        Some(1) => Ok(HashSet::new()),
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "Failed to query ssh-agent via `ssh-add -l`: {}",
                stderr.trim()
            );
        }
    }
}

/// Load a private key directly into the active `ssh-agent` via `ssh-add -` stdin pipe.
/// No private key data is ever written to disk.
pub fn load_into_ssh_agent(
    private_key: &PrivateKeyMaterial,
    lifetime_secs: Option<u64>,
    confirm: bool,
) -> Result<()> {
    let mut cmd = Command::new("ssh-add");
    if let Some(secs) = lifetime_secs
        && secs > 0
    {
        cmd.args(["-t", &secs.to_string()]);
    }
    if confirm {
        cmd.arg("-c");
    }
    cmd.arg("-");
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("Failed to spawn `ssh-add`. Is OpenSSH client installed?")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(private_key.as_bytes())
            .context("Failed to pipe private key to `ssh-add`")?;
        stdin.flush().ok();
        // Drop stdin immediately so ssh-add sees EOF
    }

    let output = child
        .wait_with_output()
        .context("Failed to wait for `ssh-add`")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        bail!("`ssh-add` failed: {}", detail);
    }

    Ok(())
}

/// Prompt interactively via `ssh-keygen -p -f <path>` to encrypt a private key file with a passphrase.
/// Stdin/stdout/stderr are inherited so the passphrase never appears in process arguments.
pub fn encrypt_key_file_interactive(path: &Path) -> Result<()> {
    let status = Command::new("ssh-keygen")
        .args(["-p", "-f"])
        .arg(path)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("Failed to execute `ssh-keygen -p -f {}`", path.display()))?;

    if !status.success() {
        bail!(
            "`ssh-keygen -p` failed for {} (exit code {:?})",
            path.display(),
            status.code()
        );
    }
    Ok(())
}

/// Recursively scan a private-key directory for exported private key files
/// (ignoring `.pub`, `.json`, and hidden temporary files).
pub fn scan_private_key_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if !dir.is_dir() {
        return found;
    }
    scan_recursive(dir, &mut found);
    found.sort();
    found
}

fn scan_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            scan_recursive(&path, out);
        } else if path.is_file() && !name.ends_with(".pub") && !name.ends_with(".json") {
            out.push(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_debug_redacts_private_key() {
        let key = PrivateKeyMaterial::from_raw(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_BODY\n-----END OPENSSH PRIVATE KEY-----\n"
                .to_string(),
        )
        .unwrap();
        let dbg = format!("{key:?}");
        assert!(!dbg.contains("SECRET_BODY"));
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn test_detect_encryption_on_real_ssh_keygen_keys() {
        let tmp = TempDir::new().unwrap();
        let plain_path = tmp.path().join("plain");
        let enc_path = tmp.path().join("encrypted");

        let s1 = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&plain_path)
            .arg("-q")
            .status()
            .unwrap();
        assert!(s1.success());

        let s2 = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "test-passphrase-123", "-f"])
            .arg(&enc_path)
            .arg("-q")
            .status()
            .unwrap();
        assert!(s2.success());

        assert_eq!(is_key_file_encrypted(&plain_path), Some(false));
        assert_eq!(is_key_file_encrypted(&enc_path), Some(true));
    }
}
