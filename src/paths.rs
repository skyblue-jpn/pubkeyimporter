use anyhow::{Context, Result};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Resolved filesystem paths and Bitwarden target settings used by `pubkeyimporter`.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub keys_dir: PathBuf,
    pub managed_config: PathBuf,
    pub ssh_config: PathBuf,
    pub bw_bin: String,
    pub bw_appdata_dir: Option<PathBuf>,
    pub account: Option<String>,
}

impl AppPaths {
    pub fn resolve(
        keys_dir: Option<PathBuf>,
        managed_config: Option<PathBuf>,
        ssh_config: Option<PathBuf>,
        bw_bin: String,
        bw_appdata_dir: Option<PathBuf>,
        account: Option<String>,
    ) -> Result<Self> {
        let home = dirs::home_dir()
            .context("Could not determine home directory (HOME environment variable not set)")?;

        let keys_dir = match keys_dir {
            Some(p) => expand_tilde_with_home(&p, &home),
            None => home.join(".ssh").join("bitwarden"),
        };

        let managed_config = match managed_config {
            Some(p) => expand_tilde_with_home(&p, &home),
            None => keys_dir.join("config"),
        };

        let ssh_config = match ssh_config {
            Some(p) => expand_tilde_with_home(&p, &home),
            None => home.join(".ssh").join("config"),
        };

        let bw_appdata_dir = bw_appdata_dir
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| expand_tilde_with_home(&p, &home));

        let account = account
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Ok(Self {
            keys_dir,
            managed_config,
            ssh_config,
            bw_bin,
            bw_appdata_dir,
            account,
        })
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.keys_dir.join("manifest.json")
    }

    pub fn accounts_path(&self) -> PathBuf {
        self.keys_dir.join("accounts.json")
    }

    pub fn bindings_path(&self) -> PathBuf {
        self.keys_dir.join("bindings.toml")
    }

    /// Persistent local directory for opted-in private key exports (`<keys_dir>/private`).
    pub fn persistent_private_dir(&self) -> PathBuf {
        self.keys_dir.join("private")
    }

    /// Ephemeral runtime directory (typically RAM-backed tmpfs under `$XDG_RUNTIME_DIR`)
    /// if available and safely restricted to the current user (`0700`).
    pub fn runtime_private_dir(&self) -> Option<PathBuf> {
        let runtime_root = std::env::var_os("XDG_RUNTIME_DIR")?;
        if runtime_root.is_empty() {
            return None;
        }
        let root_path = PathBuf::from(runtime_root);
        if !root_path.is_dir() {
            return None;
        }
        if let Some(mode) = get_permissions_mode(&root_path)
            && mode & 0o077 != 0
        {
            return None;
        }
        Some(root_path.join("pubkeyimporter").join("private"))
    }
}

/// Detect whether the current process is running inside Windows Subsystem for Linux (WSL).
pub fn is_wsl() -> bool {
    if std::env::var_os("WSL_DISTRO_NAME").is_some() || std::env::var_os("WSL_INTEROP").is_some() {
        return true;
    }
    if let Ok(version) = fs::read_to_string("/proc/version") {
        let lower = version.to_ascii_lowercase();
        if lower.contains("microsoft") || lower.contains("wsl") {
            return true;
        }
    }
    false
}

/// Expand leading `~` or `~/...` against the current user's home directory.
pub fn expand_tilde(path: &Path) -> PathBuf {
    match dirs::home_dir() {
        Some(home) => expand_tilde_with_home(path, &home),
        None => path.to_path_buf(),
    }
}

pub fn expand_tilde_with_home(path: &Path, home: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if s == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = s.strip_prefix("~/") {
        return home.join(rest);
    }
    path.to_path_buf()
}

/// Convert a path under `$HOME` to `~/...` for portable SSH config output.
pub fn compact_tilde(path: &Path) -> String {
    match dirs::home_dir() {
        Some(home) => compact_tilde_with_home(path, &home),
        None => path.display().to_string(),
    }
}

pub fn compact_tilde_with_home(path: &Path, home: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        if rel.as_os_str().is_empty() {
            "~".to_string()
        } else {
            format!("~/{}", rel.display())
        }
    } else {
        path.display().to_string()
    }
}

/// Compare two paths after canonicalizing existing paths (or existing parent directories).
pub fn normalize_compare_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    path.to_path_buf()
}

/// Format a path argument for OpenSSH config (quoting if it contains whitespace).
pub fn format_ssh_path(path: &str) -> String {
    if path.chars().any(char::is_whitespace) {
        format!("\"{}\"", path.replace('"', "\\\""))
    } else {
        path.to_string()
    }
}

/// Ensure a directory exists with restricted permissions (`0700` on Unix).
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create directory: {}", dir.display()))?;
    }
    set_permissions(dir, 0o700)?;
    Ok(())
}

/// Atomically write content to `path` with the requested Unix file mode.
/// On Unix, the temporary file is created directly with `mode` to prevent any
/// permission race window (TOCTOU).
pub fn write_file_atomic(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("Path has no parent directory: {}", path.display()))?;
    if !parent.exists() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory: {}", parent.display()))?;
    }

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    {
        let mut file = create_new_with_mode(&tmp_path, mode)
            .with_context(|| format!("Failed to create temporary file: {}", tmp_path.display()))?;
        file.write_all(content)
            .with_context(|| format!("Failed to write temporary file: {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("Failed to flush temporary file: {}", tmp_path.display()))?;
    }

    set_permissions(&tmp_path, mode)?;

    fs::rename(&tmp_path, path).with_context(|| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to replace {} with temporary file", path.display())
    })?;

    Ok(())
}

/// Atomically write secret material (e.g. an SSH private key) with strict `0600` permissions
/// and ensure the parent directory is `0700`.
pub fn write_secret_file_atomic(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("Path has no parent directory: {}", path.display()))?;
    ensure_private_dir(parent)?;
    write_file_atomic(path, content, 0o600)
}

/// Overwrite a file's bytes with zeros, flush to storage, and remove it.
/// Note: on copy-on-write filesystems or SSDs, zero-overwriting is best-effort;
/// prefer RAM-backed tmpfs or in-memory `ssh-agent` (`agent-load`) whenever possible.
pub fn secure_delete_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }

    if let Ok(meta) = fs::metadata(path)
        && meta.is_file()
    {
        let len = meta.len();
        if len > 0
            && let Ok(mut file) = OpenOptions::new().write(true).open(path)
        {
            let zeros = [0u8; 4096];
            let mut remaining = len;
            let _ = file.seek(SeekFrom::Start(0));
            while remaining > 0 {
                let chunk = (remaining as usize).min(zeros.len());
                if file.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk as u64;
            }
            let _ = file.sync_all();
        }
    }

    fs::remove_file(path).with_context(|| format!("Failed to remove file: {}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn create_new_with_mode(path: &Path, mode: u32) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
}

#[cfg(not(unix))]
fn create_new_with_mode(path: &Path, _mode: u32) -> std::io::Result<fs::File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
pub fn set_permissions(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = fs::Permissions::from_mode(mode);
    fs::set_permissions(path, perms)
        .with_context(|| format!("Failed to set permissions {:o} on {}", mode, path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn set_permissions(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn get_permissions_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
pub fn get_permissions_mode(_path: &Path) -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_tilde_expand_and_compact() {
        let home = Path::new("/home/alice");
        assert_eq!(
            expand_tilde_with_home(Path::new("~/.ssh/bitwarden"), home),
            PathBuf::from("/home/alice/.ssh/bitwarden")
        );
        assert_eq!(
            expand_tilde_with_home(Path::new("~"), home),
            PathBuf::from("/home/alice")
        );
        assert_eq!(
            expand_tilde_with_home(Path::new("/tmp/keys"), home),
            PathBuf::from("/tmp/keys")
        );
        assert_eq!(
            compact_tilde_with_home(Path::new("/home/alice/.ssh/bitwarden/k.pub"), home),
            "~/.ssh/bitwarden/k.pub"
        );
        assert_eq!(
            compact_tilde_with_home(Path::new("/etc/ssh/k.pub"), home),
            "/etc/ssh/k.pub"
        );
    }

    #[test]
    fn test_format_ssh_path() {
        assert_eq!(
            format_ssh_path("~/.ssh/bitwarden/my-key.pub"),
            "~/.ssh/bitwarden/my-key.pub"
        );
        assert_eq!(
            format_ssh_path("/tmp/my dir/my key.pub"),
            "\"/tmp/my dir/my key.pub\""
        );
    }

    #[test]
    fn test_write_secret_and_secure_delete() {
        let tmp = TempDir::new().unwrap();
        let secret_path = tmp.path().join("priv").join("id_test");
        write_secret_file_atomic(&secret_path, b"SECRET_MATERIAL\n").unwrap();
        assert!(secret_path.exists());
        assert_eq!(get_permissions_mode(&secret_path), Some(0o600));
        assert_eq!(
            get_permissions_mode(secret_path.parent().unwrap()),
            Some(0o700)
        );

        secure_delete_file(&secret_path).unwrap();
        assert!(!secret_path.exists());
    }
}
