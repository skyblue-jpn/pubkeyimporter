use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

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
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}"));

    {
        let mut file = fs::File::create(&tmp_path)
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
}
