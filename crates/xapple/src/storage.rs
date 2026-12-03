use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context, Result};
use tempfile::NamedTempFile;

pub(super) struct Storage {
    config: PathBuf,
    exports: PathBuf,
}

impl Storage {
    pub fn for_user() -> Result<Self> {
        let home = dirs::home_dir().context("Find home directory for xapple caches")?;
        Ok(Self::from_home(&home))
    }

    pub fn from_home(home: &Path) -> Self {
        Self {
            config: home.join(".config/enyo/xapple"),
            exports: home.join(".cache/enyo/xapple"),
        }
    }

    pub fn export_path(&self, uuid: &str) -> Result<PathBuf> {
        validate_uuid(uuid)?;
        Ok(self.exports.join(uuid))
    }

    /// Create the cache directory holding decrypted files for `uuid`.
    ///
    /// Decrypted backups are private data, so the directory is restricted to the
    /// current user even when an older version created it with looser permissions.
    pub fn ensure_export_dir(&self, uuid: &str) -> Result<PathBuf> {
        let path = self.export_path(uuid)?;
        for dir in [&self.exports, &path] {
            create_private_dir(dir)?;
            restrict_permissions(dir)?;
        }
        Ok(path)
    }

    fn password_path(&self, uuid: &str) -> Result<PathBuf> {
        validate_uuid(uuid)?;
        Ok(self.config.join(format!(".{uuid}")))
    }

    pub fn read_password(&self, uuid: &str) -> Result<Option<String>> {
        let path = self.password_path(uuid)?;
        match fs::read_to_string(&path) {
            Ok(password) => Ok(Some(password)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => {
                Err(error).with_context(|| format!("Read password cache {}", path.display()))
            }
        }
    }

    pub fn save_password(&self, uuid: &str, password: &str) -> Result<()> {
        let path = self.password_path(uuid)?;
        create_private_dir(&self.config)?;
        restrict_permissions(&self.config)?;
        // NamedTempFile creates a private file (0600 on Unix) and replaces the cache atomically.
        let mut file = NamedTempFile::new_in(&self.config)?;
        file.write_all(password.as_bytes())?;
        file.persist(&path)
            .with_context(|| format!("Save cache {}", path.display()))?;
        Ok(())
    }
}

/// Create `path` and any missing parent directories, readable only by the current user.
pub(super) fn create_private_dir(path: &Path) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .with_context(|| format!("Create directory {}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("Restrict permissions on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path).with_context(|| format!("Create directory {}", path.display()))?;
    Ok(())
}

/// Tighten an existing directory that may have been created by an older version.
fn restrict_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("Restrict permissions on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn validate_uuid(uuid: &str) -> Result<()> {
    ensure!(
        super::is_relative_path(uuid) && Path::new(uuid).components().count() == 1,
        "Invalid backup UUID for cache path"
    );
    Ok(())
}
