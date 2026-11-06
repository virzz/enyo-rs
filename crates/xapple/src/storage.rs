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
        fs::create_dir_all(&self.config).context("Create xapple config directory")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.config, fs::Permissions::from_mode(0o700))?;
        }
        // NamedTempFile creates a private file (0600 on Unix) and replaces the cache atomically.
        let mut file = NamedTempFile::new_in(&self.config)?;
        file.write_all(password.as_bytes())?;
        file.persist(&path)
            .with_context(|| format!("Save cache {}", path.display()))?;
        Ok(())
    }
}

fn validate_uuid(uuid: &str) -> Result<()> {
    ensure!(
        super::is_relative_path(uuid) && Path::new(uuid).components().count() == 1,
        "Invalid backup UUID for cache path"
    );
    Ok(())
}
