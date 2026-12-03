use std::{
    fs, io,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use comfy_table::Table;
use crabapple::backup::models::manifest::manifest_plist::ManifestData;

pub(super) struct DetectedBackup {
    pub path: PathBuf,
    pub manifest: ManifestData,
}

pub(super) fn default_backup_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if cfg!(target_os = "macos") {
        if let Some(home) = dirs::home_dir() {
            roots.push(home.join("Library/Application Support/MobileSync/Backup"));
        }
    } else if cfg!(target_os = "windows") {
        if let Some(home) = dirs::home_dir() {
            roots.push(home.join("Apple/MobileSync/Backup"));
        }
        if let Some(appdata) = dirs::data_dir() {
            roots.push(appdata.join("Apple Computer/MobileSync/Backup"));
        }
    }
    roots
}

pub(super) fn resolve_backup(input: &Path, roots: &[PathBuf]) -> Result<PathBuf> {
    if input.is_dir() || input.components().count() != 1 {
        return Ok(input.to_path_buf());
    }
    let prefix = input.to_string_lossy().to_ascii_lowercase();
    let backups = discover_backups(roots)?;
    let matches: Vec<_> = backups
        .iter()
        .filter(|backup| {
            // Backups are usually stored under their UDID, but a copied or renamed
            // directory still has to be reachable by its own name.
            let name = backup
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            name.starts_with(&prefix)
                || backup
                    .manifest
                    .lockdown
                    .unique_device_id
                    .to_ascii_lowercase()
                    .starts_with(&prefix)
        })
        .collect();
    match matches.as_slice() {
        [] => bail!("No backup matches UUID prefix `{}`", input.display()),
        [backup] => Ok(backup.path.clone()),
        _ => bail!("Multiple backups match UUID prefix `{}`; use a longer prefix or a full backup path:\n{}",
            input.display(), matches.iter().map(|backup| backup.path.display().to_string()).collect::<Vec<_>>().join("\n")),
    }
}

pub(super) fn info(path: &Path) -> Result<()> {
    let manifest = ManifestData::from_plist(path.join("Manifest.plist"))
        .with_context(|| format!("Read backup metadata {}", path.display()))?;
    let device = manifest.lockdown;
    let mut table = Table::new();
    table.set_header(["Field", "Value"]);
    for (field, value) in [
        ("Device", device.device_name),
        ("iOS", device.product_version),
        ("Build", device.build_version),
        ("Product", device.product_type),
        ("Serial", device.serial_number),
        ("UDID", device.unique_device_id),
        (
            "Encrypted",
            if manifest.is_encrypted { "yes" } else { "no" }.into(),
        ),
        ("Applications", manifest.applications.len().to_string()),
        ("Path", path.display().to_string()),
    ] {
        table.add_row([field, &value]);
    }
    println!("{table}");
    Ok(())
}

pub(super) fn discover_backups(roots: &[PathBuf]) -> Result<Vec<DetectedBackup>> {
    let mut backups = Vec::new();
    for root in roots {
        let entries = match fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).with_context(|| format!("Read {}", root.display())),
        };
        for entry in entries {
            let path = entry
                .with_context(|| format!("Read entry in {}", root.display()))?
                .path();
            if !path.is_dir()
                || !path.join("Manifest.plist").is_file()
                || !path.join("Manifest.db").is_file()
            {
                continue;
            }
            match ManifestData::from_plist(path.join("Manifest.plist")) {
                Ok(manifest) => backups.push(DetectedBackup { path, manifest }),
                Err(error) => eprintln!("Skip backup {}: {error}", path.display()),
            }
        }
    }
    backups.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(backups)
}

pub(super) fn list() -> Result<()> {
    let roots = default_backup_roots();
    let backups = discover_backups(&roots)?;
    if backups.is_empty() {
        println!("No iOS backups found in the system's standard backup directories.");
        return Ok(());
    }
    let mut table = Table::new();
    table.set_header(["Device", "iOS", "UDID", "Encrypted", "Path"]);
    for backup in backups {
        let device = backup.manifest.lockdown;
        table.add_row([
            device.device_name,
            device.product_version,
            device.unique_device_id,
            if backup.manifest.is_encrypted {
                "yes"
            } else {
                "no"
            }
            .into(),
            backup.path.display().to_string(),
        ]);
    }
    println!("{table}");
    Ok(())
}
