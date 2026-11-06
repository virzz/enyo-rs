//! @about: Export files from iOS backups using crabapple

use std::{
    fs::{self, File},
    io,
    path::{Component, Path, PathBuf},
};

use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use comfy_table::Table;
use crabapple::backup::models::file::BackupFileEntry;
use crabapple::backup::models::manifest::manifest_plist::ManifestData;
use crabapple::error::BackupError;
use crabapple::{Authentication, Backup};
use enyo_core::Action;

mod backups;
mod storage;

#[derive(Parser)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct Cmd {
    #[command(subcommand)]
    command: Option<SubCmd>,

    /// Device backup directory or UUID prefix from `xapple backups`
    #[arg(required = true)]
    backup: Option<PathBuf>,

    /// Inspect metadata, list files, or export (defaults to info without --output)
    #[arg(value_enum)]
    operation: Option<Operation>,

    /// Also export selected cached files to this new directory
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Backup password; uses cached password or prompts without echo if omitted
    #[arg(
        short,
        long,
        env = "XAPPLE_PASSWORD",
        hide_env_values = true,
        conflicts_with = "key"
    )]
    password: Option<String>,

    /// Pre-derived decryption key in hexadecimal
    #[arg(long, env = "XAPPLE_KEY", hide_env_values = true)]
    key: Option<String>,

    /// Export only AppDomain* data, including app groups and plugins
    #[arg(long, conflicts_with = "sys")]
    app: bool,

    /// Export system data from all non-AppDomain* domains
    #[arg(long, conflicts_with = "app")]
    sys: bool,

    /// Export only this exact domain, e.g. HomeDomain or AppDomain-com.example.app
    #[arg(long)]
    domain: Option<String>,

    /// Export only this relative file or directory within each selected domain
    #[arg(long)]
    path: Option<PathBuf>,
}

#[derive(Subcommand)]
enum SubCmd {
    /// List iOS backups in the system's standard backup directories
    Backups,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Operation {
    Info,
    List,
    Export,
}

struct FileListEntry {
    file_id: String,
    domain: String,
    relative_path: String,
    size: u64,
}

impl Action for Cmd {
    async fn execute(&self) -> Result<()> {
        match self.command {
            Some(SubCmd::Backups) => backups::list()?,
            None => match self.selected_operation()? {
                Operation::Info => backups::info(&self.backup_path()?)?,
                Operation::List => self.list_files()?,
                Operation::Export => {
                    let (count, output) = self.export(&storage::Storage::for_user()?)?;
                    println!("Exported {count} files to {}", output.display());
                }
            },
        }
        Ok(())
    }
}

impl Cmd {
    fn selected_operation(&self) -> Result<Operation> {
        let operation = self.operation.unwrap_or(if self.output.is_some() {
            Operation::Export
        } else {
            Operation::Info
        });
        ensure!(
            self.output.is_none() || operation == Operation::Export,
            "--output is only supported for export"
        );
        Ok(operation)
    }

    fn backup_path(&self) -> Result<PathBuf> {
        let input = self.backup.as_ref().expect("clap requires backup selector");
        backups::resolve_backup(input, &backups::default_backup_roots())
    }

    fn open_backup_with_storage(
        &self,
        prompt: impl FnOnce() -> io::Result<String>,
        storage: &storage::Storage,
    ) -> Result<Backup> {
        let path = self.backup_path()?;
        let metadata = ManifestData::from_plist(path.join("Manifest.plist"))
            .with_context(|| format!("Read backup metadata {}", path.display()))?;
        let uuid = &metadata.lockdown.unique_device_id;
        let open = |auth: &Authentication| {
            Backup::open(&path, auth).with_context(|| format!("Open backup {}", path.display()))
        };
        if let Some(key) = &self.key {
            return open(&Authentication::DerivedKey(key.clone()));
        }
        if let Some(password) = &self.password {
            let backup = open(&Authentication::Password(password.clone()))?;
            storage.save_password(uuid, password)?;
            return Ok(backup);
        }
        if !metadata.is_encrypted {
            return open(&Authentication::None);
        }
        if let Some(password) = storage.read_password(uuid)? {
            match Backup::open(&path, &Authentication::Password(password)) {
                Ok(backup) => return Ok(backup),
                Err(BackupError::PasswordOrKeyIncorrect) => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("Open backup {}", path.display()))
                }
            }
        }
        let password = prompt().context("Read backup password")?;
        let backup = open(&Authentication::Password(password.clone()))?;
        storage.save_password(uuid, &password)?;
        Ok(backup)
    }

    fn matches_scope(&self, domain: &str) -> bool {
        (!self.app || domain.starts_with("AppDomain"))
            && (!self.sys || !domain.starts_with("AppDomain"))
    }

    fn matches_filters(&self, domain: &str, path: &str) -> bool {
        self.matches_scope(domain)
            && self.domain.as_ref().is_none_or(|filter| filter == domain)
            && self
                .path
                .as_ref()
                .is_none_or(|filter| Path::new(path).starts_with(filter))
    }

    fn file_list(
        &self,
        storage: &storage::Storage,
        prompt: impl FnOnce() -> io::Result<String>,
    ) -> Result<Vec<FileListEntry>> {
        let (mut files, _) = self.ensure_cache(storage, prompt)?;
        files.retain(|entry| self.matches_filters(&entry.domain, &entry.relative_path));
        Ok(files)
    }

    fn ensure_cache(
        &self,
        storage: &storage::Storage,
        prompt: impl FnOnce() -> io::Result<String>,
    ) -> Result<(Vec<FileListEntry>, PathBuf)> {
        let path = self.backup_path()?;
        let metadata = ManifestData::from_plist(path.join("Manifest.plist"))
            .with_context(|| format!("Read backup metadata {}", path.display()))?;
        let uuid = &metadata.lockdown.unique_device_id;
        let cache = storage.export_path(uuid)?;
        let mut prompt = Some(prompt);
        let mut source = None;
        let mut entries =
            if cache.join("Manifest.plist").is_file() && cache.join("Manifest.db").is_file() {
                let backup = Backup::open(&cache, &Authentication::None)
                    .with_context(|| format!("Open decrypted backup {}", cache.display()))?;
                regular_entries(&backup)?
            } else {
                let backup = self.open_backup_with_storage(prompt.take().unwrap(), storage)?;
                let entries = regular_entries(&backup)?;
                fs::create_dir_all(&cache)?;
                let mut database = tempfile::NamedTempFile::new_in(&cache)?;
                io::copy(&mut File::open(backup.manifest_db_path())?, &mut database)?;
                database
                    .persist(cache.join("Manifest.db"))
                    .context("Cache decrypted Manifest.db")?;
                let mut manifest = plist::Value::from_file(path.join("Manifest.plist"))?;
                let fields = manifest
                    .as_dictionary_mut()
                    .expect("validated backup manifest is a dictionary");
                fields.insert("IsEncrypted".into(), plist::Value::Boolean(false));
                fields.remove("BackupKeyBag");
                fields.remove("ManifestKey");
                let mut file = tempfile::NamedTempFile::new_in(&cache)?;
                manifest.to_writer_binary(&mut file)?;
                file.persist(cache.join("Manifest.plist"))?;
                source = Some(backup);
                entries
            };
        entries.retain(|entry| self.matches_scope(&entry.domain));
        if entries.iter().any(|entry| !is_cached(&cache, entry)) {
            let backup = match source {
                Some(backup) => backup,
                None => self.open_backup_with_storage(prompt.take().unwrap(), storage)?,
            };
            export_backup(&backup, &entries, &cache)?;
        }
        let files: Vec<_> = entries
            .into_iter()
            .map(|entry| FileListEntry {
                file_id: entry.file_id,
                domain: entry.domain,
                relative_path: entry.relative_path,
                size: entry.metadata.size,
            })
            .collect();
        Ok((files, cache))
    }

    fn list_files(&self) -> Result<()> {
        let files = self.file_list(&storage::Storage::for_user()?, || {
            rpassword::prompt_password("Backup password: ")
        })?;
        let mut table = Table::new();
        table.set_header(["File ID", "Domain", "Path", "Size"]);
        for entry in files {
            table.add_row([
                entry.file_id,
                entry.domain,
                entry.relative_path,
                entry.size.to_string(),
            ]);
        }
        println!("{table}");
        Ok(())
    }

    fn export(&self, storage: &storage::Storage) -> Result<(usize, PathBuf)> {
        let (mut files, cache) =
            self.ensure_cache(storage, || rpassword::prompt_password("Backup password: "))?;
        let Some(output) = &self.output else {
            return Ok((files.len(), cache));
        };
        files.retain(|entry| self.matches_filters(&entry.domain, &entry.relative_path));
        ensure!(!files.is_empty(), "No files match the export filters");
        fs::create_dir(output)
            .with_context(|| format!("Create new output directory {}", output.display()))?;
        for entry in &files {
            let relative = relative_file_path(&entry.domain, &entry.relative_path)?;
            let destination = output.join(&relative);
            fs::create_dir_all(destination.parent().expect("export path has a domain"))?;
            let mut reader = File::open(cache.join(&entry.file_id[..2]).join(&entry.file_id))?;
            let mut file = File::create_new(&destination)?;
            io::copy(&mut reader, &mut file)
                .with_context(|| format!("Export cached file to {}", destination.display()))?;
        }
        Ok((files.len(), output.clone()))
    }
}

fn regular_entries(backup: &Backup) -> Result<Vec<BackupFileEntry>> {
    Ok(backup
        .entries()
        .context("Read backup file entries")?
        .into_iter()
        .filter(|entry| entry.flags == 1 && entry.metadata.mode & 0o170000 == 0o100000)
        .collect())
}

fn relative_file_path(domain: &str, path: &str) -> Result<PathBuf> {
    ensure!(
        Path::new(domain).components().count() == 1
            && is_relative_path(domain)
            && is_relative_path(path),
        "Invalid backup export path: {domain}/{path}"
    );
    Ok(Path::new(domain).join(path))
}

fn is_cached(cache: &Path, entry: &BackupFileEntry) -> bool {
    // Files are published atomically only after the entire stream is read.
    // Manifest sizes can differ from the actual snapshot (e.g. live SQLite files).
    cache.join(entry.source()).is_file()
}

fn export_backup(backup: &Backup, entries: &[BackupFileEntry], output: &Path) -> Result<()> {
    fs::create_dir_all(output)?;
    for entry in entries {
        if is_cached(output, entry) {
            continue;
        }
        // Native file IDs avoid collisions between case-sensitive iOS paths on macOS.
        let destination = output.join(entry.source());
        let export = || -> Result<()> {
            let parent = destination.parent().expect("file ID has a shard directory");
            fs::create_dir_all(parent)?;
            let mut file = tempfile::NamedTempFile::new_in(parent)?;
            // Empty backup files may have no ciphertext to decrypt.
            if entry.metadata.size != 0 {
                if backup.is_encrypted() {
                    let mut reader = backup.decrypt_entry_stream(entry)?;
                    io::copy(&mut reader, &mut file)?;
                } else {
                    let mut reader = File::open(backup.backup_path.join(entry.source()))?;
                    io::copy(&mut reader, &mut file)?;
                }
            }
            file.persist(&destination)?;
            Ok(())
        };
        export().with_context(|| format!("Cache {}/{}", entry.domain, entry.relative_path))?;
    }
    Ok(())
}

fn is_relative_path(value: &str) -> bool {
    !value.is_empty()
        && Path::new(value)
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

#[cfg(test)]
mod tests;
