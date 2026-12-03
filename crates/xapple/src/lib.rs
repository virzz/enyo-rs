//! @about: Export files from iOS backups using crabapple

use std::{
    fs::{self, File},
    io::{self, IsTerminal, Write},
    path::{Component, Path, PathBuf},
    time::UNIX_EPOCH,
};

use anyhow::{anyhow, ensure, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use comfy_table::Table;
use crabapple::backup::crypto::AesCbcDecryptReader;
use crabapple::backup::models::file::BackupFileEntry;
use crabapple::backup::models::keyring::EncryptionKey;
use crabapple::backup::models::manifest::manifest_plist::{Manifest, ManifestData};
use crabapple::backup::models::manifest_db::ManifestDb;
use crabapple::error::BackupError;
use crabapple::{Authentication, Backup};
use enyo_core::Action;
use indicatif::ProgressBar;
use rusqlite::Connection;

mod backups;
mod storage;

/// `Manifest.db` `Files.flags` value of a regular file.
const FLAGS_REGULAR_FILE: u32 = 1;
/// `Manifest.db` `Files.file.mode` bits holding the file type.
const MODE_TYPE_MASK: u64 = 0o170000;
/// `Manifest.db` `Files.file.mode` value of a regular file.
const MODE_REGULAR_FILE: u64 = 0o100000;
/// Cache file recording the source snapshot the decrypted manifest came from.
const SOURCE_STAMP: &str = ".source";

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

    /// Also copy the selected files into this directory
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

impl From<BackupFileEntry> for FileListEntry {
    fn from(entry: BackupFileEntry) -> Self {
        Self {
            file_id: entry.file_id,
            domain: entry.domain,
            relative_path: entry.relative_path,
            size: entry.metadata.size,
        }
    }
}

/// Decrypted manifest and the cache directory it was read from.
struct CachedManifest {
    entries: Vec<BackupFileEntry>,
    path: PathBuf,
    /// Backup opened while rebuilding the cache, reusable for decryption.
    backup: Option<Backup>,
}

#[derive(Debug)]
struct ExportReport {
    /// Number of entries selected by the scope and filters.
    files: usize,
    /// Number of entries that were already present at the output.
    skipped: usize,
    output: PathBuf,
}

impl Action for Cmd {
    async fn execute(&self) -> Result<()> {
        match self.command {
            Some(SubCmd::Backups) => backups::list()?,
            None => match self.selected_operation()? {
                Operation::Info => backups::info(&self.backup_path()?)?,
                Operation::List => self.list_files()?,
                Operation::Export => {
                    let report = self.export(&storage::Storage::for_user()?)?;
                    if report.skipped == 0 {
                        println!(
                            "Exported {} files to {}",
                            report.files,
                            report.output.display()
                        );
                    } else {
                        println!(
                            "Exported {} files to {} ({} already present)",
                            report.files,
                            report.output.display(),
                            report.skipped
                        );
                    }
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
        manifest_db: &Path,
    ) -> Result<Backup> {
        let source = self.backup_path()?;
        let metadata = read_manifest(&source)?;
        let open = |auth: &Authentication| open_backup(&source, auth, manifest_db);
        // Credentials only apply to encrypted backups, so a stale environment
        // variable or a shared shell alias cannot break unencrypted ones.
        if !metadata.is_encrypted {
            return open(&Authentication::None);
        }
        let uuid = &metadata.lockdown.unique_device_id;
        if let Some(key) = &self.key {
            return open(&Authentication::DerivedKey(key.clone()));
        }
        if let Some(password) = &self.password {
            let backup = open(&Authentication::Password(password.clone()))?;
            storage.save_password(uuid, password)?;
            return Ok(backup);
        }
        if let Some(password) = storage.read_password(uuid)? {
            match open(&Authentication::Password(password)) {
                Ok(backup) => return Ok(backup),
                Err(error) if is_wrong_password(&error) => {}
                Err(error) => return Err(error),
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

    /// Entries selected by the scope and filters.
    ///
    /// Only the decrypted manifest is read, so listing never decrypts payload
    /// files and stays cheap even for multi-gigabyte backups.
    fn file_list(
        &self,
        storage: &storage::Storage,
        prompt: impl FnOnce() -> io::Result<String>,
    ) -> Result<Vec<FileListEntry>> {
        let entries = self.cached_manifest(storage, prompt)?.entries;
        Ok(entries
            .into_iter()
            .filter(|entry| self.matches_filters(&entry.domain, &entry.relative_path))
            .map(FileListEntry::from)
            .collect())
    }

    /// Read every in-scope entry, decrypting `Manifest.db` into the cache when the
    /// cached copy is missing or was produced from a different backup snapshot.
    fn cached_manifest(
        &self,
        storage: &storage::Storage,
        prompt: impl FnOnce() -> io::Result<String>,
    ) -> Result<CachedManifest> {
        let source = self.backup_path()?;
        let metadata = read_manifest(&source)?;
        let uuid = &metadata.lockdown.unique_device_id;
        let path = storage.export_path(uuid)?;
        let manifest_db = path.join("Manifest.db");
        let (mut entries, backup) = if cache_is_current(&path, &source) {
            let cached = open_backup(&path, &Authentication::None, &manifest_db)?;
            (regular_entries(&cached)?, None)
        } else {
            // Opening publishes the new `Manifest.db`; only afterwards is the rest of
            // the cache touched, so a wrong password or a malformed backup leaves an
            // existing cache intact.
            let backup = self.open_backup_with_storage(prompt, storage, &manifest_db)?;
            let entries = regular_entries(&backup)?;
            storage.ensure_export_dir(uuid)?;
            clear_cached_files(&path)?;
            write_cached_manifest_plist(&source, &path)?;
            write_source_stamp(&path, &source)?;
            (entries, Some(backup))
        };
        entries.retain(|entry| self.matches_scope(&entry.domain));
        Ok(CachedManifest {
            entries,
            path,
            backup,
        })
    }

    /// Decrypt `entries` into the cache and return how many files were added.
    fn materialize(
        &self,
        storage: &storage::Storage,
        entries: &[BackupFileEntry],
        cache: &Path,
        opened: Option<Backup>,
        prompt: impl FnOnce() -> io::Result<String>,
    ) -> Result<usize> {
        let missing: Vec<BackupFileEntry> = entries
            .iter()
            .filter(|entry| !is_cached(cache, entry))
            .cloned()
            .collect();
        if missing.is_empty() {
            return Ok(0);
        }
        let backup = match opened {
            Some(backup) => backup,
            None => self.open_backup_with_storage(prompt, storage, &cache.join("Manifest.db"))?,
        };
        export_backup(&backup, &missing, cache)?;
        Ok(missing.len())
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

    /// Decrypt the selected files into the cache and, with `--output`, copy them out.
    fn export(&self, storage: &storage::Storage) -> Result<ExportReport> {
        let CachedManifest {
            entries,
            path: cache,
            backup,
        } = self.cached_manifest(storage, || rpassword::prompt_password("Backup password: "))?;
        let selected: Vec<_> = entries
            .into_iter()
            .filter(|entry| self.matches_filters(&entry.domain, &entry.relative_path))
            .collect();
        ensure!(!selected.is_empty(), "No files match the export filters");
        let missing = selected
            .iter()
            .filter(|entry| !is_cached(&cache, entry))
            .count();
        self.materialize(storage, &selected, &cache, backup, || {
            rpassword::prompt_password("Backup password: ")
        })?;
        match &self.output {
            None => Ok(ExportReport {
                files: selected.len(),
                skipped: selected.len() - missing,
                output: cache,
            }),
            Some(output) => copy_to_output(&selected, &cache, output),
        }
    }
}

fn read_manifest(path: &Path) -> Result<ManifestData> {
    ManifestData::from_plist(path.join("Manifest.plist"))
        .with_context(|| format!("Read backup metadata {}", path.display()))
}

/// Whether `error` means the supplied password or derived key is wrong.
fn is_wrong_password(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<BackupError>(),
        Some(BackupError::PasswordOrKeyIncorrect)
    )
}

/// Open `source` and publish its manifest database at `manifest_db`.
///
/// `crabapple::Backup::open` decrypts `Manifest.db` into a fixed path in the system
/// temp directory that every run shares and that is readable by other users. The
/// database is decrypted here instead, straight into the private cache.
fn open_backup(source: &Path, auth: &Authentication, manifest_db: &Path) -> Result<Backup> {
    let manifest = Manifest::from_manifest_data(read_manifest(source)?, auth)
        .with_context(|| format!("Open backup {}", source.display()))?;
    if source.join("Manifest.db") != manifest_db {
        publish_manifest_db(source, manifest_db, &manifest)?;
    }
    let connection = Connection::open(manifest_db)
        .with_context(|| format!("Open manifest database {}", manifest_db.display()))?;
    Ok(Backup {
        backup_path: source.to_path_buf(),
        manifest,
        manifest_db: ManifestDb {
            db_path: manifest_db.to_path_buf(),
            is_temporary: false,
            connection_string: manifest_db.display().to_string(),
            decryption_key: None,
            conn: Some(connection),
        },
    })
}

/// Decrypt (or copy) the backup's `Manifest.db` and publish it at `target`.
fn publish_manifest_db(source: &Path, target: &Path, manifest: &Manifest) -> Result<()> {
    let name = source.join("Manifest.db");
    let mut input =
        File::open(&name).with_context(|| format!("Read manifest database {}", name.display()))?;
    let parent = target
        .parent()
        .expect("manifest database lives in a cache directory");
    storage::create_private_dir(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    if manifest.manifest_data.is_encrypted {
        let raw = manifest
            .manifest_data
            .manifest_key
            .as_ref()
            .context("Encrypted backup has no ManifestKey")?;
        // The first four bytes hold the little-endian protection class, the rest is
        // the RFC 3394 wrapped file key.
        let (class, wrapped) = raw
            .as_ref()
            .split_at_checked(4)
            .context("ManifestKey is too short")?;
        let class = manifest.get_class_key(u32::from_le_bytes(class.try_into()?))?;
        let key = aes_kw::KekAes256::try_from(class.key.as_ref())
            .map_err(|error| anyhow!("ManifestKey is not a 256-bit AES key: {error}"))?
            .unwrap_vec(wrapped)
            .map_err(|error| anyhow!("Unwrap manifest database key: {error}"))?;
        let mut reader = AesCbcDecryptReader::from(&input, &EncryptionKey::from(key))?;
        io::copy(&mut reader, &mut file).context("Decrypt manifest database")?;
    } else {
        io::copy(&mut input, &mut file).context("Copy manifest database")?;
    }
    file.persist(target)
        .with_context(|| format!("Publish manifest database {}", target.display()))?;
    Ok(())
}

fn regular_entries(backup: &Backup) -> Result<Vec<BackupFileEntry>> {
    backup
        .entries()
        .context("Read backup file entries")?
        .into_iter()
        .filter(|entry| {
            entry.flags == FLAGS_REGULAR_FILE
                && entry.metadata.mode & MODE_TYPE_MASK == MODE_REGULAR_FILE
        })
        .map(|entry| {
            // File IDs are SHA-1 hex digests and become cache path components, so
            // anything else would either panic in `BackupFileEntry::source` or
            // escape the cache directory.
            ensure!(
                is_file_id(&entry.file_id),
                "Invalid file ID in Manifest.db: {:?}",
                entry.file_id
            );
            Ok(entry)
        })
        .collect()
}

/// Drop the payload of the previous snapshot, keeping the manifest files that are
/// about to be replaced atomically.
///
/// File IDs stay the same across backups of one device, so a cached payload file
/// may belong to an older snapshot of the very same path.
fn clear_cached_files(cache: &Path) -> Result<()> {
    let entries = match fs::read_dir(cache) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("Read cache {}", cache.display())),
    };
    for entry in entries {
        let entry = entry.with_context(|| format!("Read cache {}", cache.display()))?;
        let name = entry.file_name();
        if name == "Manifest.db" || name == "Manifest.plist" || name == SOURCE_STAMP {
            continue;
        }
        let path = entry.path();
        let cleared = if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        cleared.with_context(|| format!("Clear cached file {}", path.display()))?;
    }
    Ok(())
}

/// Whether `cache` holds a manifest decrypted from the current backup snapshot.
///
/// Caches are keyed by device UUID, so a newer backup of the same device would
/// otherwise reuse stale paths and stale file contents. Source files that are
/// gone are ignored, which keeps the cache usable without the original backup.
fn cache_is_current(cache: &Path, source: &Path) -> bool {
    if !cache.join("Manifest.db").is_file() || !cache.join("Manifest.plist").is_file() {
        return false;
    }
    let Ok(stamp) = fs::read_to_string(cache.join(SOURCE_STAMP)) else {
        return false;
    };
    let stored: Vec<&str> = stamp.lines().collect();
    source_stamp(source)
        .iter()
        .all(|line| stored.contains(&line.as_str()))
}

/// Identity of a backup snapshot: length and modification time of the files that
/// hold it. Both change whenever the device is backed up again.
fn source_stamp(source: &Path) -> Vec<String> {
    ["Manifest.plist", "Manifest.db"]
        .into_iter()
        .filter_map(|name| {
            let metadata = fs::metadata(source.join(name)).ok()?;
            let modified = metadata.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
            Some(format!("{name} {} {}", metadata.len(), modified.as_nanos()))
        })
        .collect()
}

fn write_source_stamp(cache: &Path, source: &Path) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(cache)?;
    file.write_all(source_stamp(source).join("\n").as_bytes())?;
    file.persist(cache.join(SOURCE_STAMP))
        .context("Publish cache source stamp")?;
    Ok(())
}

/// Publish an unencrypted `Manifest.plist` next to the decrypted `Manifest.db`, so
/// later runs can read the file list without the backup password.
fn write_cached_manifest_plist(source: &Path, cache: &Path) -> Result<()> {
    let mut manifest = plist::Value::from_file(source.join("Manifest.plist"))
        .with_context(|| format!("Read backup metadata {}", source.display()))?;
    let fields = manifest
        .as_dictionary_mut()
        .context("Backup Manifest.plist is not a dictionary")?;
    fields.insert("IsEncrypted".into(), plist::Value::Boolean(false));
    // Never keep password-wrapped key material in the cache.
    fields.remove("BackupKeyBag");
    fields.remove("ManifestKey");
    let mut file = tempfile::NamedTempFile::new_in(cache)?;
    manifest
        .to_writer_binary(&mut file)
        .context("Write cached Manifest.plist")?;
    file.persist(cache.join("Manifest.plist"))
        .context("Publish cached Manifest.plist")?;
    Ok(())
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

/// Copy cached files into `output` using the `domain/relativePath` layout.
///
/// Destinations are validated before anything is written, files are published
/// atomically, and files that already exist are left untouched so an interrupted
/// copy can be resumed by running the same command again.
fn copy_to_output(
    entries: &[BackupFileEntry],
    cache: &Path,
    output: &Path,
) -> Result<ExportReport> {
    let targets = entries
        .iter()
        .map(|entry| relative_file_path(&entry.domain, &entry.relative_path))
        .collect::<Result<Vec<_>>>()?;
    storage::create_private_dir(output)
        .with_context(|| format!("Create output directory {}", output.display()))?;
    let mut skipped = 0;
    for (entry, relative) in entries.iter().zip(&targets) {
        let destination = output.join(relative);
        if destination.exists() {
            skipped += 1;
            continue;
        }
        let parent = destination.parent().expect("export path has a domain");
        fs::create_dir_all(parent)
            .with_context(|| format!("Create export directory {}", parent.display()))?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        let mut source = File::open(cache.join(entry.source())).with_context(|| {
            format!(
                "Read cached file for {}/{}",
                entry.domain, entry.relative_path
            )
        })?;
        io::copy(&mut source, &mut file)
            .with_context(|| format!("Export cached file to {}", destination.display()))?;
        file.persist(&destination)
            .with_context(|| format!("Publish exported file {}", destination.display()))?;
    }
    Ok(ExportReport {
        files: entries.len(),
        skipped,
        output: output.to_path_buf(),
    })
}

fn is_cached(cache: &Path, entry: &BackupFileEntry) -> bool {
    // Files are published atomically only after the entire stream is read.
    // Manifest sizes can differ from the actual snapshot (e.g. live SQLite files).
    cache.join(entry.source()).is_file()
}

fn export_backup(backup: &Backup, entries: &[BackupFileEntry], output: &Path) -> Result<()> {
    storage::create_private_dir(output)?;
    let progress = if io::stderr().is_terminal() {
        ProgressBar::new(entries.len() as u64)
    } else {
        ProgressBar::hidden()
    };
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
        progress.inc(1);
    }
    progress.finish_and_clear();
    Ok(())
}

/// `Manifest.db` file IDs are SHA-1 hex digests.
fn is_file_id(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_relative_path(value: &str) -> bool {
    !value.is_empty()
        && Path::new(value)
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

#[cfg(test)]
mod tests;
