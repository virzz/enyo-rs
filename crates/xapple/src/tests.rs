use super::backups::{discover_backups, resolve_backup};
use super::*;
use plist::{Dictionary, Uid, Value};
use rusqlite::{params, Connection};
use tempfile::TempDir;

fn dictionary(items: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    Value::Dictionary(Dictionary::from_iter(items))
}

fn backup_fixture() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let lockdown = dictionary(
        [
            "BuildVersion",
            "DeviceName",
            "ProductType",
            "ProductVersion",
            "SerialNumber",
            "UniqueDeviceID",
        ]
        .map(|key| (key, Value::String("test".into()))),
    );
    dictionary([
        ("IsEncrypted", Value::Boolean(false)),
        ("Lockdown", lockdown),
        ("Applications", dictionary([])),
    ])
    .to_file_binary(dir.path().join("Manifest.plist"))
    .unwrap();

    let db = Connection::open(dir.path().join("Manifest.db")).unwrap();
    db.execute_batch(
        "CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)",
    )
    .unwrap();
    for (index, domain, path, flags, mode, content) in [
        (
            0,
            "HomeDomain",
            "Library/notes.txt",
            1,
            0o100644,
            b"notes".as_slice(),
        ),
        (
            1,
            "MediaDomain",
            "Library/photo.jpg",
            1,
            0o100644,
            b"photo".as_slice(),
        ),
        (2, "HomeDomain", "Library", 2, 0o040755, b"".as_slice()),
        (3, "HomeDomain", "Library/link", 4, 0o120777, b"".as_slice()),
        (
            4,
            "HomeDomain",
            "LibraryExtra/other.txt",
            1,
            0o100644,
            b"other".as_slice(),
        ),
    ] {
        let file_id = format!("{index:040x}");
        let mut fields = Dictionary::new();
        for key in [
            "LastModified",
            "Flags",
            "GroupID",
            "LastStatusChange",
            "Birth",
            "InodeNumber",
            "ProtectionClass",
        ] {
            fields.insert(key.into(), Value::Integer(0.into()));
        }
        fields.insert("Size".into(), Value::Integer((content.len() as u64).into()));
        fields.insert("Mode".into(), Value::Integer((mode as u64).into()));
        let metadata = dictionary([
            ("$top", dictionary([("root", Value::Uid(Uid::new(1)))])),
            (
                "$objects",
                Value::Array(vec![
                    Value::String("$null".into()),
                    Value::Dictionary(fields),
                ]),
            ),
        ]);
        let mut blob = Vec::new();
        metadata.to_writer_binary(&mut blob).unwrap();
        db.execute(
            "INSERT INTO Files VALUES (?1, ?2, ?3, ?4, ?5)",
            params![file_id, domain, path, flags, blob],
        )
        .unwrap();
        if flags == 1 {
            fs::create_dir_all(dir.path().join(&file_id[..2])).unwrap();
            fs::write(dir.path().join(&file_id[..2]).join(file_id), content).unwrap();
        }
    }
    dir
}

fn command(backup: &Path, output: &Path) -> Cmd {
    Cmd::try_parse_from([
        "xapple".as_ref(),
        backup.as_os_str(),
        "-o".as_ref(),
        output.as_os_str(),
    ])
    .unwrap()
}

#[test]
fn backups_subcommand_does_not_require_export_arguments() {
    let cmd = Cmd::try_parse_from(["xapple", "backups"]).unwrap();
    assert!(matches!(cmd.command, Some(SubCmd::Backups)));
    assert!(Cmd::try_parse_from(["xapple"]).is_err());
    assert!(Cmd::try_parse_from(["xapple", "/backup"]).is_ok());
    assert!(Cmd::try_parse_from(["xapple", "backups", "-o", "/output"]).is_err());
}

#[test]
fn parses_backup_info_and_file_list_without_output() {
    for (name, expected) in [("info", Operation::Info), ("list", Operation::List)] {
        let cmd = Cmd::try_parse_from(["xapple", "00008110", name]).unwrap();
        assert_eq!(cmd.operation, Some(expected));
        assert!(cmd.output.is_none());
        assert!(
            Cmd::try_parse_from(["xapple", "00008110", name, "-o", "/output"])
                .unwrap()
                .selected_operation()
                .is_err()
        );
    }
    assert!(Cmd::try_parse_from(["xapple", "00008110", "unknown"]).is_err());
}

#[test]
fn export_defaults_to_uuid_cache_directory_and_accepts_output_override() {
    let cmd = Cmd::try_parse_from(["xapple", "00008110", "export"]).unwrap();
    assert_eq!(cmd.selected_operation().unwrap(), Operation::Export);
    assert!(cmd.output.is_none());
    let cmd = Cmd::try_parse_from(["xapple", "00008110", "export", "-o", "/custom"]).unwrap();
    assert_eq!(cmd.output.unwrap(), Path::new("/custom"));
}

#[test]
fn exports_backup_into_default_cache_without_overwriting_existing_export() {
    let fixture = backup_fixture();
    let home = tempfile::tempdir().unwrap();
    let storage = storage::Storage::from_home(home.path());
    let cmd = Cmd::try_parse_from([
        "xapple".as_ref(),
        fixture.path().as_os_str(),
        "export".as_ref(),
    ])
    .unwrap();
    let (count, output) = cmd.export(&storage).unwrap();
    assert_eq!(count, 3);
    assert_eq!(output, home.path().join(".cache/enyo/xapple/test"));
    assert_eq!(
        fs::read(output.join("00").join(format!("{:040x}", 0))).unwrap(),
        b"notes"
    );
    assert_eq!(cmd.export(&storage).unwrap(), (3, output.clone()));
    assert!(output.join("Manifest.db").is_file());
    assert!(!Backup::open(&output, &Authentication::None)
        .unwrap()
        .is_encrypted());
    assert!(!home.path().join(".config/enyo/xapple/.test.list").exists());
    assert!(storage.read_password("test").unwrap().is_none());
}

#[test]
fn password_cache_roundtrips_exact_password_and_restricts_permissions() {
    let home = tempfile::tempdir().unwrap();
    let storage = storage::Storage::from_home(home.path());
    assert!(storage.read_password("uuid").unwrap().is_none());
    storage.save_password("uuid", " secret\n").unwrap();
    assert_eq!(
        storage.read_password("uuid").unwrap().as_deref(),
        Some(" secret\n")
    );
    let path = home.path().join(".config/enyo/xapple/.uuid");
    assert_eq!(fs::read_to_string(&path).unwrap(), " secret\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    storage.save_password("uuid", "replacement").unwrap();
    assert_eq!(
        storage.read_password("uuid").unwrap().as_deref(),
        Some("replacement")
    );
    assert!(storage.save_password("../outside", "secret").is_err());
}

#[test]
fn resolves_uuid_prefix_and_rejects_missing_or_ambiguous_matches() {
    let root = tempfile::tempdir().unwrap();
    let roots = [root.path().to_path_buf()];
    for (name, uuid) in [("device-a", "AABB-001"), ("device-b", "AABB-002")] {
        let fixture = backup_fixture();
        let path = root.path().join(name);
        fs::rename(fixture.path(), &path).unwrap();
        let manifest_path = path.join("Manifest.plist");
        let mut manifest = Value::from_file(&manifest_path).unwrap();
        manifest
            .as_dictionary_mut()
            .unwrap()
            .get_mut("Lockdown")
            .unwrap()
            .as_dictionary_mut()
            .unwrap()
            .insert("UniqueDeviceID".into(), Value::String(uuid.into()));
        manifest.to_file_binary(manifest_path).unwrap();
    }
    assert_eq!(
        resolve_backup(Path::new("aabb-001"), &roots).unwrap(),
        root.path().join("device-a")
    );
    assert!(resolve_backup(Path::new("AABB"), &roots)
        .unwrap_err()
        .to_string()
        .contains("Multiple backups"));
    assert!(resolve_backup(Path::new("unknown"), &roots)
        .unwrap_err()
        .to_string()
        .contains("No backup"));
    let path = root.path().join("device-b");
    assert_eq!(resolve_backup(&path, &[]).unwrap(), path);
}

#[test]
fn file_list_reads_cached_manifest_database_without_reopening_source() {
    let fixture = backup_fixture();
    let home = tempfile::tempdir().unwrap();
    let storage = storage::Storage::from_home(home.path());
    let mut cmd = command(fixture.path(), &home.path().join("unused"));
    cmd.domain = Some("HomeDomain".into());
    cmd.path = Some("Library".into());
    let files = cmd
        .file_list(&storage, || panic!("Unencrypted backup must not prompt"))
        .unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].relative_path, "Library/notes.txt");
    let cached_files = home.path().join(".cache/enyo/xapple/test");
    assert_eq!(
        fs::read(cached_files.join("00").join(format!("{:040x}", 1))).unwrap(),
        b"photo"
    );
    assert_eq!(
        fs::read(cached_files.join("00").join(format!("{:040x}", 4))).unwrap(),
        b"other"
    );
    assert!(!home.path().join(".config/enyo/xapple/.test.list").exists());
    assert!(cached_files.join("Manifest.db").is_file());
    assert!(cached_files.join("Manifest.plist").is_file());
    fs::remove_file(fixture.path().join("Manifest.db")).unwrap();
    fs::remove_dir_all(fixture.path().join("00")).unwrap();
    // Supplying a password for this unencrypted backup would fail if it were reopened.
    cmd.password = Some("must-not-be-used".into());
    cmd.domain = None;
    cmd.path = None;
    assert_eq!(
        cmd.file_list(&storage, || panic!("Cache hits must not prompt"))
            .unwrap()
            .len(),
        3
    );
    let db = Connection::open(cached_files.join("Manifest.db")).unwrap();
    let new_path = "Library/new.txt";
    db.execute(
        "UPDATE Files SET relativePath = ?1 WHERE relativePath = 'Library/notes.txt'",
        [new_path],
    )
    .unwrap();
    db.close().unwrap();
    let files = cmd
        .file_list(&storage, || panic!("Cached backup must not prompt"))
        .unwrap();
    assert_eq!(files.len(), 3);
    assert!(files.iter().any(|file| file.relative_path == new_path));
    assert_eq!(
        fs::read(cached_files.join("00").join(format!("{:040x}", 0))).unwrap(),
        b"notes"
    );
}

#[test]
fn caches_case_colliding_logical_paths_as_distinct_file_ids() {
    let fixture = backup_fixture();
    let db = Connection::open(fixture.path().join("Manifest.db")).unwrap();
    let file_id = format!("{:040x}", 5);
    db.execute("INSERT INTO Files SELECT ?1, domain, 'Library/Notes.txt', flags, file FROM Files WHERE relativePath = 'Library/notes.txt'", [&file_id]).unwrap();
    db.close().unwrap();
    fs::write(fixture.path().join("00").join(&file_id), b"UPPER").unwrap();
    let home = tempfile::tempdir().unwrap();
    let storage = storage::Storage::from_home(home.path());
    let cmd = command(fixture.path(), &home.path().join("unused"));
    let files = cmd
        .file_list(&storage, || panic!("Unencrypted backup must not prompt"))
        .unwrap();
    assert_eq!(files.len(), 4);
    assert!(files
        .iter()
        .any(|entry| entry.relative_path == "Library/notes.txt"));
    assert!(files
        .iter()
        .any(|entry| entry.relative_path == "Library/Notes.txt"));
    let cache = storage.export_path("test").unwrap();
    assert_eq!(
        fs::read(cache.join("00").join(format!("{:040x}", 0))).unwrap(),
        b"notes"
    );
    assert_eq!(fs::read(cache.join("00").join(file_id)).unwrap(), b"UPPER");
}

#[test]
fn app_and_system_scopes_limit_materialization_and_accumulate_in_one_cache() {
    let fixture = backup_fixture();
    let db = Connection::open(fixture.path().join("Manifest.db")).unwrap();
    for (id, domain) in [
        (5, "AppDomain-com.example.app"),
        (6, "AppDomainGroup-group.example.app"),
        (7, "AppDomainPlugin-com.example.plugin"),
        (8, "SysContainerDomain-com.apple.example"),
    ] {
        let file_id = format!("{id:040x}");
        db.execute("INSERT INTO Files SELECT ?1, ?2, relativePath, flags, file FROM Files WHERE domain = 'HomeDomain' AND relativePath = 'Library/notes.txt'", params![file_id, domain]).unwrap();
        fs::write(fixture.path().join("00").join(file_id), b"notes").unwrap();
    }
    db.close().unwrap();
    let home = tempfile::tempdir().unwrap();
    let storage = storage::Storage::from_home(home.path());
    let output = home.path().join("app-export");
    let mut cmd = command(fixture.path(), &output);
    cmd.app = true;
    assert_eq!(cmd.export(&storage).unwrap().0, 3);
    assert!(output
        .join("AppDomain-com.example.app/Library/notes.txt")
        .is_file());
    assert!(!output.join("HomeDomain").exists());
    let cache = storage.export_path("test").unwrap();
    assert!(cache.join("00").join(format!("{:040x}", 5)).is_file());
    assert!(!cache.join("00").join(format!("{:040x}", 0)).exists());
    assert!(!cache.join("00").join(format!("{:040x}", 8)).exists());
    assert!(cmd
        .file_list(&storage, || panic!("App cache already complete"))
        .unwrap()
        .iter()
        .all(|file| file.domain.starts_with("AppDomain")));

    cmd.output = None;
    cmd.app = false;
    cmd.sys = true;
    assert_eq!(cmd.export(&storage).unwrap().0, 4);
    assert!(cache.join("00").join(format!("{:040x}", 5)).is_file());
    assert!(cache.join("00").join(format!("{:040x}", 8)).is_file());
    assert!(cmd
        .file_list(&storage, || panic!("System cache already complete"))
        .unwrap()
        .iter()
        .all(|file| !file.domain.starts_with("AppDomain")));
    cmd.sys = false;
    cmd.password = Some("must-not-be-used".into());
    assert_eq!(cmd.export(&storage).unwrap().0, 7);
    assert!(Cmd::try_parse_from(["xapple", "uuid", "list", "--app", "--sys"]).is_err());
}

#[test]
fn exports_empty_encrypted_files_without_reading_ciphertext() {
    let fixture = backup_fixture();
    let mut backup = Backup::open(fixture.path(), &Authentication::None).unwrap();
    let mut entry = regular_entries(&backup).unwrap().remove(0);
    entry.metadata.size = 0;
    fs::remove_file(fixture.path().join(entry.source())).unwrap();
    backup.manifest.manifest_data.is_encrypted = true;
    let target = tempfile::tempdir().unwrap();
    let output = target.path().join("cache");
    export_backup(&backup, &[entry.clone()], &output).unwrap();
    assert_eq!(fs::metadata(output.join(entry.source())).unwrap().len(), 0);
}

#[test]
fn interrupted_materialization_keeps_manifest_and_resumes_missing_files() {
    let fixture = backup_fixture();
    let home = tempfile::tempdir().unwrap();
    let storage = storage::Storage::from_home(home.path());
    let cmd = command(fixture.path(), &home.path().join("unused"));
    fs::remove_file(fixture.path().join("00").join(format!("{:040x}", 1))).unwrap();
    assert!(cmd
        .file_list(&storage, || panic!("Unencrypted backup must not prompt"))
        .is_err());
    assert!(!home.path().join(".config/enyo/xapple/.test.list").exists());
    let cache = storage.export_path("test").unwrap();
    assert!(cache.join("Manifest.db").is_file());
    assert!(cache.join("Manifest.plist").is_file());
    assert!(cache.join("00").join(format!("{:040x}", 0)).is_file());
    assert!(!cache.join("00").join(format!("{:040x}", 1)).exists());
    fs::write(
        fixture.path().join("00").join(format!("{:040x}", 1)),
        b"photo",
    )
    .unwrap();
    assert_eq!(
        cmd.file_list(&storage, || panic!("Unencrypted backup must not prompt"))
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        fs::read(cache.join("00").join(format!("{:040x}", 1))).unwrap(),
        b"photo"
    );
}

#[test]
fn discovers_backup_metadata_across_roots_without_opening_database() {
    let root = tempfile::tempdir().unwrap();
    let other_root = tempfile::tempdir().unwrap();
    for (parent, name, encrypted) in [
        (root.path(), "device-b", false),
        (other_root.path(), "device-a", true),
    ] {
        let fixture = backup_fixture();
        let backup = parent.join(name);
        fs::create_dir(&backup).unwrap();
        let mut manifest = Value::from_file(fixture.path().join("Manifest.plist")).unwrap();
        if encrypted {
            let fields = manifest.as_dictionary_mut().unwrap();
            fields.insert("IsEncrypted".into(), Value::Boolean(true));
            fields.insert("BackupKeyBag".into(), Value::Data(Vec::new()));
            fields.insert("ManifestKey".into(), Value::Data(Vec::new()));
        }
        manifest
            .to_file_binary(backup.join("Manifest.plist"))
            .unwrap();
        // Discovery must not query or decrypt the database.
        fs::write(backup.join("Manifest.db"), b"not an opened database").unwrap();
    }
    fs::create_dir(root.path().join("unrelated")).unwrap();
    let incomplete = root.path().join("incomplete");
    fs::create_dir(&incomplete).unwrap();
    fs::write(incomplete.join("Manifest.plist"), b"incomplete").unwrap();
    let corrupt = root.path().join("corrupt");
    fs::create_dir(&corrupt).unwrap();
    fs::write(corrupt.join("Manifest.plist"), b"invalid plist").unwrap();
    fs::write(corrupt.join("Manifest.db"), b"").unwrap();

    let backups = discover_backups(&[
        root.path().to_path_buf(),
        other_root.path().to_path_buf(),
        root.path().join("missing"),
    ])
    .unwrap();
    assert_eq!(backups.len(), 2);
    assert!(backups.windows(2).all(|pair| pair[0].path < pair[1].path));
    assert!(backups
        .iter()
        .all(|backup| backup.manifest.lockdown.device_name == "test"));
    assert_eq!(
        backups
            .iter()
            .filter(|backup| backup.manifest.is_encrypted)
            .count(),
        1
    );
}

#[test]
fn missing_backup_roots_return_an_empty_list() {
    let root = tempfile::tempdir().unwrap();
    assert!(discover_backups(&[root.path().join("missing")])
        .unwrap()
        .is_empty());
}

#[test]
fn exports_files_with_domain_layout_and_skips_directories_and_symlinks() {
    let backup = backup_fixture();
    let target = tempfile::tempdir().unwrap();
    let output = target.path().join("export");
    assert_eq!(
        command(backup.path(), &output)
            .export(&storage::Storage::from_home(target.path()))
            .unwrap()
            .0,
        3
    );
    assert_eq!(
        fs::read(output.join("HomeDomain/Library/notes.txt")).unwrap(),
        b"notes"
    );
    assert_eq!(
        fs::read(output.join("MediaDomain/Library/photo.jpg")).unwrap(),
        b"photo"
    );
    assert!(!output.join("HomeDomain/Library/link").exists());
}

#[test]
fn filters_domain_and_path_by_components() {
    let backup = backup_fixture();
    let target = tempfile::tempdir().unwrap();
    let output = target.path().join("export");
    let mut cmd = command(backup.path(), &output);
    cmd.domain = Some("HomeDomain".into());
    cmd.path = Some("Library".into());
    assert_eq!(
        cmd.export(&storage::Storage::from_home(target.path()))
            .unwrap()
            .0,
        1
    );
    assert!(output.join("HomeDomain/Library/notes.txt").exists());
    assert!(!output.join("MediaDomain").exists());
    assert!(!output.join("HomeDomain/LibraryExtra").exists());
}

#[test]
fn rejects_existing_output_without_overwriting_files() {
    let backup = backup_fixture();
    let output = tempfile::tempdir().unwrap();
    fs::write(output.path().join("keep.txt"), b"keep").unwrap();
    assert!(command(backup.path(), output.path())
        .export(&storage::Storage::from_home(output.path()))
        .is_err());
    assert_eq!(fs::read(output.path().join("keep.txt")).unwrap(), b"keep");
}

#[test]
fn rejects_paths_outside_output() {
    for (domain, path) in [
        ("../outside", "notes.txt"),
        ("/outside", "notes.txt"),
        ("HomeDomain", "../../outside.txt"),
        ("HomeDomain", "/outside.txt"),
    ] {
        let backup = backup_fixture();
        let db = Connection::open(backup.path().join("Manifest.db")).unwrap();
        db.execute(
            "UPDATE Files SET domain = ?1, relativePath = ?2 WHERE flags = 1",
            params![domain, path],
        )
        .unwrap();
        let target = tempfile::tempdir().unwrap();
        assert!(command(backup.path(), &target.path().join("export"))
            .export(&storage::Storage::from_home(target.path()))
            .is_err());
        assert!(!target.path().join("outside.txt").exists());
    }
}

#[test]
fn reports_no_matches_without_creating_output() {
    let backup = backup_fixture();
    let target = tempfile::tempdir().unwrap();
    let output = target.path().join("export");
    let mut cmd = command(backup.path(), &output);
    cmd.domain = Some("MissingDomain".into());
    assert!(cmd
        .export(&storage::Storage::from_home(target.path()))
        .unwrap_err()
        .to_string()
        .contains("No files match"));
    assert!(!output.exists());
}

#[test]
fn unencrypted_backup_does_not_prompt_for_password() {
    let backup = backup_fixture();
    let target = tempfile::tempdir().unwrap();
    let cmd = command(backup.path(), &target.path().join("export"));
    let opened = cmd
        .open_backup_with_storage(
            || panic!("Unencrypted backups must not prompt"),
            &storage::Storage::from_home(target.path()),
        )
        .unwrap();
    assert!(!opened.is_encrypted());
}

#[test]
fn exports_encrypted_backup_with_password_or_derived_key() {
    use crabapple::backup::crypto::{aes_encrypt_cbc_with_padding, derive_key_from_password};

    let backup = backup_fixture();
    let master = derive_key_from_password(b"secret", b"salt1", 1, b"salt2", 1).unwrap();
    let class_key = [0x42; 32];
    let file_key = crabapple::backup::models::keyring::EncryptionKey::from(vec![0x24; 32]);
    let wrap = |key: &[u8], data: &[u8]| {
        aes_kw::KekAes256::try_from(key)
            .unwrap()
            .wrap_vec(data)
            .unwrap()
    };
    let mut key_pair = 1u32.to_le_bytes().to_vec();
    key_pair.extend(wrap(&class_key, file_key.as_ref()));
    let mut bag = Vec::new();
    for (tag, data) in [
        (b"UUID", b"bag".to_vec()),
        (b"WRAP", 2u32.to_be_bytes().to_vec()),
        (b"DPSL", b"salt1".to_vec()),
        (b"DPIC", 1u32.to_be_bytes().to_vec()),
        (b"SALT", b"salt2".to_vec()),
        (b"ITER", 1u32.to_be_bytes().to_vec()),
        (b"UUID", b"class".to_vec()),
        (b"CLAS", 1u32.to_be_bytes().to_vec()),
        (b"WRAP", 2u32.to_be_bytes().to_vec()),
        (b"WPKY", wrap(master.as_ref(), &class_key)),
    ] {
        bag.extend(tag);
        bag.extend((data.len() as u32).to_be_bytes());
        bag.extend(data);
    }
    let manifest_path = backup.path().join("Manifest.plist");
    let mut manifest = Value::from_file(&manifest_path).unwrap();
    let fields = manifest.as_dictionary_mut().unwrap();
    fields.insert("IsEncrypted".into(), Value::Boolean(true));
    fields.insert("BackupKeyBag".into(), Value::Data(bag));
    fields.insert("ManifestKey".into(), Value::Data(key_pair.clone()));
    manifest.to_file_binary(manifest_path).unwrap();

    let db_path = backup.path().join("Manifest.db");
    let db = Connection::open(&db_path).unwrap();
    let rows: Vec<(String, Vec<u8>)> = db
        .prepare("SELECT fileID, file FROM Files WHERE flags = 1")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    for (id, blob) in rows {
        let mut metadata = Value::from_reader(io::Cursor::new(blob)).unwrap();
        let objects = metadata
            .as_dictionary_mut()
            .unwrap()
            .get_mut("$objects")
            .unwrap()
            .as_array_mut()
            .unwrap();
        let fields = objects[1].as_dictionary_mut().unwrap();
        fields.insert("ProtectionClass".into(), Value::Integer(1.into()));
        fields.insert("EncryptionKey".into(), Value::Uid(Uid::new(2)));
        objects.push(dictionary([("NS.data", Value::Data(key_pair.clone()))]));
        let mut blob = Vec::new();
        metadata.to_writer_binary(&mut blob).unwrap();
        db.execute(
            "UPDATE Files SET file = ?1 WHERE fileID = ?2",
            params![blob, id],
        )
        .unwrap();
        let source = backup.path().join(&id[..2]).join(&id);
        let mut plaintext = fs::read(&source).unwrap();
        // Live database snapshots can grow after the manifest metadata was recorded.
        if id == format!("{:040x}", 1) {
            plaintext.extend_from_slice(b" snapshot grew");
        }
        fs::write(
            source,
            aes_encrypt_cbc_with_padding(&plaintext, &file_key).unwrap(),
        )
        .unwrap();
    }
    db.close().unwrap();
    let plaintext = fs::read(&db_path).unwrap();
    fs::write(
        db_path,
        aes_encrypt_cbc_with_padding(&plaintext, &file_key).unwrap(),
    )
    .unwrap();

    let target = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let storage = storage::Storage::from_home(home.path());
    for use_key in [false, true] {
        let output = target.path().join(if use_key { "key" } else { "password" });
        let mut cmd = command(backup.path(), &output);
        if use_key {
            cmd.key = Some(master.iter().map(|byte| format!("{byte:02x}")).collect());
        } else {
            cmd.password = Some("secret".into());
        }
        let opened = cmd
            .open_backup_with_storage(|| panic!("Explicit credentials must not prompt"), &storage)
            .unwrap();
        drop(opened);
        assert_eq!(cmd.export(&storage).unwrap().0, 3);
        assert_eq!(
            fs::read(output.join("MediaDomain/Library/photo.jpg")).unwrap(),
            b"photo snapshot grew"
        );
        assert_eq!(
            fs::read(output.join("HomeDomain/Library/notes.txt")).unwrap(),
            b"notes"
        );
    }
    let cached = Backup::open(storage.export_path("test").unwrap(), &Authentication::None).unwrap();
    assert!(!cached.is_encrypted());
    assert_eq!(cached.entries().unwrap().len(), 5);
    drop(cached);
    assert!(!home.path().join(".config/enyo/xapple/.test.list").exists());
    let output = target.path().join("incorrect-password");
    let mut cmd = command(backup.path(), &output);
    cmd.password = Some("wrong".into());
    assert!(cmd
        .open_backup_with_storage(
            || panic!("Wrong passwords must not trigger a prompt"),
            &storage
        )
        .is_err());
    assert!(!output.exists());
    assert_eq!(
        storage.read_password("test").unwrap().as_deref(),
        Some("secret")
    );

    cmd.password = None;
    drop(
        cmd.open_backup_with_storage(|| panic!("Cached passwords must skip the prompt"), &storage)
            .unwrap(),
    );
    storage.save_password("test", "expired").unwrap();
    let opened = cmd
        .open_backup_with_storage(|| Ok("secret".into()), &storage)
        .unwrap();
    assert_eq!(
        storage.read_password("test").unwrap().as_deref(),
        Some("secret")
    );
    assert!(opened.is_encrypted());
    let entry = opened
        .entries()
        .unwrap()
        .into_iter()
        .find(|entry| entry.relative_path == "Library/notes.txt")
        .unwrap();
    assert_eq!(opened.decrypt_entry(&entry).unwrap(), b"notes");
    fs::remove_dir_all(backup.path().join("00")).unwrap();
    drop(opened);

    assert_eq!(
        cmd.file_list(&storage, || panic!("Password cache must skip prompt"))
            .unwrap()
            .len(),
        3
    );
    cmd.password = Some("must-not-be-used".into());
    let cached_export = target.path().join("cached-export");
    cmd.output = Some(cached_export.clone());
    assert_eq!(cmd.export(&storage).unwrap().0, 3);
    assert_eq!(
        fs::read(cached_export.join("HomeDomain/Library/notes.txt")).unwrap(),
        b"notes"
    );
    assert_eq!(
        cmd.file_list(&storage, || panic!("File list cache must skip decryption"))
            .unwrap()
            .len(),
        3
    );
    cmd.password = None;

    storage.save_password("test", "expired").unwrap();
    assert!(cmd
        .open_backup_with_storage(|| Ok("wrong".into()), &storage)
        .is_err());
    assert_eq!(
        storage.read_password("test").unwrap().as_deref(),
        Some("expired")
    );
    let error = cmd
        .open_backup_with_storage(|| Err(io::Error::other("prompt unavailable")), &storage)
        .unwrap_err();
    assert!(format!("{error:#}").contains("prompt unavailable"));
}
