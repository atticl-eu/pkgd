use super::LocalPackageRecord;
use anyhow::{Result, bail};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub(crate) static LOCAL_INSTALL_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Debug, Clone)]
pub struct TargetRoot {
    pub path: PathBuf,
    pub is_sysroot: bool,
}

impl TargetRoot {
    pub fn sysroot(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            is_sysroot: true,
        }
    }

    pub fn user_prefix(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            is_sysroot: false,
        }
    }

    pub fn db_dir(&self) -> PathBuf {
        if self.is_sysroot || self.path == Path::new("/") {
            self.path.join("var/lib/pkgd/installed")
        } else {
            self.path.join("share/pkgd/installed")
        }
    }
}

pub fn get_db_dir(target_root: &TargetRoot) -> PathBuf {
    target_root.db_dir()
}

pub fn acquire_lock(target_root: &TargetRoot) -> Result<File> {
    let db_dir = get_db_dir(target_root);
    let _ = std::fs::create_dir_all(&db_dir);

    let lock_path = db_dir.join(".pkgd.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;

    println!("Acquiring exclusive database lock...");

    unsafe {
        let fd = file.as_raw_fd();

        if libc::flock(fd, libc::LOCK_EX) != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }

    Ok(file)
}

pub(crate) fn get_all_installed_records(target_root: &TargetRoot) -> Result<Vec<LocalPackageRecord>> {
    let mut records = Vec::new();
    let db_dir = get_db_dir(target_root);
    if !db_dir.exists() {
        return Ok(records);
    }

    let mut dirs_to_check = vec![db_dir];

    while let Some(dir) = dirs_to_check.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();

            if path.is_dir() {
                dirs_to_check.push(path);
            } else if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("json") {
                if path.file_name().and_then(|s| s.to_str()) == Some(".pkgd.lock") {
                    continue;
                }
                if let Ok(file) = File::open(&path)
                    && let Ok(record) = serde_json::from_reader::<_, LocalPackageRecord>(file) {
                        records.push(record);
                    }
            }
        }
    }
    Ok(records)
}

pub fn collect_owned_files(db_dir: &Path) -> HashMap<String, String> {
    let mut owned = HashMap::new();
    let mut stack = vec![db_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|e| e.to_str()) == Some("json")
                    && let Ok(file) = File::open(&path)
                        && let Ok(record) = serde_json::from_reader::<_, LocalPackageRecord>(file) {
                            for f in record.files {
                                owned.insert(f, record.manifest.name.clone());
                            }
                        }
            }
        }
    }
    owned
}

pub fn list_packages(target_root: &TargetRoot) -> Result<()> {
    let db_dir = get_db_dir(target_root);

    if !db_dir.exists() {
        println!("No packages installed.");
        return Ok(());
    }

    let records = get_all_installed_records(target_root)?;
    if records.is_empty() {
        println!("No packages installed.");
        return Ok(());
    }

    println!("{:<30} {:<12} DESCRIPTION", "PACKAGE", "VERSION");
    println!("{}", "-".repeat(70));

    for record in records {
        let pin_tag = if record.pinned { " [pinned]" } else { "" };
        println!(
            "{:<30} {:<12} {}{}",
            record.manifest.name, record.manifest.version, record.manifest.description, pin_tag
        );
    }

    Ok(())
}

pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub(crate) fn load_installed_record(
    package_name: &str,
    target_root: &TargetRoot,
) -> Result<(PathBuf, LocalPackageRecord)> {
    let db_file_path = get_db_dir(target_root).join(format!("{}.json", package_name));
    if !db_file_path.exists() {
        bail!("Package '{}' is not installed.", package_name);
    }
    let file = File::open(&db_file_path)?;
    let record: LocalPackageRecord = serde_json::from_reader(file)?;
    Ok((db_file_path, record))
}

pub fn pin_package(package_name: &str, target_root: &TargetRoot, pinned: bool) -> Result<()> {
    let (db_file_path, mut record) = load_installed_record(package_name, target_root)?;

    if record.pinned == pinned {
        let state = if pinned { "pinned" } else { "unpinned" };
        println!(
            "Package '{}' (v{}) is already {}.",
            record.manifest.name, record.manifest.version, state
        );
        return Ok(());
    }

    record.pinned = pinned;
    let file = File::create(&db_file_path)?;
    serde_json::to_writer_pretty(file, &record)?;

    if pinned {
        println!(
            "Pinned '{}' at v{}. It will be skipped during 'pkgd update'.",
            record.manifest.name, record.manifest.version
        );
    } else {
        println!(
            "Unpinned '{}' (v{}). It will now receive updates.",
            record.manifest.name, record.manifest.version
        );
    }
    Ok(())
}

pub fn verify_packages(package_name: Option<&str>, target_root: &TargetRoot) -> Result<()> {
    let records = if let Some(name) = package_name {
        let (_, record) = load_installed_record(name, target_root)?;
        vec![record]
    } else {
        let recs = get_all_installed_records(target_root)?;
        if recs.is_empty() {
            println!("No packages installed.");
            return Ok(());
        }
        recs
    };

    let mut failed_packages = 0usize;

    for record in &records {
        let mut issues = Vec::new();
        let has_checksums = !record.file_checksums.is_empty();

        for rel_path in &record.files {
            let full_path = target_root.path.join(rel_path);
            let meta = match full_path.symlink_metadata() {
                Ok(m) => m,
                Err(_) => {
                    issues.push(format!("MISSING: {}", full_path.display()));
                    continue;
                }
            };

            if meta.is_file()
                && let Some(expected_hash) = record.file_checksums.get(rel_path)
            {
                match sha256_file(&full_path) {
                    Ok(actual_hash) if &actual_hash != expected_hash => {
                        issues.push(format!("MODIFIED: {}", full_path.display()));
                    }
                    Err(e) => {
                        issues.push(format!("ERROR ({}): {}", e, full_path.display()));
                    }
                    _ => {}
                }
            }
        }

        if issues.is_empty() {
            let note = if has_checksums {
                ""
            } else {
                " (existence only; no checksums recorded)"
            };
            println!(
                "OK: {} v{} ({} files){}",
                record.manifest.name,
                record.manifest.version,
                record.files.len(),
                note
            );
        } else {
            failed_packages += 1;
            println!(
                "FAILED: {} v{} ({} issue(s)):",
                record.manifest.name,
                record.manifest.version,
                issues.len()
            );
            for issue in issues {
                println!("  {}", issue);
            }
        }
    }

    if failed_packages > 0 {
        bail!("Verification failed for {} package(s).", failed_packages);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::PackageManifest;

    #[test]
    fn test_get_db_dir_system_and_user_roots() {
        assert_eq!(
            TargetRoot::sysroot("/mnt/os").db_dir(),
            PathBuf::from("/mnt/os/var/lib/pkgd/installed")
        );
        assert_eq!(
            TargetRoot::sysroot("/").db_dir(),
            PathBuf::from("/var/lib/pkgd/installed")
        );
        assert_eq!(
            TargetRoot::user_prefix("/home/alice/.local").db_dir(),
            PathBuf::from("/home/alice/.local/share/pkgd/installed")
        );
    }

    #[test]
    fn test_collect_owned_files_and_records() {
        let tmp = std::env::temp_dir().join(format!("pkgd_db_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let target = TargetRoot::user_prefix(&tmp);
        let db_dir = get_db_dir(&target);
        fs::create_dir_all(db_dir.join("@acme")).unwrap();

        let rec = LocalPackageRecord {
            manifest: PackageManifest {
                name: "@acme/tool".to_string(),
                version: "1.0.0".to_string(),
                description: "test".to_string(),
                author: "alice".to_string(),
                checksum: None,
                targets: None,
                dependencies: None,
                signature: None,
                is_deprecated: false,
                deprecation_message: None,
                post_install: None,
                post_remove: None,
            },
            files: vec!["bin/tool".to_string()],
            installed_as_dependency: false,
            channel: Some("stable".to_string()),
            pinned: false,
            file_checksums: HashMap::new(),
        };

        let f = File::create(db_dir.join("@acme/tool.json")).unwrap();
        serde_json::to_writer(f, &rec).unwrap();

        let records = get_all_installed_records(&target).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].manifest.name, "@acme/tool");

        let owned = collect_owned_files(&db_dir);
        assert_eq!(owned.get("bin/tool").map(String::as_str), Some("@acme/tool"));

        let lock_file = acquire_lock(&target).unwrap();
        assert!(db_dir.join(".pkgd.lock").exists());
        drop(lock_file);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_pin_and_unpin_package() {
        let tmp = std::env::temp_dir().join(format!("pkgd_pin_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let target = TargetRoot::user_prefix(&tmp);
        let db_dir = get_db_dir(&target);
        fs::create_dir_all(db_dir.join("@acme")).unwrap();

        let rec = LocalPackageRecord {
            manifest: PackageManifest {
                name: "@acme/tool".to_string(),
                version: "1.0.0".to_string(),
                description: "test".to_string(),
                author: "alice".to_string(),
                checksum: None,
                targets: None,
                dependencies: None,
                signature: None,
                is_deprecated: false,
                deprecation_message: None,
                post_install: None,
                post_remove: None,
            },
            files: vec!["bin/tool".to_string()],
            installed_as_dependency: false,
            channel: Some("stable".to_string()),
            pinned: false,
            file_checksums: HashMap::new(),
        };
        serde_json::to_writer(File::create(db_dir.join("@acme/tool.json")).unwrap(), &rec)
            .unwrap();

        pin_package("@acme/tool", &target, true).unwrap();
        let (_, updated) = load_installed_record("@acme/tool", &target).unwrap();
        assert!(updated.pinned);

        pin_package("@acme/tool", &target, false).unwrap();
        let (_, unpinned) = load_installed_record("@acme/tool", &target).unwrap();
        assert!(!unpinned.pinned);

        assert!(pin_package("@acme/missing", &target, true).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_verify_packages_ok_modified_and_missing() {
        let tmp = std::env::temp_dir().join(format!("pkgd_verify_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let target = TargetRoot::user_prefix(&tmp);
        let db_dir = get_db_dir(&target);
        fs::create_dir_all(db_dir.join("@acme")).unwrap();
        fs::create_dir_all(tmp.join("bin")).unwrap();

        let bin_path = tmp.join("bin/tool");
        fs::write(&bin_path, b"hello pkgd").unwrap();
        let digest = sha256_file(&bin_path).unwrap();

        let mut file_checksums = HashMap::new();
        file_checksums.insert("bin/tool".to_string(), digest);

        let rec = LocalPackageRecord {
            manifest: PackageManifest {
                name: "@acme/tool".to_string(),
                version: "1.0.0".to_string(),
                description: "test".to_string(),
                author: "alice".to_string(),
                checksum: None,
                targets: None,
                dependencies: None,
                signature: None,
                is_deprecated: false,
                deprecation_message: None,
                post_install: None,
                post_remove: None,
            },
            files: vec!["bin/tool".to_string()],
            installed_as_dependency: false,
            channel: Some("stable".to_string()),
            pinned: false,
            file_checksums,
        };
        serde_json::to_writer(File::create(db_dir.join("@acme/tool.json")).unwrap(), &rec)
            .unwrap();

        verify_packages(Some("@acme/tool"), &target).unwrap();
        verify_packages(None, &target).unwrap();

        // Tamper with file -> should fail
        fs::write(&bin_path, b"tampered").unwrap();
        assert!(verify_packages(Some("@acme/tool"), &target).is_err());

        // Remove file -> should fail
        fs::remove_file(&bin_path).unwrap();
        assert!(verify_packages(Some("@acme/tool"), &target).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
