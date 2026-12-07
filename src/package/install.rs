use super::crypto::verify_signature;
use super::db::{
    collect_owned_files, get_all_installed_records, get_db_dir, LOCAL_INSTALL_MUTEX,
};
use super::{
    get_host_target, get_registry_url, http_client, parse_identifier, with_optional_auth,
    LocalPackageRecord, PackageManifest,
};
use anyhow::{Context, Result, bail};
use flate2::read::GzDecoder;
use indicatif::{ProgressBar, ProgressStyle};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use tar::Archive;

pub fn download_and_install_package(
    package_name: &str,
    target_root: &Path,
    channel: Option<&str>,
) -> Result<()> {
    let mut resolved = HashSet::new();
    resolve_and_install(package_name, target_root, channel, false, &mut resolved)
}

fn fetch_remote_manifest(
    client: &reqwest::blocking::Client,
    registry_url: &str,
    package_identifier: &str,
    package_name: &str,
    requested_version: Option<&str>,
    channel: Option<&str>,
) -> Result<PackageManifest> {
    let safe_name = urlencoding::encode(package_name);
    let api_url = if let Some(req_ver) = requested_version {
        format!("{}/api/packages/{}/{}", registry_url, safe_name, req_ver)
    } else if let Some(ch) = channel {
        format!(
            "{}/api/packages/{}?channel={}",
            registry_url,
            safe_name,
            urlencoding::encode(ch)
        )
    } else {
        format!("{}/api/packages/{}", registry_url, safe_name)
    };

    println!("Fetching manifest from: {}", api_url);

    let response = with_optional_auth(client.get(&api_url))
        .send()
        .with_context(|| {
            format!(
                "Failed to connect to registry to fetch manifest for {}",
                package_identifier
            )
        })?;

    if response.status() == reqwest::StatusCode::NOT_FOUND {
        bail!(
            "Package '{}' not found in remote registry (or channel is private).",
            package_identifier
        );
    }

    if response.status() == reqwest::StatusCode::FORBIDDEN {
        bail!(
            "Access to package '{}' on this channel is restricted or unapproved (HTTP 403).",
            package_identifier
        );
    }

    if !response.status().is_success() {
        bail!("Registry server returned error: HTTP {}", response.status());
    }

    response
        .json()
        .with_context(|| format!("Failed to parse manifest JSON for {}", package_identifier))
}

fn download_tarball(
    client: &reqwest::blocking::Client,
    registry_url: &str,
    package_name: &str,
    tarball_filename: &str,
) -> Result<PathBuf> {
    let encoded_filename = urlencoding::encode(tarball_filename);
    let download_url = format!("{}/download/{}", registry_url, encoded_filename);

    println!("Downloading tarball from: {}", download_url);

    let tarball_response = with_optional_auth(client.get(&download_url))
        .send()
        .with_context(|| format!("Failed to download tarball for {}", package_name))?;

    if tarball_response.status() == reqwest::StatusCode::FORBIDDEN {
        bail!(
            "Access forbidden for package '{}' on this release channel. Status: 403 Forbidden. (Tester membership required)",
            package_name
        );
    }

    if !tarball_response.status().is_success() {
        bail!(
            "Failed to download tarball from registry server. Status: {}",
            tarball_response.status()
        );
    }

    let total_size = tarball_response
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|ct_len| ct_len.to_str().ok())
        .and_then(|ct_len| ct_len.parse::<u64>().ok())
        .unwrap_or(0);

    let pb = ProgressBar::new(total_size);
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})",
        )
        .unwrap()
        .progress_chars("#>-"),
    );
    pb.set_message(format!("Downloading {}", package_name));

    let tmp_archive_path = std::env::temp_dir().join(tarball_filename);
    let mut tmp_file = File::create(&tmp_archive_path)?;
    let mut source = pb.wrap_read(tarball_response);
    io::copy(&mut source, &mut tmp_file)?;

    Ok(tmp_archive_path)
}

fn verify_downloaded_archive(
    tmp_archive_path: &Path,
    package_name: &str,
    author: &str,
    expected_checksum: Option<&str>,
    expected_signature: Option<&str>,
    target_root: &Path,
    registry_url: &str,
) -> Result<()> {
    let Some(expected_hash) = expected_checksum else {
        return Ok(());
    };

    println!("Verifying SHA-256 checksum for {}...", package_name);
    let tarball_bytes = fs::read(tmp_archive_path)?;

    let mut hasher = Sha256::new();
    hasher.update(&tarball_bytes);
    let actual_hash = hex::encode(hasher.finalize());

    if actual_hash != expected_hash {
        let _ = fs::remove_file(tmp_archive_path);
        bail!(
            "SECURITY ALERT: Checksum mismatch for {}!\nExpected: {}\nGot:      {}",
            package_name,
            expected_hash,
            actual_hash
        );
    }
    println!("Checksum verified successfully.");

    if let Some(sig_hex) = expected_signature {
        if let Err(e) =
            verify_signature(&tarball_bytes, sig_hex, author, target_root, registry_url)
        {
            let _ = fs::remove_file(tmp_archive_path);
            return Err(e);
        }
    }

    Ok(())
}

fn install_dependencies(
    deps: &[String],
    parent_name: &str,
    target_root: &Path,
    resolved: &mut HashSet<String>,
) -> Result<()> {
    let pending_deps: Vec<&String> = deps
        .iter()
        .filter(|d| !resolved.contains(parse_identifier(d).0))
        .collect();

    if pending_deps.len() > 1 {
        println!(
            "Resolving {} dependencies in parallel for {}...",
            pending_deps.len(),
            parent_name
        );
        let base_resolved = resolved.clone();
        let results: Vec<Result<()>> = std::thread::scope(|s| {
            let handles: Vec<_> = pending_deps
                .iter()
                .map(|dep| {
                    let mut thread_resolved = base_resolved.clone();
                    s.spawn(move || {
                        println!(
                            "Installing dependency '{}' required by '{}'...",
                            dep, parent_name
                        );
                        resolve_and_install(
                            dep,
                            target_root,
                            Some("stable"),
                            true,
                            &mut thread_resolved,
                        )
                    })
                })
                .collect();

            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("Dependency worker thread panicked")))
                })
                .collect()
        });

        for r in results {
            r?;
        }
        for dep in pending_deps {
            resolved.insert(parse_identifier(dep).0.to_string());
        }
    } else if !pending_deps.is_empty() {
        println!(
            "Resolving {} dependency for {}...",
            pending_deps.len(),
            parent_name
        );
        for dep in pending_deps {
            println!(
                "Installing dependency '{}' required by '{}'...",
                dep, parent_name
            );
            resolve_and_install(dep, target_root, Some("stable"), true, resolved)?;
        }
    }

    Ok(())
}

fn resolve_and_install(
    package_identifier: &str,
    target_root: &Path,
    channel: Option<&str>,
    is_dependency: bool,
    resolved: &mut HashSet<String>,
) -> Result<()> {
    let (package_name, requested_version) = parse_identifier(package_identifier);

    if resolved.contains(package_name) {
        return Ok(());
    }

    let db_dir = get_db_dir(target_root);
    let db_file_path = db_dir.join(format!("{}.json", package_name));

    if let Some(parent) = db_file_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let registry_url = get_registry_url();
    let client = http_client();
    let manifest = fetch_remote_manifest(
        &client,
        &registry_url,
        package_identifier,
        package_name,
        requested_version,
        channel,
    )?;

    if db_file_path.exists() {
        if let Ok(file) = File::open(&db_file_path) {
            if let Ok(local_record) = serde_json::from_reader::<_, LocalPackageRecord>(file) {
                let target_channel = channel.unwrap_or("stable");
                let current_channel = local_record.channel.as_deref().unwrap_or("stable");
                if local_record.manifest.version == manifest.version
                    && current_channel == target_channel
                {
                    println!(
                        "Package '{}' is already up to date (v{} on channel '{}'). Skipping.",
                        package_name, local_record.manifest.version, target_channel
                    );
                    resolved.insert(package_name.to_string());
                    return Ok(());
                }
            }
        }
    }

    println!(
        "Found remote package: {} ({})",
        manifest.name, manifest.version
    );

    if manifest.is_deprecated {
        let msg = manifest
            .deprecation_message
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("No replacement specified.");
        eprintln!("WARNING: '{}' is deprecated: {}", manifest.name, msg);
    }

    let host_target = get_host_target();
    let (expected_checksum, expected_signature, tarball_suffix) =
        if let Some(targets) = &manifest.targets {
            if let Some(asset) = targets.get(&host_target) {
                println!("Found native binary for {}", host_target);
                (
                    Some(asset.checksum.clone()),
                    asset.signature.clone(),
                    format!("-{}", host_target),
                )
            } else {
                println!(
                    "Warning: No native binary found for {}. Falling back to generic package.",
                    host_target
                );
                (
                    manifest.checksum.clone(),
                    manifest.signature.clone(),
                    "".to_string(),
                )
            }
        } else {
            (
                manifest.checksum.clone(),
                manifest.signature.clone(),
                "".to_string(),
            )
        };

    let safe_manifest_name = manifest.name.replace('/', "_");
    let tarball_filename = format!(
        "{}-{}{}.tar.gz",
        safe_manifest_name, manifest.version, tarball_suffix
    );

    let tmp_archive_path = download_tarball(&client, &registry_url, package_name, &tarball_filename)?;

    verify_downloaded_archive(
        &tmp_archive_path,
        package_name,
        &manifest.author,
        expected_checksum.as_deref(),
        expected_signature.as_deref(),
        target_root,
        &registry_url,
    )?;

    // Mark current package resolved to prevent circular dependency cycles
    resolved.insert(package_name.to_string());

    if let Some(ref deps) = manifest.dependencies {
        install_dependencies(deps, &manifest.name, target_root, resolved)?;
    }

    // Serialize local filesystem extraction/replacement across parallel dependency threads
    {
        let _guard = LOCAL_INSTALL_MUTEX
            .lock()
            .map_err(|_| anyhow::anyhow!("Local install mutex poisoned"))?;

        if db_file_path.exists() {
            println!("Removing previous version of '{}'...", package_name);
            let _ = remove_package(package_name, target_root);
        }

        println!(
            "Download and verification complete for {}. Handing off to local installation pipeline...",
            package_name
        );

        install_package(
            &tmp_archive_path,
            target_root,
            is_dependency,
            channel.map(|s| s.to_string()),
        )?;
    }

    let _ = fs::remove_file(tmp_archive_path);

    Ok(())
}

pub(crate) fn sanitize_archive_entry_path(path: &Path) -> Result<Option<PathBuf>> {
    let mut safe_path = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(c) => safe_path.push(c),
            std::path::Component::CurDir | std::path::Component::RootDir => continue,
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                bail!(
                    "SECURITY ALERT: Archive contains illegal path traversal component: {:?}",
                    path
                );
            }
        }
    }
    if safe_path.as_os_str().is_empty() {
        return Ok(None);
    }
    Ok(Some(safe_path))
}

pub fn install_package(
    archive_path: &Path,
    target_root: &Path,
    installed_as_dependency: bool,
    channel: Option<String>,
) -> Result<()> {
    let file = File::open(archive_path)?;
    let tar_gz = GzDecoder::new(file);
    let mut archive = Archive::new(tar_gz);

    let mut manifest: Option<PackageManifest> = None;
    let mut candidate_files: Vec<(String, PathBuf)> = Vec::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path()?.to_path_buf();
        let safe_path = match sanitize_archive_entry_path(&raw_path)? {
            Some(p) => p,
            None => continue,
        };

        if safe_path.to_str() == Some("manifest.json") {
            manifest = Some(serde_json::from_reader(&mut entry)?);
            continue;
        }

        if !entry.header().entry_type().is_dir() {
            let dest_path = target_root.join(&safe_path);
            if !dest_path.starts_with(target_root) {
                bail!(
                    "SECURITY ALERT: Path traversal attempt detected: {:?}",
                    dest_path
                );
            }

            if dest_path.exists() {
                candidate_files.push((safe_path.to_string_lossy().to_string(), dest_path));
            }
        }
    }

    let manifest = match manifest {
        Some(m) => m,
        None => bail!("Failed to find manifest.json in package archive"),
    };

    let owned_files = collect_owned_files(&get_db_dir(target_root));
    let mut collisions = Vec::new();
    for (rel_path, dest_path) in candidate_files {
        if let Some(owner) = owned_files.get(&rel_path) {
            if owner != &manifest.name {
                collisions.push(format!("{} (owned by '{}')", dest_path.display(), owner));
            }
        }
    }

    if !collisions.is_empty() {
        bail!(
            "FILE COLLISION DETECTED!\nThe following files already exist on the system and belong to another package:\n  - {}\n\nAborting installation to prevent system corruption.",
            collisions.join("\n  - ")
        );
    }

    println!(
        "Extracting package: {} ({})",
        manifest.name, manifest.version
    );

    let file = File::open(archive_path)?;
    let tar_gz = GzDecoder::new(file);
    let mut archive = Archive::new(tar_gz);

    let mut installed_files = Vec::new();

    let extraction_result: Result<()> = (|| {
        for entry in archive.entries()? {
            let mut entry = entry?;
            let raw_path = entry.path()?.to_path_buf();
            let safe_path = match sanitize_archive_entry_path(&raw_path)? {
                Some(p) => p,
                None => continue,
            };

            if safe_path.to_str() != Some("manifest.json") {
                let dest_path = target_root.join(&safe_path);
                if !dest_path.starts_with(target_root) {
                    bail!(
                        "SECURITY ALERT: Path traversal attempt detected: {:?}",
                        dest_path
                    );
                }

                if entry.header().entry_type().is_dir() {
                    let _ = std::fs::create_dir_all(&dest_path)?;
                } else {
                    if let Some(parent) = dest_path.parent() {
                        let _ = std::fs::create_dir_all(parent)?;
                    }

                    // Unlink existing file first so replacing a running binary (e.g. pkgd) avoids ETXTBSY
                    if dest_path.exists() {
                        let _ = fs::remove_file(&dest_path);
                    }

                    entry.unpack(&dest_path)?;
                    println!("Extracted: {:?}", dest_path);

                    if let Some(path_str) = safe_path.to_str() {
                        installed_files.push(path_str.to_string());
                    }
                }
            }
        }
        Ok(())
    })();

    if let Err(e) = extraction_result {
        println!("Error during extraction: {}. Initiating rollback...", e);

        for file_path_str in installed_files.iter().rev() {
            let full_path = target_root.join(file_path_str);

            if full_path.exists() && full_path.is_file() {
                let _ = fs::remove_file(&full_path);
                println!("Rolled back file: {:?}", full_path);
            }

            if let Some(mut parent) = full_path.parent() {
                while parent != target_root {
                    if parent.exists()
                        && fs::read_dir(parent)
                            .map(|mut d| d.next().is_none())
                            .unwrap_or(false)
                    {
                        let _ = fs::remove_dir(parent);
                        println!("Rolled back empty directory: {:?}", parent);
                    } else {
                        break;
                    }
                    if let Some(p) = parent.parent() {
                        parent = p;
                    } else {
                        break;
                    }
                }
            }
        }

        bail!("Installation failed and was rolled back safely: {}", e);
    }

    let record = LocalPackageRecord {
        manifest: manifest.clone(),
        files: installed_files,
        installed_as_dependency,
        channel: channel.or_else(|| Some("stable".to_string())),
    };

    let db_dir = get_db_dir(target_root);
    let db_file_path = db_dir.join(format!("{}.json", record.manifest.name));

    if let Some(parent) = db_file_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let db_file = File::create(db_file_path)?;
    serde_json::to_writer_pretty(db_file, &record)?;

    println!(
        "Successfully registered {} in local database.",
        record.manifest.name
    );
    Ok(())
}

pub fn update_packages(
    package_name: Option<&str>,
    target_root: &Path,
    override_channel: Option<&str>,
) -> Result<()> {
    let packages_to_update = if let Some(name) = package_name {
        vec![name.to_string()]
    } else {
        let records = get_all_installed_records(target_root)?;
        records.into_iter().map(|r| r.manifest.name).collect()
    };

    let mut updated_count = 0;
    let client = http_client();

    for pkg_name in packages_to_update {
        let db_file_path = get_db_dir(target_root).join(format!("{}.json", pkg_name));
        let local_record = match std::fs::File::open(&db_file_path) {
            Ok(file) => match serde_json::from_reader::<_, LocalPackageRecord>(file) {
                Ok(r) => r,
                Err(_) => continue,
            },
            Err(_) => continue,
        };

        let active_channel = override_channel
            .or(local_record.channel.as_deref())
            .unwrap_or("stable");

        let safe_name = urlencoding::encode(&pkg_name);
        let api_url = format!(
            "{}/api/packages/{}?channel={}",
            get_registry_url(),
            safe_name,
            urlencoding::encode(active_channel)
        );

        let response = match with_optional_auth(client.get(&api_url)).send() {
            Ok(r) => r,
            Err(e) => {
                println!(
                    "Warning: Connection error checking updates for {}: {}",
                    pkg_name, e
                );
                continue;
            }
        };

        if response.status() == reqwest::StatusCode::FORBIDDEN {
            println!(
                "Warning: Membership or access for package '{}' on channel '{}' was revoked or forbidden. (HTTP 403)",
                pkg_name, active_channel
            );
            continue;
        }

        if !response.status().is_success() {
            println!(
                "Warning: Could not check updates for {} on channel '{}' (Server returned {})",
                pkg_name,
                active_channel,
                response.status()
            );
            continue;
        }

        let remote_manifest: PackageManifest = match response.json() {
            Ok(m) => m,
            Err(e) => {
                println!("Warning: Invalid manifest for {}: {}", pkg_name, e);
                continue;
            }
        };

        if remote_manifest.version != local_record.manifest.version {
            println!(
                "Updating {} from v{} to v{} (channel: {})...",
                pkg_name, local_record.manifest.version, remote_manifest.version, active_channel
            );

            let mut resolved = HashSet::new();
            resolve_and_install(
                &format!("{}@{}", pkg_name, remote_manifest.version),
                target_root,
                Some(active_channel),
                local_record.installed_as_dependency,
                &mut resolved,
            )?;

            updated_count += 1;
        } else {
            println!(
                "{} is already up to date (v{} on channel '{}').",
                pkg_name, local_record.manifest.version, active_channel
            );
        }
    }

    println!("Update complete. {} packages updated.", updated_count);
    Ok(())
}

pub fn remove_package(package_name: &str, target_root: &Path) -> Result<()> {
    let db_dir = get_db_dir(target_root);
    let db_file_path = db_dir.join(format!("{}.json", package_name));

    if !db_file_path.exists() {
        bail!("Package '{}' is not installed.", package_name);
    }

    let file = File::open(&db_file_path)?;
    let record: LocalPackageRecord = serde_json::from_reader(file)?;

    println!(
        "Removing package: {} ({})",
        record.manifest.name, record.manifest.version
    );

    for file_path_str in &record.files {
        let full_path = target_root.join(file_path_str);

        if full_path.exists() {
            if full_path.is_file() {
                fs::remove_file(&full_path)?;
                println!("Deleted file: {:?}", full_path);
            }
        } else {
            println!("Warning: File missing during uninstall: {:?}", full_path);
        }

        if let Some(mut parent) = full_path.parent() {
            while parent != target_root {
                if parent.exists() && fs::read_dir(parent)?.next().is_none() {
                    fs::remove_dir(parent)?;
                    println!("Deleted empty directory: {:?}", parent);
                } else {
                    break;
                }
                if let Some(p) = parent.parent() {
                    parent = p;
                } else {
                    break;
                }
            }
        }
    }

    fs::remove_file(db_file_path)?;
    println!("Successfully removed {} from local database.", package_name);

    Ok(())
}

pub fn autoremove_packages(target_root: &Path) -> Result<()> {
    let db_dir = get_db_dir(target_root);
    if !db_dir.exists() {
        println!("No packages installed.");
        return Ok(());
    }

    let mut cleared_any = false;

    loop {
        let all_records = get_all_installed_records(target_root)?;
        let mut required_deps = HashSet::new();

        for record in &all_records {
            if let Some(deps) = &record.manifest.dependencies {
                for dep in deps {
                    let (dep_name, _) = parse_identifier(dep);
                    required_deps.insert(dep_name.to_string());
                }
            }
        }

        let mut orphan_to_remove = None;
        for record in &all_records {
            if record.installed_as_dependency && !required_deps.contains(&record.manifest.name) {
                orphan_to_remove = Some(record.manifest.name.clone());
                break;
            }
        }

        if let Some(pkg_name) = orphan_to_remove {
            println!(
                "Orphan dependency discovered: '{}'. Automatically pruning...",
                pkg_name
            );
            remove_package(&pkg_name, target_root)?;
            cleared_any = true;
        } else {
            break;
        }
    }

    if cleared_any {
        println!(
            "Autoremove complete. Unused dependencies successfully purged from the file system."
        );
    } else {
        println!("No unused dependencies found on the system.");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_archive_entry_path_normal_and_root() {
        assert_eq!(sanitize_archive_entry_path(Path::new(".")).unwrap(), None);
        assert_eq!(sanitize_archive_entry_path(Path::new("./")).unwrap(), None);
        assert_eq!(sanitize_archive_entry_path(Path::new("/")).unwrap(), None);
        assert_eq!(
            sanitize_archive_entry_path(Path::new("./bin/pkgd")).unwrap(),
            Some(PathBuf::from("bin/pkgd"))
        );
    }

    #[test]
    fn test_sanitize_archive_entry_path_rejects_traversal() {
        assert!(sanitize_archive_entry_path(Path::new("../etc/passwd")).is_err());
        assert!(sanitize_archive_entry_path(Path::new("bin/../../evil")).is_err());
    }

    fn build_test_tar_gz(
        archive_path: &Path,
        manifest: Option<&PackageManifest>,
        files: &[(&str, &[u8])],
    ) {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let tar_file = File::create(archive_path).unwrap();
        let enc = GzEncoder::new(tar_file, Compression::default());
        let mut builder = tar::Builder::new(enc);

        if let Some(m) = manifest {
            let manifest_bytes = serde_json::to_vec(m).unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_size(manifest_bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "manifest.json", &manifest_bytes[..])
                .unwrap();
        }

        for (rel_path, content) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, rel_path, &content[..])
                .unwrap();
        }

        builder.into_inner().unwrap().finish().unwrap();
    }

    fn sample_manifest(name: &str, version: &str, deps: Option<Vec<String>>) -> PackageManifest {
        PackageManifest {
            name: name.to_string(),
            version: version.to_string(),
            description: "test pkg".to_string(),
            author: "alice".to_string(),
            checksum: None,
            targets: None,
            dependencies: deps,
            signature: None,
            is_deprecated: false,
            deprecation_message: None,
        }
    }

    #[test]
    fn test_install_remove_and_collision_detection() {
        let base = std::env::temp_dir().join(format!("pkgd_install_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        fs::create_dir_all(&root).unwrap();

        let pkg_a_tar = base.join("pkg-a.tar.gz");
        build_test_tar_gz(
            &pkg_a_tar,
            Some(&sample_manifest("@acme/alpha", "1.0.0", None)),
            &[("./bin/alpha", b"alpha-v1")],
        );

        install_package(&pkg_a_tar, &root, false, Some("beta".to_string())).unwrap();
        assert_eq!(fs::read(root.join("bin/alpha")).unwrap(), b"alpha-v1");
        assert!(!root.join("manifest.json").exists());

        let db_record: LocalPackageRecord = serde_json::from_reader(
            File::open(get_db_dir(&root).join("@acme/alpha.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(db_record.channel.as_deref(), Some("beta"));

        // Different package colliding on bin/alpha must be rejected
        let pkg_b_tar = base.join("pkg-b.tar.gz");
        build_test_tar_gz(
            &pkg_b_tar,
            Some(&sample_manifest("@acme/bravo", "1.0.0", None)),
            &[("bin/alpha", b"hijack")],
        );
        let err = install_package(&pkg_b_tar, &root, false, None).unwrap_err();
        assert!(err.to_string().contains("FILE COLLISION DETECTED"));
        assert_eq!(fs::read(root.join("bin/alpha")).unwrap(), b"alpha-v1");

        // Same package upgrading its own file must succeed
        let pkg_a_v2_tar = base.join("pkg-a-v2.tar.gz");
        build_test_tar_gz(
            &pkg_a_v2_tar,
            Some(&sample_manifest("@acme/alpha", "2.0.0", None)),
            &[("bin/alpha", b"alpha-v2")],
        );
        install_package(&pkg_a_v2_tar, &root, false, None).unwrap();
        assert_eq!(fs::read(root.join("bin/alpha")).unwrap(), b"alpha-v2");

        // Remove cleans up file, empty parent dir, and DB record
        remove_package("@acme/alpha", &root).unwrap();
        assert!(!root.join("bin/alpha").exists());
        assert!(!root.join("bin").exists());
        assert!(!get_db_dir(&root).join("@acme/alpha.json").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_autoremove_prunes_orphans_only() {
        let base = std::env::temp_dir().join(format!("pkgd_autoremove_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        fs::create_dir_all(&root).unwrap();

        let dep_needed = base.join("dep-needed.tar.gz");
        build_test_tar_gz(
            &dep_needed,
            Some(&sample_manifest("libfoo", "1.0.0", None)),
            &[("lib/libfoo.so", b"foo")],
        );
        install_package(&dep_needed, &root, true, None).unwrap();

        let dep_orphan = base.join("dep-orphan.tar.gz");
        build_test_tar_gz(
            &dep_orphan,
            Some(&sample_manifest("libbar", "1.0.0", None)),
            &[("lib/libbar.so", b"bar")],
        );
        install_package(&dep_orphan, &root, true, None).unwrap();

        let app_tar = base.join("app.tar.gz");
        build_test_tar_gz(
            &app_tar,
            Some(&sample_manifest(
                "myapp",
                "1.0.0",
                Some(vec!["libfoo@1.0.0".to_string()]),
            )),
            &[("bin/myapp", b"app")],
        );
        install_package(&app_tar, &root, false, None).unwrap();

        autoremove_packages(&root).unwrap();

        assert!(root.join("bin/myapp").exists());
        assert!(root.join("lib/libfoo.so").exists());
        assert!(!root.join("lib/libbar.so").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
