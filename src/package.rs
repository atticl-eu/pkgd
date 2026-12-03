use anyhow::{Context, Result, bail};
use directories::ProjectDirs;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use indicatif::{ProgressBar, ProgressStyle};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::convert::TryInto;
use std::fs;
use std::fs::File;
use std::io;
use std::io::Write;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use tar::Archive;

pub fn get_registry_url() -> String {
    std::env::var("PKGD_REGISTRY_URL")
        .unwrap_or_else(|_| "https://pkgd.cc".to_string())
        .trim_end_matches('/')
        .to_string()
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TargetAsset {
    pub checksum: String,
    pub signature: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PackageManifest {
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub checksum: Option<String>,
    #[serde(default)]
    pub targets: Option<HashMap<String, TargetAsset>>,
    #[serde(default)]
    pub dependencies: Option<Vec<String>>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub is_deprecated: bool,
    #[serde(default)]
    pub deprecation_message: Option<String>,
    #[serde(default)]
    pub post_install: Option<String>,
    #[serde(default)]
    pub post_remove: Option<String>,
}

static LOCAL_INSTALL_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct LocalPackageRecord {
    pub manifest: PackageManifest,
    pub files: Vec<String>,
    #[serde(default)]
    pub installed_as_dependency: bool,
    #[serde(default)]
    pub channel: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PackageChannelItem {
    pub id: i64,
    pub package_id: String,
    pub name: String,
    pub visibility: String,
    pub enrollment_mode: String,
    pub rollout_percent: i32,
    pub target_version: Option<String>,
}

#[derive(Serialize)]
struct CreateChannelPayload<'a> {
    pub name: &'a str,
    pub visibility: &'a str,
    pub enrollment_mode: &'a str,
    pub rollout_percent: i32,
    pub target_version: Option<&'a str>,
}

#[derive(Serialize)]
struct UpdateChannelPayload<'a> {
    pub visibility: Option<&'a str>,
    pub enrollment_mode: Option<&'a str>,
    pub rollout_percent: Option<i32>,
    pub target_version: Option<&'a str>,
}

#[derive(Serialize)]
struct ChannelRequestPayloadBody<'a> {
    pub note: Option<&'a str>,
}

#[derive(Deserialize, Debug)]
pub struct ChannelRequestItem {
    pub username: String,
    pub badges: Vec<String>,
    pub status: String,
    pub request_note: Option<String>,
    pub updated_at: String,
}

#[derive(Serialize)]
struct ChannelReviewPayload<'a> {
    pub action: Option<&'a str>,
    pub status: Option<&'a str>,
}

#[derive(Serialize)]
struct PromotePayload<'a> {
    pub to_channel: Option<&'a str>,
    pub rollout_percent: Option<i32>,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct WhoamiResponse {
    pub username: String,
    pub role: String,
    pub badges: Vec<String>,
    #[serde(default)]
    pub tier: Option<String>,
}

#[derive(Serialize)]
struct LoginRequest<'a> {
    pub username: &'a str,
    pub password: &'a str,
}

#[derive(Deserialize)]
struct LoginResponse {
    pub token: String,
}

#[derive(Deserialize)]
struct KeyInfo {
    name: String,
    key: String,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct AuthorKeysResponse {
    pub author: String,
    pub keys: Vec<KeyInfo>,
}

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

pub fn get_host_target() -> String {
    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;

    let env = if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "gnu") {
        "gnu"
    } else {
        ""
    };

    if env.is_empty() {
        format!("{}-{}", arch, os)
    } else {
        format!("{}-{}-{}", arch, os, env)
    }
}

fn parse_identifier(id: &str) -> (&str, Option<&str>) {
    if let Some(idx) = id.rfind('@') {
        if idx > 0 {
            return (&id[..idx], Some(&id[idx + 1..]));
        }
    }
    (id, None)
}

pub fn acquire_lock(target_root: &TargetRoot) -> Result<File> {
    let db_dir = get_db_dir(target_root);
    let _ = std::fs::create_dir_all(&db_dir);

    let lock_path = db_dir.join(".pkgd.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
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

fn get_all_installed_records(target_root: &TargetRoot) -> Result<Vec<LocalPackageRecord>> {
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
                if let Ok(file) = File::open(&path) {
                    if let Ok(record) = serde_json::from_reader::<_, LocalPackageRecord>(file) {
                        records.push(record);
                    }
                }
            }
        }
    }
    Ok(records)
}

pub fn download_and_install_package(
    package_name: &str,
    target_root: &TargetRoot,
    channel: Option<&str>,
) -> Result<()> {
    let mut resolved = HashSet::new();
    resolve_and_install(package_name, target_root, channel, false, &mut resolved)
}

fn resolve_and_install(
    package_identifier: &str,
    target_root: &TargetRoot,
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
    let safe_name = urlencoding::encode(package_name);

    let api_url = if let Some(req_ver) = requested_version {
        format!("{}/api/packages/{}/{}", registry_url, safe_name, req_ver)
    } else if let Some(ch) = channel {
        format!("{}/api/packages/{}?channel={}", registry_url, safe_name, urlencoding::encode(ch))
    } else {
        format!("{}/api/packages/{}", registry_url, safe_name)
    };

    println!("Fetching manifest from: {}", api_url);

    let client = reqwest::blocking::Client::new();
    let mut req = client.get(&api_url);
    if let Ok(token) = get_api_token() {
        req = req.bearer_auth(token);
    }

    let response = req.send().with_context(|| {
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

    let manifest: PackageManifest = response
        .json()
        .with_context(|| format!("Failed to parse manifest JSON for {}", package_identifier))?;

    if db_file_path.exists() {
        if let Ok(file) = File::open(&db_file_path) {
            if let Ok(local_record) = serde_json::from_reader::<_, LocalPackageRecord>(file) {
                let target_channel = channel.unwrap_or("stable");
                let current_channel = local_record.channel.as_deref().unwrap_or("stable");
                if local_record.manifest.version == manifest.version && current_channel == target_channel {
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

    let encoded_filename = urlencoding::encode(&tarball_filename);
    let download_url = format!("{}/download/{}", registry_url, encoded_filename);

    println!("Downloading tarball from: {}", download_url);

    let mut tar_req = client.get(&download_url);
    if let Ok(token) = get_api_token() {
        tar_req = tar_req.bearer_auth(token);
    }

    let tarball_response = tar_req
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
            "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})"
        )
        .unwrap()
        .progress_chars("#>-")
    );
    pb.set_message(format!("Downloading {}", package_name));

    let tmp_dir = std::env::temp_dir();
    let tmp_archive_path = tmp_dir.join(&tarball_filename);
    let mut tmp_file = File::create(&tmp_archive_path)?;

    let mut source = pb.wrap_read(tarball_response);

    io::copy(&mut source, &mut tmp_file)?;

    if let Some(expected_hash) = &expected_checksum {
        println!("Verifying SHA-256 checksum for {}...", package_name);
        let tarball_bytes = fs::read(&tmp_archive_path)?;

        let mut hasher = Sha256::new();
        hasher.update(&tarball_bytes);
        let actual_hash = hex::encode(hasher.finalize());

        if actual_hash != *expected_hash {
            let _ = fs::remove_file(&tmp_archive_path);
            bail!(
                "SECURITY ALERT: Checksum mismatch for {}!\nExpected: {}\nGot:      {}",
                package_name,
                expected_hash,
                actual_hash
            );
        }
        println!("Checksum verified successfully.");

        if let Some(sig_hex) = &expected_signature {
            println!(
                "Verifying Ed25519 signature for author '{}'...",
                manifest.author
            );

            let sig_bytes =
                hex::decode(sig_hex).context("Signature in manifest is not valid hex")?;
            let signature =
                Signature::from_slice(&sig_bytes).context("Invalid signature length")?;

            let author_keys_dir = get_db_dir(target_root).join("keys").join(&manifest.author);
            let mut verified = false;

            if author_keys_dir.exists() {
                for entry in fs::read_dir(&author_keys_dir)? {
                    let path = entry?.path();
                    if path.extension().and_then(|s| s.to_str()) == Some("pub") {
                        if let Ok(pub_hex) = fs::read_to_string(&path) {
                            if let Ok(pub_bytes) = hex::decode(pub_hex.trim()) {
                                if let Ok(pub_bytes_arr) = pub_bytes.try_into() {
                                    if let Ok(verifying_key) =
                                        VerifyingKey::from_bytes(&pub_bytes_arr)
                                    {
                                        if verifying_key.verify(&tarball_bytes, &signature).is_ok()
                                        {
                                            verified = true;
                                            println!(
                                                "Signature verified against local trusted key."
                                            );
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if !verified {
                println!(
                    "No matching local key found. Fetching public keys from registry (TOFU)..."
                );
                let keys_api_url = format!("{}/api/authors/{}/keys", registry_url, manifest.author);
                let keys_response = reqwest::blocking::get(&keys_api_url)?;

                if keys_response.status().is_success() {
                    let raw_text = keys_response.text()?;

                    match serde_json::from_str::<AuthorKeysResponse>(&raw_text) {
                        Ok(keys_data) => {
                            let _ = fs::create_dir_all(&author_keys_dir)?;

                            for key_info in keys_data.keys.iter() {
                                if let Ok(pub_bytes) = hex::decode(key_info.key.trim()) {
                                    if let Ok(pub_bytes_arr) = pub_bytes.try_into() {
                                        if let Ok(verifying_key) =
                                            VerifyingKey::from_bytes(&pub_bytes_arr)
                                        {
                                            if verifying_key
                                                .verify(&tarball_bytes, &signature)
                                                .is_ok()
                                            {
                                                verified = true;
                                                println!(
                                                    "Signature verified against newly fetched key ('{}')!",
                                                    key_info.name
                                                );

                                                let safe_name = key_info
                                                    .name
                                                    .replace(|c: char| !c.is_alphanumeric(), "_");
                                                let key_filename = format!("{}.pub", safe_name);
                                                let key_path = author_keys_dir.join(key_filename);
                                                if !key_path.exists() {
                                                    fs::write(&key_path, key_info.key.trim())?;
                                                    println!(
                                                        "Saved new trusted key to {:?}",
                                                        key_path
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            println!("Warning: Registry returned invalid JSON. ({})", e);
                            println!("Raw server response: {}", raw_text);
                        }
                    }
                } else {
                    println!(
                        "Warning: Server returned {} when fetching keys.",
                        keys_response.status()
                    );
                }
            }

            if !verified {
                let _ = fs::remove_file(&tmp_archive_path);
                bail!(
                    "SECURITY ALERT: Remote host identification has changed or is missing! Signature does not match any trusted keys for author '{}'.",
                    manifest.author
                );
            }
        }
    }

    // Mark current package resolved to prevent circular dependency cycles
    resolved.insert(package_name.to_string());

    // Recursively resolve and install dependencies before finalizing (multi-threaded when >1)
    if let Some(ref deps) = manifest.dependencies {
        let pending_deps: Vec<&String> = deps
            .iter()
            .filter(|d| !resolved.contains(parse_identifier(d).0))
            .collect();

        if pending_deps.len() > 1 {
            println!(
                "Resolving {} dependencies in parallel for {}...",
                pending_deps.len(),
                manifest.name
            );
            let base_resolved = resolved.clone();
            let parent_name = manifest.name.as_str();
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
                            resolve_and_install(dep, target_root, Some("stable"), true, &mut thread_resolved)
                        })
                    })
                    .collect();

                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_else(|_| Err(anyhow::anyhow!("Dependency worker thread panicked"))))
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
                manifest.name
            );
            for dep in pending_deps {
                println!(
                    "Installing dependency '{}' required by '{}'...",
                    dep, manifest.name
                );
                resolve_and_install(dep, target_root, Some("stable"), true, resolved)?;
            }
        }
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

        install_package(&tmp_archive_path, target_root, is_dependency, channel.map(|s| s.to_string()))?;
    }

    let _ = fs::remove_file(tmp_archive_path);

    Ok(())
}

fn sanitize_archive_entry_path(path: &Path) -> Result<Option<PathBuf>> {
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

pub fn collect_owned_files(db_dir: &Path) -> HashMap<String, String> {
    let mut owned = HashMap::new();
    let mut stack = vec![db_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|e| e.to_str()) == Some("json") {
                    if let Ok(file) = File::open(&path) {
                        if let Ok(record) = serde_json::from_reader::<_, LocalPackageRecord>(file) {
                            for f in record.files {
                                owned.insert(f, record.manifest.name.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    owned
}

/// Map a sanitized archive-relative path to its destination path relative to `target_root`.
///
/// - `rootfs/<rest>` -> `<rest>` (FHS layout mirroring `/` inside `target_root`)
/// - `bin/<rest>` -> `usr/bin/<rest>` in sysroot mode (`--root <PATH>`), or `bin/<rest>` in user-prefix mode
/// - Any other path -> unchanged
pub fn map_archive_path(safe_path: &Path, is_sysroot: bool) -> Option<PathBuf> {
    if let Ok(rel) = safe_path.strip_prefix("rootfs") {
        if rel.as_os_str().is_empty() {
            return None;
        }
        return Some(rel.to_path_buf());
    }

    if is_sysroot {
        if let Ok(rel) = safe_path.strip_prefix("bin") {
            return if rel.as_os_str().is_empty() {
                Some(PathBuf::from("usr/bin"))
            } else {
                Some(PathBuf::from("usr/bin").join(rel))
            };
        }
    }

    Some(safe_path.to_path_buf())
}

fn run_lifecycle_hook(hook_name: &str, command: &str, target_root: &TargetRoot) -> Result<()> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    println!("Running {} hook: {}", hook_name, trimmed);

    #[cfg(unix)]
    let status = {
        let is_root_user = unsafe { libc::geteuid() == 0 };
        if target_root.path == Path::new("/") {
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(trimmed)
                .env("PKGD_ROOT", "/")
                .current_dir("/")
                .status()
        } else if target_root.is_sysroot && is_root_user && target_root.path.join("bin/sh").exists()
        {
            std::process::Command::new("chroot")
                .arg(&target_root.path)
                .arg("/bin/sh")
                .arg("-c")
                .arg(trimmed)
                .env("PKGD_ROOT", "/")
                .status()
        } else {
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(trimmed)
                .env("PKGD_ROOT", &target_root.path)
                .current_dir(&target_root.path)
                .status()
        }
    };

    #[cfg(not(unix))]
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(trimmed)
        .env("PKGD_ROOT", &target_root.path)
        .current_dir(&target_root.path)
        .status();

    let status = status.with_context(|| format!("Failed to execute {} hook '{}'", hook_name, trimmed))?;
    if !status.success() {
        bail!("{} hook failed with exit status: {}", hook_name, status);
    }

    Ok(())
}

pub fn install_package(
    archive_path: &Path,
    target_root: &TargetRoot,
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

        let mapped_path = match map_archive_path(&safe_path, target_root.is_sysroot) {
            Some(p) => p,
            None => continue,
        };

        if !entry.header().entry_type().is_dir() {
            let dest_path = target_root.path.join(&mapped_path);
            if !dest_path.starts_with(&target_root.path) {
                bail!(
                    "SECURITY ALERT: Path traversal attempt detected: {:?}",
                    dest_path
                );
            }

            if dest_path.symlink_metadata().is_ok() {
                if let Some(rel_str) = mapped_path.to_str() {
                    candidate_files.push((rel_str.to_string(), dest_path));
                }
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
                let mapped_path = match map_archive_path(&safe_path, target_root.is_sysroot) {
                    Some(p) => p,
                    None => continue,
                };
                let dest_path = target_root.path.join(&mapped_path);
                if !dest_path.starts_with(&target_root.path) {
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

                    // Unlink existing file/symlink first so replacing a running binary (e.g. pkgd) avoids ETXTBSY
                    if dest_path.symlink_metadata().is_ok() {
                        let _ = fs::remove_file(&dest_path);
                    }

                    entry.unpack(&dest_path)?;
                    println!("Extracted: {:?}", dest_path);

                    if let Some(path_str) = mapped_path.to_str() {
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
            let full_path = target_root.path.join(file_path_str);

            if let Ok(meta) = full_path.symlink_metadata() {
                if meta.is_file() || meta.file_type().is_symlink() {
                    let _ = fs::remove_file(&full_path);
                    println!("Rolled back file: {:?}", full_path);
                }
            }

            if let Some(mut parent) = full_path.parent() {
                while parent != target_root.path {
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

    if let Some(ref hook) = manifest.post_install {
        run_lifecycle_hook("post_install", hook, target_root)?;
    }

    Ok(())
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

    println!("{:<30} {:<12} {}", "PACKAGE", "VERSION", "DESCRIPTION");
    println!("{}", "-".repeat(70));

    for record in records {
        println!(
            "{:<30} {:<12} {}",
            record.manifest.name, record.manifest.version, record.manifest.description
        );
    }

    Ok(())
}

pub fn update_packages(
    package_name: Option<&str>,
    target_root: &TargetRoot,
    override_channel: Option<&str>,
) -> Result<()> {
    let packages_to_update = if let Some(name) = package_name {
        vec![name.to_string()]
    } else {
        let records = get_all_installed_records(target_root)?;
        records.into_iter().map(|r| r.manifest.name).collect()
    };

    let mut updated_count = 0;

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

        let client = reqwest::blocking::Client::new();
        let mut req = client.get(&api_url);
        if let Ok(token) = get_api_token() {
            req = req.bearer_auth(token);
        }

        let response = match req.send() {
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

pub fn remove_package(package_name: &str, target_root: &TargetRoot) -> Result<()> {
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
        let full_path = target_root.path.join(file_path_str);

        if let Ok(meta) = full_path.symlink_metadata() {
            if meta.is_file() || meta.file_type().is_symlink() {
                fs::remove_file(&full_path)?;
                println!("Deleted file: {:?}", full_path);
            }
        } else {
            println!("Warning: File missing during uninstall: {:?}", full_path);
        }

        if let Some(mut parent) = full_path.parent() {
            while parent != target_root.path {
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

    if let Some(ref hook) = record.manifest.post_remove {
        run_lifecycle_hook("post_remove", hook, target_root)?;
    }

    Ok(())
}

fn get_credentials_path() -> Result<PathBuf> {
    if let Some(proj_dirs) = ProjectDirs::from("com", "atticl", "pkgd") {
        let config_dir = proj_dirs.config_dir();
        return Ok(config_dir.join("credentials"));
    }

    let home =
        std::env::var("HOME").context("Could not find HOME directory. Are you on Linux/macOS?")?;
    Ok(Path::new(&home).join(".pkgd").join("credentials"))
}

fn get_api_token() -> Result<String> {
    if let Ok(token) = std::env::var("PKGD_API_KEY") {
        return Ok(token);
    }

    let cred_path = get_credentials_path()?;
    if cred_path.exists() {
        let token = fs::read_to_string(cred_path)?;
        return Ok(token.trim().to_string());
    }

    bail!(
        "Not logged in. Please run `pkgd login <token>` or set the PKGD_API_KEY environment variable."
    );
}

pub fn publish_package(source_dir: &Path, channel: &str) -> Result<()> {
    let api_key = get_api_token()?;

    let manifest_path = source_dir.join("manifest.json");
    if !manifest_path.exists() {
        bail!("manifest.json not found in the source directory.");
    }

    let manifest_str = fs::read_to_string(&manifest_path)?;
    let mut manifest: PackageManifest = serde_json::from_str(&manifest_str)?;

    println!(
        "Packaging {} version {} (target channel: {})...",
        manifest.name, manifest.version, channel
    );

    let host_target = get_host_target();
    let safe_name = manifest.name.replace('/', "_");

    let tarball_name = format!("{}-{}-{}.tar.gz", safe_name, manifest.version, host_target);
    let tmp_tar_path = std::env::temp_dir().join(&tarball_name);
    let tar_file = File::create(&tmp_tar_path)?;

    let enc = GzEncoder::new(tar_file, Compression::default());
    let mut tar_builder = tar::Builder::new(enc);

    tar_builder.append_dir_all(".", source_dir)?;
    tar_builder.into_inner()?.finish()?;

    println!("Archive created successfully. Uploading to registry...");

    let tarball_bytes = fs::read(&tmp_tar_path)?;

    let priv_key_path = get_credentials_path()?.parent().unwrap().join("id_ed25519");

    let mut signature_hex = None;
    if priv_key_path.exists() {
        println!(
            "Signing package for {} with local Ed25519 key...",
            host_target
        );
        let priv_key_hex = fs::read_to_string(&priv_key_path)?;

        let priv_key_bytes =
            hex::decode(priv_key_hex.trim()).context("Private key is not valid hex")?;

        let priv_key_arr: [u8; 32] = priv_key_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Private key must be exactly 32 bytes"))?;

        let signing_key = SigningKey::from_bytes(&priv_key_arr);
        let signature = signing_key.sign(&tarball_bytes);

        let sig_encoded = hex::encode(signature.to_bytes());
        manifest.signature = Some(sig_encoded.clone());
        signature_hex = Some(sig_encoded);
    } else {
        println!(
            "Warning: No local Ed25519 key found at {:?}. Publishing WITHOUT signature.",
            priv_key_path
        );
        println!("Run `pkgd keygen` to create one.");
    }

    let mut hasher = Sha256::new();
    hasher.update(&tarball_bytes);
    let checksum = hex::encode(hasher.finalize());

    let target_asset = TargetAsset {
        checksum,
        signature: signature_hex,
    };

    let mut targets = HashMap::new();
    targets.insert(host_target, target_asset);
    manifest.targets = Some(targets);

    let final_manifest_str = serde_json::to_string(&manifest)?;

    let part_manifest = reqwest::blocking::multipart::Part::text(final_manifest_str);
    let part_tarball = reqwest::blocking::multipart::Part::bytes(tarball_bytes)
        .file_name(tarball_name)
        .mime_str("application/gzip")?;

    let form = reqwest::blocking::multipart::Form::new()
        .part("manifest", part_manifest)
        .part("tarball", part_tarball)
        .text("channel", channel.to_string());

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(format!("{}/api/publish", get_registry_url()))
        .bearer_auth(api_key)
        .multipart(form)
        .send()?;

    if res.status().is_success() {
        println!("Package published successfully to channel '{}'!", channel);
    } else if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        println!("Unauthorized! Invalid API token.");
    } else if res.status() == reqwest::StatusCode::FORBIDDEN {
        println!("Forbidden! You do not own this package or lack 'publish' scope.");
    } else {
        println!(
            "Failed to publish package. Server responded with: {}",
            res.status()
        );
    }

    let _ = fs::remove_file(tmp_tar_path);

    Ok(())
}

pub fn login(token: Option<String>) -> Result<()> {
    let final_token = if let Some(t) = token {
        let t = t.trim().to_string();
        // Verify token with server if reachable
        let client = reqwest::blocking::Client::new();
        let res = client
            .get(format!("{}/api/v1/whoami", get_registry_url()))
            .bearer_auth(&t)
            .send();

        match res {
            Ok(resp) => {
                if resp.status().is_success() {
                    if let Ok(who) = resp.json::<WhoamiResponse>() {
                        println!(
                            "Authenticated as '{}' (Role: {}, Badges: [{}]).",
                            who.username,
                            who.role,
                            who.badges.join(", ")
                        );
                    }
                } else if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                    bail!("Invalid or expired personal access token.");
                } else {
                    println!(
                        "Warning: Registry responded with HTTP {} during token verification.",
                        resp.status()
                    );
                }
            }
            Err(e) => {
                println!(
                    "Warning: Could not connect to registry to verify token ({}). Saving credentials anyway.",
                    e
                );
            }
        }
        t
    } else {
        println!("Log in to {}", get_registry_url());

        print!("Username: ");
        io::stdout().flush()?;
        let mut username = String::new();
        io::stdin().read_line(&mut username)?;
        let username = username.trim();

        let password = rpassword::prompt_password("Password: ")?;

        println!("Authenticating...");

        let client = reqwest::blocking::Client::new();
        let res = client
            .post(format!("{}/api/login", get_registry_url()))
            .json(&LoginRequest {
                username,
                password: &password,
            })
            .send()
            .context("Failed to connect to the registry for authentication")?;

        if res.status().is_success() {
            let login_data: LoginResponse = res
                .json()
                .context("Server returned invalid JSON for login response")?;
            login_data.token
        } else if res.status() == reqwest::StatusCode::UNAUTHORIZED {
            bail!("Invalid username or password.");
        } else {
            bail!("Login failed. Server returned HTTP {}", res.status());
        }
    };

    let cred_path = get_credentials_path()?;
    if let Some(parent) = cred_path.parent() {
        let _ = fs::create_dir_all(parent)?;
    }

    let _ = fs::write(&cred_path, final_token.trim());

    println!("Logged in successfully. Credentials saved.");
    Ok(())
}

pub fn logout() -> Result<()> {
    let cred_path = get_credentials_path()?;
    if cred_path.exists() {
        fs::remove_file(&cred_path)?;
        println!("Logged out successfully. Removed stored credentials.");
    } else {
        println!("Not logged in.");
    }
    Ok(())
}

pub fn whoami() -> Result<()> {
    let token = get_api_token()?;
    let client = reqwest::blocking::Client::new();
    let url = format!("{}/api/v1/whoami", get_registry_url());
    let res = client
        .get(&url)
        .bearer_auth(&token)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Token is invalid or expired. Please run `pkgd login`.");
    }
    if !res.status().is_success() {
        bail!("Server returned error: HTTP {}", res.status());
    }

    let data: WhoamiResponse = res.json().context("Failed to parse whoami response")?;
    println!("Logged in as: {}", data.username);
    println!("Role:         {}", data.role);
    if data.badges.is_empty() {
        println!("Badges:       (none)");
    } else {
        println!("Badges:       [{}]", data.badges.join(", "));
    }
    Ok(())
}

pub fn channel_list(pkg: &str) -> Result<()> {
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/channels", registry_url, pkg);

    let client = reqwest::blocking::Client::new();
    let mut req = client.get(&url);
    if let Ok(token) = get_api_token() {
        req = req.bearer_auth(token);
    }

    let res = req.send().context("Failed to connect to registry")?;
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Package '{}' not found or has no channels.", pkg);
    }
    if !res.status().is_success() {
        bail!("Failed to list channels: HTTP {}", res.status());
    }

    let channels: Vec<PackageChannelItem> = res.json().context("Failed to parse channels list")?;
    if channels.is_empty() {
        println!("No visible release channels for package '{}'.", pkg);
        return Ok(());
    }

    println!("{:<15} {:<12} {:<15} {:<10} {}", "CHANNEL", "VISIBILITY", "ENROLLMENT", "ROLLOUT", "TARGET VERSION");
    println!("{}", "-".repeat(70));
    for ch in channels {
        println!("{:<15} {:<12} {:<15} {:<10} {}",
            ch.name,
            ch.visibility,
            ch.enrollment_mode,
            format!("{}%", ch.rollout_percent),
            ch.target_version.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

pub fn channel_create(
    pkg: &str,
    channel: &str,
    visibility: &str,
    enrollment: &str,
    rollout: Option<i32>,
) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/channels", registry_url, pkg);

    let norm_enrollment = enrollment.replace('-', "_");
    let payload = CreateChannelPayload {
        name: channel,
        visibility,
        enrollment_mode: &norm_enrollment,
        rollout_percent: rollout.unwrap_or(100),
        target_version: None,
    };

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: You do not own package '{}' or lack 'channel:manage' scope.", pkg);
    }
    if res.status() == reqwest::StatusCode::BAD_REQUEST {
        bail!("Bad request: Invalid channel name, visibility, or enrollment mode.");
    }
    if !res.status().is_success() {
        bail!("Failed to create channel: HTTP {}", res.status());
    }

    println!("Successfully created channel '{}' for package '{}'.", channel, pkg);
    Ok(())
}

pub fn channel_config(
    pkg: &str,
    channel: &str,
    visibility: Option<&str>,
    enrollment: Option<&str>,
    rollout: Option<i32>,
) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/channels/{}", registry_url, pkg, channel);

    let norm_enrollment = enrollment.map(|e| e.replace('-', "_"));
    let payload = UpdateChannelPayload {
        visibility,
        enrollment_mode: norm_enrollment.as_deref(),
        rollout_percent: rollout,
        target_version: None,
    };

    let client = reqwest::blocking::Client::new();
    let res = client
        .patch(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: You do not own package '{}' or lack 'channel:manage' scope.", pkg);
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Channel '{}' not found for package '{}'.", channel, pkg);
    }
    if res.status() == reqwest::StatusCode::BAD_REQUEST {
        bail!("Bad request: Invalid visibility, enrollment mode, or rollout percentage.");
    }
    if !res.status().is_success() {
        bail!("Failed to update channel: HTTP {}", res.status());
    }

    println!("Successfully updated channel '{}' for package '{}'.", channel, pkg);
    Ok(())
}

pub fn channel_request(pkg: &str, channel: &str, note: Option<&str>) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/channels/{}/request", registry_url, pkg, channel);

    let payload = ChannelRequestPayloadBody { note };

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Requests are disabled for channel '{}' (invite-only) or you lack 'channel:beta' scope.", channel);
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Channel '{}' or package '{}' not found (or channel is private).", channel, pkg);
    }
    if !res.status().is_success() {
        bail!("Failed to submit request: HTTP {}", res.status());
    }

    println!("Access request submitted for channel '{}' on package '{}'.", channel, pkg);
    Ok(())
}

pub fn channel_requests(pkg: &str, channel: &str) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/channels/{}/requests", registry_url, pkg, channel);

    let client = reqwest::blocking::Client::new();
    let res = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: You do not own package '{}' or lack 'channel:manage' scope.", pkg);
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Channel '{}' not found for package '{}'.", channel, pkg);
    }
    if !res.status().is_success() {
        bail!("Failed to fetch requests: HTTP {}", res.status());
    }

    let requests: Vec<ChannelRequestItem> = res.json().context("Failed to parse channel requests response")?;
    if requests.is_empty() {
        println!("No tester membership records found for channel '{}'.", channel);
        return Ok(());
    }

    println!("{:<16} {:<12} {:<24} {:<25} {}", "USER", "STATUS", "BADGES", "NOTE", "UPDATED");
    println!("{}", "-".repeat(85));
    for req in requests {
        let badges_str = if req.badges.is_empty() {
            "-".to_string()
        } else {
            req.badges.join(",")
        };
        println!("{:<16} {:<12} {:<24} {:<25} {}",
            req.username,
            req.status,
            badges_str,
            req.request_note.as_deref().unwrap_or("-"),
            req.updated_at
        );
    }
    Ok(())
}

pub fn channel_review(pkg: &str, channel: &str, username: &str, action: &str) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/channels/{}/members/{}", registry_url, pkg, channel, username);

    let payload = ChannelReviewPayload {
        action: Some(action),
        status: match action {
            "approve" => Some("approved"),
            "deny" => Some("denied"),
            "revoke" => Some("revoked"),
            _ => None,
        },
    };

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: You do not own package '{}' or lack 'channel:manage' scope.", pkg);
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("User '{}' or channel '{}' not found for package '{}'.", username, channel, pkg);
    }
    if !res.status().is_success() {
        bail!("Failed to update membership: HTTP {}", res.status());
    }

    match action {
        "approve" => println!("User '{}' approved for channel '{}'.", username, channel),
        "deny" => println!("User '{}' denied for channel '{}'.", username, channel),
        "revoke" => println!("Membership for user '{}' revoked from channel '{}'.", username, channel),
        _ => println!("Membership updated for user '{}'.", username),
    }
    Ok(())
}

pub fn channel_promote(
    pkg: &str,
    from_channel: &str,
    to_channel: &str,
    rollout: Option<i32>,
) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/channels/{}/promote", registry_url, pkg, from_channel);

    let payload = PromotePayload {
        to_channel: Some(to_channel),
        rollout_percent: rollout,
    };

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: You do not own package '{}' or lack 'channel:manage' scope.", pkg);
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Channel '{}' not found for package '{}'.", from_channel, pkg);
    }
    if res.status() == reqwest::StatusCode::BAD_REQUEST {
        bail!("Cannot promote: source channel has no target_version set or invalid target channel.");
    }
    if !res.status().is_success() {
        bail!("Failed to promote channel: HTTP {}", res.status());
    }

    println!("Successfully promoted package '{}' from channel '{}' to '{}'.", pkg, from_channel, to_channel);
    Ok(())
}

pub fn generate_keys() -> Result<()> {
    let cred_dir = get_credentials_path()?.parent().unwrap().to_path_buf();
    let _ = fs::create_dir_all(&cred_dir);

    let priv_path = cred_dir.join("id_ed25519");
    let pub_path = cred_dir.join("id_ed25519.pub");

    if priv_path.exists() {
        bail!(
            "A private key already exists at {:?}. Aborting to prevent overwrite.",
            priv_path
        );
    }

    print!("Generating new Ed25519 keypair...");
    let mut csprng = rand::thread_rng();
    let signing_key = SigningKey::generate(&mut csprng);
    let veryfing_key = VerifyingKey::from(&signing_key);

    fs::write(&priv_path, hex::encode(signing_key.to_bytes()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600))?;
    }

    let pub_hex = hex::encode(veryfing_key.to_bytes());
    fs::write(&pub_path, &pub_hex)?;

    println!("Keypair generated successfully!");
    println!("Private key: {:?}", priv_path);
    println!("Public key:  {:?}", pub_path);
    println!("\n--- ACTION REQUIRED ---");
    println!(
        "Please copy the following public key and add it to your account on pkgd.cc:\n"
    );
    println!("{}", pub_hex);

    Ok(())
}

pub fn autoremove_packages(target_root: &TargetRoot) -> Result<()> {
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

// -------------------------------------------------------------
// Organization Management
// -------------------------------------------------------------

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
pub struct OrgItem {
    pub id: i64,
    pub name: String,
    pub display_name: String,
    pub bio: String,
    pub avatar_url: Option<String>,
    pub website_url: Option<String>,
    pub is_verified: bool,
    pub member_count: i64,
    pub package_count: i64,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
pub struct OrgMemberItem {
    pub user_id: i64,
    pub username: String,
    pub role: String,
    pub avatar_url: Option<String>,
    pub badges: Vec<String>,
    pub joined_at: String,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
pub struct OrgPackageItem {
    pub name: String,
    pub version: String,
    pub description: String,
    pub downloads: i64,
    pub is_verified: bool,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
pub struct OrgDetailsItem {
    pub organization: OrgItem,
    pub members: Vec<OrgMemberItem>,
    pub packages: Vec<OrgPackageItem>,
    pub user_role: Option<String>,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
pub struct OrgTokenItem {
    pub id: String,
    pub name: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
pub struct OrgTokenCreatedItem {
    pub id: String,
    pub org_name: String,
    pub name: String,
    pub token: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
}

#[derive(Serialize)]
struct CreateOrgPayload<'a> {
    pub name: &'a str,
    pub display_name: Option<&'a str>,
    pub bio: Option<&'a str>,
}

#[derive(Serialize)]
struct AddOrgMemberPayload<'a> {
    pub username: &'a str,
    pub role: &'a str,
}

#[derive(Serialize)]
struct CreateOrgTokenPayload<'a> {
    pub name: &'a str,
    pub scopes: &'a [String],
    pub expires_in_days: Option<i64>,
}

pub fn org_list() -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/orgs", registry_url);

    let client = reqwest::blocking::Client::new();
    let res = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if !res.status().is_success() {
        bail!("Failed to list organizations: HTTP {}", res.status());
    }

    let orgs: Vec<OrgItem> = res.json().context("Failed to parse organizations list")?;
    if orgs.is_empty() {
        println!("You do not belong to any organizations.");
        return Ok(());
    }

    println!("{:<20} {:<25} {:<10} {:<10} {}", "ORGANIZATION", "DISPLAY NAME", "MEMBERS", "PACKAGES", "VERIFIED");
    println!("{}", "-".repeat(75));
    for org in orgs {
        println!(
            "{:<20} {:<25} {:<10} {:<10} {}",
            format!("@{}", org.name),
            org.display_name,
            org.member_count,
            org.package_count,
            if org.is_verified { "Yes" } else { "No" }
        );
    }
    Ok(())
}

pub fn org_view(name: &str) -> Result<()> {
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/orgs/{}", registry_url, clean_name);

    let client = reqwest::blocking::Client::new();
    let mut req = client.get(&url);
    if let Ok(token) = get_api_token() {
        req = req.bearer_auth(token);
    }

    let res = req.send().context("Failed to connect to registry")?;
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Organization '@{}' not found.", clean_name);
    }
    if !res.status().is_success() {
        bail!("Failed to get organization details: HTTP {}", res.status());
    }

    let data: OrgDetailsItem = res.json().context("Failed to parse organization details")?;
    let org = &data.organization;

    println!("Organization:   @{}", org.name);
    println!("Display Name:   {}", org.display_name);
    if !org.bio.is_empty() {
        println!("Bio:            {}", org.bio);
    }
    if let Some(ref web) = org.website_url {
        println!("Website:        {}", web);
    }
    println!("Verified:       {}", if org.is_verified { "Yes" } else { "No" });
    if let Some(ref role) = data.user_role {
        println!("Your Role:      {}", role);
    }

    println!("\nMembers ({}):", data.members.len());
    for m in &data.members {
        let badge_str = if m.badges.is_empty() { String::new() } else { format!(" [{}]", m.badges.join(", ")) };
        println!("  - {:<18} ({}){}", m.username, m.role, badge_str);
    }

    println!("\nPackages ({}):", data.packages.len());
    if data.packages.is_empty() {
        println!("  (No packages published yet)");
    } else {
        for p in &data.packages {
            println!("  - {:<25} {:<10} ({} downloads)", p.name, p.version, p.downloads);
        }
    }

    Ok(())
}

pub fn org_create(name: &str, display_name: Option<&str>, bio: Option<&str>) -> Result<()> {
    let token = get_api_token()?;
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/orgs", registry_url);

    let payload = CreateOrgPayload {
        name: clean_name,
        display_name,
        bio,
    };

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::CONFLICT {
        bail!("Organization or user name '{}' is already taken.", clean_name);
    }
    if res.status() == reqwest::StatusCode::BAD_REQUEST {
        let err_text = res.text().unwrap_or_default();
        bail!("Bad request: {}", err_text);
    }
    if !res.status().is_success() {
        bail!("Failed to create organization: HTTP {}", res.status());
    }

    println!("Organization '@{}' successfully created! You are the owner.", clean_name);
    Ok(())
}

pub fn org_members(name: &str) -> Result<()> {
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/orgs/{}/members", registry_url, clean_name);

    let client = reqwest::blocking::Client::new();
    let res = client.get(&url).send().context("Failed to connect to registry")?;
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Organization '@{}' not found.", clean_name);
    }
    if !res.status().is_success() {
        bail!("Failed to list members: HTTP {}", res.status());
    }

    let members: Vec<OrgMemberItem> = res.json().context("Failed to parse members list")?;
    println!("{:<20} {:<15} {}", "USERNAME", "ROLE", "BADGES");
    println!("{}", "-".repeat(50));
    for m in members {
        println!("{:<20} {:<15} {}", m.username, m.role, m.badges.join(", "));
    }
    Ok(())
}

pub fn org_add_member(name: &str, username: &str, role: &str) -> Result<()> {
    let token = get_api_token()?;
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/orgs/{}/members", registry_url, clean_name);

    let payload = AddOrgMemberPayload { username, role };

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: Only organization owners or admins can add members.");
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Organization '@{}' or user '{}' not found.", clean_name, username);
    }
    if !res.status().is_success() {
        bail!("Failed to add member: HTTP {}", res.status());
    }

    println!("Successfully added '{}' as '{}' to '@{}'.", username, role, clean_name);
    Ok(())
}

pub fn org_remove_member(name: &str, username: &str) -> Result<()> {
    let token = get_api_token()?;
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/orgs/{}/members/{}", registry_url, clean_name, username);

    let client = reqwest::blocking::Client::new();
    let res = client
        .delete(&url)
        .bearer_auth(token)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: Permission denied to remove member '{}'.", username);
    }
    if res.status() == reqwest::StatusCode::BAD_REQUEST {
        let msg = res.text().unwrap_or_default();
        bail!("Cannot remove member: {}", msg);
    }
    if !res.status().is_success() {
        bail!("Failed to remove member: HTTP {}", res.status());
    }

    println!("Successfully removed member '{}' from '@{}'.", username, clean_name);
    Ok(())
}

pub fn org_create_token(name: &str, token_name: &str, scopes: &[String], expires_in_days: Option<i64>) -> Result<()> {
    let token = get_api_token()?;
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/orgs/{}/tokens", registry_url, clean_name);

    let payload = CreateOrgTokenPayload {
        name: token_name,
        scopes,
        expires_in_days,
    };

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: Only organization owners or admins can generate organization tokens.");
    }
    if !res.status().is_success() {
        bail!("Failed to create token: HTTP {}", res.status());
    }

    let created: OrgTokenCreatedItem = res.json().context("Failed to parse token response")?;
    println!("Successfully generated organization token for '@{}'!", clean_name);
    println!("Token: {}", created.token);
    println!("Scopes: {}", created.scopes.join(", "));
    println!("WARNING: Keep this token safe! It will not be shown again.");
    Ok(())
}

pub fn org_tokens(name: &str) -> Result<()> {
    let token = get_api_token()?;
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/orgs/{}/tokens", registry_url, clean_name);

    let client = reqwest::blocking::Client::new();
    let res = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: Only organization owners or admins can view tokens.");
    }
    if !res.status().is_success() {
        bail!("Failed to list tokens: HTTP {}", res.status());
    }

    let tokens: Vec<OrgTokenItem> = res.json().context("Failed to parse tokens list")?;
    if tokens.is_empty() {
        println!("No tokens found for '@{}'.", clean_name);
        return Ok(());
    }

    println!("{:<34} {:<20} {:<15} {}", "TOKEN ID", "NAME", "PREFIX", "SCOPES");
    println!("{}", "-".repeat(80));
    for t in tokens {
        println!("{:<34} {:<20} {:<15} {}", t.id, t.name, t.token_prefix, t.scopes.join(", "));
    }
    Ok(())
}

pub fn org_revoke_token(name: &str, token_id: &str) -> Result<()> {
    let token = get_api_token()?;
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/orgs/{}/tokens/{}", registry_url, clean_name, token_id);

    let client = reqwest::blocking::Client::new();
    let res = client
        .delete(&url)
        .bearer_auth(token)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: Only organization owners or admins can revoke tokens.");
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Token '{}' not found for '@{}'.", token_id, clean_name);
    }
    if !res.status().is_success() {
        bail!("Failed to revoke token: HTTP {}", res.status());
    }

    println!("Organization token '{}' successfully revoked.", token_id);
    Ok(())
}

// -------------------------------------------------------------
// Search, Info, Yank, Unyank, and Transfer
// -------------------------------------------------------------

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
struct SearchManifestItem {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
struct YankListItem {
    pub version: String,
    pub reason: String,
    pub created_at: String,
}

#[derive(Serialize)]
struct YankPayload<'a> {
    pub reason: Option<&'a str>,
}

#[derive(Serialize)]
struct TransferPayload<'a> {
    pub target_org: &'a str,
}

pub fn search_packages(query: &str) -> Result<()> {
    let registry_url = get_registry_url();
    let url = format!("{}/api/search?q={}", registry_url, query);

    let client = reqwest::blocking::Client::new();
    let res = client
        .get(&url)
        .send()
        .context("Failed to connect to registry")?;

    if !res.status().is_success() {
        bail!("Search failed: HTTP {}", res.status());
    }

    let results: Vec<SearchManifestItem> = res.json().context("Failed to parse search results")?;
    if results.is_empty() {
        println!("No packages found matching '{}'.", query);
        return Ok(());
    }

    println!("{:<28} {:<12} {:<16} {}", "PACKAGE", "VERSION", "AUTHOR", "DESCRIPTION");
    println!("{}", "-".repeat(80));
    for pkg in results {
        let desc = pkg.description.unwrap_or_default();
        let short_desc = if desc.len() > 36 {
            format!("{}...", &desc[..33])
        } else {
            desc
        };
        println!(
            "{:<28} {:<12} {:<16} {}",
            pkg.name,
            pkg.version,
            pkg.author.unwrap_or_else(|| "-".to_string()),
            short_desc
        );
    }
    Ok(())
}

pub fn info_package(pkg: &str, channel: Option<&str>) -> Result<()> {
    let registry_url = get_registry_url();
    let mut url = format!("{}/api/packages/{}", registry_url, pkg);
    if let Some(ch) = channel {
        url.push_str(&format!("?channel={}", ch));
    }

    let client = reqwest::blocking::Client::new();
    let mut req = client.get(&url);
    if let Ok(token) = get_api_token() {
        req = req.bearer_auth(token);
    }

    let res = req.send().context("Failed to connect to registry")?;
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Package '{}' not found.", pkg);
    }
    if !res.status().is_success() {
        bail!("Failed to fetch package info: HTTP {}", res.status());
    }

    let manifest: PackageManifest = res.json().context("Failed to parse package manifest")?;

    println!("Package:      {}", manifest.name);
    println!("Version:      {}", manifest.version);
    println!("Author:       {}", manifest.author);
    println!("Description:  {}", manifest.description);
    if manifest.is_deprecated {
        let msg = manifest
            .deprecation_message
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("No reason specified");
        println!("Deprecated:   YES ({})", msg);
    }
    if let Some(deps) = &manifest.dependencies {
        if !deps.is_empty() {
            println!("Dependencies: {}", deps.join(", "));
        }
    }

    // Fetch channels
    let ch_url = format!("{}/api/v1/packages/{}/channels", registry_url, pkg);
    let mut ch_req = client.get(&ch_url);
    if let Ok(token) = get_api_token() {
        ch_req = ch_req.bearer_auth(token);
    }
    if let Ok(ch_res) = ch_req.send() {
        if ch_res.status().is_success() {
            if let Ok(channels) = ch_res.json::<Vec<PackageChannelItem>>() {
                if !channels.is_empty() {
                    println!("\nChannels:");
                    for c in channels {
                        println!(
                            "  - {:<12} v{} ({}, {}% rollout)",
                            c.name,
                            c.target_version.as_deref().unwrap_or("-"),
                            c.enrollment_mode,
                            c.rollout_percent
                        );
                    }
                }
            }
        }
    }

    // Fetch yanked versions
    let yank_url = format!("{}/api/v1/packages/{}/yanks", registry_url, pkg);
    if let Ok(y_res) = client.get(&yank_url).send() {
        if y_res.status().is_success() {
            if let Ok(yanks) = y_res.json::<Vec<YankListItem>>() {
                if !yanks.is_empty() {
                    println!("\nYanked Versions:");
                    for y in yanks {
                        if y.reason.is_empty() {
                            println!("  - v{}", y.version);
                        } else {
                            println!("  - v{} ({})", y.version, y.reason);
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

pub fn yank_package(pkg: &str, version: &str, reason: Option<&str>) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/yank/{}", registry_url, pkg, version);

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&YankPayload { reason })
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: You do not own '{}' or lack 'publish' scope.", pkg);
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Package '{}' version '{}' not found.", pkg, version);
    }
    if !res.status().is_success() {
        bail!("Failed to yank version: HTTP {}", res.status());
    }

    println!("Successfully yanked {} v{}.", pkg, version);
    Ok(())
}

pub fn unyank_package(pkg: &str, version: &str) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/yank/{}", registry_url, pkg, version);

    let client = reqwest::blocking::Client::new();
    let res = client
        .delete(&url)
        .bearer_auth(token)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: You do not own '{}' or lack 'publish' scope.", pkg);
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Yanked version '{}' for '{}' not found.", version, pkg);
    }
    if !res.status().is_success() {
        bail!("Failed to unyank version: HTTP {}", res.status());
    }

    println!("Successfully unyanked {} v{}.", pkg, version);
    Ok(())
}

pub fn transfer_package(pkg: &str, target_org: &str) -> Result<()> {
    let token = get_api_token()?;
    let clean_org = target_org.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/transfer", registry_url, pkg);

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&TransferPayload { target_org: clean_org })
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: You must own '{}' and be an owner/admin of '@{}'.", pkg, clean_org);
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Package '{}' or organization '@{}' not found.", pkg, clean_org);
    }
    if res.status() == reqwest::StatusCode::CONFLICT {
        bail!("Target package already exists under '@{}'.", clean_org);
    }
    if !res.status().is_success() {
        bail!("Failed to transfer package: HTTP {}", res.status());
    }

    println!("Successfully transferred '{}' to organization '@{}'.", pkg, clean_org);
    Ok(())
}

// -------------------------------------------------------------
// Deprecation & Webhooks
// -------------------------------------------------------------

#[derive(Serialize)]
struct DeprecatePayload<'a> {
    pub message: Option<&'a str>,
}

#[derive(Serialize)]
struct CreateWebhookPayload<'a> {
    pub url: &'a str,
    pub events: &'a [String],
    pub secret: Option<&'a str>,
}

#[allow(dead_code)]
#[derive(Deserialize, Debug)]
struct WebhookItem {
    pub id: i64,
    pub url: String,
    pub events: Vec<String>,
    pub created_at: String,
}

pub fn deprecate_package(pkg: &str, message: Option<&str>) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/deprecate", registry_url, pkg);

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&DeprecatePayload { message })
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: You do not own '{}' or lack 'publish' scope.", pkg);
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Package '{}' not found.", pkg);
    }
    if !res.status().is_success() {
        bail!("Failed to deprecate package: HTTP {}", res.status());
    }

    println!("Package '{}' marked as deprecated.", pkg);
    Ok(())
}

pub fn undeprecate_package(pkg: &str) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/deprecate", registry_url, pkg);

    let client = reqwest::blocking::Client::new();
    let res = client
        .delete(&url)
        .bearer_auth(token)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!("Forbidden: You do not own '{}' or lack 'publish' scope.", pkg);
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Package '{}' not found.", pkg);
    }
    if !res.status().is_success() {
        bail!("Failed to undeprecate package: HTTP {}", res.status());
    }

    println!("Deprecation notice removed from '{}'.", pkg);
    Ok(())
}

fn webhook_base_url(registry_url: &str, target: &str) -> String {
    if target.starts_with('@') && !target.contains('/') {
        let org = target.trim_start_matches('@');
        format!("{}/api/v1/orgs/{}/webhooks", registry_url, org)
    } else {
        format!("{}/api/v1/packages/{}/webhooks", registry_url, target)
    }
}

pub fn webhook_list(target: &str) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = webhook_base_url(&registry_url, target);

    let client = reqwest::blocking::Client::new();
    let res = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .context("Failed to connect to registry")?;

    if !res.status().is_success() {
        bail!("Failed to list webhooks: HTTP {}", res.status());
    }

    let hooks: Vec<WebhookItem> = res.json().context("Failed to parse webhooks")?;
    if hooks.is_empty() {
        println!("No webhooks configured for '{}'.", target);
        return Ok(());
    }

    println!("{:<6} {:<45} {}", "ID", "URL", "EVENTS");
    println!("{}", "-".repeat(75));
    for h in hooks {
        println!("{:<6} {:<45} {}", h.id, h.url, h.events.join(", "));
    }
    Ok(())
}

pub fn webhook_add(target: &str, webhook_url: &str, events: &[String], secret: Option<&str>) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = webhook_base_url(&registry_url, target);

    let client = reqwest::blocking::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&CreateWebhookPayload {
            url: webhook_url,
            events,
            secret,
        })
        .send()
        .context("Failed to connect to registry")?;

    if !res.status().is_success() {
        bail!("Failed to add webhook: HTTP {}", res.status());
    }

    let created: WebhookItem = res.json().context("Failed to parse webhook response")?;
    println!("Webhook #{} created for '{}' (events: {}).", created.id, target, created.events.join(", "));
    Ok(())
}

pub fn webhook_remove(target: &str, id: i64) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/{}", webhook_base_url(&registry_url, target), id);

    let client = reqwest::blocking::Client::new();
    let res = client
        .delete(&url)
        .bearer_auth(token)
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Webhook #{} not found for '{}'.", id, target);
    }
    if !res.status().is_success() {
        bail!("Failed to remove webhook: HTTP {}", res.status());
    }

    println!("Webhook #{} removed from '{}'.", id, target);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("pkgd-test-{}-{}", label, nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_test_archive(
        archive_path: &Path,
        manifest: &PackageManifest,
        entries: &[(&str, &[u8])],
    ) {
        let tar_file = File::create(archive_path).unwrap();
        let enc = GzEncoder::new(tar_file, Compression::default());
        let mut builder = tar::Builder::new(enc);

        let manifest_bytes = serde_json::to_vec_pretty(manifest).unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "manifest.json", manifest_bytes.as_slice())
            .unwrap();

        for (path, content) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, path, *content).unwrap();
        }

        builder.into_inner().unwrap().finish().unwrap();
    }

    #[test]
    fn test_target_root_db_dir() {
        assert_eq!(
            TargetRoot::sysroot("/mnt/os").db_dir(),
            PathBuf::from("/mnt/os/var/lib/pkgd/installed")
        );
        assert_eq!(
            TargetRoot::sysroot("/").db_dir(),
            PathBuf::from("/var/lib/pkgd/installed")
        );
        assert_eq!(
            TargetRoot::user_prefix("/home/user/.local").db_dir(),
            PathBuf::from("/home/user/.local/share/pkgd/installed")
        );
    }

    #[test]
    fn test_map_archive_path() {
        assert_eq!(
            map_archive_path(Path::new("rootfs/usr/bin/foo"), true),
            Some(PathBuf::from("usr/bin/foo"))
        );
        assert_eq!(
            map_archive_path(Path::new("rootfs/etc/sv/dbus/run"), false),
            Some(PathBuf::from("etc/sv/dbus/run"))
        );
        assert_eq!(map_archive_path(Path::new("rootfs"), true), None);
        assert_eq!(
            map_archive_path(Path::new("bin/pkgd"), true),
            Some(PathBuf::from("usr/bin/pkgd"))
        );
        assert_eq!(
            map_archive_path(Path::new("bin/pkgd"), false),
            Some(PathBuf::from("bin/pkgd"))
        );
    }

    #[test]
    fn test_sysroot_fhs_install_collision_hooks_and_remove() {
        let base = make_temp_dir("sysroot-e2e");
        let root_dir = base.join("rootfs");
        fs::create_dir_all(&root_dir).unwrap();
        let target = TargetRoot::sysroot(&root_dir);

        let archive_a = base.join("pkg-a.tar.gz");
        let manifest_a = PackageManifest {
            name: "pkg-a".to_string(),
            version: "1.0.0".to_string(),
            description: "Test FHS + hooks".to_string(),
            author: "tester".to_string(),
            checksum: None,
            targets: None,
            dependencies: None,
            signature: None,
            is_deprecated: false,
            deprecation_message: None,
            post_install: Some("touch \"$PKGD_ROOT/post_install_ran\"".to_string()),
            post_remove: Some("touch \"$PKGD_ROOT/post_remove_ran\"".to_string()),
        };

        build_test_archive(
            &archive_a,
            &manifest_a,
            &[
                ("bin/legacy-cli", b"#!/bin/sh\necho legacy\n"),
                ("rootfs/usr/bin/fhs-cli", b"#!/bin/sh\necho fhs\n"),
                ("rootfs/etc/sv/svc/run", b"#!/bin/sh\nexec svc\n"),
            ],
        );

        install_package(&archive_a, &target, false, None).unwrap();

        assert!(root_dir.join("var/lib/pkgd/installed/pkg-a.json").exists());
        assert!(root_dir.join("usr/bin/legacy-cli").exists());
        assert!(root_dir.join("usr/bin/fhs-cli").exists());
        assert!(root_dir.join("etc/sv/svc/run").exists());
        assert!(root_dir.join("post_install_ran").exists());
        assert!(!root_dir.join("rootfs").exists());

        // Collision check: pkg-b writing rootfs/usr/bin/legacy-cli must collide with pkg-a's bin/legacy-cli
        let archive_b = base.join("pkg-b.tar.gz");
        let manifest_b = PackageManifest {
            name: "pkg-b".to_string(),
            version: "1.0.0".to_string(),
            description: "Colliding pkg".to_string(),
            author: "tester".to_string(),
            checksum: None,
            targets: None,
            dependencies: None,
            signature: None,
            is_deprecated: false,
            deprecation_message: None,
            post_install: None,
            post_remove: None,
        };
        build_test_archive(
            &archive_b,
            &manifest_b,
            &[("rootfs/usr/bin/legacy-cli", b"conflict")],
        );
        let err = install_package(&archive_b, &target, false, None).unwrap_err();
        assert!(
            err.to_string().contains("FILE COLLISION DETECTED"),
            "unexpected error: {}",
            err
        );

        // Remove pkg-a and verify files + post_remove hook
        remove_package("pkg-a", &target).unwrap();
        assert!(!root_dir.join("var/lib/pkgd/installed/pkg-a.json").exists());
        assert!(!root_dir.join("usr/bin/legacy-cli").exists());
        assert!(!root_dir.join("usr/bin/fhs-cli").exists());
        assert!(!root_dir.join("etc/sv/svc/run").exists());
        assert!(root_dir.join("post_remove_ran").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_failing_post_install_hook_returns_error() {
        let base = make_temp_dir("failing-hook");
        let root_dir = base.join("rootfs");
        fs::create_dir_all(&root_dir).unwrap();
        let target = TargetRoot::sysroot(&root_dir);

        let archive = base.join("fail.tar.gz");
        let manifest = PackageManifest {
            name: "fail-pkg".to_string(),
            version: "0.1.0".to_string(),
            description: "Failing hook".to_string(),
            author: "tester".to_string(),
            checksum: None,
            targets: None,
            dependencies: None,
            signature: None,
            is_deprecated: false,
            deprecation_message: None,
            post_install: Some("exit 42".to_string()),
            post_remove: None,
        };
        build_test_archive(&archive, &manifest, &[("rootfs/etc/test.conf", b"a=1\n")]);

        let err = install_package(&archive, &target, false, None).unwrap_err();
        assert!(
            err.to_string().contains("post_install hook failed"),
            "unexpected error: {}",
            err
        );

        let _ = fs::remove_dir_all(&base);
    }
}
