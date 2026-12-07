use super::auth::{get_api_token, get_credentials_path};
use super::{get_host_target, get_registry_url, http_client, PackageManifest, TargetAsset};
use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signer, SigningKey};
use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::convert::TryInto;
use std::fs::{self, File};
use std::path::Path;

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

    let client = http_client();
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
