use super::auth::get_credentials_path;
use super::db::{get_db_dir, TargetRoot};
use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use serde::Deserialize;
use std::convert::TryInto;
use std::fs;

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

fn verify_with_pub_hex(tarball_bytes: &[u8], signature: &Signature, pub_hex: &str) -> bool {
    let Ok(pub_bytes) = hex::decode(pub_hex.trim()) else {
        return false;
    };
    let Ok(pub_bytes_arr) = pub_bytes.try_into() else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pub_bytes_arr) else {
        return false;
    };
    verifying_key.verify(tarball_bytes, signature).is_ok()
}

pub(crate) fn verify_signature(
    tarball_bytes: &[u8],
    sig_hex: &str,
    author: &str,
    target_root: &TargetRoot,
    registry_url: &str,
) -> Result<()> {
    println!("Verifying Ed25519 signature for author '{}'...", author);

    let sig_bytes = hex::decode(sig_hex).context("Signature in manifest is not valid hex")?;
    let signature = Signature::from_slice(&sig_bytes).context("Invalid signature length")?;

    let author_keys_dir = get_db_dir(target_root).join("keys").join(author);
    let mut verified = false;

    if author_keys_dir.exists() {
        for entry in fs::read_dir(&author_keys_dir)? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) == Some("pub")
                && let Ok(pub_hex) = fs::read_to_string(&path)
                    && verify_with_pub_hex(tarball_bytes, &signature, &pub_hex) {
                        verified = true;
                        println!("Signature verified against local trusted key.");
                        break;
                    }
        }
    }

    if !verified {
        println!("No matching local key found. Fetching public keys from registry (TOFU)...");
        let keys_api_url = format!("{}/api/authors/{}/keys", registry_url, author);
        let keys_response = reqwest::blocking::get(&keys_api_url)?;

        if keys_response.status().is_success() {
            let raw_text = keys_response.text()?;

            match serde_json::from_str::<AuthorKeysResponse>(&raw_text) {
                Ok(keys_data) => {
                    fs::create_dir_all(&author_keys_dir)?;

                    for key_info in keys_data.keys.iter() {
                        if verify_with_pub_hex(tarball_bytes, &signature, &key_info.key) {
                            verified = true;
                            println!(
                                "Signature verified against newly fetched key ('{}')!",
                                key_info.name
                            );

                            let safe_name =
                                key_info.name.replace(|c: char| !c.is_alphanumeric(), "_");
                            let key_filename = format!("{}.pub", safe_name);
                            let key_path = author_keys_dir.join(key_filename);
                            if !key_path.exists() {
                                fs::write(&key_path, key_info.key.trim())?;
                                println!("Saved new trusted key to {:?}", key_path);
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
        bail!(
            "SECURITY ALERT: Remote host identification has changed or is missing! Signature does not match any trusted keys for author '{}'.",
            author
        );
    }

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
    println!("Please copy the following public key and add it to your account on pkgd.cc:\n");
    println!("{}", pub_hex);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    #[test]
    fn test_verify_signature_with_local_trusted_key() {
        let tmp = std::env::temp_dir().join(format!("pkgd_crypto_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);

        let mut csprng = rand::thread_rng();
        let signing_key = SigningKey::generate(&mut csprng);
        let verifying_key = VerifyingKey::from(&signing_key);

        let target = TargetRoot::user_prefix(&tmp);
        let keys_dir = get_db_dir(&target).join("keys").join("alice");
        fs::create_dir_all(&keys_dir).unwrap();
        fs::write(
            keys_dir.join("default.pub"),
            hex::encode(verifying_key.to_bytes()),
        )
        .unwrap();

        let payload = b"hello pkgd archive bytes";
        let sig_hex = hex::encode(signing_key.sign(payload).to_bytes());

        verify_signature(payload, &sig_hex, "alice", &target, "http://127.0.0.1:0").unwrap();

        // Tampered payload should fail
        assert!(!verify_with_pub_hex(
            b"tampered",
            &signing_key.sign(payload),
            &hex::encode(verifying_key.to_bytes()),
        ));

        // Wrong author/missing key + unreachable registry must error
        assert!(verify_signature(payload, &sig_hex, "bob", &target, "http://127.0.0.1:1").is_err());
        // Invalid hex signature must error
        assert!(verify_signature(payload, "not-hex", "alice", &target, "http://127.0.0.1:1").is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
