use super::auth::get_api_token;
use super::{get_registry_url, http_client, with_optional_auth, PackageChannelItem, PackageManifest};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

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

#[derive(Serialize)]
struct DeprecatePayload<'a> {
    pub message: Option<&'a str>,
}

pub fn search_packages(query: &str) -> Result<()> {
    let registry_url = get_registry_url();
    let url = format!("{}/api/search?q={}", registry_url, query);

    let client = http_client();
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

    println!(
        "{:<28} {:<12} {:<16} {}",
        "PACKAGE", "VERSION", "AUTHOR", "DESCRIPTION"
    );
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

    let client = http_client();
    let res = with_optional_auth(client.get(&url))
        .send()
        .context("Failed to connect to registry")?;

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
    if let Ok(ch_res) = with_optional_auth(client.get(&ch_url)).send() {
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

    let client = http_client();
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

    let client = http_client();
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

    let client = http_client();
    let res = client
        .post(&url)
        .bearer_auth(token)
        .json(&TransferPayload {
            target_org: clean_org,
        })
        .send()
        .context("Failed to connect to registry")?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        bail!("Unauthorized. Please log in first.");
    }
    if res.status() == reqwest::StatusCode::FORBIDDEN {
        bail!(
            "Forbidden: You must own '{}' and be an owner/admin of '@{}'.",
            pkg,
            clean_org
        );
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

    println!(
        "Successfully transferred '{}' to organization '@{}'.",
        pkg, clean_org
    );
    Ok(())
}

pub fn deprecate_package(pkg: &str, message: Option<&str>) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/deprecate", registry_url, pkg);

    let client = http_client();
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

    let client = http_client();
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
