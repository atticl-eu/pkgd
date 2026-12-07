use super::auth::get_api_token;
use super::{get_registry_url, http_client, with_optional_auth};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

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

    let client = http_client();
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

    println!(
        "{:<20} {:<25} {:<10} {:<10} {}",
        "ORGANIZATION", "DISPLAY NAME", "MEMBERS", "PACKAGES", "VERIFIED"
    );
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

    let client = http_client();
    let res = with_optional_auth(client.get(&url))
        .send()
        .context("Failed to connect to registry")?;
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
    println!(
        "Verified:       {}",
        if org.is_verified { "Yes" } else { "No" }
    );
    if let Some(ref role) = data.user_role {
        println!("Your Role:      {}", role);
    }

    println!("\nMembers ({}):", data.members.len());
    for m in &data.members {
        let badge_str = if m.badges.is_empty() {
            String::new()
        } else {
            format!(" [{}]", m.badges.join(", "))
        };
        println!("  - {:<18} ({}){}", m.username, m.role, badge_str);
    }

    println!("\nPackages ({}):", data.packages.len());
    if data.packages.is_empty() {
        println!("  (No packages published yet)");
    } else {
        for p in &data.packages {
            println!(
                "  - {:<25} {:<10} ({} downloads)",
                p.name, p.version, p.downloads
            );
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

    let client = http_client();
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

    println!(
        "Organization '@{}' successfully created! You are the owner.",
        clean_name
    );
    Ok(())
}

pub fn org_members(name: &str) -> Result<()> {
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/orgs/{}/members", registry_url, clean_name);

    let client = http_client();
    let res = client
        .get(&url)
        .send()
        .context("Failed to connect to registry")?;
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

    let client = http_client();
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
        bail!(
            "Organization '@{}' or user '{}' not found.",
            clean_name,
            username
        );
    }
    if !res.status().is_success() {
        bail!("Failed to add member: HTTP {}", res.status());
    }

    println!(
        "Successfully added '{}' as '{}' to '@{}'.",
        username, role, clean_name
    );
    Ok(())
}

pub fn org_remove_member(name: &str, username: &str) -> Result<()> {
    let token = get_api_token()?;
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!(
        "{}/api/v1/orgs/{}/members/{}",
        registry_url, clean_name, username
    );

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
        bail!(
            "Forbidden: Permission denied to remove member '{}'.",
            username
        );
    }
    if res.status() == reqwest::StatusCode::BAD_REQUEST {
        let msg = res.text().unwrap_or_default();
        bail!("Cannot remove member: {}", msg);
    }
    if !res.status().is_success() {
        bail!("Failed to remove member: HTTP {}", res.status());
    }

    println!(
        "Successfully removed member '{}' from '@{}'.",
        username, clean_name
    );
    Ok(())
}

pub fn org_create_token(
    name: &str,
    token_name: &str,
    scopes: &[String],
    expires_in_days: Option<i64>,
) -> Result<()> {
    let token = get_api_token()?;
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/orgs/{}/tokens", registry_url, clean_name);

    let payload = CreateOrgTokenPayload {
        name: token_name,
        scopes,
        expires_in_days,
    };

    let client = http_client();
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
    println!(
        "Successfully generated organization token for '@{}'!",
        clean_name
    );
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

    let client = http_client();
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

    println!(
        "{:<34} {:<20} {:<15} {}",
        "TOKEN ID", "NAME", "PREFIX", "SCOPES"
    );
    println!("{}", "-".repeat(80));
    for t in tokens {
        println!(
            "{:<34} {:<20} {:<15} {}",
            t.id,
            t.name,
            t.token_prefix,
            t.scopes.join(", ")
        );
    }
    Ok(())
}

pub fn org_revoke_token(name: &str, token_id: &str) -> Result<()> {
    let token = get_api_token()?;
    let clean_name = name.trim_start_matches('@');
    let registry_url = get_registry_url();
    let url = format!(
        "{}/api/v1/orgs/{}/tokens/{}",
        registry_url, clean_name, token_id
    );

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
