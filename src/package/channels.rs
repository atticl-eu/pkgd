use super::auth::get_api_token;
use super::{get_registry_url, http_client, with_optional_auth};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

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

pub fn channel_list(pkg: &str) -> Result<()> {
    let registry_url = get_registry_url();
    let url = format!("{}/api/v1/packages/{}/channels", registry_url, pkg);

    let client = http_client();
    let res = with_optional_auth(client.get(&url))
        .send()
        .context("Failed to connect to registry")?;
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

    println!(
        "{:<15} {:<12} {:<15} {:<10} {}",
        "CHANNEL", "VISIBILITY", "ENROLLMENT", "ROLLOUT", "TARGET VERSION"
    );
    println!("{}", "-".repeat(70));
    for ch in channels {
        println!(
            "{:<15} {:<12} {:<15} {:<10} {}",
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
        bail!(
            "Forbidden: You do not own package '{}' or lack 'channel:manage' scope.",
            pkg
        );
    }
    if res.status() == reqwest::StatusCode::BAD_REQUEST {
        bail!("Bad request: Invalid channel name, visibility, or enrollment mode.");
    }
    if !res.status().is_success() {
        bail!("Failed to create channel: HTTP {}", res.status());
    }

    println!(
        "Successfully created channel '{}' for package '{}'.",
        channel, pkg
    );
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

    let client = http_client();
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
        bail!(
            "Forbidden: You do not own package '{}' or lack 'channel:manage' scope.",
            pkg
        );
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

    println!(
        "Successfully updated channel '{}' for package '{}'.",
        channel, pkg
    );
    Ok(())
}

pub fn channel_request(pkg: &str, channel: &str, note: Option<&str>) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!(
        "{}/api/v1/packages/{}/channels/{}/request",
        registry_url, pkg, channel
    );

    let payload = ChannelRequestPayloadBody { note };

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
        bail!(
            "Requests are disabled for channel '{}' (invite-only) or you lack 'channel:beta' scope.",
            channel
        );
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!(
            "Channel '{}' or package '{}' not found (or channel is private).",
            channel,
            pkg
        );
    }
    if !res.status().is_success() {
        bail!("Failed to submit request: HTTP {}", res.status());
    }

    println!(
        "Access request submitted for channel '{}' on package '{}'.",
        channel, pkg
    );
    Ok(())
}

pub fn channel_requests(pkg: &str, channel: &str) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!(
        "{}/api/v1/packages/{}/channels/{}/requests",
        registry_url, pkg, channel
    );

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
        bail!(
            "Forbidden: You do not own package '{}' or lack 'channel:manage' scope.",
            pkg
        );
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!("Channel '{}' not found for package '{}'.", channel, pkg);
    }
    if !res.status().is_success() {
        bail!("Failed to fetch requests: HTTP {}", res.status());
    }

    let requests: Vec<ChannelRequestItem> = res
        .json()
        .context("Failed to parse channel requests response")?;
    if requests.is_empty() {
        println!(
            "No tester membership records found for channel '{}'.",
            channel
        );
        return Ok(());
    }

    println!(
        "{:<16} {:<12} {:<24} {:<25} {}",
        "USER", "STATUS", "BADGES", "NOTE", "UPDATED"
    );
    println!("{}", "-".repeat(85));
    for req in requests {
        let badges_str = if req.badges.is_empty() {
            "-".to_string()
        } else {
            req.badges.join(",")
        };
        println!(
            "{:<16} {:<12} {:<24} {:<25} {}",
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
    let url = format!(
        "{}/api/v1/packages/{}/channels/{}/members/{}",
        registry_url, pkg, channel, username
    );

    let payload = ChannelReviewPayload {
        action: Some(action),
        status: match action {
            "approve" => Some("approved"),
            "deny" => Some("denied"),
            "revoke" => Some("revoked"),
            _ => None,
        },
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
        bail!(
            "Forbidden: You do not own package '{}' or lack 'channel:manage' scope.",
            pkg
        );
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!(
            "User '{}' or channel '{}' not found for package '{}'.",
            username,
            channel,
            pkg
        );
    }
    if !res.status().is_success() {
        bail!("Failed to update membership: HTTP {}", res.status());
    }

    match action {
        "approve" => println!("User '{}' approved for channel '{}'.", username, channel),
        "deny" => println!("User '{}' denied for channel '{}'.", username, channel),
        "revoke" => println!(
            "Membership for user '{}' revoked from channel '{}'.",
            username, channel
        ),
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
    let url = format!(
        "{}/api/v1/packages/{}/channels/{}/promote",
        registry_url, pkg, from_channel
    );

    let payload = PromotePayload {
        to_channel: Some(to_channel),
        rollout_percent: rollout,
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
        bail!(
            "Forbidden: You do not own package '{}' or lack 'channel:manage' scope.",
            pkg
        );
    }
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        bail!(
            "Channel '{}' not found for package '{}'.",
            from_channel,
            pkg
        );
    }
    if res.status() == reqwest::StatusCode::BAD_REQUEST {
        bail!("Cannot promote: source channel has no target_version set or invalid target channel.");
    }
    if !res.status().is_success() {
        bail!("Failed to promote channel: HTTP {}", res.status());
    }

    println!(
        "Successfully promoted package '{}' from channel '{}' to '{}'.",
        pkg, from_channel, to_channel
    );
    Ok(())
}
