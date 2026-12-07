use super::auth::get_api_token;
use super::{get_registry_url, http_client};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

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

pub(crate) fn webhook_base_url(registry_url: &str, target: &str) -> String {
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

    let client = http_client();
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

pub fn webhook_add(
    target: &str,
    webhook_url: &str,
    events: &[String],
    secret: Option<&str>,
) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = webhook_base_url(&registry_url, target);

    let client = http_client();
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
    println!(
        "Webhook #{} created for '{}' (events: {}).",
        created.id,
        target,
        created.events.join(", ")
    );
    Ok(())
}

pub fn webhook_remove(target: &str, id: i64) -> Result<()> {
    let token = get_api_token()?;
    let registry_url = get_registry_url();
    let url = format!("{}/{}", webhook_base_url(&registry_url, target), id);

    let client = http_client();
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

    #[test]
    fn test_webhook_base_url_org_and_package() {
        assert_eq!(
            webhook_base_url("https://pkgd.cc", "@pkgd"),
            "https://pkgd.cc/api/v1/orgs/pkgd/webhooks"
        );
        assert_eq!(
            webhook_base_url("https://pkgd.cc", "@pkgd/pkgd"),
            "https://pkgd.cc/api/v1/packages/@pkgd/pkgd/webhooks"
        );
        assert_eq!(
            webhook_base_url("https://pkgd.cc", "ripgrep"),
            "https://pkgd.cc/api/v1/packages/ripgrep/webhooks"
        );
    }
}
