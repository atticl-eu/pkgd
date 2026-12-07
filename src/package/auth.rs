use super::{get_registry_url, http_client};
use anyhow::{Context, Result, bail};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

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

pub(crate) fn get_credentials_path() -> Result<PathBuf> {
    if let Some(proj_dirs) = ProjectDirs::from("com", "atticl", "pkgd") {
        let config_dir = proj_dirs.config_dir();
        return Ok(config_dir.join("credentials"));
    }

    let home =
        std::env::var("HOME").context("Could not find HOME directory. Are you on Linux/macOS?")?;
    Ok(Path::new(&home).join(".pkgd").join("credentials"))
}

pub(crate) fn get_api_token() -> Result<String> {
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

pub fn login(token: Option<String>) -> Result<()> {
    let final_token = if let Some(t) = token {
        let t = t.trim().to_string();
        // Verify token with server if reachable
        let client = http_client();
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

        let client = http_client();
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
    let client = http_client();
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
