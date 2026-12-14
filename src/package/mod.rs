mod auth;
mod channels;
mod crypto;
mod db;
mod install;
mod orgs;
mod publish;
mod registry;
mod webhooks;

#[allow(unused_imports)]
pub use auth::{login, logout, whoami, WhoamiResponse};
#[allow(unused_imports)]
pub use channels::{
    channel_config, channel_create, channel_list, channel_promote, channel_request,
    channel_requests, channel_review, ChannelRequestItem, PackageChannelItem,
};
pub use crypto::generate_keys;
#[allow(unused_imports)]
pub use db::{
    acquire_lock, collect_owned_files, get_db_dir, list_packages, pin_package, verify_packages,
    TargetRoot,
};
pub use install::{
    autoremove_packages, download_and_install_package, install_package, remove_package,
    update_packages,
};
#[allow(unused_imports)]
pub use orgs::{
    org_add_member, org_create, org_create_token, org_list, org_members, org_remove_member,
    org_revoke_token, org_tokens, org_view, OrgDetailsItem, OrgItem, OrgMemberItem,
    OrgPackageItem, OrgTokenCreatedItem, OrgTokenItem,
};
pub use publish::publish_package;
pub use registry::{
    deprecate_package, info_package, search_packages, transfer_package, undeprecate_package,
    unyank_package, yank_package,
};
pub use webhooks::{webhook_add, webhook_list, webhook_remove};

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub fn get_registry_url() -> String {
    std::env::var("PKGD_REGISTRY_URL")
        .unwrap_or_else(|_| "https://pkgd.cc".to_string())
        .trim_end_matches('/')
        .to_string()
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

pub(crate) fn parse_identifier(id: &str) -> (&str, Option<&str>) {
    if let Some(idx) = id.rfind('@')
        && idx > 0 {
            return (&id[..idx], Some(&id[idx + 1..]));
        }
    (id, None)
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

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct LocalPackageRecord {
    pub manifest: PackageManifest,
    pub files: Vec<String>,
    #[serde(default)]
    pub installed_as_dependency: bool,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub file_checksums: HashMap<String, String>,
}

#[allow(dead_code)]
pub(crate) fn http_client() -> reqwest::blocking::Client {
    reqwest::blocking::Client::new()
}

#[allow(dead_code)]
pub(crate) fn with_optional_auth(
    req: reqwest::blocking::RequestBuilder,
) -> reqwest::blocking::RequestBuilder {
    if let Ok(token) = auth::get_api_token() {
        req.bearer_auth(token)
    } else {
        req
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_identifier_unscoped() {
        assert_eq!(parse_identifier("ripgrep"), ("ripgrep", None));
        assert_eq!(parse_identifier("ripgrep@14.0.0"), ("ripgrep", Some("14.0.0")));
    }

    #[test]
    fn test_parse_identifier_scoped() {
        assert_eq!(parse_identifier("@pkgd/pkgd"), ("@pkgd/pkgd", None));
        assert_eq!(
            parse_identifier("@pkgd/pkgd@3.6.1"),
            ("@pkgd/pkgd", Some("3.6.1"))
        );
    }

    #[test]
    fn test_get_host_target_non_empty() {
        let target = get_host_target();
        assert!(!target.is_empty());
        assert!(target.contains('-'));
    }
}
