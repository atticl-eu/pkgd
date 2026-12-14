mod package;

use anyhow::{Context, Result, bail};
use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{CommandFactory, Parser, Subcommand};
use directories::BaseDirs;
use std::path::{Path, PathBuf};

fn pkgd_styles() -> Styles {
    Styles::styled()
        .header(AnsiColor::Magenta.on_default() | Effects::BOLD)
        .usage(AnsiColor::Magenta.on_default() | Effects::BOLD)
        .literal(AnsiColor::Cyan.on_default() | Effects::BOLD)
        .placeholder(AnsiColor::Yellow.on_default())
}

const MAIN_COMMANDS_HELP: &str = "\x1b[1;35mPackage Management:\x1b[0m
  \x1b[1;36minstall\x1b[0m      Install a package from the registry or a local .tar.gz archive
  \x1b[1;36mupdate\x1b[0m       Update one or all installed packages
  \x1b[1;36mremove\x1b[0m       Uninstall an installed package
  \x1b[1;36mlist\x1b[0m         List all locally installed packages
  \x1b[1;36mpin\x1b[0m          Pin a package to prevent automatic updates
  \x1b[1;36munpin\x1b[0m        Unpin a package to allow updates again
  \x1b[1;36mverify\x1b[0m       Verify installed package files and checksums
  \x1b[1;36mautoremove\x1b[0m   Remove unused orphaned dependencies

\x1b[1;35mDiscovery:\x1b[0m
  \x1b[1;36msearch\x1b[0m       Search packages in the registry
  \x1b[1;36minfo\x1b[0m         Show detailed metadata, channels, and yanked versions

\x1b[1;35mPublishing & Lifecycle:\x1b[0m
  \x1b[1;36mpublish\x1b[0m      Package, sign, and upload a directory to the registry
  \x1b[1;36myank\x1b[0m         Yank a published package version
  \x1b[1;36munyank\x1b[0m       Restore a previously yanked package version
  \x1b[1;36mdeprecate\x1b[0m    Mark a package as deprecated with an optional message
  \x1b[1;36mundeprecate\x1b[0m  Remove a package's deprecation notice
  \x1b[1;36mtransfer\x1b[0m     Transfer ownership of a package to an organization

\x1b[1;35mChannels, Orgs & Webhooks:\x1b[0m
  \x1b[1;36mchannel\x1b[0m      Manage release channels, rollouts, and beta access
  \x1b[1;36morg\x1b[0m          Manage organizations, members, and CI/CD tokens
  \x1b[1;36mwebhook\x1b[0m      Manage Discord/HTTP webhooks for a package or @org

\x1b[1;35mAccount & Signing:\x1b[0m
  \x1b[1;36mlogin\x1b[0m        Authenticate with the registry (interactive or --token)
  \x1b[1;36mlogout\x1b[0m       Clear saved local credentials
  \x1b[1;36mwhoami\x1b[0m       Show the currently authenticated user, role, and badges
  \x1b[1;36mkeygen\x1b[0m       Generate an Ed25519 keypair for signing packages
  \x1b[1;36mcompletions\x1b[0m  Generate shell completion scripts (bash, zsh, fish, etc.)

Run \x1b[1;36mpkgd <command> --help\x1b[0m for options and subcommands.";

#[derive(Parser)]
#[command(name = "pkgd")]
#[command(version)]
#[command(about = "A fast, signed Linux package manager written in Rust", long_about = None)]
#[command(styles = pkgd_styles())]
#[command(
    help_template = "{about-with-newline}\n{usage-heading} {usage}\n{after-help}\n\n\x1b[1;35mOptions:\x1b[0m\n{options}"
)]
#[command(after_help = MAIN_COMMANDS_HELP)]
struct Cli {
    /// Target root directory (treats <PATH> as / with DB in <PATH>/var/lib/pkgd; defaults to $HOME/.local)
    #[arg(long, global = true, value_name = "PATH")]
    root: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Install a package from the registry or a local .tar.gz archive
    Install {
        package_path: PathBuf,
        #[arg(long, default_value = "stable")]
        channel: String,
    },
    /// Uninstall an installed package
    Remove { package_name: String },
    /// List all locally installed packages
    List,
    /// Update one or all installed packages
    Update {
        package_name: Option<String>,
        #[arg(long)]
        channel: Option<String>,
    },
    /// Package, sign, and upload a directory to the registry
    Publish {
        source_dir: PathBuf,
        #[arg(long, default_value = "stable")]
        channel: String,
    },
    /// Authenticate with the registry (interactive or --token)
    Login {
        #[arg(long)]
        token: Option<String>,
    },
    /// Clear saved local credentials
    Logout,
    /// Show the currently authenticated user, role, and badges
    Whoami,
    /// Generate an Ed25519 keypair for signing packages
    Keygen,
    /// Remove unused orphaned dependencies
    Autoremove,
    /// Pin an installed package to prevent updates
    Pin { package_name: String },
    /// Unpin a previously pinned package
    Unpin { package_name: String },
    /// Verify installed package files and SHA-256 checksums
    Verify { package_name: Option<String> },
    /// Generate shell completion scripts
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Manage release channels, rollouts, and beta access
    Channel {
        #[command(subcommand)]
        command: ChannelCommands,
    },
    /// Manage organizations, members, and CI tokens
    Org {
        #[command(subcommand)]
        command: OrgCommands,
    },
    /// Search packages in the registry
    Search { query: String },
    /// Show detailed information about a package
    Info {
        pkg: String,
        #[arg(long)]
        channel: Option<String>,
    },
    /// Yank a published package version
    Yank {
        pkg: String,
        version: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Unyank a previously yanked package version
    Unyank { pkg: String, version: String },
    /// Transfer a package to an organization
    Transfer { pkg: String, target_org: String },
    /// Mark a package as deprecated
    Deprecate {
        pkg: String,
        #[arg(long)]
        message: Option<String>,
    },
    /// Remove deprecation notice from a package
    Undeprecate { pkg: String },
    /// Manage webhooks for a package or organization (@org)
    Webhook {
        #[command(subcommand)]
        command: WebhookCommands,
    },
}

#[derive(Subcommand)]
pub enum ChannelCommands {
    /// List all visible channels for a package
    List { pkg: String },
    /// Create a new release channel
    Create {
        pkg: String,
        channel: String,
        #[arg(long)]
        visibility: String,
        #[arg(long)]
        enrollment: String,
        #[arg(long)]
        rollout: Option<i32>,
    },
    /// Update configuration of an existing release channel
    Config {
        pkg: String,
        channel: String,
        #[arg(long)]
        visibility: Option<String>,
        #[arg(long)]
        enrollment: Option<String>,
        #[arg(long)]
        rollout: Option<i32>,
    },
    /// Request access to a gated beta channel
    Request {
        pkg: String,
        channel: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// List tester requests/memberships for a channel
    Requests { pkg: String, channel: String },
    /// Approve a user for channel access
    Approve {
        pkg: String,
        channel: String,
        username: String,
    },
    /// Deny a user's channel request
    Deny {
        pkg: String,
        channel: String,
        username: String,
    },
    /// Revoke a user's channel access
    Revoke {
        pkg: String,
        channel: String,
        username: String,
    },
    /// Promote target version from one channel to another
    Promote {
        pkg: String,
        from_channel: String,
        to_channel: String,
        #[arg(long)]
        rollout: Option<i32>,
    },
}

#[derive(Subcommand)]
pub enum OrgCommands {
    /// List organizations you belong to
    List,
    /// View organization details, members, and packages
    View { name: String },
    /// Create a new organization
    Create {
        name: String,
        #[arg(long)]
        display_name: Option<String>,
        #[arg(long)]
        bio: Option<String>,
    },
    /// List members of an organization
    Members { name: String },
    /// Add or update a member in an organization
    AddMember {
        name: String,
        username: String,
        #[arg(long, default_value = "member")]
        role: String,
    },
    /// Remove a member from an organization
    RemoveMember { name: String, username: String },
    /// Create an organization CI/CD token
    CreateToken {
        name: String,
        #[arg(long, default_value = "CI Token")]
        name_label: String,
        #[arg(long, value_delimiter = ',', default_value = "publish")]
        scopes: Vec<String>,
        #[arg(long)]
        expires_in_days: Option<i64>,
    },
    /// List organization CI/CD tokens
    Tokens { name: String },
    /// Revoke an organization CI/CD token
    RevokeToken { name: String, token_id: String },
}

#[derive(Subcommand)]
pub enum WebhookCommands {
    /// List configured webhooks for a package or @org
    List { target: String },
    /// Add a webhook URL (supports Discord and HTTP JSON)
    Add {
        target: String,
        url: String,
        #[arg(
            long,
            value_delimiter = ',',
            default_value = "publish,yank,transfer,deprecate"
        )]
        events: Vec<String>,
        #[arg(long)]
        secret: Option<String>,
    },
    /// Remove a webhook by ID
    Remove { target: String, id: i64 },
}

#[cfg(unix)]
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
fn is_root() -> bool {
    false
}

fn get_default_root() -> PathBuf {
    if let Some(base_dirs) = BaseDirs::new() {
        base_dirs.home_dir().join(".local")
    } else {
        PathBuf::from("/")
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let target_root = match cli.root {
        Some(path) => package::TargetRoot::sysroot(path),
        None => {
            let default_path = get_default_root();
            if default_path == Path::new("/") {
                package::TargetRoot::sysroot(default_path)
            } else {
                package::TargetRoot::user_prefix(default_path)
            }
        }
    };

    match &cli.command {
        Commands::Install {
            package_path,
            channel,
        } => {
            if !is_root() && target_root.path == Path::new("/") {
                bail!("You must run 'install' with sudo privileges to modify the system root.");
            }

            let _lock = package::acquire_lock(&target_root)
                .context("Failed to acquire database lock for installation.")?;

            let pkg_name = package_path.to_string_lossy().to_string();

            if pkg_name.ends_with(".tar.gz") && package_path.exists() {
                println!("Installing from local file: {:?}", package_path);
                package::install_package(package_path, &target_root, false, Some(channel.clone()))?;
            } else {
                println!(
                    "Searching remote registry for: {} (channel: {})",
                    pkg_name, channel
                );
                package::download_and_install_package(&pkg_name, &target_root, Some(channel))?;
            }
        }
        Commands::List => {
            println!("Listing installed packages in: {:?}", target_root.path);
            package::list_packages(&target_root)?;
        }
        Commands::Update {
            package_name,
            channel,
        } => {
            if !is_root() && target_root.path == Path::new("/") {
                bail!("You must run 'update' with sudo privileges to modify the system root");
            }

            let _lock = package::acquire_lock(&target_root)
                .context("Failed to acquire database lock for update.")?;

            if let Some(name) = package_name {
                println!(
                    "Checking for updates for package: {} in {:?}",
                    name, target_root.path
                );
            } else {
                println!(
                    "Checking for updates for all installed packages in {:?}",
                    target_root.path
                );
            }

            package::update_packages(package_name.as_deref(), &target_root, channel.as_deref())?;
        }
        Commands::Remove { package_name } => {
            if !is_root() && target_root.path == Path::new("/") {
                bail!("You must run 'remove' with sudo privileges to modify the system root");
            }

            let _lock = package::acquire_lock(&target_root)
                .context("Failed to acquire database lock for removal.")?;

            println!(
                "Removing package: {} from {:?}",
                package_name, target_root.path
            );
            package::remove_package(package_name, &target_root)?;
        }
        Commands::Publish {
            source_dir,
            channel,
        } => {
            if is_root() {
                bail!("Do not run 'publish' with sudo. It should be run as your normal user.");
            }
            package::publish_package(source_dir, channel)?;
        }
        Commands::Login { token } => {
            if is_root() {
                bail!(
                    "Do not run 'login' with sudo. It will save credentials to the wrong user profile."
                );
            }
            package::login(token.clone())?;
        }
        Commands::Logout => {
            if is_root() {
                bail!("Do not run 'logout' with sudo.");
            }
            package::logout()?;
        }
        Commands::Whoami => {
            if is_root() {
                bail!("Do not run 'whoami' with sudo.");
            }
            package::whoami()?;
        }
        Commands::Keygen => {
            if is_root() {
                bail!("Do not run 'keygen' with sudo.");
            }
            package::generate_keys()?;
        }
        Commands::Autoremove => {
            if !is_root() && target_root.path == Path::new("/") {
                bail!("You must run 'autoremove' with sudo privileges to modify the system root");
            }
            let _lock =
                package::acquire_lock(&target_root).context("Failed to acquire database lock.")?;
            package::autoremove_packages(&target_root)?;
        }
        Commands::Pin { package_name } => {
            if !is_root() && target_root.path == Path::new("/") {
                bail!("You must run 'pin' with sudo privileges to modify the system root");
            }
            let _lock =
                package::acquire_lock(&target_root).context("Failed to acquire database lock.")?;
            package::pin_package(package_name, &target_root, true)?;
        }
        Commands::Unpin { package_name } => {
            if !is_root() && target_root.path == Path::new("/") {
                bail!("You must run 'unpin' with sudo privileges to modify the system root");
            }
            let _lock =
                package::acquire_lock(&target_root).context("Failed to acquire database lock.")?;
            package::pin_package(package_name, &target_root, false)?;
        }
        Commands::Verify { package_name } => {
            package::verify_packages(package_name.as_deref(), &target_root)?;
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(*shell, &mut cmd, "pkgd", &mut std::io::stdout());
        }
        Commands::Channel { command } => match command {
            ChannelCommands::List { pkg } => {
                package::channel_list(pkg)?;
            }
            ChannelCommands::Create {
                pkg,
                channel,
                visibility,
                enrollment,
                rollout,
            } => {
                package::channel_create(pkg, channel, visibility, enrollment, *rollout)?;
            }
            ChannelCommands::Config {
                pkg,
                channel,
                visibility,
                enrollment,
                rollout,
            } => {
                package::channel_config(
                    pkg,
                    channel,
                    visibility.as_deref(),
                    enrollment.as_deref(),
                    *rollout,
                )?;
            }
            ChannelCommands::Request { pkg, channel, note } => {
                package::channel_request(pkg, channel, note.as_deref())?;
            }
            ChannelCommands::Requests { pkg, channel } => {
                package::channel_requests(pkg, channel)?;
            }
            ChannelCommands::Approve {
                pkg,
                channel,
                username,
            } => {
                package::channel_review(pkg, channel, username, "approve")?;
            }
            ChannelCommands::Deny {
                pkg,
                channel,
                username,
            } => {
                package::channel_review(pkg, channel, username, "deny")?;
            }
            ChannelCommands::Revoke {
                pkg,
                channel,
                username,
            } => {
                package::channel_review(pkg, channel, username, "revoke")?;
            }
            ChannelCommands::Promote {
                pkg,
                from_channel,
                to_channel,
                rollout,
            } => {
                package::channel_promote(pkg, from_channel, to_channel, *rollout)?;
            }
        },
        Commands::Org { command } => match command {
            OrgCommands::List => {
                package::org_list()?;
            }
            OrgCommands::View { name } => {
                package::org_view(name)?;
            }
            OrgCommands::Create {
                name,
                display_name,
                bio,
            } => {
                package::org_create(name, display_name.as_deref(), bio.as_deref())?;
            }
            OrgCommands::Members { name } => {
                package::org_members(name)?;
            }
            OrgCommands::AddMember {
                name,
                username,
                role,
            } => {
                package::org_add_member(name, username, role)?;
            }
            OrgCommands::RemoveMember { name, username } => {
                package::org_remove_member(name, username)?;
            }
            OrgCommands::CreateToken {
                name,
                name_label,
                scopes,
                expires_in_days,
            } => {
                package::org_create_token(name, name_label, scopes, *expires_in_days)?;
            }
            OrgCommands::Tokens { name } => {
                package::org_tokens(name)?;
            }
            OrgCommands::RevokeToken { name, token_id } => {
                package::org_revoke_token(name, token_id)?;
            }
        },
        Commands::Search { query } => {
            package::search_packages(query)?;
        }
        Commands::Info { pkg, channel } => {
            package::info_package(pkg, channel.as_deref())?;
        }
        Commands::Yank {
            pkg,
            version,
            reason,
        } => {
            package::yank_package(pkg, version, reason.as_deref())?;
        }
        Commands::Unyank { pkg, version } => {
            package::unyank_package(pkg, version)?;
        }
        Commands::Transfer { pkg, target_org } => {
            package::transfer_package(pkg, target_org)?;
        }
        Commands::Deprecate { pkg, message } => {
            package::deprecate_package(pkg, message.as_deref())?;
        }
        Commands::Undeprecate { pkg } => {
            package::undeprecate_package(pkg)?;
        }
        Commands::Webhook { command } => match command {
            WebhookCommands::List { target } => {
                package::webhook_list(target)?;
            }
            WebhookCommands::Add {
                target,
                url,
                events,
                secret,
            } => {
                package::webhook_add(target, url, events, secret.as_deref())?;
            }
            WebhookCommands::Remove { target, id } => {
                package::webhook_remove(target, *id)?;
            }
        },
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parse_install_update_publish_channels() {
        let cli = Cli::try_parse_from([
            "pkgd",
            "--root",
            "/tmp/test-root",
            "install",
            "@pkgd/pkgd",
            "--channel",
            "beta",
        ])
        .unwrap();
        assert_eq!(cli.root, Some(PathBuf::from("/tmp/test-root")));
        match cli.command {
            Commands::Install {
                package_path,
                channel,
            } => {
                assert_eq!(package_path, PathBuf::from("@pkgd/pkgd"));
                assert_eq!(channel, "beta");
            }
            _ => panic!("expected Install"),
        }

        let cli = Cli::try_parse_from([
            "pkgd",
            "channel",
            "create",
            "@pkgd/pkgd",
            "beta",
            "--visibility",
            "private",
            "--enrollment",
            "invite-only",
            "--rollout",
            "25",
        ])
        .unwrap();
        match cli.command {
            Commands::Channel {
                command:
                    ChannelCommands::Create {
                        pkg,
                        channel,
                        visibility,
                        enrollment,
                        rollout,
                    },
            } => {
                assert_eq!(pkg, "@pkgd/pkgd");
                assert_eq!(channel, "beta");
                assert_eq!(visibility, "private");
                assert_eq!(enrollment, "invite-only");
                assert_eq!(rollout, Some(25));
            }
            _ => panic!("expected Channel Create"),
        }

        let cli = Cli::try_parse_from(["pkgd", "pin", "@acme/tool"]).unwrap();
        assert!(matches!(cli.command, Commands::Pin { package_name } if package_name == "@acme/tool"));

        let cli = Cli::try_parse_from(["pkgd", "unpin", "@acme/tool"]).unwrap();
        assert!(
            matches!(cli.command, Commands::Unpin { package_name } if package_name == "@acme/tool")
        );

        let cli = Cli::try_parse_from(["pkgd", "verify"]).unwrap();
        assert!(matches!(cli.command, Commands::Verify { package_name: None }));

        let cli = Cli::try_parse_from(["pkgd", "completions", "bash"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Completions {
                shell: clap_complete::Shell::Bash
            }
        ));

        let cli = Cli::try_parse_from([
            "pkgd",
            "org",
            "create-token",
            "@pkgd",
            "--name-label",
            "ci",
            "--scopes",
            "publish,channel:manage",
            "--expires-in-days",
            "30",
        ])
        .unwrap();
        match cli.command {
            Commands::Org {
                command:
                    OrgCommands::CreateToken {
                        name,
                        name_label,
                        scopes,
                        expires_in_days,
                    },
            } => {
                assert_eq!(name, "@pkgd");
                assert_eq!(name_label, "ci");
                assert_eq!(scopes, vec!["publish", "channel:manage"]);
                assert_eq!(expires_in_days, Some(30));
            }
            _ => panic!("expected Org CreateToken"),
        }

        let cli = Cli::try_parse_from([
            "pkgd",
            "webhook",
            "add",
            "@pkgd/pkgd",
            "https://example.com/hook",
            "--events",
            "publish,yank",
        ])
        .unwrap();
        match cli.command {
            Commands::Webhook {
                command:
                    WebhookCommands::Add {
                        target,
                        url,
                        events,
                        secret,
                    },
            } => {
                assert_eq!(target, "@pkgd/pkgd");
                assert_eq!(url, "https://example.com/hook");
                assert_eq!(events, vec!["publish", "yank"]);
                assert_eq!(secret, None);
            }
            _ => panic!("expected Webhook Add"),
        }
    }
}
