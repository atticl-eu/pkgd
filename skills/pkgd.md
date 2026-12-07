# pkgd code & tool skills

Reference for working on the `pkgd` Rust codebase and using the `pkgd` CLI tool.

## Repository & Architecture

- **Crate**: `pkgd` (`edition = "2024"`, `Cargo.toml`)
- **CLI entry point**: `src/main.rs` — `clap` (`Cli`, `Commands`, `ChannelCommands`, `OrgCommands`, `WebhookCommands`)
- **Core logic**: `src/package.rs` — registry API client, local DB, archive extraction, Ed25519 signing/verification, dependency resolution, channels, orgs, and webhooks
- **Build & verify**:
  - `cargo check` — fast type/borrow check
  - `cargo build` — build binary (`target/debug/pkgd`)
  - `cargo test` — run tests

## Environment Variables & Local Paths

- `PKGD_REGISTRY_URL`: Registry base URL (defaults to `https://pkgd.cc`).
- `PKGD_API_KEY`: Bearer token used instead of the stored credentials file (useful for CI/CD).
- **Config directory**: `ProjectDirs::from("com", "atticl", "pkgd").config_dir()` (fallback: `$HOME/.pkgd/`):
  - `credentials` — saved API token
  - `id_ed25519` / `id_ed25519.pub` — local Ed25519 signing keypair (`0600` on Unix)
- **Installed package DB**:
  - Default `--root`: `$HOME/.local` -> `<root>/share/pkgd/installed/`
  - System root (`--root /`, requires root): `/var/lib/pkgd/installed/`
  - Lockfile: `.pkgd.lock` (exclusive `flock`)
  - Trusted author public keys (TOFU): `<db_dir>/keys/<author>/*.pub`

## Codebase Conventions & Invariants

- **Locking**: Any mutating local DB operation (`install`, `update`, `remove`, `autoremove`) acquires `package::acquire_lock(&target_root)` in `src/main.rs`, and parallel dependency installs serialize local filesystem writes via `LOCAL_INSTALL_MUTEX`.
- **Root safety**: `src/main.rs` blocks mutating operations against `--root /` when `geteuid() != 0`.
- **Archive security**: `install_package` runs `sanitize_archive_entry_path` (rejecting `..` and prefix components), verifies `dest_path.starts_with(target_root)`, and checks `collect_owned_files` for cross-package file collisions before extracting.
- **Verification**: Remote installs verify SHA-256 checksums and Ed25519 signatures against local trusted keys or `/api/authors/<author>/keys` (TOFU).
- **Binary replacement**: `install_package` unlinks existing destination files before writing to avoid `ETXTBSY` when upgrading a running binary (such as `pkgd` itself).

## CLI Quick Reference

Global option: `--root <PATH>` (overrides default `$HOME/.local`).

### Package Management
- `pkgd install <pkg|pkg@version|path.tar.gz> [--channel <ch>]` (default channel: `stable`)
- `pkgd update [<pkg>] [--channel <ch>]`
- `pkgd remove <pkg>`
- `pkgd list`
- `pkgd autoremove`

### Discovery
- `pkgd search <query>`
- `pkgd info <pkg> [--channel <ch>]`

### Publishing & Lifecycle
- `pkgd publish <source_dir> [--channel <ch>]` (requires `manifest.json` in `<source_dir>`; signs tarball if `id_ed25519` exists)
- `pkgd yank <pkg> <version> [--reason <text>]`
- `pkgd unyank <pkg> <version>`
- `pkgd deprecate <pkg> [--message <text>]`
- `pkgd undeprecate <pkg>`
- `pkgd transfer <pkg> <target_org>`

### Channels (`pkgd channel ...`)
- `list <pkg>`
- `create <pkg> <channel> --visibility <v> --enrollment <e> [--rollout <pct>]`
- `config <pkg> <channel> [--visibility <v>] [--enrollment <e>] [--rollout <pct>]`
- `request <pkg> <channel> [--note <text>]`
- `requests <pkg> <channel>`
- `approve|deny|revoke <pkg> <channel> <username>`
- `promote <pkg> <from_channel> <to_channel> [--rollout <pct>]`

### Organizations (`pkgd org ...`)
- `list` | `view <org>` | `create <org> [--display-name <n>] [--bio <text>]`
- `members <org>` | `add-member <org> <username> [--role <role>]` | `remove-member <org> <username>`
- `create-token <org> [--name-label <label>] [--scopes <csv>] [--expires-in-days <days>]`
- `tokens <org>` | `revoke-token <org> <token_id>`

### Webhooks (`pkgd webhook ...`)
- `list <pkg|@org>`
- `add <pkg|@org> <url> [--events <csv>] [--secret <secret>]` (default events: `publish,yank,transfer,deprecate`)
- `remove <pkg|@org> <id>`

### Account & Signing
- `pkgd login [--token <token>]` | `pkgd logout` | `pkgd whoami` | `pkgd keygen`
