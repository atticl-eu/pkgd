# pkgd

A fast, lightweight Linux package manager CLI written in Rust.

---

## Features

- **Package Management** — Install, update, search, and remove packages from a registry or local `.tar.gz` archives.
- **Ed25519 Signing & Verification** — Packages are SHA-256 hashed and signed with Ed25519 keys, verified automatically on install.
- **Release Channels** — Ship to `stable`, `beta`, or custom channels with gradual rollouts (`0–100%`) and gated tester access.
- **Organizations & CI/CD** — Collaborate under `@org/package` namespaces with role-based permissions and scoped CI tokens.
- **Webhooks** — Send Discord or HTTP JSON notifications on `publish`, `yank`, `transfer`, `deprecate`, and `channel.promote`.

---

## Installation

### Build from Source

```bash
cargo build --release
```

The binary will be at `target/release/pkgd`, or install it directly with:

```bash
cargo install --path .
```

---

## Quick Start

### Install & Manage Packages

```bash
# Search the registry
pkgd search my-tool

# Install a package (defaults to the stable channel)
pkgd install @acme/my-tool

# Install from a specific channel or local archive
pkgd install @acme/my-tool --channel beta
pkgd install ./my-tool-1.0.0.tar.gz

# Update, list, or remove
pkgd update
pkgd list
pkgd remove @acme/my-tool
```

### Publish a Package

Create a `manifest.json` in your package directory:

```json
{
  "name": "@acme/my-tool",
  "version": "1.0.0",
  "description": "A helpful CLI tool",
  "author": "alice",
  "dependencies": []
}
```

Authenticate, generate a signing keypair (once), and publish:

```bash
pkgd login
pkgd keygen
pkgd publish ./dist
```

---

## Commands

| Category | Commands |
| :--- | :--- |
| **Packages** | `install`, `update`, `remove`, `list`, `autoremove`, `search`, `info` |
| **Publishing** | `publish`, `yank`, `unyank`, `deprecate`, `undeprecate`, `transfer` |
| **Channels** | `channel list`, `create`, `config`, `request`, `approve`, `promote` |
| **Organizations** | `org list`, `view`, `create`, `members`, `add-member`, `create-token` |
| **Webhooks** | `webhook list`, `add`, `remove` |
| **Account & Keys** | `login`, `logout`, `whoami`, `keygen` |

Run `pkgd --help` or `pkgd <command> --help` for full usage details.

---

## Configuration

| Variable / Flag | Default | Description |
| :--- | :--- | :--- |
| `PKGD_REGISTRY_URL` | `https://pkgd.cc` | Registry server base URL |
| `PKGD_API_KEY` | — | Bearer token for headless / CI authentication |
| `--root <PATH>` | `$HOME/.local` | Target install root (use `--root /` with `sudo` for system-wide installs) |

---

## License

MIT — see [LICENSE](LICENSE).
