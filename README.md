# twenty

Publish static sites and HTML pages to Cloudflare Workers. Includes R2 file storage, SQLite state, OAuth login, API tokens, and signed share links.

[![CI](https://github.com/TheGreatAxios/twenty/actions/workflows/ci.yml/badge.svg)](https://github.com/TheGreatAxios/twenty/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/TheGreatAxios/twenty)](https://github.com/TheGreatAxios/twenty/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

## Quickstart

```sh
twenty dev
twenty login https://portal.example.com
twenty push ./dist --slug hello --public
twenty sign hello --ttl 30d
twenty db put hello notes welcome '{"ok":true}'
```

```text
╭──────────────────────╮
│ Published Artifact   │
│ Slug:       hello    │
│ Visibility:  public  │
│ Size:       4820B    │
╰──────────────────────╯
https://portal.example.com/hello
```

## Install

```sh
brew install TheGreatAxios/tap/twenty
```

Or build from source:

```sh
cargo install --path crates/twenty-cli
```

## Commands

| Command | What it does |
| --- | --- |
| twenty dev | Start a local Worker dev server. |
| twenty login URL / logout / whoami | Sign in with OAuth and check your active account. |
| twenty push PATH --slug NAME | Publish a file or folder as public, private, or signed. |
| twenty list / delete SLUG | List or remove published sites. |
| twenty sign SLUG --ttl 30d | Create a time-limited share link. |
| twenty token create / list / revoke | Manage scoped API tokens. |
| twenty db list / get / put / delete | Read and write per-site JSON records. |

Run twenty --help for all flags, or twenty --llms for agent docs.

## Output and Design

- Shows clean cards, badges, and tables in a terminal. Outputs compact TOON when piped, or JSON with --json.
- Uses zero unsafe Rust code, blocks symlink uploads and path traversal, and enforces strict file size limits.
- Split into three small crates: twenty-core for shared logic, twenty-worker for Cloudflare Workers, and twenty-cli for the terminal.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.
