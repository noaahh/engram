# engram

[![CI](https://github.com/noaahh/engram/actions/workflows/ci.yml/badge.svg)](https://github.com/noaahh/engram/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

One self-hosted place for what coding agents know and what they make, stored as plain files you own.

- An [MCP](https://modelcontextprotocol.io) server that lets Claude Code, Codex and other agents search, read and write markdown notes and publish web pages.
- Notes stay plain `.md` files: open them in any editor, in Obsidian, with `grep` or in git. An `AGENTS.md` you edit tells agents what belongs there.
- Reports, dashboards and mockups get a stable URL, numbered versions, a place in the gallery and a searchable note that says why they exist.
- Hybrid search runs through [`qmd`](https://github.com/tobi/qmd), which engram keeps running so models load once.
- Guarded writes stay inside the vault, reject secrets in notes and published text files, prevent silent overwrites and save atomically.
- Runs for one person on one machine, for a team over plain or encrypted git sync, or as a central server.

The repository contains no notes or artifacts. It is the server for running your own.

## Install

engram is a single binary. Search needs [`qmd`](https://github.com/tobi/qmd) on your `PATH`.

```sh
go install github.com/noaahh/engram/cmd/engram@latest   # Go 1.26 or newer
nix run github:noaahh/engram -- --help                   # or with Nix
```

## Quick start

```sh
engram init ~/vault          # folders and a starter AGENTS.md, no notes
export ENGRAM_VAULT=~/vault
export ENGRAM_ARTIFACTS_DIR=~/.local/share/engram/artifacts
engram index                 # build the search index
engram --http                # MCP on http://127.0.0.1:8766/mcp, gallery on http://127.0.0.1:8768
```

Edit `~/vault/AGENTS.md` to say what belongs in your vault. Then register the MCP endpoint with your agent:

```sh
claude mcp add --transport http --scope user engram http://127.0.0.1:8766/mcp
```

```toml
# Codex, in ~/.codex/config.toml
[mcp_servers.engram]
url = "http://127.0.0.1:8766/mcp"
```

Agents now have nine `memory_*` tools, among them `memory_context` to recall what is known about a task and `memory_edit` and `memory_save` to write. `artifact_publish` and `artifact_get` handle the pages.

## Published pages

Artifacts are off until `ENGRAM_ARTIFACTS_DIR` is set, and they require the HTTP transport (`--http`). Each page gets a note in the vault's `Artifacts/` folder, so `memory_search` finds the page and why it exists.

- Set `ENGRAM_ARTIFACTS_BROWSER` to a Chromium executable for gallery preview pictures; without it the gallery shows plain tiles.
- Pages run sandboxed on port `8768` by default. They can load libraries and fonts from a few public CDNs, but cannot fetch data or reach engram's tools.
- The artifact port has no login, so keep it on loopback or behind HTTPS on a private network.
- The page files sit outside the vault. Sync carries only their notes, so back the folder up yourself.

Details on the sandbox, versioning and remote access are in [`docs/reference.md`](docs/reference.md#artifacts).

## Team sync

With `ENGRAM_GIT_SYNC=1`, everyone runs engram against their own clone of the vault and a git remote holds the shared notes.

```sh
ENGRAM_GIT_SYNC=1 engram --http
```

Every write is committed and pushed, and engram pulls before writes and on an interval. When two people edit the same lines, the remote version stays in place and yours is saved next to it as `<name>.conflict-<timestamp>.md`, so no text is lost.

## Encrypted sync

With `ENGRAM_CRYPT_SYNC=1` the remote holds only [age](https://age-encryption.org)-encrypted vault files under keyed-hash names. Anyone who can read the repository without a member key sees no note text, file names or folders, while each machine keeps a plain vault.

```sh
engram crypt keygen --label laptop                       # once per machine; prints the add command
engram crypt init --remote git@host:team/vault-enc.git   # first machine
engram crypt add age1pq1... desktop                      # a member adds a new machine
engram crypt join --remote git@host:team/vault-enc.git   # the new machine joins
```

This is for a team sharing a private repository where everyone with write access is trusted. It does not protect against tampering by someone who can push, and a removed member keeps what they already synced. See [`docs/encrypted-sync.md`](docs/encrypted-sync.md).

## More

[`docs/reference.md`](docs/reference.md) covers running engram as a service or a central server with a bearer token, read-only mode, every tool, write guards, the search backend and all settings.

## Development

```sh
go vet ./...
go test -race ./...
go build ./cmd/engram
```

`nix develop` gives a shell with Go. The tests need neither `qmd` nor a network.

## License

[MIT](LICENSE)
