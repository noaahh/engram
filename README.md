# engram

[![CI](https://github.com/noaahh/engram/actions/workflows/ci.yml/badge.svg)](https://github.com/noaahh/engram/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A memory for coding agents that is just a folder of markdown files.

- An [MCP](https://modelcontextprotocol.io) server that lets Claude Code, Codex and other agents search, read and write your notes.
- The notes stay plain `.md` files you own: open them in any editor, in Obsidian, with `grep` or in git.
- Fast hybrid search through [`qmd`](https://github.com/tobi/qmd), which engram keeps running so models load once.
- `AGENTS.md` in the vault tells agents what belongs there and how to write it, so the rules are yours to edit.
- Guarded writes that stay inside the vault, reject secrets, never overwrite silently and save atomically.
- Runs for one person on one machine, for a team through git, or as a central server.
- Optional sync that keeps notes and file names encrypted on the git host.

The repository contains no notes. It is the framework for running your own memory.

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
engram index                 # build the search index
engram --http                # serve on http://127.0.0.1:8766/mcp
```

Edit `~/vault/AGENTS.md` to say what belongs in your vault. Then register the server with your agent:

```sh
claude mcp add --transport http --scope user engram http://127.0.0.1:8766/mcp
```

```toml
# Codex, in ~/.codex/config.toml
[mcp_servers.engram]
url = "http://127.0.0.1:8766/mcp"
```

Agents now have ten `memory_*` tools, among them `memory_context` to recall what is known about a task, `memory_edit` and `memory_save` to write, and `memory_append_daily` to log.

## Keep the pages agents make

Agents also write reports, dashboards and mockups as HTML. With a folder for them, engram publishes each one at a stable URL, keeps every version and writes a note about it, so `memory_search` finds the page and the reason it exists.

```sh
ENGRAM_ARTIFACTS_DIR=~/.local/share/engram/artifacts engram --http
# gallery on http://127.0.0.1:8767
```

Agents get `artifact_publish` and `artifact_get`. Pages run in a sandbox without network access, on a port of their own. That port has no login, so keep it on loopback or inside a private network; [`docs/reference.md`](docs/reference.md#artifacts) shows how to open it to a tailnet.

## Share it with a team

Everyone runs engram against their own copy of the vault and a git remote holds the shared state.

```sh
ENGRAM_GIT_SYNC=1 engram --http
```

Every write is committed and pushed, and engram pulls before writes and on an interval. When two people change the same lines, the remote version stays in place and yours is saved next to it as `<name>.conflict-<timestamp>.md`, so no text is lost.

## Keep it encrypted on the host

With `ENGRAM_CRYPT_SYNC=1` the remote holds only [age](https://age-encryption.org)-encrypted files under keyed-hash names. Whoever can read the repository without a member key sees no note text, file names or folders. Each machine still has a plain, readable vault.

```sh
engram crypt keygen --label alice-laptop                 # once per machine; prints the add command
engram crypt init --remote git@host:team/vault-enc.git   # first machine
engram crypt add age1pq1... bob-desktop                  # a member adds a new machine
engram crypt join --remote git@host:team/vault-enc.git   # the new machine joins
```

This is for a team that shares a private repository and trusts everyone with write access to it. It does not protect against tampering by someone who can push, and a removed member keeps what they already synced. The details are in [`docs/encrypted-sync.md`](docs/encrypted-sync.md).

## More

[`docs/reference.md`](docs/reference.md) covers running engram as a service or a central server with a token, read-only mode, every tool, the write guards, the search backend and all settings.

## Development

```sh
go vet ./...
go test -race ./...
go build ./cmd/engram
```

`nix develop` gives a shell with Go. The tests need neither `qmd` nor a network.

## License

[MIT](LICENSE)
