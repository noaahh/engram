# engram reference

Everything the README leaves out: the ways to run engram, the tools, the write guards, the search backend and every setting.

## Ways to run it

### On your machine

`engram` over stdio is the simplest setup, with one server per agent session. `engram --http` runs one process that every agent session on the machine shares, which keeps search fast and avoids concurrent index writes. Service templates are in [`launchd/`](../launchd/io.engram.server.plist.in) for macOS and [`systemd/`](../systemd/engram.service) for Linux.

### With a team, through git

Set `ENGRAM_GIT_SYNC=1` when the vault is a git repository. Everyone runs engram on their own machine against their own clone, and the remote is the shared state.

- Each write is committed with a descriptive message and pushed. The commit holds only the files engram wrote, so changes you staged yourself stay out of it.
- engram pulls before every write and on an interval (`ENGRAM_GIT_PULL_INTERVAL`, 300 seconds by default), and pushes any commits the remote is still missing.
- A write is committed locally before the push, so a network failure never loses it. The push is retried on the next sync.
- When two people change the same lines, the remote version stays at the note's path and your version is saved next to it as `<name>.conflict-<timestamp>.md`. The merge is completed, no conflict markers are left in any file, and the conflict is reported in tool warnings and in `memory_doctor` until someone merges the two by hand.
- engram never aborts a merge it did not start. While you are resolving a merge in the vault yourself, syncing pauses and tool warnings and `memory_doctor` say so. Writes made meanwhile are saved but not committed, so include them in your merge commit or commit them afterwards.

### With a team, through an encrypted remote

Set `ENGRAM_CRYPT_SYNC=1` instead of `ENGRAM_GIT_SYNC` when the notes must stay encrypted on the git host. Each machine keeps an ordinary plaintext vault; engram keeps a git repository of age-encrypted files in `<vault>/.engram-crypt`, mirrors the vault into it and syncs it with the remote. The host sees keyed-hash file names, padded sizes and neutral commits, never note text, file names or folders. The vault itself does not need to be a git repository.

```sh
engram crypt keygen --label alice-laptop                 # once per machine; prints the add command
engram crypt init --remote git@host:team/vault-enc.git   # first machine
engram crypt add age1pq1... bob-desktop                  # a member adds a new machine
engram crypt join --remote git@host:team/vault-enc.git   # the new machine joins
engram crypt members
engram crypt remove bob-desktop                          # then revoke their access on the git host
engram crypt reencrypt
engram crypt sync
engram crypt log Notes/Plan.md                           # commits that changed a note
engram crypt show <commit> Notes/Plan.md                 # a note as of a commit
```

- It is for a team that agrees to share a private repository. Everyone with write access is trusted; the protection is against whoever can read the repository without a member key, such as the host or a leaked clone. Tampering or rollback by anyone with write access, malicious members and what a removed member already synced are out of scope.
- Every person or machine has its own post-quantum age key in `~/.config/engram/age-identity.txt` (mode 0600). Notes are encrypted to a vault key that every member holds a copy of. `add` re-encrypts nothing; `remove` rotates the vault key and re-encrypts every current note in one commit. Earlier versions in the history stay under the key they were written with.
- Git merges the encrypted files, one per note, deciding conflicts on the decrypted text: different notes never conflict, edits beat deletes, a re-encryption is no edit, and a real conflict keeps the remote version at the path and yours as `<name>.conflict-<timestamp>.md`. Concurrent member changes merge too: additions are united and removals win.
- A file this machine cannot write (a symlinked folder, a name the file system already holds as another file) is skipped with a warning, retried on every sync and never published as deleted; the rest syncs.
- Versions sync replaced or deleted stay in the encrypted history; `engram crypt log` and `engram crypt show` get them back.
- Without a usable key nothing is synced and nothing falls back to plaintext. Writes stay in the vault and go out once the key is back.

The threat model, formats, merge rules and the few conditions that stop a sync are in [`encrypted-sync.md`](encrypted-sync.md).

### As a central server

The same HTTP server can run on a host that remote agents connect to. The server then holds the vault, does the indexing and, if enabled, the git sync.

```sh
ENGRAM_VAULT=/srv/engram/vault \
ENGRAM_MCP_HOST=0.0.0.0 \
ENGRAM_ALLOW_REMOTE=1 \
ENGRAM_AUTH_TOKEN="$(openssl rand -hex 32)" \
engram --http
```

engram refuses to listen on anything but loopback unless `ENGRAM_ALLOW_REMOTE=1` and a token are both set. With a token set, every request must carry `Authorization: Bearer <token>`. On loopback, requests whose `Host` or `Origin` header names another site are refused, so a web page cannot reach the server through DNS rebinding.

Clients pass the token as a header:

```sh
claude mcp add --transport http --scope user engram https://memory.example.com/mcp \
  --header "Authorization: Bearer <token>"
```

Know the limits before exposing it. engram speaks plain HTTP, so put it behind a reverse proxy that terminates TLS, or keep it inside a private network such as Tailscale or WireGuard. There is one shared token, with no per-user identity, roles or audit log, so anyone who holds it has full access. There is no rate limiting.

### Read-only

`ENGRAM_READ_ONLY=1` or `--read-only` registers no write tools at all. Use it for an endpoint that agents may consult but not change.

## Tools

| Tool | Writes | What it does |
| --- | --- | --- |
| `memory_schema` | no | Returns the vault's `AGENTS.md` |
| `memory_context` | no | Retrieval for a task: exact and hybrid search fused, title matches, linked notes one hop out |
| `memory_search` | no | Direct search: `query` (hybrid), `search` (exact), `vsearch` (semantic) |
| `memory_get` | no | Reads a note with line numbers, backlinks and its current `sha256`; notes only, never attachments or files in skipped folders |
| `memory_edit` | yes | Exact-text replacements, one or many, applied all or nothing |
| `memory_save` | yes | Creates a note, or overwrites one when given the `sha256` last read |
| `memory_append_daily` | yes | Appends an entry to today's `Daily/YYYY-MM-DD.md` |
| `memory_attach` | yes | Copies a file from a folder listed in `ENGRAM_ATTACH_ROOTS` into `Attachments/` and returns its embed; registered only when that setting is set |
| `memory_audit` | no | Orphans, unresolved links, broken embeds, unused attachments, recent changes |
| `memory_doctor` | repair | Search backend, index and git sync health; `fix=true` refreshes and reconciles |

Notes are also available as `memory://<relative-path>` resources.

## Write guards

- Tools only read and write `.md` notes inside the vault. Absolute paths, `..`, anything that resolves outside the vault, the skipped folders and every dot-folder such as `.git` and `.obsidian` are refused. Folder names are compared without regard to case or Unicode normalization, as macOS compares them.
- The rules file (`AGENTS.md`) can be read but no tool can change it.
- Symlinked notes and symlinked folders are refused and left out of search, context and resources.
- `memory_attach` copies only regular files from the folders in `ENGRAM_ATTACH_ROOTS`, keeps the source file's type, and checks the size cap against the bytes it reads.
- Notes, daily logs included, are capped at 512 KB and attachments at 4 MB, and attachments are limited to an allowlist of file types.
- Content that looks like a secret is rejected before it touches disk: private keys, AWS, GitHub, Slack, Stripe, Google and `sk-` keys, JWTs, and `api_key`, `password`, `secret` or `token` assignments, quoted or with a key-like value. An edit is checked as the whole note it produces, so a secret cannot be put together across edits. Attachments that decode as text are scanned too.
- A note in `Notes/` needs YAML frontmatter and at least one connection: a `[[wikilink]]`, `categories` or `up`. An edit may not take either away.
- Every write goes to a temporary file that is synced and moved into place, keeping the file's permissions and line endings, and a batch of edits is validated in full before the first byte is written.
- Overwriting an existing note needs the `sha256` that `memory_get` returned, so two agents cannot silently overwrite each other.

## Artifacts

An artifact is a web page an agent published: an `index.html`, alone or with the files it loads. Set `ENGRAM_ARTIFACTS_DIR` and run the HTTP transport to turn them on. A stdio server runs once per session and leaves them off.

| Tool | Writes | What it does |
| --- | --- | --- |
| `artifact_publish` | yes | Publishes a page from `html` or from a `path` inside `ENGRAM_ATTACH_ROOTS`; with `slug` and `base_version`, the next version of an existing one |
| `artifact_get` | no | Returns URL, note, versions and files, or the source of one file |

- Each artifact has a note in `Artifacts/`, which is what search finds. Its body is the summary the agent gave. engram keeps `artifact`, `url`, `version` and `source` in its frontmatter current and leaves the rest alone, and finds the note again after you rename or move it.
- Versions are numbered, never change and are never pruned. Publishing over anything but the live version is refused, so two agents cannot silently overwrite each other.
- The pages are plain files in `<dir>/<slug>/<version>/`, outside the vault, so no sync carries them. Back the folder up yourself. Exactly one engram process may own it.
- With `ENGRAM_ARTIFACTS_BROWSER` the gallery shows a picture of each page, drawn once per version in the background. The browser opens the page in the same sandbox a reader gets.
- Text files are checked for secrets like notes are. Hidden files, symlinks and `node_modules` are refused.

### What a page can do

Pages are code nobody reviewed, so they run in a sandboxed frame with an origin of their own, on a port that serves nothing else.

- Scripts and styles work inline, from the page's own files, and from cdnjs, jsdelivr and unpkg. Google Fonts work too.
- A page is not offline: whoever opens it may load those libraries and fonts from their public hosts. Everything else is blocked, requests for the page's own files included: `fetch`, WebSocket and ES module files do not work. Put data into the page.
- `localStorage`, cookies and form submission do not work.
- Links open in a new tab with `target="_blank"`. A link someone clicks can carry data out of the page; nothing prevents that.

### Open it to your tailnet

The pages have no login: whoever reaches the port can read every artifact. By default that is this machine only. To open it to a tailnet with HTTPS, keep the loopback address, tell engram the public name and let Tailscale forward to it:

```sh
ENGRAM_ARTIFACTS_DIR=~/.local/share/engram/artifacts \
ENGRAM_ARTIFACTS_URL=https://box.example.ts.net:8768 engram --http
tailscale serve --bg --https=8768 http://127.0.0.1:8768
```

Requests are answered for the host name in `ENGRAM_ARTIFACTS_URL`, the address engram listens on and the loopback names, on any port. Every other host name is refused. Prefer HTTPS: over plain HTTP browsers do not say whether a page was opened inside the viewer, so a page opened by its raw address could then send its content elsewhere by navigating there. Inside the viewer that is always blocked.

## Search backend

With `ENGRAM_QMD_BACKEND=auto`, the default, engram starts `qmd --index <name> mcp --http` on a loopback port, supervises it, and stops it on exit. The embedding and reranking models stay in memory between queries, which is where most of the time goes when the CLI is started per query. If that process is unavailable, engram falls back to the `qmd` CLI and returns the same output.

- `ENGRAM_QMD_URL` points engram at a `qmd` HTTP server you run yourself.
- `ENGRAM_QMD_BACKEND=cli` never starts the extra process, at the cost of slower searches. The loaded models take a few gigabytes of memory.
- `ENGRAM_QMD_RERANK=0` skips the reranker. Searches become much faster and results may be ordered less well. Recommended on machines without a GPU.

`memory_doctor` shows which backend is active.

## Settings

All settings are environment variables. Only `ENGRAM_VAULT` is required.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ENGRAM_VAULT` | required | Path to the vault |
| `ENGRAM_READ_ONLY` | `0` | Register no write tools |
| `ENGRAM_SERVER_NAME` | `engram` | Server name shown to clients |
| `ENGRAM_INSTRUCTIONS` | built in | Instructions sent to clients on connect |
| `ENGRAM_INSTRUCTIONS_FILE` | unset | File to read those instructions from |
| `ENGRAM_SCHEMA_FILE` | `AGENTS.md` | Rules file served by `memory_schema`, relative to the vault |
| `ENGRAM_NOTES_DIR` | `Notes` | Folder for notes |
| `ENGRAM_DAILY_DIR` | `Daily` | Folder for daily logs |
| `ENGRAM_ATTACHMENTS_DIR` | `Attachments` | Folder for attachments |
| `ENGRAM_SKIP_DIRS` | `Attachments,.obsidian,.git,.trash` | Folders ignored when scanning notes |
| `ENGRAM_MAX_NOTE_BYTES` | `524288` | Largest note |
| `ENGRAM_MAX_ATTACHMENT_BYTES` | `4194304` | Largest attachment |
| `ENGRAM_ATTACH_ROOTS` | unset | Comma-separated absolute folders `memory_attach` may copy from and `artifact_publish` may read; unset leaves `memory_attach` out |
| `ENGRAM_ARTIFACTS_DIR` | unset | Absolute folder for published pages, outside the vault; unset turns artifacts off |
| `ENGRAM_ARTIFACTS_HOST` | `127.0.0.1` | Address the pages are served on; anything but loopback needs `ENGRAM_ALLOW_REMOTE=1` and `ENGRAM_ARTIFACTS_URL` |
| `ENGRAM_ARTIFACTS_PORT` | `8768` | Port the pages are served on |
| `ENGRAM_ARTIFACTS_URL` | from host and port | Base URL people open, such as `https://host:port` |
| `ENGRAM_ARTIFACTS_BROWSER` | unset | Chromium or Chrome executable that draws the gallery's previews; unset shows plain tiles |
| `ENGRAM_MAX_ARTIFACT_BYTES` | `33554432` | Largest version, all files together |
| `ENGRAM_MCP_TRANSPORT` | `stdio` | `stdio` or `http`; `--http` selects the latter |
| `ENGRAM_MCP_HOST` | `127.0.0.1` | Address the HTTP server listens on |
| `ENGRAM_MCP_PORT` | `8766` | Port the HTTP server listens on |
| `ENGRAM_ALLOW_REMOTE` | `0` | Allow a non-loopback address |
| `ENGRAM_AUTH_TOKEN` | unset | Bearer token; required for a non-loopback address |
| `ENGRAM_QMD_BIN` | `qmd` | The `qmd` executable |
| `ENGRAM_QMD_INDEX` | `engram` | Name of the `qmd` index |
| `ENGRAM_QMD_COLLECTION` | `vault` | Collection inside that index |
| `ENGRAM_QMD_EMBED_MODEL` | qmd's default | Embedding model passed to `qmd` |
| `ENGRAM_QMD_BACKEND` | `auto` | `auto`, `http` or `cli` |
| `ENGRAM_QMD_URL` | unset | An existing `qmd` HTTP server, for example `http://[::1]:8181/mcp` |
| `ENGRAM_QMD_PORT` | `0` | Port for the supervised `qmd` server; `0` picks a free one. engram will not use a port something else already listens on |
| `ENGRAM_QMD_RERANK` | `1` | Use the reranker |
| `ENGRAM_QMD_RERANK_CANDIDATES` | `15` | Candidates handed to the reranker |
| `ENGRAM_QMD_STARTUP_TIMEOUT` | `15` | Seconds to wait for the supervised server |
| `ENGRAM_QMD_TIMEOUT` | `120` | Seconds before a search is abandoned |
| `ENGRAM_EMBED_DEBOUNCE` | `120` | Seconds to wait after a write before re-embedding |
| `ENGRAM_GIT_SYNC` | `0` | Commit, push and pull the vault |
| `ENGRAM_CRYPT_SYNC` | `0` | Sync the vault through an encrypted remote; cannot be combined with `ENGRAM_GIT_SYNC` |
| `ENGRAM_CRYPT_IDENTITY` | `~/.config/engram/age-identity.txt` | This machine's age identity for encrypted sync |
| `ENGRAM_CRYPT_DIR` | `<vault>/.engram-crypt` | The encrypted repository; inside the vault it must be under a dot folder |
| `ENGRAM_GIT_REMOTE` | `origin` | Remote to sync with |
| `ENGRAM_GIT_BRANCH` | current branch, `main` for encrypted sync | Branch to sync |
| `ENGRAM_GIT_PULL_INTERVAL` | `300` | Seconds between background syncs, plain or encrypted; `0` disables them |
| `ENGRAM_GIT_AUTHOR_NAME` | git config | Author of plain git sync commits; encrypted sync commits are always `engram <engram@invalid>` |
| `ENGRAM_GIT_AUTHOR_EMAIL` | git config | Email of plain git sync commits |
