# Encrypted git sync

Encrypted sync lets a team share an engram vault through a git host that must not read it. Each machine keeps an ordinary plaintext vault. Next to it, in `<vault>/.engram-crypt` (`ENGRAM_CRYPT_DIR`), engram keeps an ordinary git repository whose files are all age-encrypted, and syncs that repository with the remote. Turn it on with `ENGRAM_CRYPT_SYNC=1` instead of `ENGRAM_GIT_SYNC`.

## Threat model

The team sets it up by agreement on a private repository and trusts everyone who can write to it. It protects against anyone who can read the repository but holds no member key (the host, a leaked clone or backup, a stolen read token). Such a party learns no note text, no file or folder names, no member labels, and no names, clocks or time zones from commits. Keyring files are named by a hash of the member's public key, so someone who holds a candidate public key can confirm that it is a member.

It does not protect against

- tampering or rollback by anyone who can write to the repository,
- a malicious member,
- what a removed member synced before the removal,
- what the host sees anyway: the number of files and members, padded sizes, when pushes happen and who pushed, that an edit of one path changes the same file each time, which files change in the same commit (so a rename links the old and the new name), and that a note created again at a path it had before gets its old file name back.

## How it works

The vault and the encrypted repository are kept in step by a mirror step; git does all syncing and merging on the encrypted repository.

The note at vault path `P` is the file `o/<first two hex digits>/<HMAC-SHA256(name key, NFC(P)) in hex>`. Because a path always maps to the same file, git sees an edit, a deletion or two people creating the same note as changes to one file. A rename is a deletion and a creation. A local index (path, SHA-256 of the plaintext, object file) remembers what was last mirrored, so an unchanged note is never encrypted again and a sync that changed nothing makes no commit.

Mirroring covers the same files the vault scanner sees: regular files whose path has no segment starting with a dot, without following symlinks. `.trash`, `.obsidian` and the encrypted repository itself are never mirrored.

A sync holds the vault lock and a file lock in the encrypted repository and runs:

1. Mirror out: encrypt every vault file whose hash differs from the index, delete the objects of indexed files that are gone, commit.
2. Fetch and merge the remote branch (rules below). engram never leaves a merge unfinished.
3. Mirror in: write every object that changed into the vault, atomically, and delete notes whose object went away. A vault file that changed since it was last mirrored is left as it is: for a deletion the edit wins and is published again; for an incoming change the incoming version is saved next to it as a conflict copy.
4. Refresh keyring files that miss identities and re-encrypt what is not under the newest vault identity (see Members), mirror out what the merge produced, push without force. A rejected push starts again at step 1, up to three times.

### Merge rules

- Objects: git's conflicts are decided on decrypted text against the merge base. A side whose text equals the base did not change the note; a re-encryption is no change. A change beats a deletion in either direction. When both sides changed the text differently, the remote version stays at the path and the local version is written as `<stem>.conflict-<YYYYMMDD-HHMMSS><ext>` next to it in the same sync, its stem shortened so the name fits in 255 bytes. The conflict copy is an ordinary new note and is mirrored out with the merge.
- Keyring files: a deletion on either side wins, so a removal is never undone by a concurrent change. If both sides changed a file, the remote copy is taken and step 4 rewrites it with the union of both keyrings.
- After a merge, the keyring this machine works with is the union of every keyring file it can read. If that union holds two identities of the same generation (two members were removed at the same time on two machines), the sync rotates once more, so no removed member holds the newest identity.
- If the two sides had different newest vault identities (one had seen a removal, the other had not), every object at the head that is not encrypted to the newest one is re-encrypted in the same sync.
- A sync stops before merging a remote that no longer holds this machine's keyring copy, so the machine keeps its files and, once added back, merges cleanly.

### Members

Every member has an age identity of its own (`engram crypt keygen`, file in `ENGRAM_CRYPT_IDENTITY`). The vault has a keyring: a 32-byte name key and the vault identities, newest first. Every member's copy of the keyring is `keys/<short fingerprint>.age`, encrypted to that member and to the newest vault identity. Objects are encrypted to the newest vault identity only.

- `add` writes a keyring copy for the new member. Nothing is re-encrypted.
- `remove` deletes the member's keyring copy, puts a fresh vault identity in front, rewrites every remaining keyring copy and re-encrypts every note at the head to it, in one commit. Notes another machine writes before it sees the removal are re-encrypted by the sync that merges them. Versions in the history stay under the key they were written with. The name key stays, so object names do not change. The removed member keeps everything already synced, history included, and the old identities that decrypt it; their access to the repository on the host must be revoked separately.
- `reencrypt` re-encrypts every object at the head that the newest identity cannot open. Normally there is none.

### File system rules

- Two remote names that one file system holds as one file (case, Unicode normalization): the first one written stays, the other is skipped with a warning that every sync and `memory_doctor` repeat. engram probes by trying, not by guessing the file system. A skipped note is never published as a deletion.
- A local name that is not NFC is mirrored under its NFC path and written back under the spelling the vault already has.
- A vault file that cannot be read is skipped with a warning; its object is left alone.
- A note that cannot be written (unwritable or symlinked folder, a file where a folder should be) is skipped with a warning and tried again on every sync; its object is left alone.
- Objects with an invalid path, or whose name is not the HMAC of the path inside them, are skipped with a warning.

## Formats

The format version is 5. Nothing reads earlier versions.

Identity file, mode 0600, owned by the user, not a symlink:

```
# engram identity, created 2026-05-01T10:00:00Z
# label: alice-laptop
# public key: age1pq1...
AGE-SECRET-KEY-PQ-1...
```

All keys are post-quantum (hybrid ML-KEM-768 + X25519) age keys: recipients `age1pq1...`, identities `AGE-SECRET-KEY-PQ-1...`.

Repository tree:

```
keys/<hex of the first 8 bytes of SHA-256(recipient)>.age    one keyring copy per member
o/<h[0:2]>/<h>     h = lowercase hex HMAC-SHA256(name key, UTF-8 NFC path)
```

Keyring copy plaintext, encrypted to the member and to the newest vault identity: JSON, then zero padding.

```json
{"format":"engram-keyring/5","recipient":"age1pq1...","label":"alice-laptop",
 "name_key":"<32 bytes, standard base64>","keys":[{"gen":2,"identity":"AGE-SECRET-KEY-PQ-1..."},{"gen":1,"identity":"..."}]}
```

A new vault identity gets `gen` = number of identities before it + 1. Keys are ordered by `gen` descending, then by recipient string; the first is the newest. A keyring whose first `gen` is lower than its number of keys must rotate. Labels are 1 to 64 characters of `A-Za-z0-9._@+-`.

Object plaintext, encrypted to the newest vault identity:

```
engram-object/5\n<NFC path>\n<content length in decimal>\n<content><zero padding>
```

Padding rounds the plaintext up to whole KiB up to 64 KiB (at least 1 KiB) and to Padme above: with `e = floor(log2 n)` and `s = floor(log2 e) + 1`, round `n` up to a multiple of `2^(e-s)`. Files over 64 MiB are not synced.

Paths are relative and NFC. They hold no NUL, backslash or control characters, and no segment that is empty, made only of dots and spaces, longer than 255 bytes, starting with a dot (also after dropping code points HFS+ ignores), or reading as `git~N` once trailing dots and spaces are dropped.

Commits: author and committer `engram <engram@invalid>`, date `946684800 +0000`, message `sync`, never signed, hooks off. The repository config sets these too, points `core.excludesFile` and `core.attributesFile` at the null device and turns off `core.autocrlf`, `core.safecrlf`, `core.fsmonitor` and `core.sparseCheckout`, so global git settings cannot keep files out of a commit or change their bytes. `.git/info/attributes` holds `* -text -diff -merge -filter -ident`, so git never merges or converts ciphertext. Local git commands time out after a minute, fetch and push after an hour.

Local state, never committed: `.engram-crypt/.git/engram-index.json` holds the commit last mirrored, each path's SHA-256 and object file, and objects waiting for a retry.

## Commands

| Command | What it does |
|---|---|
| `engram crypt keygen [--label L]` | Creates this machine's identity and prints the `add` command for a member |
| `engram crypt whoami` | Prints this machine's label and key |
| `engram crypt init --remote URL` | Creates the encrypted vault on an empty remote with this machine as its member |
| `engram crypt join --remote URL [--publish-existing]` | Joins a vault a member added this machine to; a non-empty vault folder needs the flag |
| `engram crypt members` | Lists the members |
| `engram crypt add RECIPIENT LABEL` | Gives a new member a keyring copy |
| `engram crypt remove RECIPIENT\|LABEL` | Removes a member, rotates the vault key and re-encrypts every current note |
| `engram crypt reencrypt` | Re-encrypts notes still encrypted to an older vault key |
| `engram crypt sync` | Syncs once |
| `engram crypt log PATH` | Lists every commit that changed a note's encrypted file, on any side of a merge, with merges (against their first parent) and re-encryptions included |
| `engram crypt show REV PATH` | Prints a note as of a commit |

With `ENGRAM_READ_ONLY`, a sync fetches, merges and mirrors in, but never commits local changes or pushes, and member changes are refused. `memory_doctor` reports the encryption state, the members, notes waiting to be mirrored out, the warnings of the last sync (skipped files among them) and its error; with `fix=true` it syncs first.

## Recovery

Sync deletes and overwrites vault files only when their content is a version it mirrored, so every version it replaces is in the encrypted history, at least in this machine's repository. `engram crypt log Notes/Plan.md` lists the commits that changed that note, including the losing side of a merge; `engram crypt show <commit> Notes/Plan.md > Plan.md` gets one back.

## Stop conditions

A sync stops before it changes anything when:

- the identity file is missing, a symlink, readable by others, owned by someone else or not a post-quantum age identity. There is no plaintext fallback;
- this machine has no keyring copy, neither in its repository nor on the remote (not added yet, removed, or another key in the identity file than the one a member added), or the remote no longer holds one (it was removed). The message names the `engram crypt add` command; after it, the next sync goes on where it stopped;
- the remote cannot be reached. Writes stay in the vault and go out with a later sync;
- a git merge engram did not start is in progress in the encrypted repository.

After an interrupted sync (crash, kill, full disk) the next one aborts its own merge, removes lock files a killed git command left, drops uncommitted changes in the encrypted repository, rebuilds them from the vault and the index, and mirrors in what it had not. Do not run git by hand in `.engram-crypt` while engram syncs: engram takes such a lock file for stale. If the crash fell between the mirror-out commit and saving the index, and the note was edited again before the next sync, that sync sees the committed version as an incoming change and also keeps it as a conflict copy. A repository damaged in other ways needs a hand: delete `.engram-crypt` and run `engram crypt join --publish-existing`.

## Known limits

- Every sync reads and hashes the whole vault.
- A rename loses the link to the old path's history; `log` of the old path ends with a deletion.
- After a removal the name key stays, so a removed member who still reads the repository can tell when a path they know changes.
- The keyring grows by one identity per removal.
- A crash between writing a conflict copy and committing the merge can leave a second identical conflict copy.
- Two names that collide on one file system stay apart until someone renames one.
