# Encrypted git sync

Encrypted sync lets a team share an engram vault through a git host that must not read it. Each machine keeps an ordinary plaintext vault. engram keeps a second, bare git repository of age-encrypted objects in `<vault>/.engram-crypt` and syncs that one with the remote. The host stores ciphertext only: no note text, no file names and no folder structure.

It is meant for a team that sets it up by agreement on a private repository. Everyone with write access to that repository is trusted. The feature keeps the notes encrypted on the host; it does not defend the team against its own members or against the host misbehaving.

Turn it on with `ENGRAM_CRYPT_SYNC=1` instead of `ENGRAM_GIT_SYNC`. Plain git sync and the vault without sync behave as before.

## Threat model

It protects against anyone who can read the remote repository but holds no member key: the git host, a leaked backup or clone, a stolen read token. Such a party learns

- no note contents,
- no file or folder names, and no folder structure,
- no member labels or keys, which are inside the encrypted members file,
- no names, clocks or time zones from commits, which all carry the same author, date and message.

It does not protect against

- tampering by anyone with write access to the repository, members and host alike: they can delete, replace or corrupt objects and commits, and engram merges what it finds,
- the host moving the branch back, replacing the history or withholding commits,
- a malicious member, who can read everything and write anything,
- a removed member, who keeps every note and version they synced before the removal, and can decrypt the history they had access to,
- metadata the host sees anyway: the number of objects, their padded sizes, the number of members (one age stanza per member in every object), when pushes happen, and which account pushed.

## Setup

```sh
# every machine, once; prints the command a member runs to add it
engram crypt keygen --label alice-laptop

# the first machine, against an empty repository
engram crypt init --remote git@host:team/vault-enc.git

# a member adds a new machine, which re-encrypts the vault to the new set
engram crypt add age1pq1... bob-desktop

# the new machine joins and decrypts the vault
engram crypt join --remote git@host:team/vault-enc.git

# then the server syncs on its own
ENGRAM_CRYPT_SYNC=1 engram --http
```

A key is a post-quantum age identity (`age1pq1...` recipients), one per person or machine, in `~/.config/engram/age-identity.txt` by default (`ENGRAM_CRYPT_IDENTITY`). There is no shared secret.

`join` only needs a member to have added this machine. It prints the members it found. If the vault folder already holds files, `join` lists them and stops; run it again with `--publish-existing` to merge them with the shared vault and publish them. Nothing is deleted: a file that differs from the shared version is kept as a conflict copy.

## Commands

| Command | What it does |
|---|---|
| `engram crypt keygen [--label L]` | Creates this machine's identity file (mode 0600) and prints the `add` command for a member to run |
| `engram crypt whoami` | Prints this machine's label and key |
| `engram crypt init --remote URL` | Creates the encrypted repository, with this machine as the only member and the vault's files as the first commit |
| `engram crypt join --remote URL [--publish-existing]` | Joins a vault a member added this machine to |
| `engram crypt members` | Lists the members as of the last sync |
| `engram crypt add RECIPIENT LABEL` | Adds a member and re-encrypts every object and the members file to the new set in one commit |
| `engram crypt remove RECIPIENT\|LABEL` | Removes a member and re-encrypts everything to the rest in one commit |
| `engram crypt reencrypt` | Re-encrypts every object to the current members |
| `engram crypt sync` | Pulls and pushes once |

`add` prints that the new key can read every note in the vault, history included. `remove` prints that the removed person keeps everything they already synced and that their access to the repository on the host must be revoked; until it is, they can still push. A machine cannot remove its own key. With `ENGRAM_READ_ONLY` set, a machine pulls but never pushes, and `init`, `add`, `remove` and `reencrypt` refuse to run.

`memory_doctor` reports the encryption state, the members, pending local changes and files that wait (deferred). With `fix=true` it runs a sync, which publishes pending changes, retries deferred files and re-encrypts objects that are not encrypted to exactly the current members.

## How a sync works

A sync takes the vault lock and a file lock in the encrypted repository, so one process syncs a vault at a time, and then:

1. It fetches the remote branch into `refs/engram/remote`.
2. If the remote head is this machine's base (the commit it last synced) and nothing waits, there is nothing to pull.
3. Otherwise it decrypts the remote head and merges it into the vault three ways, on decrypted content, from the common commit of the remote head and this machine's history (`git merge-base`). After criss-cross merges there can be several common commits; their merge, built the same way, is the base, as in git's recursive merge.
4. With no common commit (the history was replaced), or when the base commit is missing locally, it merges two ways against an empty base: nothing is deleted, files that differ are kept as conflict copies, and files only this vault has are published again. The sync returns a warning that the remote history was replaced.
5. It writes the vault, then records the remote head as its new base.
6. It encrypts what changed in the vault, commits on top of the remote head and pushes without force. A rejected push (someone pushed meanwhile) starts again at step 1, up to three times; so does a vault file edited while the sync ran.

A remote that moved backwards only lacks commits. The merge base is then the remote head itself, the vault's newer files count as this machine's changes, and the next commit puts them back.

When the remote branch moved back or went another way, the next commit has two parents: the remote head and this machine's previous base. These merge commits keep the history true, so the next merge on any machine finds the right common commit and a deletion or member removal on one branch is not undone by the other. A history that shares no commit with this machine's is treated as a deliberate rewrite: the old history is not pushed back, and the commit has the remote head as its only parent.

Only objects whose file changed are encrypted again, and nothing is committed when nothing changed. After any merge, every object and the members file must be encrypted to exactly the current members; objects that are not are re-encrypted in the same commit.

## Merging

Files merge per object, as plain git sync does per file:

- a change on one side wins; the same change on both sides is one change;
- two different edits keep the remote version at the path and the local one as `<stem>.conflict-<YYYYMMDD-HHMMSS><suffix>` next to it, shortened to the path limits when needed;
- an edit beats a deletion in both directions;
- a rename and an edit of the same note on two sides keep both versions, because a rename made outside engram is a deletion and a new file;
- a file on one side and a folder of the same name on the other: the file becomes `<name>.conflict-file`;
- two names that differ only in case, or that a case-insensitive file system holds as one file, keep both, one as a conflict copy (see [Names across file systems](#names-across-file-systems)).

Files are never matched to objects by content. Two files with the same bytes are not the same note, and a match would move a teammate's edit of one into the other. A rename made in the vault is published as a deletion and a new object; renames that engram itself makes keep the object.

Member lists merge per key against the same common commit: a key added on either side stays, a key removed on either side goes, so concurrent additions are united and removals win. Without a common commit, a key listed on one side only may be an addition or a removal and is treated as removed; nobody gains access by a guess, the sync names who was dropped, and a member adds them again with `engram crypt add`.

## Stop conditions

A sync stops, changes nothing on the remote and leaves the vault as it is in these cases only. Writes keep landing in the vault and are published by the first sync after the cause is gone.

| Condition | Message and way out |
|---|---|
| The key is missing or unreadable | Names the file and the problem (missing, a symlink, readable by others, not an age identity); run `engram crypt keygen` or fix the file. Nothing ever falls back to plaintext. |
| The key cannot decrypt the remote | Says which is likely: this machine is not a member yet, the identity file holds another key than the one the vault was synced with, the remote went back to before this machine was added, or this machine was removed. Each names the `engram crypt add` command a member runs. |
| The remote cannot be reached | The git error, with credentials in URLs and token parameters removed. |
| A git merge that engram did not start is in progress in the vault | Sync waits until it is committed or aborted. |
| More files than the bound could not be written | See below. |

A file that cannot be written in this vault (a symlinked or unwritable folder, a name this file system cannot hold or holds as another file, a local file that cannot be read) waits instead of stopping the sync. The vault keeps what it has there, the remote keeps its version, every sync tries again, and tool warnings and `memory_doctor` list it. Such a file never turns into a deletion or a rollback on the remote. Objects this machine cannot read (encrypted to other keys, or with a path the vault may not hold) also wait; they stay on the remote unchanged.

If more than 64 files from the remote cannot be written, the sync stops: the files that could be written are in place, the base did not move and nothing was published. This happens most on a first sync into a vault with an obstacle such as a symlinked folder. Fix the cause and sync again; the sync continues where it stopped and does not write anything twice.

## Formats

The format version is 4. There is no compatibility with earlier versions.

### Identity file

```
# engram identity, created 2026-05-01T10:00:00Z
# label: alice-laptop
# public key: age1pq1...
AGE-SECRET-KEY-PQ-1...
```

It must be a regular file owned by the user and readable by nobody else; a symlink is refused. The label comes from the comment and is what other members see.

### Remote tree

```
members.age      the members file
o/3f/3fa1...     one object per vault file, under a random 32-hex-digit id
```

The id is chosen when the file is first published and kept across edits and engram's own renames, so an edit replaces one object and the tree reveals nothing about names.

### Members file

`members.age` is age-encrypted to every member. Its plaintext is

```
engram-members/4
member <recipient> <label>
...
```

sorted by recipient and zero-padded like an object. Labels are 1 to 64 characters from `A-Za-z0-9._@+-`. A vault holds at most 100 members, and the file is read with a limit of 1 MiB.

### Objects

Each object is age-encrypted to every member. Its plaintext is a magic line, a JSON header line, the file's bytes and zero padding:

```
engram-object/4
{"id":"3fa1...","path":"Projects/Plan.md","len":1234,"to":"9c0e..."}
<file bytes><zero padding>
```

`id` must match the object's tree path. `path` is the vault path in NFC, checked on every read. `to` names the member set the object is encrypted to: the first 32 hex digits of the SHA-256 of `engram-members/4\n` followed by each recipient and a newline, in sorted order. A machine compares it with the current set to find objects to re-encrypt without trying keys it does not have.

The padding rounds the plaintext up to whole KiB up to 64 KiB (at least 1 KiB) and to Padme above, which leaks O(log log n) bits of the length. Files over 64 MiB are not synced.

Vault paths stay inside the vault: no absolute paths, no `.` or `..` segments, no segment starting with a dot (so nothing reaches `.git`, `.engram-crypt`, `.trash` or `.obsidian`), no names that HFS+ or NTFS would read as a dot name or as `.git` (invisible code points HFS+ ignores, `GIT~1`), no control characters, at most 720 bytes and 255 per segment. Writes never go through a symlink. `AGENTS.md` syncs like any other file.

### Commits

Every commit has the message `sync`, author and committer `engram <engram@invalid>` and the date `946684800 +0000`. Commits and pushes are never signed. The encrypted repository is created with `commit.gpgSign`, `tag.gpgSign` and `push.gpgSign` off, hooks pointed at `/dev/null`, no commit template, and automatic gc and its pruning off; its hash algorithm is checked to be SHA-1. Otherwise git runs with the user's configuration, as plain git sync does. Data read from the remote is size-bounded, and nothing taken from the remote is passed to git as an argument except object ids that were checked to be hex.

### Local state

`<vault>/.engram-crypt/engram-state.json` never leaves the machine and is replaced atomically. It holds the base commit, the decrypted entries of the tree the next publish starts from (id, path, SHA-256, blob, member-set digest), the member set, the members file of the base, merged commits still to be named as parents, deferred files with the version the vault still holds, and recent warnings and conflict records. `refs/engram/base` mirrors the base so git keeps its objects.

## File handling

The scan lists every regular file whose path has no segment starting with a dot and never follows symlinks. A file the scan cannot read, a symlink, a file over the size limit or one with an invalid name is reported and kept unchanged; its object on the remote is left alone, never deleted.

Writing is crash-safe at every step. engram reads every local file it will move before it changes anything, writes new files under a temporary name and moves them into place without replacing anything, and moves a file it replaces aside into `.trash/engram-sync/.aside/` first. A file edited by hand during the sync stops that step, and the sync starts again. After a crash, the next sync puts files left aside back where they were. The state moves to the remote head only after the vault is written, and to a commit of this machine's only after the push succeeded.

A version sync overwrites goes to `.trash/engram-sync/<time>/` first, unless the same bytes stay in the vault or are an encrypted version this machine holds (in the base, the remote head or its last published state). A file sync deletes goes to the trash unless the same bytes stay in the vault. When two remote names are one file on this file system (case, Unicode normalization, or pairs such as U+13A0 and U+AB70 on APFS), the file already there stays, the other waits with a warning, and a local edit of the one there is published. On file systems without hard links, engram puts a file in place with an exclusive rename (`renameat2` with `RENAME_NOREPLACE` on Linux, `renamex_np` on macOS), and without that with an exclusive create, copy and fsync.

### Names across file systems

The remote holds logical paths: NFC, and compared with case folded when deciding whether two notes can be one file. A team may mix file systems that treat names differently. APFS and HFS+ on macOS hold names that differ only in case or only in Unicode normalization as one file; ext4 on Linux keeps every spelling apart. These rules make every machine end with the same notes without losing any.

A file whose name on disk is not NFC, such as one written in NFD by another tool, syncs under its NFC path. Changes from other machines are written under the spelling the vault already has, for the file and for its folder, so a note or folder named in NFD never gets a second copy spelled in NFC next to it. A file left aside by an interrupted sync goes back under the name it had.

Two files in one vault whose names are equal in NFC exist only where the file system keeps the spellings apart. The one spelled in NFC keeps the path, or the first by name when neither is; the other is not synced, and the next publish renames it next to itself to `<stem>.conflict-<YYYYMMDD-HHMMSS><suffix>`, which then syncs like any file. Two files whose names differ only in case, which only a case-sensitive file system holds, are treated the same way: one keeps its name and the other is renamed before it is published, so both fit on a case-insensitive machine.

When a merge brings a name that differs only in case from a file in the vault, a case-insensitive file system holds the two as one file, and equal bytes are one note. On a case-sensitive file system they are two files, and the local one is kept as a conflict copy even when its bytes are equal. A file is never removed because another name folds to it. A rename of the case from another machine changes the spelling on disk too, also on ext4 with casefold, where a plain rename between two spellings of one file leaves the old one.

## Dependencies

`filippo.io/age` for encryption, `golang.org/x/text` for Unicode normalization and case folding, and the `git` command line.
