package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/cryptsync"
	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/vaultsync"
)

const cryptHelp = `usage: engram crypt <command> [options]

Encrypted git sync: the remote holds only ciphertext, each machine keeps a
plain vault. See docs/encrypted-sync.md.

commands:
  keygen [--label LABEL]         Create this machine's key and print the command a member runs to add it
  whoami                         Print this machine's key and label
  init --remote URL              Create an encrypted vault on an empty remote, with this machine as its member
  join --remote URL [--publish-existing]
                                 Join a vault a member added this machine to
  members                        List the members as of the last sync
  add RECIPIENT LABEL            Add a member and re-encrypt everything to the new set
  remove RECIPIENT|LABEL         Remove a member and re-encrypt everything to the rest
  reencrypt                      Re-encrypt every object to the current members
  sync                           Pull and push once

options:
  --vault VAULT                  Vault path (overrides ENGRAM_VAULT)
  --identity PATH                Identity file (overrides ENGRAM_CRYPT_IDENTITY)
  -h, --help                     Show this help
`

type cryptArgs struct {
	cmd             string
	positional      []string
	vault           *string
	identity        *string
	remote          string
	label           string
	publishExisting bool
}

func parseCryptArgs(argv []string) (*cryptArgs, error) {
	a := &cryptArgs{}
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		if tok == "-h" || tok == "--help" {
			return nil, errHelp
		}
		if !strings.HasPrefix(tok, "--") {
			if a.cmd == "" {
				a.cmd = tok
			} else {
				a.positional = append(a.positional, tok)
			}
			continue
		}
		if tok == "--publish-existing" {
			a.publishExisting = true
			continue
		}
		name, value, hasValue := strings.Cut(tok, "=")
		if !hasValue {
			if i+1 >= len(argv) {
				return nil, fmt.Errorf("argument %s: expected one argument", name)
			}
			i++
			value = argv[i]
		}
		switch name {
		case "--vault":
			a.vault = &value
		case "--identity":
			a.identity = &value
		case "--remote":
			a.remote = value
		case "--label":
			a.label = value
		default:
			return nil, fmt.Errorf("unrecognized option %s", name)
		}
	}
	if a.cmd == "" {
		return nil, errHelp
	}
	reject := func(flag string) error {
		return fmt.Errorf("%s is not valid for `engram crypt %s`", flag, a.cmd)
	}
	switch {
	case a.label != "" && a.cmd != "keygen":
		return nil, reject("--label")
	case a.remote != "" && a.cmd != "init" && a.cmd != "join":
		return nil, reject("--remote")
	case a.publishExisting && a.cmd != "join":
		return nil, reject("--publish-existing")
	}
	return a, nil
}

var errHelp = errors.New("help")

func cmdCrypt(argv []string, stdout, stderr io.Writer, getenv func(string) (string, bool)) int {
	a, err := parseCryptArgs(argv)
	if errors.Is(err, errHelp) {
		io.WriteString(stdout, cryptHelp)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "engram crypt: error: %v\n", err)
		return 2
	}
	identity := func() string {
		if a.identity != nil {
			return fsutil.ExpandUser(*a.identity)
		}
		if v, ok := getenv("ENGRAM_CRYPT_IDENTITY"); ok && strings.TrimSpace(v) != "" {
			return fsutil.ExpandUser(strings.TrimSpace(v))
		}
		return fsutil.ExpandUser(config.DefaultCryptIdentity)
	}
	switch a.cmd {
	case "keygen":
		label := a.label
		if label == "" {
			label = defaultLabel()
		}
		id, err := cryptsync.GenerateIdentity(identity(), label)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Created %s (readable only by you).\n\nSend this to a member of the vault, who adds this machine with:\n"+
			"  engram crypt add %s %s\n", identity(), id.Recipient(), id.Label)
		return 0
	case "whoami":
		id, err := cryptsync.LoadIdentity(identity())
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "label: %s\nkey: %s\n", id.Label, id.Recipient())
		return 0
	}

	cfg, err := config.Load(getenv, config.Overrides{Vault: a.vault})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if !fsutil.IsDir(cfg.Vault) {
		fmt.Fprintf(stderr, "error: vault not found at %s\n", cfg.Vault)
		return 1
	}
	cfg.CryptIdentity = identity()
	if err := cfg.ValidateCryptDir(); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if cfg.GitSync {
		fmt.Fprintln(stderr, "error: ENGRAM_GIT_SYNC is set; encrypted sync replaces it, unset it first")
		return 1
	}
	c := cryptsync.New(cfg, &sync.Mutex{}, nil)
	var res vaultsync.Result
	switch a.cmd {
	case "init":
		if a.remote == "" {
			fmt.Fprintln(stderr, "engram crypt: error: init needs --remote URL")
			return 2
		}
		res, err = c.Init(a.remote)
		if err == nil {
			fmt.Fprintf(stdout, "Initialized an encrypted vault for %s in %s.\nSet ENGRAM_CRYPT_SYNC=1 for the server to sync it.\n", cfg.Vault, c.Dir())
		}
	case "join":
		if a.remote == "" {
			fmt.Fprintln(stderr, "engram crypt: error: join needs --remote URL")
			return 2
		}
		var info cryptsync.JoinInfo
		info, res, err = c.Join(a.remote, a.publishExisting)
		if errors.Is(err, cryptsync.ErrNonEmptyVault) {
			fmt.Fprintf(stdout, "This vault folder already holds %d file(s) that joining would merge with the shared vault and publish:\n", info.ExistingCount)
			for _, p := range info.ExistingSample {
				fmt.Fprintf(stdout, "  %s\n", p)
			}
			if info.ExistingCount > len(info.ExistingSample) {
				fmt.Fprintf(stdout, "  ... and %d more\n", info.ExistingCount-len(info.ExistingSample))
			}
			fmt.Fprintln(stdout, "\nNothing is deleted: files that differ from the shared version are kept as conflict copies.\n"+
				"Run join again with --publish-existing to go ahead.")
			fmt.Fprintln(stderr, "error: vault folder is not empty; pass --publish-existing to confirm")
			return 1
		}
		if err == nil {
			fmt.Fprintf(stdout, "Joined. The vault has these members:\n")
			for _, m := range info.Members {
				fmt.Fprintf(stdout, "  %s  %s\n", m.Label, m.Recipient)
			}
			fmt.Fprintf(stdout, "The vault is decrypted into %s.\nSet ENGRAM_CRYPT_SYNC=1 for the server to sync it.\n", cfg.Vault)
		}
	case "members":
		var report string
		report, err = c.MembersReport()
		if err == nil {
			io.WriteString(stdout, report)
		}
	case "add":
		if len(a.positional) != 2 {
			fmt.Fprintln(stderr, "engram crypt: error: add needs the member's key and a label: engram crypt add age1pq1... LABEL")
			return 2
		}
		var m cryptsync.Member
		m, res, err = c.Add(a.positional[0], a.positional[1])
		if err == nil {
			fmt.Fprintf(stdout, "Added %s and re-encrypted the vault to every member.\n"+
				"The new key can read every note in the vault, all current notes and their history included.\n"+
				"It also needs access to the git repository on the host to sync.\n", m.Label)
		}
	case "remove":
		if len(a.positional) != 1 {
			fmt.Fprintln(stderr, "engram crypt: error: remove needs one member, by key or label")
			return 2
		}
		var m cryptsync.Member
		m, res, err = c.Remove(a.positional[0])
		if err == nil {
			fmt.Fprintf(stdout, "Removed %s and re-encrypted the vault to the remaining members.\n"+
				"%s keeps everything they already synced, including the history, and can still decrypt it.\n"+
				"Now revoke their access to the git repository on the host.\n", m.Label, m.Label)
		}
	case "reencrypt":
		res, err = c.Reencrypt()
		if err == nil {
			fmt.Fprintln(stdout, "Re-encrypted every object to the current members.")
		}
	case "sync":
		res, err = c.Sync()
		if err == nil {
			fmt.Fprintf(stdout, "Synced (pulled changes: %v, pushed: %v).\n", res.Changed, res.Pushed)
		}
	default:
		fmt.Fprintf(stderr, "engram crypt: error: unknown command %q\n\n%s", a.cmd, cryptHelp)
		return 2
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(stdout, "WARNING: %s\n", w)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", cryptsync.Redact(err.Error()))
		return 1
	}
	return 0
}

var labelChars = regexp.MustCompile(`[^A-Za-z0-9._@+-]+`)

func defaultLabel() string {
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	user := os.Getenv("USER")
	label := labelChars.ReplaceAllString(user+"@"+host, "-")
	label = strings.Trim(label, "-@")
	if label == "" {
		label = "member"
	}
	if len(label) > 64 {
		label = label[:64]
	}
	return label
}
