package main

import (
	"errors"
	"flag"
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
  members                        List the members
  add RECIPIENT LABEL            Give a new member a copy of the vault's keys
  remove RECIPIENT|LABEL         Remove a member, rotate the vault key and re-encrypt every current note
  reencrypt                      Re-encrypt notes still encrypted to an older vault key
  sync                           Sync once
  log PATH                       List the commits that changed a note, on every side of a merge
  show REV PATH                  Print a note as of a commit

options:
  --vault VAULT                  Vault path (overrides ENGRAM_VAULT)
  --identity PATH                Identity file (overrides ENGRAM_CRYPT_IDENTITY)
  -h, --help                     Show this help
`

// cryptCommands maps each command to its number of arguments and the
// options it takes besides --vault and --identity (and --publish-existing
// for join).
var cryptCommands = map[string]struct {
	args  int
	flags []string
}{
	"keygen": {0, []string{"label"}}, "whoami": {}, "init": {0, []string{"remote"}},
	"join": {0, []string{"remote"}}, "members": {}, "add": {2, nil}, "remove": {1, nil},
	"reencrypt": {}, "sync": {}, "log": {1, nil}, "show": {2, nil},
}

func cmdCrypt(argv []string, stdout, stderr io.Writer, getenv func(string) (string, bool)) int {
	if len(argv) == 0 || argv[0] == "-h" || argv[0] == "--help" {
		io.WriteString(stdout, cryptHelp)
		return 0
	}
	cmd, args, opts := argv[0], []string(nil), map[string]*string{}
	spec, ok := cryptCommands[cmd]
	fs := flag.NewFlagSet("engram crypt "+cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	for _, name := range append([]string{"vault", "identity"}, spec.flags...) {
		opts[name] = fs.String(name, "", "")
	}
	publish := fs.Bool("publish-existing", false, "")
	err := fs.Parse(argv[1:])
	for ; err == nil && fs.NArg() > 0; err = fs.Parse(fs.Args()[1:]) {
		args = append(args, fs.Arg(0)) // options may follow arguments
	}
	switch {
	case errors.Is(err, flag.ErrHelp):
		io.WriteString(stdout, cryptHelp)
		return 0
	case !ok:
		err = fmt.Errorf("unknown command %q", cmd)
	case err == nil && (len(args) != spec.args || *publish && cmd != "join" || opts["remote"] != nil && *opts["remote"] == ""):
		err = fmt.Errorf("wrong arguments for %s; see engram crypt --help", cmd)
	}
	if err != nil {
		fmt.Fprintf(stderr, "engram crypt: error: %v\n", err)
		return 2
	}
	identity := fsutil.ExpandUser(config.DefaultCryptIdentity)
	if v, ok := getenv("ENGRAM_CRYPT_IDENTITY"); ok && strings.TrimSpace(v) != "" {
		identity = fsutil.ExpandUser(strings.TrimSpace(v))
	}
	if *opts["identity"] != "" {
		identity = fsutil.ExpandUser(*opts["identity"])
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "error: %v\n", cryptsync.Redact(err.Error()))
		return 1
	}
	switch cmd {
	case "keygen":
		label := *opts["label"]
		if label == "" {
			label = defaultLabel()
		}
		id, err := cryptsync.GenerateIdentity(identity, label)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Created %s (readable only by you).\n\nSend this to a member of the vault, who adds this machine with:\n"+
			"  engram crypt add %s %s\n", identity, id.Recipient(), id.Label)
		return 0
	case "whoami":
		id, err := cryptsync.LoadIdentity(identity)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "label: %s\nkey: %s\n", id.Label, id.Recipient())
		return 0
	}

	var vaultOpt *string
	if *opts["vault"] != "" {
		vaultOpt = opts["vault"]
	}
	cfg, err := config.Load(getenv, config.Overrides{Vault: vaultOpt})
	if err == nil && !fsutil.IsDir(cfg.Vault) {
		err = fmt.Errorf("vault not found at %s", cfg.Vault)
	}
	if err == nil {
		cfg.CryptIdentity = identity
		err = cfg.ValidateCryptDir()
	}
	if err == nil && cfg.GitSync {
		err = errors.New("ENGRAM_GIT_SYNC is set; encrypted sync replaces it, unset it first")
	}
	if err != nil {
		return fail(err)
	}
	c := cryptsync.New(cfg, &sync.Mutex{}, nil)
	var res vaultsync.Result
	var out string
	switch cmd {
	case "init":
		res, err = c.Init(*opts["remote"])
		out = fmt.Sprintf("Initialized an encrypted vault for %s in %s.\nSet ENGRAM_CRYPT_SYNC=1 for the server to sync it.\n", cfg.Vault, c.Dir())
	case "join":
		var existing []string
		existing, res, err = c.Join(*opts["remote"], *publish)
		if errors.Is(err, cryptsync.ErrNonEmptyVault) {
			fmt.Fprintf(stdout, "This vault folder already holds %d file(s) that joining would publish:\n", len(existing))
			for i, p := range existing {
				if i == 20 {
					fmt.Fprintf(stdout, "  ... and %d more\n", len(existing)-i)
					break
				}
				fmt.Fprintf(stdout, "  %s\n", p)
			}
			fmt.Fprintln(stdout, "\nNothing is overwritten: a file that differs from the shared version stays, and the shared\n"+
				"version is saved next to it as a conflict copy. Run join again with --publish-existing to go ahead.")
		}
		if err == nil {
			out = fmt.Sprintf("Joined. The vault is decrypted into %s.\nSet ENGRAM_CRYPT_SYNC=1 for the server to sync it.\n", cfg.Vault) + members(c)
		}
	case "members":
		out = members(c)
	case "add":
		var m cryptsync.Member
		m, res, err = c.Add(args[0], args[1])
		out = fmt.Sprintf("Added %s. The new key can read every note in the vault, its history included.\n"+
			"It also needs access to the git repository on the host to sync.\n", m.Label)
	case "remove":
		var m cryptsync.Member
		m, res, err = c.Remove(args[0])
		out = fmt.Sprintf("Removed %s, rotated the vault key and re-encrypted every current note.\n"+
			"%s keeps everything they already synced, history included, and can still decrypt it:\n"+
			"versions in the history stay under the key they were written with.\n"+
			"Now revoke their access to the git repository on the host.\n", m.Label, m.Label)
	case "reencrypt":
		res, err = c.Reencrypt()
		out = "Every note is encrypted to the newest vault key.\n"
	case "sync":
		res, err = c.Sync()
		out = fmt.Sprintf("Synced (vault changed: %v, pushed: %v).\n", res.Changed, res.Pushed)
	case "log":
		var lines []string
		lines, err = c.Log(args[0])
		out = strings.Join(append(lines, ""), "\n")
	case "show":
		var b []byte
		b, err = c.Show(args[0], args[1])
		out = string(b)
	}
	if err == nil {
		io.WriteString(stdout, out)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(stdout, "WARNING: %s\n", w)
	}
	if err != nil {
		return fail(err)
	}
	return 0
}

func members(c *cryptsync.Crypt) string {
	ms, err := c.Members()
	if err != nil {
		return "WARNING: " + err.Error() + "\n"
	}
	out := fmt.Sprintf("%d members:\n", len(ms))
	for _, m := range ms {
		out += fmt.Sprintf("  %s  %s\n", m.Label, m.Recipient)
	}
	return out
}

var labelChars = regexp.MustCompile(`[^A-Za-z0-9._@+-]+`)

func defaultLabel() string {
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	label := strings.Trim(labelChars.ReplaceAllString(os.Getenv("USER")+"@"+host, "-"), "-@")
	if label == "" {
		label = "member"
	}
	return label[:min(len(label), 64)]
}
