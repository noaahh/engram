package cryptsync

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"

	"github.com/noaahh/engram/internal/vault"
)

// KeyError is a missing, unreadable, unsafe or malformed identity file. Sync
// stops with it; it never falls back to plaintext.
type KeyError struct{ Msg string }

func (e *KeyError) Error() string { return e.Msg }

func keyErrorf(format string, args ...any) error { return &KeyError{Msg: fmt.Sprintf(format, args...)} }

// Identity is this machine's own age key.
type Identity struct {
	age *age.HybridIdentity
	// Label names the machine to the other members. It comes from the
	// identity file's "# label:" comment.
	Label string
}

// Recipient is the public key others encrypt to.
func (id *Identity) Recipient() string { return id.age.Recipient().String() }

// Member is this identity's public half.
func (id *Identity) Member() Member { return Member{Recipient: id.Recipient(), Label: id.Label} }

// GenerateIdentity writes a new identity file readable only by its owner.
// It refuses to overwrite an existing file.
func GenerateIdentity(path, label string) (*Identity, error) {
	if !labelRE.MatchString(label) {
		return nil, fmt.Errorf("label %q must be 1 to 64 letters, digits or ._@+-", label)
	}
	a, err := age.GenerateHybridIdentity()
	if err == nil {
		err = os.MkdirAll(filepath.Dir(path), 0o700)
	}
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("%s already exists; refusing to overwrite an identity", path)
	} else if err != nil {
		return nil, err
	}
	id := &Identity{age: a, Label: label}
	_, err = fmt.Fprintf(f, "# engram identity, created %s\n# label: %s\n# public key: %s\n%s\n",
		time.Now().UTC().Format(time.RFC3339), label, id.Recipient(), a)
	if err = errors.Join(err, f.Close()); err != nil {
		os.Remove(path)
		return nil, err
	}
	return id, nil
}

// LoadIdentity reads and checks an identity file: a regular file, not a
// symlink, owned by the current user and readable by nobody else, holding
// one post-quantum age identity.
func LoadIdentity(path string) (*Identity, error) {
	if path == "" {
		return nil, keyErrorf("no identity configured; set ENGRAM_CRYPT_IDENTITY or run `engram crypt keygen`")
	}
	st, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, keyErrorf("identity file %s does not exist; run `engram crypt keygen` or set ENGRAM_CRYPT_IDENTITY", path)
	case err != nil:
		return nil, keyErrorf("identity file %s cannot be read: %v", path, err)
	case st.Mode()&fs.ModeSymlink != 0:
		return nil, keyErrorf("identity file %s is a symbolic link; point ENGRAM_CRYPT_IDENTITY at the file itself", path)
	case !st.Mode().IsRegular():
		return nil, keyErrorf("identity file %s is not a regular file", path)
	case st.Mode().Perm()&0o077 != 0:
		return nil, keyErrorf("identity file %s is readable by other users (mode %04o); run `chmod 600 %s`", path, st.Mode().Perm(), path)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return nil, keyErrorf("identity file %s is owned by another user", path)
	}
	data, err := vault.ReadRegularFile(path, 64*1024)
	if err != nil {
		return nil, keyErrorf("identity file %s cannot be read: %v", path, err)
	}
	var secret []string
	label := "member"
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "# label: "); ok && labelRE.MatchString(v) {
			label = v
		} else if line != "" && !strings.HasPrefix(line, "#") {
			secret = append(secret, line)
		}
	}
	if len(secret) != 1 {
		return nil, keyErrorf("identity file %s must hold exactly one identity, found %d", path, len(secret))
	}
	a, err := age.ParseHybridIdentity(secret[0])
	if err != nil {
		return nil, keyErrorf("identity file %s does not hold a post-quantum age identity (AGE-SECRET-KEY-PQ-1...): %v", path, err)
	}
	return &Identity{age: a, Label: label}, nil
}
