package cryptsync

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
)

// maxIdentityBytes bounds the identity file read.
const maxIdentityBytes = 64 * 1024

// KeyError is a missing, unreadable, unsafe or malformed identity file. Sync
// stops with it; it never falls back to plaintext.
type KeyError struct{ Msg string }

func (e *KeyError) Error() string { return e.Msg }

func keyErrorf(format string, args ...any) error {
	return &KeyError{Msg: fmt.Sprintf(format, args...)}
}

// Identity is this machine's age key.
type Identity struct {
	age *age.HybridIdentity
	// Label names the machine in the members file. It is not secret and is
	// read from the identity file's "# label:" comment.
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
	if err != nil {
		return nil, err
	}
	id := &Identity{age: a, Label: label}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("%s already exists; refusing to overwrite an identity", path)
	}
	if err != nil {
		return nil, err
	}
	text := fmt.Sprintf("# engram identity, created %s\n# label: %s\n# public key: %s\n%s\n",
		time.Now().UTC().Format(time.RFC3339), label, id.Recipient(), a.String())
	_, err = f.WriteString(text)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	return id, nil
}

// LoadIdentity reads and checks an identity file. The file must exist, be a
// regular file owned by the current user, and be readable by nobody else.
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
		return nil, keyErrorf("identity file %s is readable by other users (mode %04o); run `chmod 600 %s`",
			path, st.Mode().Perm(), path)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return nil, keyErrorf("identity file %s is owned by another user", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, keyErrorf("identity file %s cannot be read: %v", path, err)
	}
	defer f.Close()
	if fst, err := f.Stat(); err != nil || !os.SameFile(st, fst) {
		return nil, keyErrorf("identity file %s changed while it was read", path)
	}
	data := make([]byte, maxIdentityBytes+1)
	n, err := f.Read(data)
	if err != nil && n == 0 {
		return nil, keyErrorf("identity file %s cannot be read: %v", path, err)
	}
	if n > maxIdentityBytes {
		return nil, keyErrorf("identity file %s is too large", path)
	}
	data = data[:n]
	ids, err := age.ParseIdentities(bytes.NewReader(data))
	if err != nil {
		return nil, keyErrorf("identity file %s is not a valid age identity: %v", path, err)
	}
	if len(ids) != 1 {
		return nil, keyErrorf("identity file %s must hold exactly one identity, found %d", path, len(ids))
	}
	hy, ok := ids[0].(*age.HybridIdentity)
	if !ok {
		return nil, keyErrorf("identity file %s holds a classic X25519 key; encrypted sync needs a post-quantum "+
			"identity (AGE-SECRET-KEY-PQ-1...), made by `engram crypt keygen` or `age-keygen -pq`", path)
	}
	label := "member"
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "# label: "); ok && labelRE.MatchString(strings.TrimSpace(v)) {
			label = strings.TrimSpace(v)
		}
	}
	return &Identity{age: hy, Label: label}, nil
}
