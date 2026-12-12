package cryptsync

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"golang.org/x/text/unicode/norm"
)

// Format version 5; nothing reads earlier versions.
const (
	objectMagic  = "engram-object/5"
	keyringMagic = "engram-keyring/5"
	maxFileBytes = 64 << 20
)

var (
	labelRE  = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,64}$`)
	memberRE = regexp.MustCompile(`^keys/[0-9a-f]{16}\.age$`)
)

// Member is one person's machine: an age recipient and a label.
type Member struct{ Recipient, Label string }

// NewMember checks a recipient and a label.
func NewMember(recipient, label string) (Member, error) {
	if !labelRE.MatchString(label) {
		return Member{}, fmt.Errorf("label %q must be 1 to 64 letters, digits or ._@+-", label)
	}
	if _, err := age.ParseHybridRecipient(recipient); err != nil || !strings.HasPrefix(recipient, "age1pq1") {
		return Member{}, errors.New("a member's key must be a post-quantum age recipient (age1pq1...)")
	}
	return Member{Recipient: recipient, Label: label}, nil
}

// memberPath is the file that holds a member's copy of the keyring.
func memberPath(recipient string) string {
	sum := sha256.Sum256([]byte(recipient))
	return "keys/" + hex.EncodeToString(sum[:8]) + ".age"
}

// keyring is what every member holds: the name key and the vault
// identities, newest first. A new identity's generation is the number of
// identities before it plus one.
type keyring struct {
	nameKey []byte
	keys    []vaultKey
}

type vaultKey struct {
	gen int
	id  *age.HybridIdentity
}

func newKeyring() *keyring {
	k := &keyring{nameKey: make([]byte, 32)}
	rand.Read(k.nameKey)
	k.rotate()
	return k
}

// rotate puts a fresh vault identity in front.
func (k *keyring) rotate() {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		panic(err)
	}
	k.keys = append([]vaultKey{{len(k.keys) + 1, id}}, k.keys...)
}

func (k *keyring) newest() *age.HybridIdentity { return k.keys[0].id }

func (k *keyring) identities() []age.Identity {
	var out []age.Identity
	for _, v := range k.keys {
		out = append(out, v.id)
	}
	return out
}

// union adds the identities of o that k lacks, ordered by generation and
// then by recipient, so every machine orders a joined keyring alike. After
// two keyrings that both rotated are joined, the newest generation is
// below the count and the keyring must rotate again: a member removed on
// one side may hold the newest identity of the other.
func (k *keyring) union(o *keyring) {
	for _, v := range o.keys {
		if !slices.ContainsFunc(k.keys, func(w vaultKey) bool { return w.id.String() == v.id.String() }) {
			k.keys = append(k.keys, v)
		}
	}
	slices.SortFunc(k.keys, func(a, b vaultKey) int {
		if a.gen != b.gen {
			return b.gen - a.gen
		}
		return strings.Compare(a.id.Recipient().String(), b.id.Recipient().String())
	})
}

// objectPath is where the note at vault path p is stored.
func (k *keyring) objectPath(p string) string {
	mac := hmac.New(sha256.New, k.nameKey)
	mac.Write([]byte(norm.NFC.String(p)))
	h := hex.EncodeToString(mac.Sum(nil))
	return "o/" + h[:2] + "/" + h
}

// keyringFile is the JSON plaintext of a member's keyring file.
type keyringFile struct {
	Format    string    `json:"format"`
	Recipient string    `json:"recipient"`
	Label     string    `json:"label"`
	NameKey   []byte    `json:"name_key"`
	Keys      []fileKey `json:"keys"`
}

type fileKey struct {
	Gen      int    `json:"gen"`
	Identity string `json:"identity"`
}

func packMember(m Member, k *keyring) []byte {
	f := keyringFile{Format: keyringMagic, Recipient: m.Recipient, Label: m.Label, NameKey: k.nameKey}
	for _, v := range k.keys {
		f.Keys = append(f.Keys, fileKey{v.gen, v.id.String()})
	}
	b, _ := json.Marshal(f)
	return pad(b)
}

func unpackMember(data []byte) (Member, *keyring, error) {
	var f keyringFile
	text, _, _ := bytes.Cut(data, []byte{0})
	if json.Unmarshal(text, &f) != nil || f.Format != keyringMagic || len(f.NameKey) != 32 || len(f.Keys) == 0 {
		return Member{}, nil, errors.New("not a keyring file of this format version")
	}
	m, err := NewMember(f.Recipient, f.Label)
	k := &keyring{nameKey: f.NameKey}
	for _, v := range f.Keys {
		id, perr := age.ParseHybridIdentity(v.Identity)
		if perr != nil || v.Gen < 1 {
			err = errors.New("keyring file holds an invalid identity")
		} else {
			k.union(&keyring{keys: []vaultKey{{v.Gen, id}}})
		}
	}
	return m, k, err
}

// packObject is the plaintext of an object: the magic line, the path, the
// length of the content in decimal, each on a line, then the content and
// zero padding.
func packObject(p string, content []byte) []byte {
	return pad(append(fmt.Appendf(nil, "%s\n%s\n%d\n", objectMagic, p, len(content)), content...))
}

func unpackObject(data []byte) (string, []byte, error) {
	parts := bytes.SplitN(data, []byte{'\n'}, 4)
	if len(parts) != 4 || string(parts[0]) != objectMagic {
		return "", nil, errors.New("not an object of this format version")
	}
	n, err := strconv.Atoi(string(parts[2]))
	if err != nil || n < 0 || n > len(parts[3]) {
		return "", nil, errors.New("object length is wrong")
	}
	if err := CheckPath(string(parts[1])); err != nil {
		return "", nil, fmt.Errorf("invalid path %q: %v", parts[1], err)
	}
	return string(parts[1]), parts[3][:n], nil
}

// pad appends zeros up to the size bucket: whole KiB up to 64 KiB (at least
// 1 KiB) and Padme above, which leaks O(log log n) bits of the length.
func pad(b []byte) []byte { return append(b, make([]byte, paddedLength(len(b))-len(b))...) }

func paddedLength(n int) int {
	if n <= 64*1024 {
		return max(1024, (n+1023)/1024*1024)
	}
	e := bits.Len(uint(n)) - 1
	m := (1 << uint(e-bits.Len(uint(e)))) - 1
	return (n + m) &^ m
}

// CheckPath validates a vault-relative path from the vault or from a
// decrypted object: relative, NFC, no empty, "." or ".." segment, no segment
// that starts with a dot or that a file system reads as a dot name or as
// .git, no control characters, at most 255 bytes per segment.
func CheckPath(p string) error {
	switch {
	case p == "" || !utf8.ValidString(p) || strings.ContainsAny(p, "\x00\\"):
		return errors.New("empty, not UTF-8, or with a NUL or backslash")
	case strings.HasPrefix(p, "/"):
		return errors.New("absolute path")
	case !norm.NFC.IsNormalString(p):
		return errors.New("not in Unicode NFC form")
	}
	for _, seg := range strings.Split(p, "/") {
		// HFS+ ignores some invisible code points and NTFS trailing dots and
		// spaces, so "‌.git" or "git~1" can name .git there.
		visible := strings.Map(func(r rune) rune {
			if r >= 0x200c && r <= 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x206a && r <= 0x206f || r == 0xfeff {
				return -1
			}
			return r
		}, seg)
		trimmed := strings.ToLower(strings.TrimRight(visible, ". "))
		switch {
		case strings.HasPrefix(visible, ".") || trimmed == "":
			return fmt.Errorf("segment %q is empty or a dot name", seg)
		case strings.HasPrefix(trimmed, "git~") && strings.Trim(trimmed[4:], "0123456789") == "":
			return fmt.Errorf("segment %q names .git on some file systems", seg)
		case len(seg) > 255:
			return fmt.Errorf("segment %q is longer than 255 bytes", seg)
		case strings.IndexFunc(seg, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0:
			return errors.New("control character")
		}
	}
	return nil
}

func encrypt(plain []byte, to ...age.Recipient) []byte {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, to...)
	check(err)
	w.Write(plain) // writes to a bytes.Buffer fail only as Close does
	check(w.Close())
	return buf.Bytes()
}

func decrypt(cipher []byte, ids ...age.Identity) ([]byte, error) {
	r, err := age.Decrypt(bytes.NewReader(cipher), ids...)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(r, int64(paddedLength(maxFileBytes+64*1024))))
}

// opens reports whether id can open cipher, reading only its header.
func opens(cipher []byte, id age.Identity) bool {
	_, err := age.Decrypt(bytes.NewReader(cipher), id)
	return err == nil
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
