package cryptsync

import (
	"bytes"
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
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"golang.org/x/text/unicode/norm"
)

// The remote tree holds one members file and one object per vault file,
// fanned out by the first two characters of the id.
const (
	membersFile  = "members.age"
	objectPrefix = "o/"

	objectMagic  = "engram-object/4"
	membersMagic = "engram-members/4"

	// Every commit has this message, a neutral identity and a fixed date, so
	// the remote learns no names, no local clock and no time zone.
	commitMessage = "sync\n"
	commitName    = "engram"
	commitEmail   = "engram@invalid"
	commitDate    = "946684800 +0000"

	// Path limits are the lowest of the supported systems: a file name is
	// at most 255 bytes on Linux and on APFS, and macOS refuses a full path
	// over 1024 bytes. A vault path may use 720 of those, leaving 224 for
	// the vault's own location and 80 for the .trash/engram-sync/.aside/
	// prefix used during atomic overwrites and removals.
	maxPathBytes    = 720
	maxSegmentBytes = 255

	// maxMembers bounds the member list and so the size of the members file
	// and of every object's header (one age stanza of about 1.6 KB each).
	maxMembers = 100
	// maxMembersBytes bounds the members file read from the remote.
	maxMembersBytes = 1 << 20
)

var (
	idRE        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	labelRE     = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,64}$`)
	errBadMagic = errors.New("not an engram object of this format version")
)

// newID returns a fresh random object id.
func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

var emptySHA256 = sha256Hex(nil)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func objectPath(id string) string { return objectPrefix + id[:2] + "/" + id }

// objectID returns the id an object path names, or "" if the path is not a
// well-formed object path.
func objectID(treePath string) string {
	rest, ok := strings.CutPrefix(treePath, objectPrefix)
	if !ok {
		return ""
	}
	fan, id, ok := strings.Cut(rest, "/")
	if !ok || !idRE.MatchString(id) || fan != id[:2] {
		return ""
	}
	return id
}

// paddedLength is the size an envelope of n bytes is padded to: whole KiB up
// to 64 KiB (at least 1 KiB), Padme above, which leaks O(log log n) bits of
// the length and costs at most 12 percent.
func paddedLength(n int) int {
	if n <= 1024 {
		return 1024
	}
	if n <= 64*1024 {
		return (n + 1023) / 1024 * 1024
	}
	e := bits.Len(uint(n)) - 1 // floor(log2 n)
	s := bits.Len(uint(e))     // bits needed to write e
	m := (1 << uint(e-s)) - 1  // mask of the low bits to clear
	return (n + m) &^ m
}

// errPathTooLong marks a path that is over the format's length limits.
var errPathTooLong = errors.New("path too long")

// CheckPath validates a vault-relative path from a remote object or the
// local scan. It keeps every write inside the vault, out of dot folders on
// every supported file system and within the format's length limits.
func CheckPath(p string) error {
	switch {
	case p == "":
		return errors.New("empty path")
	case !utf8.ValidString(p):
		return errors.New("path is not valid UTF-8")
	case strings.ContainsAny(p, "\x00\\"):
		return errors.New("path contains a NUL or backslash")
	case strings.HasPrefix(p, "/"):
		return errors.New("absolute path")
	case !norm.NFC.IsNormalString(p):
		return errors.New("path is not in Unicode NFC form")
	}
	for _, seg := range strings.Split(p, "/") {
		switch {
		case seg == "" || seg == "." || seg == "..":
			return fmt.Errorf("bad path segment %q", seg)
		case strings.HasPrefix(seg, "."):
			return fmt.Errorf("segment %q starts with a dot", seg)
		}
		for _, r := range seg {
			if r < 0x20 || r == 0x7f {
				return errors.New("path contains a control character")
			}
		}
		if err := checkLookalike(seg); err != nil {
			return err
		}
	}
	if len(p) > maxPathBytes {
		return fmt.Errorf("%w: %d bytes, the limit is %d", errPathTooLong, len(p), maxPathBytes)
	}
	for _, seg := range strings.Split(p, "/") {
		if len(seg) > maxSegmentBytes {
			return fmt.Errorf("%w: a name of %d bytes, the limit is %d", errPathTooLong, len(seg), maxSegmentBytes)
		}
	}
	return nil
}

// hfsIgnorable reports the code points HFS+ drops when it compares names,
// the same list git checks in is_hfs_dotgit.
func hfsIgnorable(r rune) bool {
	switch {
	case r >= 0x200c && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x206a && r <= 0x206f, r == 0xfeff:
		return true
	}
	return false
}

var shortGitName = regexp.MustCompile(`(?i)^git~[0-9]+$`)

// checkLookalike refuses a segment that a file system would treat as a dot
// name or as git's folder: HFS+ ignores some invisible code points, so
// "‌.git" is ".git" there; NTFS drops trailing dots and spaces and
// knows ".git" by its short name "GIT~1". Invisible characters inside a name,
// as Persian titles use, stay allowed.
func checkLookalike(seg string) error {
	stripped := strings.Map(func(r rune) rune {
		if hfsIgnorable(r) {
			return -1
		}
		return r
	}, seg)
	trimmed := strings.TrimRight(stripped, ". ")
	switch {
	case strings.HasPrefix(stripped, "."):
		return fmt.Errorf("segment %q is a dot name on some file systems", seg)
	case trimmed == "":
		return fmt.Errorf("segment %q is empty on some file systems", seg)
	case shortGitName.MatchString(trimmed):
		return fmt.Errorf("segment %q names .git on some file systems", seg)
	}
	return nil
}

type envelopeHeader struct {
	ID   string `json:"id"`
	Path string `json:"path"`
	Len  int    `json:"len"`
	// To is the digest of the member set the object is encrypted to, so a
	// machine can tell which objects still need re-encrypting after a
	// membership change without trying keys it does not have.
	To string `json:"to"`
}

// packEnvelope builds the plaintext of an object: magic line, JSON header
// line, the file's bytes, zero padding.
func packEnvelope(id, path, to string, content []byte) []byte {
	hdr, err := json.Marshal(envelopeHeader{ID: id, Path: path, Len: len(content), To: to})
	if err != nil {
		panic(err)
	}
	n := len(objectMagic) + 1 + len(hdr) + 1 + len(content)
	buf := make([]byte, 0, paddedLength(n))
	buf = append(buf, objectMagic...)
	buf = append(buf, '\n')
	buf = append(buf, hdr...)
	buf = append(buf, '\n')
	buf = append(buf, content...)
	return buf[:paddedLength(n)]
}

// unpackEnvelope checks an object's plaintext against the id it is stored
// under and validates its vault path. It returns the path, the member-set
// digest and the file's bytes.
func unpackEnvelope(id string, data []byte) (string, string, []byte, error) {
	magic, rest, ok := bytes.Cut(data, []byte{'\n'})
	if !ok || string(magic) != objectMagic {
		return "", "", nil, errBadMagic
	}
	line, body, ok := bytes.Cut(rest, []byte{'\n'})
	if !ok {
		return "", "", nil, errors.New("object header is not terminated")
	}
	var h envelopeHeader
	if err := json.Unmarshal(line, &h); err != nil {
		return "", "", nil, fmt.Errorf("object header: %v", err)
	}
	if h.ID != id {
		return "", "", nil, fmt.Errorf("object stored as %s claims to be %s", id, h.ID)
	}
	if h.Len < 0 || h.Len > len(body) {
		return "", "", nil, errors.New("object is shorter than its header says")
	}
	if err := CheckPath(h.Path); err != nil {
		return "", "", nil, fmt.Errorf("object %s has an invalid path: %v", id, err)
	}
	return h.Path, h.To, body[:h.Len], nil
}

// Members ---------------------------------------------------------------------

// Member is one person's machine: an age recipient to encrypt to and a label
// for people to recognise it by.
type Member struct {
	Recipient string
	Label     string
}

// ParseRecipient checks an age recipient as encrypted sync uses them.
func ParseRecipient(s string) error {
	if !strings.HasPrefix(s, "age1pq1") {
		return errors.New("a member's key must be a post-quantum age recipient (age1pq1...)")
	}
	if _, err := age.ParseHybridRecipient(s); err != nil {
		return fmt.Errorf("member key: %v", err)
	}
	return nil
}

// NewMember checks a recipient and a label.
func NewMember(recipient, label string) (Member, error) {
	if !labelRE.MatchString(label) {
		return Member{}, fmt.Errorf("label %q must be 1 to 64 letters, digits or ._@+-", label)
	}
	if err := ParseRecipient(recipient); err != nil {
		return Member{}, err
	}
	return Member{Recipient: recipient, Label: label}, nil
}

// Short is an abbreviated recipient for listings.
func (m Member) Short() string {
	if len(m.Recipient) <= 20 {
		return m.Recipient
	}
	return m.Recipient[:12] + "..." + m.Recipient[len(m.Recipient)-8:]
}

// sortMembers orders members by recipient, the order the members file uses.
func sortMembers(ms []Member) []Member {
	out := slices.Clone(ms)
	slices.SortFunc(out, func(a, b Member) int { return strings.Compare(a.Recipient, b.Recipient) })
	return out
}

func findMember(ms []Member, recipient string) (Member, bool) {
	for _, m := range ms {
		if m.Recipient == recipient {
			return m, true
		}
	}
	return Member{}, false
}

// setDigest names a member set by its recipients; labels do not count.
func setDigest(ms []Member) string {
	var b strings.Builder
	b.WriteString(membersMagic + "\n")
	for _, m := range sortMembers(ms) {
		b.WriteString(m.Recipient + "\n")
	}
	return sha256Hex([]byte(b.String()))[:32]
}

// packMembers builds the members file's plaintext, zero-padded like an
// object so its size does not tell how many members there are.
func packMembers(ms []Member) []byte {
	var b strings.Builder
	b.WriteString(membersMagic + "\n")
	for _, m := range sortMembers(ms) {
		b.WriteString("member " + m.Recipient + " " + m.Label + "\n")
	}
	out := []byte(b.String())
	return append(out, make([]byte, paddedLength(len(out))-len(out))...)
}

func unpackMembers(data []byte) ([]Member, error) {
	text, pad, _ := bytes.Cut(data, []byte{0})
	for _, c := range pad {
		if c != 0 {
			return nil, errors.New("members file padding is not zero")
		}
	}
	lines := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
	if len(lines) < 2 || lines[0] != membersMagic {
		return nil, errors.New("not an engram members file of this format version")
	}
	var ms []Member
	seen := map[string]bool{}
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) != 3 || f[0] != "member" {
			return nil, fmt.Errorf("unexpected line in members file: %q", line)
		}
		m, err := NewMember(f[1], f[2])
		if err != nil {
			return nil, err
		}
		if seen[m.Recipient] {
			return nil, errors.New("members file lists a key twice")
		}
		seen[m.Recipient] = true
		ms = append(ms, m)
	}
	if len(ms) < 1 || len(ms) > maxMembers {
		return nil, fmt.Errorf("members file must list between 1 and %d members", maxMembers)
	}
	return ms, nil
}

// age helpers -----------------------------------------------------------------

func recipientsOf(ms []Member) ([]age.Recipient, error) {
	out := make([]age.Recipient, 0, len(ms))
	for _, m := range ms {
		r, err := age.ParseHybridRecipient(m.Recipient)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func encrypt(plain []byte, recipients []age.Recipient) ([]byte, error) {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recipients...)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// maxPlain bounds what a single object may decrypt to.
const maxPlain = maxFileBytes + 64*1024

func decrypt(cipher []byte, id age.Identity) ([]byte, error) {
	r, err := age.Decrypt(bytes.NewReader(cipher), id)
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(io.LimitReader(r, maxPlain+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxPlain {
		return nil, errors.New("object decrypts to more than the size limit")
	}
	return out, nil
}

// isNotRecipient reports whether a decryption failed because this machine's
// key is not among the file's recipients.
func isNotRecipient(err error) bool {
	var nm *age.NoIdentityMatchError
	return errors.As(err, &nm)
}
