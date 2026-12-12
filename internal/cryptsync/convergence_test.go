package cryptsync

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noaahh/engram/internal/fsutil"
)

var (
	longName = "Notes/" + strings.Repeat("ü", 116) + ".md"
	longPath = "Deep/" + strings.Repeat("d", 200) + "/" + strings.Repeat("e", 200) + "/" + strings.Repeat("f", 200) + "/" +
		strings.Repeat("g", 30) + ".md"
	convergenceNames = []string{
		"Notes/A.md", "Notes/a.md", "Notes/B.md", "Projects/C.md", "projects/D.md",
		"E.md", "Notes/Sub/F.md", "Notes/Über.md", "Notes/Sub/G.md", "Empty.md", "Notes/Empty2.md",
		"Ideas", "Ideas/first.md", "Deferred/note.md", longName, longPath,
	}
	hookSteps = []string{"apply-after-copies", "apply-after-writes", "pull-before-state", "pull-after-state",
		"push-after-encrypt", "push-after-commit", "push-after-push"}
)

func tokens(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "tok-") {
			out = append(out, line)
		}
	}
	return out
}

func allTokens(files map[string]string) map[string]bool {
	out := map[string]bool{}
	for _, s := range files {
		for _, x := range tokens(s) {
			out[x] = true
		}
	}
	return out
}

func trashTokens(vault string) map[string]bool {
	out := map[string]bool{}
	filepath.WalkDir(filepath.Join(vault, ".trash"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, err := os.ReadFile(p); err == nil {
				for _, x := range tokens(string(b)) {
					out[x] = true
				}
			}
		}
		return nil
	})
	return out
}

// keyed compares vaults the way the file system does: on a case-insensitive
// one, two machines may spell a folder differently on disk for the same
// logical path.
func keyed(files map[string]string, ci bool) map[string]string {
	if !ci {
		return files
	}
	out := map[string]string{}
	for p, s := range files {
		out[fold(p)] = s
	}
	return out
}

func keyedPath(p string, ci bool) string {
	if ci {
		return fold(p)
	}
	return p
}

// isCopyOf reports whether p is one of the names or a conflict copy of
// one, with case folded. Even on a case-sensitive file system engram takes
// a name that differs only in case from a missing note's for that note (a
// rename of the case), and a merge keeps the local version as a conflict
// copy named after the note's remote spelling, so names that differ only
// in case are one note's names here as on a case-insensitive one.
func isCopyOf(p string, names map[string]bool) bool {
	folded := map[string]bool{}
	for n := range names {
		folded[fold(n)] = true
	}
	return folded[fold(p)] || isConflictCopyOf(fold(p), folded)
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return def
}

// writable tells whether a file can be written at rel without turning a
// file into a folder or the other way round, and without walking through a
// symlink folder.
func writable(m *machine, rel string) bool {
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		if st, err := os.Lstat(filepath.Join(m.vault, filepath.Join(parts[:i]...))); err == nil {
			if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
				return false
			}
		}
	}
	st, err := os.Lstat(filepath.Join(m.vault, filepath.FromSlash(rel)))
	return err != nil || (!st.IsDir() && st.Mode()&os.ModeSymlink == 0)
}

// Four machines, and up to two more that are added, removed, removed and
// added again, make random creates, appends, rewrites, renames (of files,
// of folders, and in case only), deletes, duplicate contents, empty files,
// file-versus-folder clashes, near-limit paths and deferred files (under a
// temporary symlink folder). They face hand edits during a sync, crashes at
// every step, notes left aside, two processes syncing at once, membership
// changes, membership changes made concurrently on two branches, a host
// that moves the branch back, and a host that replaces the history with an
// unrelated one.
//
// After every step, whatever it returned:
//   - every error is one of the stop conditions the documentation lists;
//   - no token written is missing from the union of the active vaults,
//     their trash and the remote head, unless a user deleted or rewrote it
//     or only a removed member held it;
//   - a file that disappears from a machine was deleted or renamed by a
//     user, or renamed by engram into a conflict copy with its bytes.
//
// At the end every machine syncs until nothing changes. Then all vaults
// and the decrypted remote are identical; every token not deleted or
// rewritten by a user is in them, at a path a user gave the note it was
// written to or in a conflict copy of one; no deferrals or files left aside
// remain; and every object and the members file are encrypted to exactly
// the final members.
//
// ENGRAM_CONVERGENCE_SEEDS, ENGRAM_CONVERGENCE_FIRST and
// ENGRAM_CONVERGENCE_STEPS set how many seeds run, the first one, and the
// steps per seed; ENGRAM_CONVERGENCE_SKIP lists operations to leave out.
func TestRandomOperationsConvergeWithoutLosingText(t *testing.T) {
	t.Parallel()
	seeds := envInt("ENGRAM_CONVERGENCE_SEEDS", 3)
	first := envInt("ENGRAM_CONVERGENCE_FIRST", 0)
	steps := envInt("ENGRAM_CONVERGENCE_STEPS", 60)
	for seed := first; seed < first+seeds; seed++ {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			t.Parallel()
			convergence(t, int64(seed), steps)
		})
	}
}

// excuse records a user action that may make a path disappear: a delete
// (with the text the deleted version held) or a rename away.
type excuse struct {
	by     string
	rename bool
	toks   map[string]bool
}

type convRun struct {
	t          *testing.T
	rng        *rand.Rand
	tm         *team
	core       []*machine
	active     []*machine
	extras     []*machine
	nextExtra  int
	ci         bool
	outsideDir string
	deferredOn map[*machine]bool
	written    map[string]bool
	removed    map[string]bool
	exempt     map[string]bool
	excuses    map[string][]excuse
	lineage    map[string]map[string]bool // token -> keyed paths users gave its note
	blobToks   map[string]map[string]bool
	nextTok    int
	log        []string
	step       int
	final      bool
	stops      map[string]int
}

func (r *convRun) logf(f string, a ...any) {
	r.log = append(r.log, fmt.Sprintf("%d ", r.step)+fmt.Sprintf(f, a...))
}

func (r *convRun) fail(f string, a ...any) {
	r.t.Helper()
	tail := r.log
	if len(tail) > 300 {
		tail = tail[len(tail)-300:]
	}
	r.t.Fatalf("%s\n--- log (last %d) ---\n%s", fmt.Sprintf(f, a...), len(tail), strings.Join(tail, "\n"))
}

func (r *convRun) tok(p string) string {
	s := fmt.Sprintf("tok-%d", r.nextTok)
	r.nextTok++
	r.written[s] = true
	r.lineage[s] = map[string]bool{keyedPath(p, r.ci): true}
	return s
}

// follow records that the tokens in content now also live at p.
func (r *convRun) follow(content, p string) {
	for _, x := range tokens(content) {
		if r.lineage[x] == nil {
			r.lineage[x] = map[string]bool{}
		}
		r.lineage[x][keyedPath(p, r.ci)] = true
	}
}

func (r *convRun) pick(files map[string]string) string {
	var cur []string
	for p := range files {
		cur = append(cur, p)
	}
	sort.Strings(cur)
	if len(cur) == 0 {
		return ""
	}
	return cur[r.rng.Intn(len(cur))]
}

func (r *convRun) markGone(m *machine, p string, rename bool, content string) {
	toks := map[string]bool{}
	for _, x := range tokens(content) {
		toks[x] = true
	}
	k := keyedPath(p, r.ci)
	r.excuses[k] = append(r.excuses[k], excuse{by: m.name, rename: rename, toks: toks})
}

// settle drops the excuses of every path that exists on every active
// machine again once all of them hold the same base.
func (r *convRun) settle() {
	base := ""
	for i, m := range r.active {
		st, err := loadState(m.c.Dir())
		if err != nil || (i > 0 && st.Base != base) {
			return
		}
		base = st.Base
	}
	for k := range r.excuses {
		everywhere := true
		for _, m := range r.active {
			if _, ok := keyed(m.files(), r.ci)[k]; !ok {
				everywhere = false
				break
			}
		}
		if everywhere {
			delete(r.excuses, k)
		}
	}
}

// view is what m holds: its vault plus files moved aside during an
// interrupted step (put back by the next sync), by logical path.
func (r *convRun) view(m *machine) map[string]string {
	out := map[string]string{}
	for p, s := range m.files() {
		out[p] = s
	}
	root := asideRoot(m.vault)
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		parts := strings.SplitN(filepath.ToSlash(rel), "/", 2)
		if len(parts) == 2 {
			b, _ := os.ReadFile(p)
			out[parts[1]] = string(b)
		}
		return nil
	})
	if st, err := os.Lstat(filepath.Join(m.vault, "Deferred")); err == nil && st.Mode()&os.ModeSymlink != 0 {
		for p := range out {
			if strings.HasPrefix(p, "Deferred/") {
				delete(out, p)
			}
		}
	}
	return keyed(out, r.ci)
}

func (r *convRun) views() map[*machine]map[string]string {
	out := map[*machine]map[string]string{}
	for _, m := range r.active {
		out[m] = r.view(m)
	}
	return out
}

func subset(a, b map[string]bool) bool {
	for x := range a {
		if !b[x] {
			return false
		}
	}
	return true
}

var (
	conflictMarker = regexp.MustCompile(`\.conflict-([0-9]{8}-[0-9]{6}|file)(-[0-9]+)?`)
	// partialMarker is the start of a conflict tag that shortening cut.
	partialMarker = regexp.MustCompile(`\.(c|co|con|conf|confl|confli|conflic|conflict|conflict-[0-9-]*|conflict-f|conflict-fi|conflict-fil)?$`)
)

// isConflictCopyOf reports whether p is a conflict copy engram makes, maybe
// of a conflict copy, for a note at one of the paths in names. A long name
// is shortened, which can cut into an earlier conflict tag, and a long
// folder path cut, so those match by prefix.
func isConflictCopyOf(p string, names map[string]bool) bool {
	if !conflictMarker.MatchString(p) {
		return false
	}
	pd, pb := path.Split(p)
	ps := fsutil.Suffix(pb)
	// Every prefix of p's name that a conflict tag ends.
	var stems []string
	rest := strings.TrimSuffix(pb, ps)
	for {
		loc := conflictMarker.FindAllStringIndex(rest, -1)
		if len(loc) == 0 || loc[len(loc)-1][1] != len(rest) {
			break
		}
		rest = rest[:loc[len(loc)-1][0]]
		stems = append(stems, rest)
		if loc := partialMarker.FindStringIndex(rest); loc != nil && loc[0] > 0 {
			rest = rest[:loc[0]]
			stems = append(stems, rest)
		}
	}
	for n := range names {
		nd, nb := path.Split(n)
		ns := fsutil.Suffix(nb)
		nstem := strings.TrimSuffix(nb, ns)
		if !strings.HasPrefix(nd, pd) {
			continue
		}
		for _, st := range stems {
			if strings.HasPrefix(nstem, st) && (ps == ns || conflictMarker.MatchString(ns) || conflictMarker.MatchString(ps)) {
				return true
			}
		}
		if conflictMarker.ReplaceAllString(p, "") == conflictMarker.ReplaceAllString(n, "") {
			return true
		}
	}
	return false
}

// A conflict copy of a conflict copy of a long name is shortened into the
// earlier tag, which can leave part of it, or only its dot, in the name.
func TestConflictCopyOfShortenedName(t *testing.T) {
	t.Parallel()
	names := map[string]bool{longName: true}
	for _, keep := range []int{0, 1, 4, 10, 13} {
		stem := strings.TrimSuffix(path.Base(longName), ".md")
		first := stem + ".conflict-20260101-000000"
		cut := stem[:len(stem)-6] + first[len(stem):len(stem)+keep]
		p := "Notes/" + cut + ".conflict-20260101-000001.md"
		if !isConflictCopyOf(p, names) {
			t.Errorf("%q is not taken for a conflict copy of %s", p, longName)
		}
	}
	if isConflictCopyOf("Notes/Other.conflict-20260101-000001.md", names) {
		t.Error("a conflict copy of another note was taken for one of " + longName)
	}
}

// checkDeletes fails if a file m held before is gone without a user action
// that explains it.
func (r *convRun) checkDeletes(m *machine, before map[string]string, what string) {
	r.t.Helper()
	after := r.view(m)
	for p, content := range before {
		if _, still := after[p]; still {
			continue
		}
		ok := false
		vanished := map[string]bool{}
		for _, x := range tokens(content) {
			vanished[x] = true
		}
		kept := map[string]bool{}
		for x := range vanished {
			if !r.removed[x] {
				kept[x] = true
			}
		}
		for _, e := range r.excuses[p] {
			if e.rename || subset(kept, e.toks) {
				ok = true
				break
			}
		}
		// A rename on another machine moves the file, perhaps with that
		// machine's edits: its text turns up in a file new or changed now.
		if len(vanished) > 0 {
			for ap, acontent := range after {
				if bc, was := before[ap]; was && bc == acontent {
					continue
				}
				toks := map[string]bool{}
				for _, x := range tokens(acontent) {
					toks[x] = true
				}
				if subset(vanished, toks) {
					ok = true
				}
			}
		}
		// Engram renames a file into a conflict copy next to it, bytes
		// intact, named in any case (see isCopyOf). The copy may be there
		// already: a sync cut short wrote it and the next one removes the
		// original.
		for ap, acontent := range after {
			if acontent == content && isConflictCopyOf(fold(ap), map[string]bool{fold(p): true}) {
				ok = true
			}
		}
		if !ok {
			r.fail("unexpected delete on %s during %s: %s (%q) vanished although no user action explains it (excuses %v)",
				m.name, what, p, content, r.excuses[p])
		}
	}
}

// remoteTokens reads the tokens of every object in the remote head that
// an active machine can decrypt.
func (r *convRun) remoteTokens() map[string]bool {
	out := map[string]bool{}
	head, err := exec.Command("git", "--git-dir", r.tm.bare, "rev-parse", "-q", "--verify", "main").Output()
	if err != nil {
		return out
	}
	ls, err := exec.Command("git", "--git-dir", r.tm.bare, "ls-tree", "-r", strings.TrimSpace(string(head))).Output()
	if err != nil {
		return out
	}
	var ids []*Identity
	for _, m := range r.active {
		if id, err := LoadIdentity(m.idPath); err == nil {
			ids = append(ids, id)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(string(ls)), "\n") {
		meta, path, ok := strings.Cut(line, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 || !strings.HasPrefix(path, "o/") {
			continue
		}
		oid := f[2]
		toks, seen := r.blobToks[oid]
		if !seen {
			raw, err := exec.Command("git", "--git-dir", r.tm.bare, "cat-file", "blob", oid).Output()
			if err != nil {
				continue
			}
			for _, id := range ids {
				if plain, err := decrypt(raw, id.age); err == nil {
					toks = map[string]bool{}
					for _, x := range tokens(string(plain)) {
						toks[x] = true
					}
					r.blobToks[oid] = toks
					break
				}
			}
		}
		for x := range toks {
			out[x] = true
		}
	}
	return out
}

func (r *convRun) checkTokens(what string) {
	r.t.Helper()
	union := r.remoteTokens()
	for _, m := range r.active {
		for x := range allTokens(m.files()) {
			union[x] = true
		}
		for x := range trashTokens(m.vault) {
			union[x] = true
		}
		for x := range allTokens(r.view(m)) {
			union[x] = true
		}
	}
	var lost []string
	for x := range r.written {
		if !union[x] && !r.removed[x] && !r.exempt[x] {
			lost = append(lost, x)
		}
	}
	if len(lost) > 0 {
		sort.Strings(lost)
		var where []string
		for _, x := range lost {
			where = append(where, fmt.Sprintf("%s written at %v", x, keys(r.lineage[x])))
		}
		r.fail("after %s: tokens lost from every vault, trash and the remote: %v", what, where)
	}
}

func isExtra(r *convRun, m *machine) bool { return slices.Contains(r.extras, m) }

// expect fails unless err is nil or one of the documented stop conditions.
// A crash the test injected, a lock held by the other process of the
// two-process step, and a push that kept being rejected are transient.
func (r *convRun) expect(m *machine, what string, err error) {
	r.t.Helper()
	if err == nil {
		return
	}
	var nm *NotMemberError
	s := err.Error()
	kind := ""
	switch {
	case strings.Contains(s, "simulated crash"):
		kind = "crash"
	case errors.Is(err, errBusy):
		kind = "busy"
	case strings.Contains(s, "push rejected repeatedly"):
		kind = "rejected"
	case errors.Is(err, ErrChanged):
		kind = "file changed during sync"
	case strings.Contains(s, "more than the limit of"):
		kind = "deferral bound"
	case errors.As(err, &nm) && (isExtra(r, m) || !r.final):
		// A machine whose addition is on commits the host dropped, until
		// a machine that has them publishes again.
		kind = "key cannot read the remote"
	default:
		r.fail("%s %s: error outside the documented stop conditions: %v", m.name, what, err)
	}
	r.stops[kind]++
}

func (r *convRun) trySync(m *machine, what string) error {
	before := r.view(m)
	res, err := m.c.Sync()
	r.logf("%s %s: err=%v warn=%d conflicts=%d", m.name, what, err, len(res.Warnings), len(res.Conflicts))
	r.expect(m, what, err)
	r.checkDeletes(m, before, what)
	return err
}

func (r *convRun) clearDeferralObstacles() {
	for m := range r.deferredOn {
		p := filepath.Join(m.vault, "Deferred")
		if st, err := os.Lstat(p); err == nil && st.Mode()&os.ModeSymlink != 0 {
			os.Remove(p)
		}
		delete(r.deferredOn, m)
	}
}

// drop takes a removed extra machine out of the active set; text only it
// held is exempt from the token checks from now on.
func (r *convRun) drop(eve *machine) {
	elsewhere := map[string]bool{}
	for _, o := range r.active {
		if o != eve {
			for x := range allTokens(r.view(o)) {
				elsewhere[x] = true
			}
			for x := range trashTokens(o.vault) {
				elsewhere[x] = true
			}
		}
	}
	for x := range r.written {
		if !elsewhere[x] {
			r.exempt[x] = true
		}
	}
	r.active = slices.DeleteFunc(slices.Clone(r.active), func(o *machine) bool { return o == eve })
	r.extras = slices.DeleteFunc(slices.Clone(r.extras), func(o *machine) bool { return o == eve })
	delete(r.deferredOn, eve)
}

// memberOp makes m add a new machine (which joins at once) or remove an
// extra one, as the random draw and the slots allow. Only the four first
// machines change the members: they keep syncing, so a change of theirs
// that the host drops is published again. A change made by a machine that
// is removed before it syncs again is lost with the host's rollback, which
// the threat model leaves out.
func (r *convRun) memberOp(m *machine, add bool) {
	switch {
	case add && len(r.extras) < 2:
		r.nextExtra++
		eve := r.tm.newMachine(fmt.Sprintf("eve%d", r.nextExtra))
		mem := eve.member(r.t)
		if _, _, err := m.c.Add(mem.Recipient, mem.Label); err != nil {
			r.logf("%s add %s: %v", m.name, eve.name, err)
			r.expect(m, "add", err)
			return
		}
		_, _, err := eve.c.Join(r.tm.bare, true)
		r.logf("%s added %s; join: %v", m.name, eve.name, err)
		if err == nil {
			r.extras = append(r.extras, eve)
			r.active = append(r.active, eve)
		}
	case !add && len(r.extras) > 0:
		eve := r.extras[r.rng.Intn(len(r.extras))]
		if eve == m {
			return
		}
		if _, _, err := m.c.Remove(eve.member(r.t).Recipient); err != nil {
			r.logf("%s remove %s: %v", m.name, eve.name, err)
			if !strings.Contains(err.Error(), "no member has") && !strings.Contains(err.Error(), "nothing to remove") {
				// Not known here: added on a branch this machine has not seen.
				r.expect(m, "remove", err)
			}
			return
		}
		r.drop(eve)
		r.logf("%s removed %s", m.name, eve.name)
	}
}

func convergence(t *testing.T, seed int64, steps int) {
	tm := newTeam(t)
	outside := filepath.Join(tm.tmp, "outside-defer")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	r := &convRun{
		t:          t,
		rng:        rand.New(rand.NewSource(seed)),
		tm:         tm,
		outsideDir: outside,
		deferredOn: map[*machine]bool{},
		written:    map[string]bool{"tok-0": true},
		removed:    map[string]bool{},
		exempt:     map[string]bool{},
		excuses:    map[string][]excuse{},
		lineage:    map[string]map[string]bool{},
		blobToks:   map[string]map[string]bool{},
		stops:      map[string]int{},
		nextTok:    1,
	}
	alice := tm.founder("alice", map[string]string{"Notes/A.md": "tok-0\n"})
	r.ci = alice.c.caseInsensitive()
	r.lineage["tok-0"] = map[string]bool{keyedPath("Notes/A.md", r.ci): true}
	bob := tm.join(alice, "bob")
	carol := tm.join(alice, "carol")
	dave := tm.join(alice, "dave")
	r.core = []*machine{alice, bob, carol, dave}
	r.active = slices.Clone(r.core)
	for _, m := range r.active {
		m.sync(t)
	}
	// floor is the oldest commit the host moves back to: older ones would
	// predate members the test set up.
	floor := tm.head()
	since := func() int {
		n, _ := strconv.Atoi(runGit(t, "", "--git-dir", tm.bare, "rev-list", "--count", "--first-parent", floor+"..main"))
		return n
	}

	ops := []string{
		"append", "append", "append", "rewrite", "create", "create", "dupe", "empty",
		"delete", "rename", "caserename", "dirrename",
		"sync", "sync", "sync", "sync", "sync",
		"editsync", "crashsync", "aside", "twoproc",
		"deferblock", "deferunblock",
		"addmember", "removemember", "readdmember", "concmembers",
		"rollback", "replace",
	}
	if skip := os.Getenv("ENGRAM_CONVERGENCE_SKIP"); skip != "" {
		ops = slices.DeleteFunc(ops, func(o string) bool { return slices.Contains(strings.Split(skip, ","), o) })
	}
	name := func() string { return convergenceNames[r.rng.Intn(len(convergenceNames))] }
	for r.step = 0; r.step < steps; r.step++ {
		m := r.active[r.rng.Intn(len(r.active))]
		files := m.files()
		op := ops[r.rng.Intn(len(ops))]
		p := r.pick(files)
		before := r.views()
		switch {
		case op == "append" && p != "":
			m.write(p, files[p]+r.tok(p)+"\n")
			r.logf("%s append %s", m.name, p)
		case op == "rewrite" && p != "":
			for _, x := range tokens(files[p]) {
				r.removed[x] = true
			}
			m.write(p, r.tok(p)+"\n")
			r.logf("%s rewrite %s", m.name, p)
		case op == "create":
			q := name()
			if !writable(m, q) {
				break
			}
			if old, err := os.ReadFile(filepath.Join(m.vault, q)); err == nil {
				m.write(q, string(old)+r.tok(q)+"\n")
			} else {
				m.write(q, r.tok(q)+"\n")
			}
			r.logf("%s create %s", m.name, q)
		case op == "dupe" && p != "":
			if q := name(); writable(m, q) && !fileExists(filepath.Join(m.vault, q)) {
				m.write(q, files[p])
				r.follow(files[p], q)
				r.logf("%s dupe %s -> %s", m.name, p, q)
			}
		case op == "empty":
			if q := name(); writable(m, q) && !fileExists(filepath.Join(m.vault, q)) {
				m.write(q, "")
				r.logf("%s empty %s", m.name, q)
			}
		case op == "delete" && p != "":
			for _, x := range tokens(files[p]) {
				r.removed[x] = true
			}
			r.markGone(m, p, false, files[p])
			m.remove(p)
			r.logf("%s delete %s", m.name, p)
		case op == "rename" && p != "":
			q := name()
			if _, taken := files[q]; !taken && writable(m, q) && !fileExists(filepath.Join(m.vault, q)) {
				r.markGone(m, p, true, files[p])
				r.markGone(m, q, true, files[p])
				r.follow(files[p], q)
				m.rename(p, q)
				r.logf("%s rename %s %s", m.name, p, q)
			}
		case op == "caserename" && p != "":
			dir, base := filepath.Split(p)
			ru := []rune(base)
			q := dir + strings.ToUpper(string(ru[:1])) + string(ru[1:])
			if q == p {
				q = dir + strings.ToLower(string(ru[:1])) + string(ru[1:])
			}
			if _, taken := files[q]; q != p && !taken {
				r.markGone(m, p, true, files[p])
				r.markGone(m, q, true, files[p])
				r.follow(files[p], q)
				// Through a short hidden name: the name with a suffix may
				// pass the 255 bytes ext4 allows for one name.
				m.rename(p, dir+".tmp-case")
				m.rename(dir+".tmp-case", q)
				r.logf("%s caserename %s %s", m.name, p, q)
			}
		case op == "dirrename" && p != "" && strings.Contains(p, "/"):
			dir := strings.Split(p, "/")[0]
			to := map[string]string{"Notes": "Archive", "Projects": "Notes", "projects": "Projects", "Archive": "Notes"}[dir]
			if to != "" && !fileExists(filepath.Join(m.vault, to)) {
				for fp, s := range files {
					if strings.HasPrefix(fp, dir+"/") {
						q := to + strings.TrimPrefix(fp, dir)
						r.markGone(m, fp, true, s)
						r.markGone(m, q, true, s)
						r.follow(s, q)
					}
				}
				os.Rename(filepath.Join(m.vault, dir), filepath.Join(m.vault, to))
				r.logf("%s dirrename %s %s", m.name, dir, to)
			}
		case op == "deferblock" && m != alice && !r.deferredOn[m]:
			dp := filepath.Join(m.vault, "Deferred")
			if !fileExists(dp) {
				if err := os.Symlink(r.outsideDir, dp); err == nil {
					r.deferredOn[m] = true
					r.logf("%s symlinked Deferred -> outside", m.name)
				}
			}
		case op == "deferunblock" && r.deferredOn[m]:
			os.Remove(filepath.Join(m.vault, "Deferred"))
			delete(r.deferredOn, m)
			r.logf("%s removed Deferred symlink", m.name)
		case op == "editsync":
			at := hookSteps[r.rng.Intn(len(hookSteps))]
			fired := false
			m.c.Hook = func(s string) error {
				if s == at && !fired {
					fired = true
					fs := m.files()
					if q := r.pick(fs); q != "" {
						m.write(q, fs[q]+r.tok(q)+"\n")
						r.logf("%s   hand edit %s during %s", m.name, q, s)
					}
				}
				return nil
			}
			r.trySync(m, "editsync@"+at)
			m.c.Hook = nil
		case op == "crashsync":
			at := hookSteps[r.rng.Intn(len(hookSteps))]
			m.c.Hook = func(s string) error {
				if s == at {
					return errors.New("simulated crash at " + s)
				}
				return nil
			}
			_, err := m.c.Sync()
			m.c.Hook = nil
			m.reload()
			r.logf("%s crashsync at %s: %v", m.name, at, err)
			r.expect(m, "crashsync", err)
		case op == "aside" && p != "":
			dest := filepath.Join(asideRoot(m.vault), fmt.Sprintf("%d-%s", 1000+r.step, "abcdef01"), filepath.FromSlash(p))
			os.MkdirAll(filepath.Dir(dest), 0o700)
			if err := os.Rename(filepath.Join(m.vault, filepath.FromSlash(p)), dest); err != nil {
				break
			}
			saved := r.rng.Intn(2) == 0
			if saved {
				m.write(p, files[p]+r.tok(p)+"\n")
			}
			m.reload()
			r.logf("%s aside %s (hand save %v)", m.name, p, saved)
			r.trySync(m, "sync after aside")
		case op == "twoproc":
			cfg := *m.cfg
			other := New(&cfg, &sync.Mutex{}, nil)
			var wg sync.WaitGroup
			var e1, e2 error
			wg.Add(2)
			go func() { defer wg.Done(); _, e1 = m.c.Sync() }()
			go func() { defer wg.Done(); _, e2 = other.Sync() }()
			if p != "" {
				m.write(p, files[p]+r.tok(p)+"\n")
			}
			wg.Wait()
			r.logf("%s twoproc: %v / %v", m.name, e1, e2)
			r.expect(m, "twoproc", e1)
			r.expect(m, "twoproc", e2)
		case op == "addmember" && !isExtra(r, m):
			r.memberOp(m, true)
		case op == "removemember" && !isExtra(r, m):
			r.memberOp(m, false)
		case op == "readdmember" && len(r.extras) > 0 && !isExtra(r, m):
			eve := r.extras[r.rng.Intn(len(r.extras))]
			if eve == m {
				break
			}
			mem := eve.member(t)
			_, _, err := m.c.Remove(mem.Recipient)
			if err != nil && (strings.Contains(err.Error(), "no member has") || strings.Contains(err.Error(), "nothing to remove")) {
				break // added on a branch this machine has not seen
			}
			r.expect(m, "remove to add again", err)
			if err == nil {
				_, _, err = m.c.Add(mem.Recipient, mem.Label)
				r.expect(m, "add again", err)
			}
			r.logf("%s removed and added %s again: %v", m.name, eve.name, err)
		case op == "concmembers" && !isExtra(r, m):
			// Two machines change the members on two branches: the host
			// drops the first change, the second lands on the old head, and
			// the first machine merges them on its next sync.
			var others []*machine
			for _, o := range r.core {
				if o != m {
					others = append(others, o)
				}
			}
			o := others[r.rng.Intn(len(others))]
			old := tm.head()
			r.memberOp(m, r.rng.Intn(2) == 0)
			if tm.head() == old {
				break
			}
			tm.rollback(old)
			if writable(o, "Notes/Conc.md") {
				prev, _ := os.ReadFile(filepath.Join(o.vault, "Notes", "Conc.md"))
				o.write("Notes/Conc.md", string(prev)+r.tok("Notes/Conc.md")+"\n")
			}
			r.memberOp(o, r.rng.Intn(2) == 0)
			r.trySync(o, "sync on the other branch")
			r.logf("%s and %s changed members on two branches from %s", m.name, o.name, short(old))
		case op == "rollback":
			n := since()
			if n < 1 {
				break
			}
			k := 1 + r.rng.Intn(min(3, n))
			old := runGit(t, "", "--git-dir", tm.bare, "rev-parse", fmt.Sprintf("main~%d", k))
			tm.rollback(old)
			r.logf("host moves main back %d commits to %s", k, short(old))
		case op == "replace":
			k := r.rng.Intn(min(3, since()+1))
			tree := runGit(t, "", "--git-dir", tm.bare, "rev-parse", fmt.Sprintf("main~%d^{tree}", k))
			commit, err := (&repo{dir: tm.bare}).commitTree(tree, "")
			if err != nil {
				t.Fatal(err)
			}
			tm.rollback(commit)
			floor = commit
			r.logf("host replaces the history with one parentless commit of main~%d's tree", k)
		default:
			r.trySync(m, "sync")
		}
		for o, b := range before {
			if slices.Contains(r.active, o) {
				r.checkDeletes(o, b, op)
			}
		}
		r.checkTokens(op)
		r.settle()
		if os.Getenv("ENGRAM_CONVERGENCE_TRACE") != "" {
			r.trace()
		}
	}

	// Clear the deferral symlinks and sync every machine until nothing
	// changes.
	r.clearDeferralObstacles()
	r.final = true
	var last string
	converged := false
	var final map[string]string
	for round := 0; round < 12 && !converged; round++ {
		clean := true
		var outside []*machine
		for _, m := range slices.Clone(r.active) {
			if err := r.trySync(m, "final sync"); err != nil {
				clean, last = false, fmt.Sprintf("%s: %v", m.name, err)
				var nm *NotMemberError
				if errors.As(err, &nm) {
					outside = append(outside, m)
				}
			}
			r.checkTokens("final sync")
			r.settle()
			if os.Getenv("ENGRAM_CONVERGENCE_TRACE") != "" {
				r.trace()
			}
		}
		// An added machine that a merge without common history dropped
		// is added again, as the warning says.
		if round > 0 {
			ms := tm.readHead(t, alice).members
			for _, eve := range outside {
				mem := eve.member(t)
				if !containsRecipient(ms, mem.Recipient) {
					_, _, err := alice.c.Add(mem.Recipient, mem.Label)
					r.logf("alice adds %s again: %v", eve.name, err)
					r.expect(alice, "add again", err)
					r.stops["added again after a replaced history"]++
				}
			}
		}
		if !clean {
			continue
		}
		final = keyed(r.active[0].files(), r.ci)
		ok := true
		for _, m := range r.active[1:] {
			if !mapsEqual(final, keyed(m.files(), r.ci)) {
				ok, last = false, "vaults differ: "+r.active[0].name+" vs "+m.name
			}
		}
		if ok && !mapsEqual(final, keyed(tm.decryptHead(t, r.active[0]), r.ci)) {
			ok, last = false, "the remote differs from the vaults"
		}
		for _, m := range r.active {
			if !ok {
				break
			}
			st, err := loadState(m.c.Dir())
			switch {
			case err != nil:
				ok, last = false, fmt.Sprintf("%s loadState: %v", m.name, err)
			case m.pending(t) != 0:
				ok, last = false, m.name+" has pending changes"
			case len(st.Deferred) != 0:
				ok, last = false, fmt.Sprintf("%s has deferrals %v", m.name, st.Deferred)
			case st.Base != tm.head():
				ok, last = false, m.name+" is not on the remote head"
			}
			if entries, _ := os.ReadDir(asideRoot(m.vault)); len(entries) > 0 {
				ok, last = false, m.name+" has files left aside"
			}
		}
		converged = ok
	}
	if !converged {
		var dumps []string
		for _, m := range r.active {
			st, _ := loadState(m.c.Dir())
			dumps = append(dumps, fmt.Sprintf("%s (deferred=%v base=%s):\n%s", m.name, st.Deferred, short(st.Base), dump(m.files())))
		}
		r.fail("no convergence: %s\n%s", last, strings.Join(dumps, "---\n"))
	}
	for range 2 {
		for _, m := range r.active {
			if _, err := m.c.Sync(); err != nil {
				r.fail("stability sync %s: %v", m.name, err)
			}
		}
	}
	if again := keyed(r.active[0].files(), r.ci); !mapsEqual(final, again) {
		r.fail("vault changed after convergence:\n%s---\n%s", dump(final), dump(again))
	}
	if got, want := tm.readHead(t, alice).members, members(t, r.active...); setDigest(got) != setDigest(want) {
		var g []string
		for _, x := range got {
			g = append(g, x.Label)
		}
		r.fail("the remote lists the members %v, but the active machines are %v", g, labels(r.active))
	}
	r.tm.checkEncryptedToExactly(t, r.active...)
	// Every token not deleted or rewritten is in the vaults, at a path a
	// user gave its note or in a conflict copy of one.
	at := map[string][]string{}
	for p, s := range final {
		for _, x := range tokens(s) {
			at[x] = append(at[x], p)
		}
	}
	for x := range r.written {
		if r.removed[x] || r.exempt[x] {
			continue
		}
		ps := at[x]
		if len(ps) == 0 {
			r.fail("token %s is in no vault after convergence (it was written at %v)", x, keys(r.lineage[x]))
		}
		good := false
		for _, p := range ps {
			if isCopyOf(p, r.lineage[x]) {
				good = true
			}
		}
		if !good {
			r.fail("token %s is at %v, not at a path its note had (%v) or a conflict copy of one", x, ps, keys(r.lineage[x]))
		}
	}
	var seen []string
	for s, n := range r.stops {
		seen = append(seen, fmt.Sprintf("%s=%d", s, n))
	}
	sort.Strings(seen)
	t.Logf("seed %d, %d steps, %d members at the end: stops seen: %s", seed, steps, len(r.active), strings.Join(seen, ", "))
}

// trace logs the members each machine and the remote head list.
func (r *convRun) trace() {
	var parts []string
	if tr, err := func() (tr *tree, err error) {
		id, _ := LoadIdentity(r.core[0].idPath)
		return (&Crypt{repo: &repo{dir: r.tm.bare}}).readTree(id, "main", nil)
	}(); err == nil {
		var g []string
		for _, x := range tr.members {
			g = append(g, x.Label)
		}
		sort.Strings(g)
		parts = append(parts, fmt.Sprintf("head=%s %v", short(r.tm.head()), g))
	}
	for _, m := range r.active {
		st, err := loadState(m.c.Dir())
		if err != nil {
			continue
		}
		var g, tg []string
		for _, x := range st.members() {
			g = append(g, x.Label)
		}
		for _, x := range st.treeMembers() {
			tg = append(tg, x.Label)
		}
		parts = append(parts, fmt.Sprintf("%s base=%s %v tree=%v", m.name, short(st.Base), g, tg))
	}
	r.logf("  trace %s", strings.Join(parts, " | "))
}

func labels(ms []*machine) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.name)
	}
	return out
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Kill -9 a real sync process at a random moment while it overwrites notes,
// with a concurrent editor saving notes by hand, then verify convergence,
// nothing left aside, and no lost tokens.
//
// ENGRAM_REVIEW_KILLS (iterations, default 2), ENGRAM_REVIEW_KILL_NOTES (default 80).
func TestKillDuringApplyWithHandSaves(t *testing.T) {
	t.Parallel()
	iters := envInt("ENGRAM_REVIEW_KILLS", 2)
	notes := envInt("ENGRAM_REVIEW_KILL_NOTES", 80)
	for it := 0; it < iters; it++ {
		t.Run(fmt.Sprintf("iter-%d", it), func(t *testing.T) {
			t.Parallel()
			killOnce(t, int64(it), notes)
		})
	}
}

func killOnce(t *testing.T, seed int64, notes int) {
	rng := rand.New(rand.NewSource(seed))
	tm := newTeam(t)
	alice, bob := tm.pair()
	name := func(i int) string { return fmt.Sprintf("Notes/N%03d.md", i) }
	written := map[string]bool{}
	n := 0
	tok := func(who string) string {
		n++
		s := fmt.Sprintf("tok-%s-%d", who, n)
		written[s] = true
		return s
	}
	for i := 0; i < notes; i++ {
		alice.write(name(i), tok("base")+"\n")
	}
	alice.sync(t)
	bob.sync(t)
	for i := 0; i < notes; i++ {
		alice.write(name(i), alice.read(t, name(i))+tok("alice")+"\n")
	}
	alice.sync(t)
	buffers := map[int]string{}
	for i := 0; i < notes; i += 10 {
		bob.write(name(i), bob.read(t, name(i))+tok("bob")+"\n")
	}
	for i := 0; i < notes; i++ {
		buffers[i] = bob.read(t, name(i))
	}

	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "ENGRAM_CRYPT_CRASH_AT=never", "ENGRAM_CRYPT_VAULT="+bob.vault,
		"ENGRAM_CRYPT_IDENTITY="+bob.idPath, "ENGRAM_CRYPT_OP=sync")
	var childOut strings.Builder
	cmd.Stdout, cmd.Stderr = &childOut, &childOut
	delay := time.Duration(envInt("ENGRAM_REVIEW_KILL_MIN_MS", 20)+rng.Intn(envInt("ENGRAM_REVIEW_KILL_SPAN_MS", 300))) * time.Millisecond
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	editMin := envInt("ENGRAM_REVIEW_KILL_EDIT_MS", 40)
	wg.Add(1)
	go func() {
		defer wg.Done()
		r := rand.New(rand.NewSource(seed + 1000))
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Duration(editMin+r.Intn(editMin+1)) * time.Millisecond):
			}
			if editMin == 0 {
				continue
			}
			i := r.Intn(notes)
			p := filepath.Join(bob.vault, filepath.FromSlash(name(i)))
			mu.Lock()
			if cur, err := os.ReadFile(p); err == nil {
				buffers[i] = string(cur)
			}
			buf := buffers[i] + tok("hand") + "\n"
			buffers[i] = buf
			mu.Unlock()
			if r.Intn(2) == 0 {
				tmp := filepath.Join(filepath.Dir(p), ".editor-tmp")
				os.WriteFile(tmp, []byte(buf), 0o644)
				os.Rename(tmp, p)
			} else {
				os.WriteFile(p, []byte(buf), 0o644)
			}
		}
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(delay):
		cmd.Process.Kill()
		<-done
	}
	close(stop)
	wg.Wait()

	bob.reload()
	for round := 0; round < 4; round++ {
		for _, m := range []*machine{bob, alice} {
			_, _ = m.c.Sync()
		}
	}
	sameFiles(t, alice, bob)
	afiles := 0
	filepath.WalkDir(asideRoot(bob.vault), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			afiles++
		}
		return nil
	})
	if afiles > 0 {
		t.Fatalf("%d files left aside after recovery", afiles)
	}
	have := allTokens(bob.files())
	for x := range trashTokens(bob.vault) {
		have[x] = true
	}
	var lost []string
	for x := range written {
		if !have[x] {
			lost = append(lost, x)
		}
	}
	if len(lost) > 0 {
		sort.Strings(lost)
		t.Fatalf("lost %d tokens after a kill during apply: %v", len(lost), lost)
	}
}
