package cryptsync

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

// Several machines make random creates, edits, overwrites, deletes and
// renames, add and remove members and re-encrypt, with edits on other
// machines concurrent with removals and re-encryptions, and sync with
// crashes and rejected pushes in between. After every machine syncs until
// quiet, all vaults are equal, the decrypted remote equals them, every
// object at the remote head is encrypted to the newest vault key, and every
// text token ever written is in the vaults or was legitimately removed:
// every version of a note (path and content) it was seen in was changed,
// deleted or renamed away by a user, there or in the conflict copy a sync
// moved it to.
//
// ENGRAM_CONVERGE_SEEDS, ENGRAM_CONVERGE_SEED0 and ENGRAM_CONVERGE_STEPS
// set how many seeds run, the first seed and the steps per seed.
func TestRandomConvergence(t *testing.T) {
	seeds, first, steps := envInt("ENGRAM_CONVERGE_SEEDS", 2), envInt("ENGRAM_CONVERGE_SEED0", 1), envInt("ENGRAM_CONVERGE_STEPS", 30)
	for seed := first; seed < first+seeds; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			converge(t, uint64(seed), steps)
		})
	}
}

var tokenRE = regexp.MustCompile(`tok\d+_\d+`)

func converge(t *testing.T, seed uint64, steps int) {
	rng := rand.New(rand.NewPCG(seed, 7))
	tm := newTeam(t)
	paths := []string{"A.md", "B.md", "Notes/C.md", "Notes/D.md", "Notes/Deep/E.md", "Daily/F.md", "Attachments/g.txt"}
	n := 0
	written := []string{}
	token := func() string {
		n++
		tok := fmt.Sprintf("tok%d_%d", seed, n)
		written = append(written, tok)
		return tok
	}
	// seen and gone hold, per token, the versions (path and content) it
	// was seen in and those a user changed, deleted or renamed away.
	seen, gone := map[string]map[string]bool{}, map[string]map[string]bool{}
	record := func(into map[string]map[string]bool, p, content string) {
		for _, tok := range tokenRE.FindAllString(content, -1) {
			if into[tok] == nil {
				into[tok] = map[string]bool{}
			}
			into[tok][p+"\x00"+content] = true
		}
	}
	forget := func(m *machine, p string) { record(gone, p, m.read(p)) }
	var active []*machine
	observe := func() {
		for _, m := range active {
			for p, content := range m.files(t) {
				record(seen, p, content)
			}
		}
	}
	pick := func(m *machine) string {
		f := keys(m.files(t))
		if len(f) == 0 {
			return ""
		}
		return f[rng.IntN(len(f))]
	}
	edit := func(m *machine) {
		p := paths[rng.IntN(len(paths))]
		if rng.IntN(3) == 0 {
			if q := pick(m); q != "" {
				p = q
			}
		}
		old, content := m.read(p), token()+"\n"
		if old != "<missing>" && rng.IntN(2) == 0 {
			content = old + content
		}
		if old != "<missing>" {
			forget(m, p)
		}
		m.write(t, p, content)
		record(seen, p, content)
	}
	var midEdits int
	// concurrently runs f on m while some other machine (not not) edits
	// before f and during f's push.
	concurrently := func(m, not *machine, f func()) {
		var o *machine
		for _, x := range active {
			if x != m && x != not && rng.IntN(2) == 0 {
				o = x
			}
		}
		if o != nil && rng.IntN(2) == 0 {
			edit(o)
		}
		if o != nil && rng.IntN(2) == 0 {
			m.c.Hook = func(s string) error {
				if s == "push" {
					m.c.Hook = nil
					midEdits++
					edit(o)
					o.sync(t)
				}
				return nil
			}
		}
		f()
		m.c.Hook = nil
	}

	active = []*machine{tm.founder("m0", map[string]string{"A.md": token() + "\n"})}
	active = append(active, tm.join(active[0], "m1"), tm.join(active[0], "m2"))
	next := 3
	steps0 := []string{"mirror-out", "resolved", "merge", "mirror-in", "push"}
	var crashes, interferences, adds, removes, reencrypts int
	for step := 0; step < steps; step++ {
		observe()
		m := active[rng.IntN(len(active))]
		switch r := rng.IntN(100); {
		case r < 35:
			edit(m)
		case r < 45:
			if p := pick(m); p != "" {
				forget(m, p)
				removeFile(t, m, p)
			}
		case r < 53:
			if p, q := pick(m), paths[rng.IntN(len(paths))]; p != "" && p != q {
				if exists(m.path(q)) && !isFile(m.path(q)) || isFile(filepath.Dir(m.path(q))) {
					continue
				}
				if m.read(q) != "<missing>" {
					forget(m, q)
				}
				forget(m, p)
				record(seen, q, m.read(p))
				renameFile(t, m, p, q)
			}
		case r < 90:
			crashAt, other, midEdit := "", (*machine)(nil), false
			switch x := rng.IntN(10); {
			case x == 0:
				crashAt = steps0[rng.IntN(len(steps0))]
			case x == 1 && len(active) > 1:
				for other == nil || other == m {
					other = active[rng.IntN(len(active))]
				}
			case x == 2:
				midEdit = true
			}
			m.c.Hook = func(s string) error {
				switch {
				case s == crashAt:
					crashes++
					return errStop
				case s == "push" && other != nil:
					interferences++
					other.sync(t)
				case s == "merge" && midEdit:
					midEdits++
					edit(m)
				}
				return nil
			}
			_, err := m.c.Sync()
			m.c.Hook = nil
			if err != nil && (crashAt == "" || err != errStop) {
				t.Fatalf("seed %d step %d: %s sync: %v", seed, step, m.name, err)
			}
			if crashAt != "" {
				m.reload(false)
			}
		case r < 93:
			if len(active) < 5 {
				active = append(active, tm.join(m, fmt.Sprintf("m%d", next)))
				next++
				adds++
			}
		case r < 97:
			if len(active) > 2 {
				victim := m
				for victim == m {
					victim = active[rng.IntN(len(active))]
				}
				victim.sync(t)
				observe()
				concurrently(m, victim, func() {
					if _, _, err := m.c.Remove(victim.name); err != nil {
						t.Fatalf("seed %d: remove: %v", seed, err)
					}
				})
				active = slices.DeleteFunc(active, func(x *machine) bool { return x == victim })
				removes++
			}
		default:
			concurrently(m, nil, func() {
				if _, err := m.c.Reencrypt(); err != nil {
					t.Fatalf("seed %d: reencrypt: %v", seed, err)
				}
			})
			reencrypts++
		}
	}
	observe()

	for round := 0; ; round++ {
		if round == 10 {
			t.Fatalf("seed %d: no quiet round after 10", seed)
		}
		busy := false
		for _, m := range active {
			res := m.sync(t)
			busy = busy || res.Pushed || res.Changed
		}
		if !busy {
			break
		}
	}
	final := active[0].files(t)
	for _, m := range active[1:] {
		sameFiles(t, fmt.Sprintf("seed %d %s vs %s", seed, active[0].name, m.name), final, m.files(t))
	}
	kr := active[0].keyring(t)
	sameFiles(t, fmt.Sprintf("seed %d remote", seed), final, tm.remoteFiles(t, kr))
	for _, p := range strings.Fields(gitT(t, tm.bare, "ls-tree", "-r", "--name-only", "main")) {
		if !opens(gitBytes(t, tm.bare, "cat-file", "blob", "main:"+p), kr.newest()) {
			t.Errorf("seed %d: %s at the remote head is not encrypted to the newest key", seed, p)
		}
	}

	inVault := map[string]bool{}
	for _, s := range final {
		for _, tok := range tokenRE.FindAllString(s, -1) {
			inVault[tok] = true
		}
	}
	history := map[string]bool{}
	for _, line := range strings.Split(gitT(t, tm.bare, "rev-list", "--objects", "--all"), "\n") {
		sha, name, _ := strings.Cut(line, " ")
		if !strings.HasPrefix(name, "o/") || strings.Count(name, "/") != 2 {
			continue
		}
		if plain, err := decrypt(gitBytes(t, tm.bare, "cat-file", "blob", sha), kr.identities()...); err == nil {
			for _, tok := range tokenRE.FindAllString(string(plain), -1) {
				history[tok] = true
			}
		}
	}
	var lost, historyOnly []string
	removed := 0
	// A version a sync moved into a conflict copy is accounted for where
	// the copy went.
	accounted := func(tok, v string) bool {
		p, content, _ := strings.Cut(v, "\x00")
		prefix := strings.TrimSuffix(p, filepath.Ext(p)) + ".conflict-"
		for w := range gone[tok] {
			if q, wc, _ := strings.Cut(w, "\x00"); wc == content && (q == p || strings.HasPrefix(q, prefix)) {
				return true
			}
		}
		return false
	}
	for _, tok := range written {
		allGone := len(seen[tok]) > 0
		for v := range seen[tok] {
			allGone = allGone && accounted(tok, v)
		}
		switch {
		case inVault[tok]:
		case allGone:
			removed++
		case history[tok]:
			historyOnly = append(historyOnly, tok)
		default:
			lost = append(lost, tok)
		}
	}
	t.Logf("convergence seed=%d steps=%d machines=%d tokens=%d in_vault=%d user_removed=%d history_only=%d lost=%d crashes=%d interfering_pushes=%d mid_sync_edits=%d adds=%d removes=%d reencrypts=%d",
		seed, steps, len(active), len(written), len(inVault), removed, len(historyOnly), len(lost), crashes, interferences, midEdits, adds, removes, reencrypts)
	if len(lost) > 0 {
		t.Fatalf("seed %d: tokens lost: %v", seed, lost)
	}
	if len(historyOnly) > 0 {
		t.Errorf("seed %d: tokens only in history: %v", seed, historyOnly)
	}
}

func isFile(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular()
}
