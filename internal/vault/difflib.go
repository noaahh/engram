package vault

import "sort"

// closeMatches ports Python's difflib.get_close_matches(word, possibilities,
// n, cutoff): the candidates whose SequenceMatcher ratio against word is at
// least cutoff, best first, ties broken by the larger string.
func closeMatches(word string, possibilities []string, n int, cutoff float64) []string {
	type scored struct {
		score float64
		x     string
	}
	b := []rune(word)
	var result []scored
	for _, x := range possibilities {
		a := []rune(x)
		m := newMatcher(a, b)
		if m.realQuickRatio() >= cutoff && m.quickRatio() >= cutoff {
			if r := m.ratio(); r >= cutoff {
				result = append(result, scored{r, x})
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].score != result[j].score {
			return result[i].score > result[j].score
		}
		return result[i].x > result[j].x
	})
	if len(result) > n {
		result = result[:n]
	}
	out := make([]string, len(result))
	for i, r := range result {
		out[i] = r.x
	}
	return out
}

type matcher struct {
	a, b  []rune
	b2j   map[rune][]int
	bjunk map[rune]bool
}

func newMatcher(a, b []rune) *matcher {
	m := &matcher{a: a, b: b, b2j: map[rune][]int{}, bjunk: map[rune]bool{}}
	for i, r := range b {
		m.b2j[r] = append(m.b2j[r], i)
	}
	// The autojunk heuristic: in sequences of 200 or more, elements making up
	// more than 1% of the sequence are treated as popular and ignored.
	if n := len(b); n >= 200 {
		ntest := n/100 + 1
		for r, idx := range m.b2j {
			if len(idx) > ntest {
				delete(m.b2j, r)
			}
		}
	}
	return m
}

func (m *matcher) findLongestMatch(alo, ahi, blo, bhi int) (int, int, int) {
	besti, bestj, bestsize := alo, blo, 0
	j2len := map[int]int{}
	for i := alo; i < ahi; i++ {
		newj2len := map[int]int{}
		for _, j := range m.b2j[m.a[i]] {
			if j < blo {
				continue
			}
			if j >= bhi {
				break
			}
			k := j2len[j-1] + 1
			newj2len[j] = k
			if k > bestsize {
				besti, bestj, bestsize = i-k+1, j-k+1, k
			}
		}
		j2len = newj2len
	}
	// Extend over equal neighbours. With no isjunk function nothing is junk,
	// so popular elements extend a match too, as in CPython.
	for besti > alo && bestj > blo && !m.isBJunk(m.b[bestj-1]) && m.a[besti-1] == m.b[bestj-1] {
		besti, bestj, bestsize = besti-1, bestj-1, bestsize+1
	}
	for besti+bestsize < ahi && bestj+bestsize < bhi && !m.isBJunk(m.b[bestj+bestsize]) &&
		m.a[besti+bestsize] == m.b[bestj+bestsize] {
		bestsize++
	}
	return besti, bestj, bestsize
}

// isBJunk reports whether r is junk. Without an isjunk function nothing is.
func (m *matcher) isBJunk(r rune) bool { return m.bjunk[r] }

func (m *matcher) matchingBlocks() [][3]int {
	type span struct{ alo, ahi, blo, bhi int }
	queue := []span{{0, len(m.a), 0, len(m.b)}}
	var blocks [][3]int
	for len(queue) > 0 {
		s := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		i, j, k := m.findLongestMatch(s.alo, s.ahi, s.blo, s.bhi)
		if k > 0 {
			blocks = append(blocks, [3]int{i, j, k})
			if s.alo < i && s.blo < j {
				queue = append(queue, span{s.alo, i, s.blo, j})
			}
			if i+k < s.ahi && j+k < s.bhi {
				queue = append(queue, span{i + k, s.ahi, j + k, s.bhi})
			}
		}
	}
	sort.Slice(blocks, func(x, y int) bool {
		if blocks[x][0] != blocks[y][0] {
			return blocks[x][0] < blocks[y][0]
		}
		return blocks[x][1] < blocks[y][1]
	})
	return blocks
}

func ratioOf(matches, total int) float64 {
	if total == 0 {
		return 1.0
	}
	return 2.0 * float64(matches) / float64(total)
}

func (m *matcher) ratio() float64 {
	matches := 0
	for _, blk := range m.matchingBlocks() {
		matches += blk[2]
	}
	return ratioOf(matches, len(m.a)+len(m.b))
}

func (m *matcher) quickRatio() float64 {
	fullbcount := map[rune]int{}
	for _, r := range m.b {
		fullbcount[r]++
	}
	avail := map[rune]int{}
	matches := 0
	for _, r := range m.a {
		n, ok := avail[r]
		if !ok {
			n = fullbcount[r]
		}
		avail[r] = n - 1
		if n > 0 {
			matches++
		}
	}
	return ratioOf(matches, len(m.a)+len(m.b))
}

func (m *matcher) realQuickRatio() float64 {
	la, lb := len(m.a), len(m.b)
	return ratioOf(min(la, lb), la+lb)
}
