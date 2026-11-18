package pathprobe

// matcher finds every pattern that occurs in a string, in one pass
// (Aho-Corasick over bytes). Packs generated from Nuclei templates hold
// thousands of patterns; a loop over strings.Contains would scan the request
// once per pattern.
type matcher struct {
	next   []map[byte]int32 // goto function; state 0 is the root
	fail   []int32
	output [][]int32 // pattern indices ending at each state (including via fail links)
}

func newMatcher(patterns []string) *matcher {
	m := &matcher{next: []map[byte]int32{{}}, fail: []int32{0}, output: [][]int32{nil}}
	for i, p := range patterns {
		s := int32(0)
		for j := 0; j < len(p); j++ {
			c := p[j]
			n, ok := m.next[s][c]
			if !ok {
				n = int32(len(m.next))
				m.next = append(m.next, map[byte]int32{})
				m.fail = append(m.fail, 0)
				m.output = append(m.output, nil)
				m.next[s][c] = n
			}
			s = n
		}
		m.output[s] = append(m.output[s], int32(i))
	}
	// Breadth-first: fail links and inherited outputs.
	queue := make([]int32, 0, len(m.next))
	for _, n := range m.next[0] {
		queue = append(queue, n)
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for c, n := range m.next[s] {
			queue = append(queue, n)
			f := m.fail[s]
			for f != 0 {
				if _, ok := m.next[f][c]; ok {
					break
				}
				f = m.fail[f]
			}
			if t, ok := m.next[f][c]; ok && t != n {
				m.fail[n] = t
			}
			m.output[n] = append(m.output[n], m.output[m.fail[n]]...)
		}
	}
	return m
}

// find calls hit for every pattern index found in s (possibly repeated).
func (m *matcher) find(s string, hit func(int)) {
	st := int32(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		for {
			if n, ok := m.next[st][c]; ok {
				st = n
				break
			}
			if st == 0 {
				break
			}
			st = m.fail[st]
		}
		for _, p := range m.output[st] {
			hit(int(p))
		}
	}
}
