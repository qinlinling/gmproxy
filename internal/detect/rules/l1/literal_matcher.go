package l1

// literalAnyMatcher is a deterministic Aho-Corasick prefilter for literal
// needles. It reports only whether any needle occurs; the original bounded
// string scan remains the source of truth for hit windows.
type literalAnyMatcher struct {
	state [][256]uint32
	fail  []uint32
	term  []bool
}

func newLiteralAnyMatcher(needles []string) literalAnyMatcher {
	m := literalAnyMatcher{
		state: make([][256]uint32, 1),
		fail:  make([]uint32, 1),
		term:  make([]bool, 1),
	}
	for _, needle := range needles {
		if needle == "" {
			m.term[0] = true
			continue
		}
		current := uint32(0)
		for i := 0; i < len(needle); i++ {
			c := needle[i]
			next := m.state[current][c]
			if next == 0 {
				next = uint32(len(m.state))
				m.state = append(m.state, [256]uint32{})
				m.fail = append(m.fail, 0)
				m.term = append(m.term, false)
				m.state[current][c] = next
			}
			current = next
		}
		m.term[current] = true
	}

	queue := make([]uint32, 0, len(m.state))
	for c := 0; c < 256; c++ {
		next := m.state[0][uint8(c)]
		if next != 0 {
			queue = append(queue, next)
		}
	}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for c := 0; c < 256; c++ {
			next := m.state[current][uint8(c)]
			if next == 0 {
				continue
			}
			queue = append(queue, next)
			fallback := m.fail[current]
			for fallback != 0 && m.state[fallback][uint8(c)] == 0 {
				fallback = m.fail[fallback]
			}
			m.fail[next] = m.state[fallback][uint8(c)]
			m.term[next] = m.term[next] || m.term[m.fail[next]]
		}
	}
	return m
}

func (m literalAnyMatcher) contains(text string) bool {
	if m.term[0] {
		return true
	}
	state := uint32(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		for state != 0 && m.state[state][c] == 0 {
			state = m.fail[state]
		}
		state = m.state[state][c]
		if m.term[state] {
			return true
		}
	}
	return false
}

type nearAnyTerms struct {
	left, right           []string
	leftMatch, rightMatch literalAnyMatcher
}

func newNearAnyTerms(left, right []string) nearAnyTerms {
	return nearAnyTerms{
		left: left, right: right,
		leftMatch:  newLiteralAnyMatcher(left),
		rightMatch: newLiteralAnyMatcher(right),
	}
}

func (n nearAnyTerms) hit(text string, window int) bool {
	if !n.leftMatch.contains(text) || !n.rightMatch.contains(text) {
		return false
	}
	return nearAny(text, n.left, n.right, window)
}
