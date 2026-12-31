package ps

import (
	"math"
	"regexp"
	"regexp/syntax"
	"strings"
)

// ---- -replace and -split

// Regex limits. A pattern is parsed and its program size estimated
// before anything is compiled: a short pattern can compile to millions of
// instructions ('[a-z]{1000}'*3000 is 33 KB and 3,000,002 of them).
const (
	maxPattern = 1 << 16 // bytes of pattern source
	maxInsts   = 1 << 14 // estimated program size of one pattern
	// The per-Env cache keeps at most maxCached patterns and compiled
	// programs of maxCachedInsts estimated instructions in all.
	maxCached      = 256
	maxCachedInsts = 1 << 16
)

// netRegex is a .NET pattern translated to Go, with what the translation
// depends on. Go's RE2 agrees with .NET's backtracking engine on which
// match and which submatches are found for the constructs translate
// accepts; the flags record where the two still differ by input.
type netRegex struct {
	src    string         // Go source: the pattern, after (?i) when case-insensitive
	re     *regexp.Regexp // compiled on first use
	bad    bool           // compiling failed
	cached bool           // held in Env.rx
	insts  int            // estimated program size
	// parseSteps is the charge for one parse of src. regexp.Compile parses
	// again, so a compile pays it too.
	parseSteps int
	groups     int            // capture groups, numbered as Go numbers them
	names      map[string]int // named groups by Go number
	longest    int            // the longest group name
	// stretch bounds, in runes, how far one search can scan past the end
	// of the match it reports; -1 when only the input's end bounds it.
	stretch int
	// fold: case-insensitive in any part, by the operator or an inline
	// (?i). Go's Unicode case folding differs from .NET's, and Go's parser
	// folds a class range character by character, so any non-ASCII
	// pattern or input is not modelled when it is set.
	fold bool
	perl bool // \d \w \s \b and negations: Unicode in .NET, ASCII in Go
	// dollar: $ also matches before a final \n in .NET, only at the end
	// in Go.
	dollar bool
	// mixed: named and unnamed groups. .NET numbers the named ones after
	// all unnamed ones, Go in order of appearance.
	mixed bool
}

// regex analyses pattern without compiling it, or returns nil when it is
// not modelled.
func (e *Env) regex(pat string, ci bool) *netRegex {
	// The key is a copy of the pattern, and hashed to look it up.
	if len(pat) > maxPattern || !e.bytes(len(pat)) {
		return nil
	}
	key := "c" + pat
	if ci {
		key = "i" + pat
	}
	if rx, ok := e.rx[key]; ok {
		if rx == nil || rx.bad {
			return nil
		}
		return rx
	}
	rx := e.analyze(pat, ci)
	if len(e.rx) < maxCached {
		e.rx[key] = rx
		if rx != nil {
			rx.cached = true
		}
	}
	return rx
}

// compiled returns rx's program, compiling it unless the cache holds it.
// regexp.Compile parses the pattern again and then compiles it (about
// 150ns an instruction): both are charged beforehand. A caller matching
// many strings calls this once.
func (e *Env) compiled(rx *netRegex) *regexp.Regexp {
	if rx.re != nil {
		return rx.re
	}
	if rx.bad || !e.charge(rx.insts+rx.parseSteps) {
		return nil
	}
	re, err := regexp.Compile(rx.src)
	if err != nil {
		rx.bad = true
		return nil
	}
	if rx.cached && e.rxInsts+rx.insts <= maxCachedInsts {
		rx.re = re
		e.rxInsts += rx.insts
	}
	return re
}

// analyze checks pat for constructs .NET and Go read differently, parses
// it and estimates its program size. It compiles nothing.
func (e *Env) analyze(pat string, ci bool) *netRegex {
	// The length and prescan checks are linear in the pattern.
	if len(pat) > maxPattern || !e.charge(len(pat)/16+1) || !bmpOnly(pat) {
		return nil
	}
	rx := &netRegex{fold: ci}
	named, unnamed, ok := rx.prescan(pat)
	// Checked before parsing: see fold.
	if !ok || rx.fold && !isASCII(pat) {
		return nil
	}
	rx.mixed = named > 0 && unnamed > 0
	rx.src = pat
	if ci {
		rx.src = "(?i)" + pat
	}
	// Parsing measured about 6ns a byte, but about 1µs a byte when Go
	// case-folds class ranges ((?i)[\x00-\xff] folds each of 256
	// characters; ASCII patterns reach at most \xff, so 9 bytes buy at
	// most about 256 folds). One step is about 250ns of work.
	rx.parseSteps = len(rx.src) + 1
	if rx.fold {
		rx.parseSteps = 8 * len(rx.src)
	}
	if !e.charge(rx.parseSteps) {
		return nil
	}
	tree, err := syntax.Parse(rx.src, syntax.Perl)
	if err != nil {
		return nil
	}
	// .NET and Go step past empty matches differently (Go drops an empty
	// match that abuts the previous one), so patterns that can match
	// empty are not modelled.
	if nullable(tree) {
		return nil
	}
	// +2: the match and fail instructions.
	if rx.insts = progSize(tree) + 2; rx.insts > maxInsts {
		return nil
	}
	rx.names = map[string]int{}
	captures(tree, rx)
	rx.stretch = stretch(tree)
	return rx
}

// progSize bounds the compiled program size of r: repeats multiply their
// body, as compiling expands them. It saturates past maxInsts. It is
// usually up to 2x over the real size.
func progSize(r *syntax.Regexp) int {
	sum := func(subs []*syntax.Regexp) int {
		n := len(subs)
		for _, s := range subs {
			if n += progSize(s); n > maxInsts {
				return maxInsts + 1
			}
		}
		return n
	}
	n := 1
	switch r.Op {
	case syntax.OpLiteral:
		n = max(len(r.Rune), 1)
	case syntax.OpCapture:
		n = 2 + progSize(r.Sub[0])
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest:
		// x* over a nullable x compiles as (x+)?: two more.
		n = 2 + progSize(r.Sub[0])
	case syntax.OpRepeat:
		count := r.Max
		if count < 0 {
			count = r.Min + 1
		}
		body := progSize(r.Sub[0]) + 1
		if count > 0 && body > (maxInsts+1)/count {
			return maxInsts + 1
		}
		n = body * max(count, 1)
	case syntax.OpConcat, syntax.OpAlternate:
		n = sum(r.Sub)
	}
	return min(n, maxInsts+1)
}

// captures records r's capture groups in rx.
func captures(r *syntax.Regexp, rx *netRegex) {
	if r.Op == syntax.OpCapture {
		rx.groups = max(rx.groups, r.Cap)
		if r.Name != "" {
			rx.names[r.Name] = r.Cap
			rx.longest = max(rx.longest, len(r.Name))
		}
	}
	for _, s := range r.Sub {
		captures(s, rx)
	}
}

// prescan rejects .NET constructs that Go lacks or reads differently, and
// counts capture groups. Go rejects most of the rest itself (lookaround,
// atomic groups, conditionals, \G, \k<…>), but some compile in Go with
// another meaning, so they are refused here first.
func (rx *netRegex) prescan(pat string) (named, unnamed int, ok bool) {
	inClass, classStart, quant := false, false, false
	seen := map[string]bool{}
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if c == '\\' {
			if i+1 >= len(pat) {
				return 0, 0, false
			}
			d := pat[i+1]
			switch {
			case d >= '0' && d <= '9': // backreference or octal
				return 0, 0, false
			case strings.IndexByte("pPQE_", d) >= 0: // category names differ; Go-only quoting; .NET rejects \_
				return 0, 0, false
			case d == 'x' && i+2 < len(pat) && pat[i+2] == '{': // Go-only \x{…}
				return 0, 0, false
			case strings.IndexByte("dwsbDWSB", d) >= 0:
				rx.perl = true
				// .NET rejects a class shorthand as a range end: [\d-z].
				if inClass && i+3 < len(pat) && pat[i+2] == '-' && pat[i+3] != ']' {
					return 0, 0, false
				}
			}
			i++
			quant, classStart = false, false
			continue
		}
		if inClass {
			switch {
			case c == '[': // subtraction [a-[b]], POSIX [:x:]: differ in .NET
				return 0, 0, false
			case c == ']' && !classStart:
				inClass = false
			}
			classStart = false
			continue
		}
		wasQuant := quant
		quant = false
		switch c {
		case '[':
			inClass, classStart = true, true
			if i+1 < len(pat) && pat[i+1] == '^' {
				i++
			}
		case '$':
			rx.dollar = true
		case '*', '+', '?', '}':
			if c == '+' && wasQuant { // possessive
				return 0, 0, false
			}
			quant = c != '?' || !wasQuant
		case '(':
			if i+1 >= len(pat) || pat[i+1] != '?' {
				unnamed++
				continue
			}
			rest := pat[i+2:]
			switch {
			case strings.HasPrefix(rest, ":"):
			case strings.HasPrefix(rest, "<") && !strings.HasPrefix(rest, "<=") && !strings.HasPrefix(rest, "<!"):
				end := strings.IndexByte(rest, '>')
				// A repeated name is one shared group in .NET, two in Go.
				if end < 2 || !groupName(rest[1:end]) || seen[rest[1:end]] {
					return 0, 0, false
				}
				seen[rest[1:end]] = true
				named++
			default:
				// Inline flags: only those both engines read the same way.
				end := strings.IndexAny(rest, ":)")
				if end < 1 || strings.Trim(rest[:end], "ims-") != "" {
					return 0, 0, false
				}
				if on, _, _ := strings.Cut(rest[:end], "-"); strings.Contains(on, "i") {
					rx.fold = true
				}
			}
		}
	}
	return named, unnamed, true
}

// groupName is a name both engines accept with the same meaning: .NET
// reads a leading digit as a group number.
func groupName(s string) bool {
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// maxRunes is the most runes r can match, or -1 when that is unbounded.
func maxRunes(r *syntax.Regexp) int {
	const most = 1 << 30
	switch r.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpNoMatch:
		return 0
	case syntax.OpLiteral:
		return len(r.Rune)
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return 1
	case syntax.OpCapture, syntax.OpQuest:
		return maxRunes(r.Sub[0])
	case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		m := maxRunes(r.Sub[0])
		switch {
		case m == 0:
			return 0
		case m < 0 || r.Op != syntax.OpRepeat || r.Max < 0:
			return -1
		}
		return min(m*r.Max, most) // m is at most 1<<30 and Max 1000: no overflow
	case syntax.OpConcat, syntax.OpAlternate:
		n := 0
		for _, s := range r.Sub {
			m := maxRunes(s)
			if m < 0 {
				return -1
			}
			if r.Op == syntax.OpConcat {
				n = min(n+m, most)
			} else {
				n = max(n, m)
			}
		}
		return n
	}
	return -1
}

// stretch bounds how far one search for r can scan past the end of the
// match it reports, in runes, or is -1 when only the input's end bounds
// it. Go's FindAll restarts each search at the previous match's end, and
// a search goes on while a thread that outranks the match it holds is
// alive: 'a[^z]*z|a' over 'aaa…' scans to the end of the input for every
// 'a', so the matches cost the square of its length.
//
// A thread is no older than the match, so a pattern of at most m runes
// stops within m runes. So does a pattern ending in a loop over one
// character, X+ or X*, after a part of at most m runes: a thread inside
// the loop reaches the match at every rune, so it is never alive past
// the end of the match the search reports, and a thread before the loop
// is within m runes of its start.
func stretch(r *syntax.Regexp) int {
	if m := maxRunes(r); m >= 0 {
		return m
	}
	oneRune := func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
			return true
		case syntax.OpLiteral:
			return len(r.Rune) == 1
		}
		return false
	}
	loop := func(r *syntax.Regexp) bool {
		for r.Op == syntax.OpCapture {
			r = r.Sub[0]
		}
		return (r.Op == syntax.OpStar || r.Op == syntax.OpPlus) && oneRune(r.Sub[0])
	}
	switch r.Op {
	case syntax.OpCapture:
		return stretch(r.Sub[0])
	case syntax.OpAlternate: // each branch ends where the pattern does
		n := 0
		for _, s := range r.Sub {
			m := stretch(s)
			if m < 0 {
				return -1
			}
			n = max(n, m)
		}
		return n
	case syntax.OpStar, syntax.OpPlus:
		if loop(r) {
			return 1
		}
	case syntax.OpConcat:
		if last := len(r.Sub) - 1; loop(r.Sub[last]) {
			n := 1
			for _, s := range r.Sub[:last] {
				m := maxRunes(s)
				if m < 0 {
					return -1
				}
				n += m
			}
			return n
		}
	}
	return -1
}

// nullable reports whether r can match the empty string somewhere.
// Assertions (^ $ \b) match empty, so they count.
func nullable(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpNoMatch, syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return false
	case syntax.OpLiteral:
		return len(r.Rune) == 0
	case syntax.OpCapture, syntax.OpPlus:
		return nullable(r.Sub[0])
	case syntax.OpRepeat:
		return r.Min == 0 || nullable(r.Sub[0])
	case syntax.OpConcat:
		for _, s := range r.Sub {
			if !nullable(s) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, s := range r.Sub {
			if nullable(s) {
				return true
			}
		}
		return false
	}
	return true
}

// matches finds at most limit (-1: all) matches of rx in s, with the
// submatches when sub is set, or reports that the input is one where .NET
// and Go would disagree or that the budget does not cover the search.
//
// The search is paid for before it runs. Go's FindAll searches again from
// each match's end, so a search costs the runes from there to its own
// match's end, plus up to rx.stretch runes past it (to the input's end
// when unbounded), each times the program size and the capture factor.
// The runes up to the match ends add up to len(s), charged at once with
// the call; each match is charged matchSteps plus its stretch. The
// matches the budget left can pay for are reserved before searching, and
// those not found are refunded.
func (e *Env) matches(rx *netRegex, re *regexp.Regexp, s string, sub bool, limit int) ([][]int, bool) {
	ncap := 2 // the match's own bounds
	if sub {
		ncap = 2 * (rx.groups + 1)
	}
	scan := func(runes int) int { // at most 4M × 16K × 98: no overflow
		return runes * rx.insts * (capSlotUnit + ncap) / (capSlotUnit * scanPerStep)
	}
	// The input checks below are linear too.
	if !e.charge(callSteps + len(s)/64 + scan(len(s))) {
		return nil, false
	}
	if !bmpOnly(s) || rx.fold && !isASCII(s) ||
		rx.perl && (!isASCII(s) || strings.IndexByte(s, '\v') >= 0) ||
		rx.dollar && strings.IndexByte(s, '\n') >= 0 {
		return nil, false
	}
	past := len(s)
	if rx.stretch >= 0 && rx.stretch < past {
		past = rx.stretch
	}
	per := matchSteps + ncap/16 + scan(past+1) // ncap/16: the match's slots
	n := (e.b.Steps - e.steps) / per
	if limit >= 0 && limit < n {
		n = limit
	}
	if !e.charge(n * per) {
		return nil, false
	}
	var m [][]int
	switch {
	case n == 0:
	case sub:
		m = re.FindAllStringSubmatchIndex(s, n)
	default:
		m = re.FindAllStringIndex(s, n)
	}
	if len(m) == n && n != limit { // the budget ran out before the matches did
		return nil, e.charge(e.b.Steps + 1)
	}
	e.steps -= (n - len(m)) * per
	return m, true
}

// replaceArgs reads the right side of -replace: pattern or pattern,
// replacement.
func replaceArgs(r Value) (pat, repl string, ok bool) {
	vals := items(r)
	if len(vals) < 1 || len(vals) > 2 {
		return "", "", false
	}
	if pat, ok = scalarStr(vals[0]); !ok {
		return "", "", false
	}
	if len(vals) == 2 {
		if repl, ok = scalarStr(vals[1]); !ok {
			return "", "", false
		}
	}
	return pat, repl, true
}

// replace is -replace (cs: -creplace). An array on the left is replaced
// element by element.
func (e *Env) replace(cs bool, l, r Value) Value {
	pat, repl, ok := replaceArgs(r)
	if !ok {
		return unknown
	}
	rx := e.regex(pat, !cs)
	if rx == nil || rx.groups > maxGroups {
		return unknown
	}
	// Reading the replacement, and a segment or two for each $ in it.
	if !e.bytes(len(repl)) || !e.charge(2*strings.Count(repl, "$")+1) {
		return unknown
	}
	segs, ok := parseReplacement(repl, rx)
	if !ok {
		return unknown
	}
	// Submatches cost a copy of every capture slot per thread and rune,
	// so they are asked for only when the replacement uses a group.
	sub := false
	for _, sg := range segs {
		sub = sub || sg.group > 0
	}
	re := e.compiled(rx) // once for every element
	if re == nil {
		return unknown
	}
	one := func(v Value) Value {
		s, ok := scalarStr(v)
		if !ok {
			return unknown
		}
		return e.replaceOne(rx, re, segs, sub, s)
	}
	if l.Kind != VArray {
		return one(l)
	}
	if !e.elems(len(l.A)) {
		return unknown
	}
	out := make([]Value, len(l.A))
	for i, v := range l.A {
		if out[i] = one(v); isUnknown(out[i]) {
			return unknown
		}
	}
	return arrV(out)
}

// replSeg is a piece of a .NET replacement string: literal text, or a
// group (group >= 0) by Go submatch index.
type replSeg struct {
	lit   string
	group int
}

// parseReplacement translates a .NET replacement string, as .NET's
// RegexParser.ScanReplacement reads it:
//   - $$ is $, and $& is the whole match.
//   - $digits reads the whole digit run. A group of that number is used;
//     otherwise the $digits stays literal ('$12' with one group is
//     "$12"). A number past int32 is Unknown.
//   - ${name} and ${digits} name a group, or stay literal.
//   - Any other $ is literal.
//   - $` $' $+ $_ are not modelled.
func parseReplacement(s string, rx *netRegex) ([]replSeg, bool) {
	var segs []replSeg
	var lit strings.Builder
	// brace is the position of the next } at or after the last search,
	// or len(s): each byte is searched once however many ${ there are.
	brace := -1
	nextBrace := func(from int) int {
		if brace < from {
			if k := strings.IndexByte(s[from:], '}'); k >= 0 {
				brace = from + k
			} else {
				brace = len(s)
			}
		}
		return brace
	}
	// ref adds a group reference. A numeric one means a different group
	// in .NET than in Go when named and unnamed groups are mixed.
	ref := func(g int, numeric bool) bool {
		if numeric && g > 0 && rx.mixed {
			return false
		}
		if lit.Len() > 0 {
			segs = append(segs, replSeg{lit: lit.String(), group: -1})
			lit.Reset()
		}
		segs = append(segs, replSeg{group: g})
		return true
	}
	// number reads a digit run as a group number: the group, -1 for no
	// such group, or ok false past int32.
	number := func(digits string) (g int, ok bool) {
		n := int64(0)
		for i := 0; i < len(digits); i++ {
			if n = n*10 + int64(digits[i]-'0'); n > math.MaxInt32 {
				return 0, false
			}
		}
		if n > int64(rx.groups) {
			return -1, true
		}
		return int(n), true
	}
	for i := 0; i < len(s); {
		if s[i] != '$' || i+1 == len(s) {
			lit.WriteByte(s[i])
			i++
			continue
		}
		switch d := s[i+1]; {
		case d == '$':
			lit.WriteByte('$')
			i += 2
			continue
		case d == '&':
			ref(0, true)
			i += 2
			continue
		case d == '`' || d == '\'' || d == '+' || d == '_':
			return nil, false
		case d >= '0' && d <= '9':
			j := i + 1
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			g, ok := number(s[i+1 : j])
			if !ok {
				return nil, false
			}
			if g >= 0 {
				if !ref(g, true) {
					return nil, false
				}
			} else {
				lit.WriteString(s[i:j])
			}
			i = j
			continue
		case d == '{':
			// After ${ a digit starts a number, read (and overflow-checked,
			// as .NET throws) before looking for the closing }.
			j := i + 2
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if j > i+2 {
				g, ok := number(s[i+2 : j])
				if !ok {
					return nil, false
				}
				if g >= 0 && j < len(s) && s[j] == '}' {
					if !ref(g, true) {
						return nil, false
					}
					i = j + 1
					continue
				}
			} else if b := nextBrace(i + 2); b < len(s) && b > i+2 && b-(i+2) <= rx.longest {
				// No longer than a name: hashing it is bounded too.
				if g, ok := rx.names[s[i+2:b]]; ok {
					ref(g, false)
					i = b + 1
					continue
				}
			}
		}
		lit.WriteByte('$')
		i++
	}
	if lit.Len() > 0 {
		segs = append(segs, replSeg{lit: lit.String(), group: -1})
	}
	return segs, true
}

func (e *Env) replaceOne(rx *netRegex, re *regexp.Regexp, segs []replSeg, sub bool, s string) Value {
	ms, ok := e.matches(rx, re, s, sub, -1)
	if !ok {
		return unknown
	}
	// piece is the text a replacement segment writes for match m.
	piece := func(sg replSeg, m []int) string {
		if sg.group < 0 {
			return sg.lit
		}
		if a := m[2*sg.group]; a >= 0 {
			return s[a:m[2*sg.group+1]]
		}
		return ""
	}
	// Size the result, and charge for it, before building it.
	if !e.charge(len(ms) * len(segs) / 8) {
		return unknown
	}
	size := len(s)
	for _, m := range ms {
		size -= m[1] - m[0]
		for _, sg := range segs {
			if size += len(piece(sg, m)); !e.strOK(size) {
				return unknown
			}
		}
	}
	if !e.bytes(size) {
		return unknown
	}
	var b strings.Builder
	b.Grow(size)
	prev := 0
	for _, m := range ms {
		b.WriteString(s[prev:m[0]])
		for _, sg := range segs {
			b.WriteString(piece(sg, m))
		}
		prev = m[1]
	}
	b.WriteString(s[prev:])
	return strV(b.String())
}

// split is -split (cs: -csplit): pattern, or pattern, max-substrings.
func (e *Env) split(cs bool, l, r Value) Value {
	vals := items(r)
	limit := 0
	switch len(vals) {
	case 1:
	case 2:
		n, ok := int32Of(vals[1])
		if !ok || n < 0 { // a negative count splits from the right (PS7 only)
			return unknown
		}
		limit = int(n)
	default:
		return unknown
	}
	pat, ok := scalarStr(vals[0])
	if !ok {
		return unknown
	}
	rx := e.regex(pat, !cs)
	// Regex.Split puts the captured groups into the result, in an order of
	// their own when some have names.
	if rx == nil || rx.groups > maxGroups || rx.mixed {
		return unknown
	}
	re := e.compiled(rx) // once for every element
	if re == nil {
		return unknown
	}
	var out []Value
	for _, it := range items(l) {
		s, ok := scalarStr(it)
		if !ok {
			return unknown
		}
		max := -1
		if limit > 0 {
			max = limit - 1
		}
		ms, ok := e.matches(rx, re, s, rx.groups > 0, max)
		if n := len(ms)*(1+rx.groups) + 1; !ok || !e.arrOK(len(out)+n) || !e.elems(n) {
			return unknown
		}
		prev := 0
		for _, m := range ms {
			out = append(out, strV(s[prev:m[0]]))
			for g := 2; g < len(m); g += 2 {
				if m[g] >= 0 { // else it took no part in the match
					out = append(out, strV(s[m[g]:m[g+1]]))
				}
			}
			prev = m[1]
		}
		out = append(out, strV(s[prev:]))
	}
	return arrV(out)
}
