package ps

import (
	"strings"
	"unicode/utf8"
)

// ---- hoisted statements

// Some statements act before the script's first statement runs, wherever
// they are written: trap runs its block on any error in its scope; class
// and enum define types when the script is parsed, so a cast written
// earlier already runs a class's constructor; using module and using
// assembly load code at parse time (using namespace changes how type
// names resolve). And after --% PowerShell reads the rest of the line
// verbatim, quotes included. The tokenizer follows it there, but a slip
// would turn the code after the line into a string, so --% counts too.

// span is a byte range of source.
type span struct{ pos, end int }

// hoisted reports trap, class, enum or using, or --%, anywhere in src
// outside literal text: a '…' string, the literal parts of a "…" string,
// a comment. Where a statement may start is not judged, because
// PowerShell needs no separator in many places (do {} while (0) trap {},
// $y = class Foo {}): a bare word, an argument, a member or variable name
// and unclassifiable source all count.
//
// What is literal text is the tokenizer's opinion, and one slip in where a
// string or comment ends could hide a statement in it. So a word in literal
// text counts too when the source after it reads like a definition (see
// defines). That takes the raw bytes alone, so it holds whatever the
// tokenizer makes of the script. The price is that a script quoting code
// ('class Foo {}') is not folded.
//
// Running out of budget reports true.
//
// Most scripts hold none of the words, so src is only tokenized when
// hoistHits finds one. Tokenizing costs by the byte in punctuation and
// short tokens, and next to nothing in a long run of letters and digits (a
// base64 payload), which the charge follows. It is one pass over src, as
// Parse has already made.
func (e *Env) hoisted(src string) bool {
	hits := hoistHits(src)
	if len(hits) == 0 {
		return false
	}
	other := 0
	for i := 0; i < len(src); i++ {
		if !isASCIILetter(src[i]) && !isASCIIDigit(src[i]) {
			other++
		}
	}
	if !e.charge(len(src)/16 + other + other/2 + len(hits)) {
		return true
	}
	found, read := defined(src, hits)
	if found || !e.charge(read/16) {
		return true
	}
	// Hits and tokens are both in source order.
	for _, t := range Tokenize(src) {
		for len(hits) > 0 && hits[0].pos < t.End {
			if !literalAt(t, hits[0].span) {
				return true
			}
			hits = hits[1:]
		}
		if len(hits) == 0 {
			return false
		}
	}
	return true
}

// literalAt reports that h, which starts in t, lies wholly in literal text
// of t.
func literalAt(t Token, h span) bool {
	if h.pos < t.Pos || h.end > t.End {
		return false
	}
	switch t.Kind {
	case StringLit, Comment:
		return true
	case ExpandString:
		for _, p := range t.Parts {
			if p.Expr && h.pos < p.End && p.Pos < h.end {
				return false
			}
		}
		return true
	}
	return false
}

// defined reports whether the source at one of hits reads like a trap, class,
// enum or using statement, whatever a tokenizer would make of it, and how
// many bytes it read to tell.
func defined(src string, hits []hit) (found bool, read int) {
	limit := 4*len(src) + 1024
	l := lookahead{src: src, left: limit}
	for _, h := range hits {
		if l.defines(h) {
			return true, limit - l.left
		}
	}
	return false, limit - l.left
}

// lookahead reads the source after a hit. All its reads together cover at
// most left bytes, a multiple of the source, which keeps many hits before
// one long comment linear.
type lookahead struct {
	src  string
	left int
}

// maxTrapType is how far a trap's [type] is followed.
const maxTrapType = 1024

// defines reports whether the source after h reads like the definition its
// word starts: trap and a block, with at most a [type] between them; class
// or enum, a name, and a block or a base; using and what it uses. PowerShell
// reads using type and using command too, but refuses both.
// Whitespace, line breaks and comments may stand between them. Where it
// cannot tell, it reports true.
func (l *lookahead) defines(h hit) bool {
	switch i := l.skip(h.end); h.word {
	case "trap":
		if l.at(i, "[") {
			return l.typedTrap(i + 1)
		}
		return l.left < 0 || l.at(i, "{")
	case "class", "enum":
		j := i
		for j < len(l.src) && (wordByte(l.src[j]) || l.src[j] == '`' || l.src[j] >= utf8.RuneSelf) {
			j++
		}
		l.left -= j - i
		if j == i {
			return l.left < 0
		}
		j = l.skip(j)
		return l.left < 0 || l.at(j, "{") || l.at(j, ":")
	case "using":
		for _, w := range []string{"namespace", "module", "assembly"} {
			if wordAt(l.src, i, w) > 0 {
				return true
			}
		}
		return l.left < 0
	}
	return false // --%
}

// typedTrap reports whether a type that starts at i, after its "[", can end
// before a "{". Without a "#" the first "]" that no more of the type follows
// ends it. A "#" may be part of a name or start a comment, and then every
// "]" may be the last.
func (l *lookahead) typedTrap(i int) bool {
	hash := false
	for j := i; j < len(l.src); j++ {
		if l.left--; l.left < 0 || j-i > maxTrapType {
			return true
		}
		switch l.src[j] {
		case '#':
			hash = true
		case ']':
			k := l.skip(j + 1)
			if l.at(k, "{") {
				return true
			}
			if !hash && !l.at(k, "]") && !l.at(k, ",") && !l.at(k, "[") {
				return l.left < 0
			}
		}
	}
	return false
}

func (l *lookahead) at(i int, s string) bool { return strings.HasPrefix(l.src[i:], s) }

// skip returns the end of the trivia at i. Once left is used up it stops
// short, and left is negative.
func (l *lookahead) skip(i int) int {
	end := len(l.src)
	if l.left < end-i {
		end = i + max(l.left, 0)
	}
	j := skipTrivia(l.src[:end], i)
	l.left -= j - i
	if j == end && end < len(l.src) {
		l.left = -1
	}
	return j
}

// hit is an occurrence of one of the words hoisted looks for, in lower
// case, or of --%.
type hit struct {
	span
	word string
}

// hoistHits finds the words trap, class, enum and using in src, in any
// letter case and with backticks between their letters, and --% in any of
// PowerShell's dashes. Only an ASCII letter, digit or underscore next to a
// word makes it part of a longer one; anything else may border a keyword.
func hoistHits(src string) []hit {
	var hits []hit
	for i := 0; i < len(src); i++ {
		var w string
		switch src[i] | 0x20 {
		case 't':
			w = "trap"
		case 'c':
			w = "class"
		case 'e':
			w = "enum"
		case 'u':
			w = "using"
		case '%' | 0x20:
			if src[i] == '%' {
				if d := dashBefore(src, i); d >= 0 {
					if d = dashBefore(src, d); d >= 0 {
						hits = append(hits, hit{span{d, i + 1}, "--%"})
					}
				}
			}
			continue
		default:
			continue
		}
		if i > 0 && wordByte(src[i-1]) {
			continue
		}
		// [Enum] is a type: no statement goes on with a bracket.
		if end := wordAt(src, i, w); end > 0 && !strings.HasPrefix(src[end:], "]") {
			hits = append(hits, hit{span{i, end}, w})
		}
	}
	return hits
}

// wordAt returns the end of the word w (lower case) at i, in any letter
// case and with backticks between its letters, or 0 if another word or none
// is there.
func wordAt(src string, i int, w string) int {
	k := 0
	for i < len(src) && k < len(w) {
		if src[i] == '`' && k > 0 {
			i++
			continue
		}
		n := foldLetter(src[i:], w[k])
		if n == 0 {
			return 0
		}
		i += n
		k++
	}
	if k < len(w) || i < len(src) && wordByte(src[i]) {
		return 0
	}
	return i
}

// foldLetter is the length of the letter c (lower case) at the start of s
// in either case, or 0. U+017F and U+0131 upper-case to S and I, so a
// case-insensitive comparison may take them for those letters.
func foldLetter(s string, c byte) int {
	switch {
	case s[0]|0x20 == c:
		return 1
	case c == 's' && strings.HasPrefix(s, "\u017f"), c == 'i' && strings.HasPrefix(s, "\u0131"):
		return 2
	}
	return 0
}

func wordByte(c byte) bool { return isASCIILetter(c) || isASCIIDigit(c) || c == '_' }

// dashBefore is the start of the dash (-, U+2013, U+2014 or U+2015) that
// ends at i, or -1.
func dashBefore(src string, i int) int {
	switch {
	case i >= 1 && src[i-1] == '-':
		return i - 1
	case i >= 3 && src[i-3:i-1] == "\xe2\x80" && src[i-1] >= 0x93 && src[i-1] <= 0x95:
		return i - 3
	}
	return -1
}
