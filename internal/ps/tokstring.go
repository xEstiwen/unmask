package ps

import (
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// scanSingle scans a single-quoted string whose content starts at i.
func (s *scanner) scanSingle(i int) {
	var b strings.Builder
	if end := singleBody(&b, s.src, i); end > 0 {
		s.emit(StringLit, end, b.String())
		return
	}
	s.emit(Opaque, len(s.src), "")
}

// singleBody decodes the single-quoted content at i into b and returns the
// index after the closing quote, or -1 if there is none.
func singleBody(b *strings.Builder, src string, i int) int {
	for i < len(src) {
		if q := singleQuoteAt(src, i); q > 0 {
			q2 := singleQuoteAt(src, i+q)
			if q2 == 0 {
				return i + q
			}
			b.WriteString(src[i+q : i+q+q2])
			i += q + q2
			continue
		}
		b.WriteByte(src[i])
		i++
	}
	return -1
}

// scanDouble scans a double-quoted string whose content starts at i.
func (s *scanner) scanDouble(i int) {
	var b strings.Builder
	var parts partList
	if end := s.doubleBody(&b, &parts, i); end > 0 {
		s.emitParts(ExpandString, end, b.String(), parts.parts)
		return
	}
	s.emit(Opaque, len(s.src), "")
}

// doubleBody is singleBody for double-quoted content; it also collects the
// Parts.
func (s *scanner) doubleBody(b *strings.Builder, parts *partList, i int) int {
	src := s.src
	for i < len(src) {
		if q := doubleQuoteAt(src, i); q > 0 {
			q2 := doubleQuoteAt(src, i+q)
			if q2 == 0 {
				parts.flush()
				return i + q
			}
			quote := src[i+q : i+q+q2]
			b.WriteString(quote)
			parts.literal(quote, i, i+q+q2)
			i += q + q2
			continue
		}
		next, ok := s.expandable(b, parts, i)
		if !ok {
			return -1
		}
		i = next
	}
	return -1
}

// expandable decodes one unit of double-quoted content at i into b and
// records it in p: an escape or a byte is literal text, an expansion is kept
// verbatim. It returns false if the content is cut off.
func (s *scanner) expandable(b *strings.Builder, p *partList, i int) (int, bool) {
	src := s.src
	if src[i] == '$' {
		end := s.expansionEnd(i)
		if end < 0 {
			return 0, false
		}
		if end > i {
			b.WriteString(src[i:end])
			p.expr(src[i:end], i, end)
			return end, true
		}
	}
	before := b.Len()
	next := i + 1
	if src[i] == '`' {
		if i+1 >= len(src) {
			return 0, false
		}
		next = decodeEscape(b, src, i)
	} else {
		b.WriteByte(src[i])
	}
	p.literal(b.String()[before:], i, next)
	return next, true
}

// expansionEnd returns the end of the expansion that the "$" at i starts
// inside a double-quoted string or a bare word: $(…), ${…}, $$, $?, $^,
// $name or $scope:name. It returns i when the "$" is literal and -1 when
// the expansion is cut off.
func (s *scanner) expansionEnd(i int) int {
	if strings.HasPrefix(s.src[i:], "$(") {
		return subexpressionEnd(s.src, i+2)
	}
	switch end, _, ok := scanVariable(s.src, i); {
	case end == 0:
		return i
	case !ok:
		return -1
	default:
		return end
	}
}

// partList collects the Parts of an expandable string, merging adjacent
// literal units into one Part.
type partList struct {
	parts    []Part
	lit      []byte
	open     bool
	pos, end int  // source range of the pending literal
	cr, crlf bool // a here-string's last units were an unescaped \r, \r\n
}

func (p *partList) literal(text string, pos, end int) {
	if !p.open {
		p.pos, p.open = pos, true
	}
	p.lit = append(p.lit, text...)
	p.end = end
}

func (p *partList) expr(text string, pos, end int) {
	p.flush()
	p.parts = append(p.parts, Part{Lit: text, Expr: true, Pos: pos, End: end})
}

func (p *partList) flush() {
	if p.open && len(p.lit) > 0 {
		p.parts = append(p.parts, Part{Lit: joinSurrogates(string(p.lit)), Pos: p.pos, End: p.end})
	}
	p.lit, p.open = p.lit[:0], false
}

// trimLiteral drops the source line break of n bytes that ends the pending
// literal (a here-string's last line break, which is not content).
func (p *partList) trimLiteral(n int) {
	if !p.open {
		return
	}
	n = min(n, len(p.lit))
	p.lit = p.lit[:len(p.lit)-n]
	p.end -= n
}

// subexpressionEnd returns the index just past the ")" that closes a $(
// inside a string or a bare word whose content starts at i, or -1.
// PowerShell looks for it by counting parentheses alone, wherever they
// stand: one in a string or a comment of the subexpression counts too.
func subexpressionEnd(src string, i int) int {
	for depth := 1; i < len(src); i++ {
		switch src[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// decodeEscape appends the character a backtick escape at i stands for and
// returns the index after it. src[i] is '`' and src[i+1] exists. `e is the
// letter e, as in Windows PowerShell, where obfuscators put a backtick before
// it; PowerShell 7 reads the escape character.
func decodeEscape(b *strings.Builder, src string, i int) int {
	switch src[i+1] {
	case '0':
		b.WriteByte(0)
	case 'a':
		b.WriteByte('\a')
	case 'b':
		b.WriteByte('\b')
	case 'f':
		b.WriteByte('\f')
	case 'n':
		b.WriteByte('\n')
	case 'r':
		b.WriteByte('\r')
	case 't':
		b.WriteByte('\t')
	case 'v':
		b.WriteByte('\v')
	case 'u':
		if r, end := unicodeEscape(src, i+2); end > 0 {
			writeUnit(b, r)
			return end
		}
		b.WriteByte('u')
	default:
		_, size := utf8.DecodeRuneInString(src[i+1:])
		b.WriteString(src[i+1 : i+1+size])
		return i + 1 + size
	}
	return i + 2
}

// writeUnit appends r, which may be half of a surrogate pair. Such a half
// takes the three bytes UTF-8 would give it if it allowed any.
func writeUnit(b *strings.Builder, r rune) {
	if r >= 0xd800 && r <= 0xdfff {
		b.Write([]byte{0xe0 | byte(r>>12), 0x80 | byte(r>>6)&0x3f, 0x80 | byte(r)&0x3f})
		return
	}
	b.WriteRune(r)
}

// joinSurrogates makes each surrogate pair writeUnit left in v the character
// it stands for. A half with no counterpart, which a Go string cannot hold,
// stays and makes v invalid UTF-8.
func joinSurrogates(v string) string {
	unit := func(i int, half byte) (rune, bool) {
		if i+3 > len(v) || v[i] != 0xed || v[i+1]&0xf0 != half {
			return 0, false
		}
		return 0xd000 | rune(v[i+1]&0x3f)<<6 | rune(v[i+2]&0x3f), true
	}
	var b strings.Builder
	from := 0
	for i := strings.IndexByte(v, 0xed); i >= 0 && i < len(v); i++ {
		high, ok := unit(i, 0xa0)
		if !ok {
			continue
		}
		if low, ok := unit(i+3, 0xb0); ok {
			b.WriteString(v[from:i])
			b.WriteRune(utf16.DecodeRune(high, low))
			from = i + 6
			i += 5
		}
	}
	if from == 0 {
		return v
	}
	b.WriteString(v[from:])
	return b.String()
}

// unicodeEscape parses "{XXXX}" (1-6 hex digits) at i.
func unicodeEscape(src string, i int) (rune, int) {
	if i >= len(src) || src[i] != '{' {
		return 0, -1
	}
	j := i + 1
	var r rune
	for j < len(src) && j-i <= 6 && isHexDigit(src[j]) {
		r = r<<4 | rune(hexVal(src[j]))
		j++
	}
	if j == i+1 || j >= len(src) || src[j] != '}' || r > unicode.MaxRune {
		return 0, -1
	}
	return r, j + 1
}

// hereStart returns where a here-string's content begins when only
// whitespace and a newline follow the opening quote at i, or -1.
func hereStart(src string, i int) int {
	for i < len(src) {
		r, size := utf8.DecodeRuneInString(src[i:])
		if !isSpace(r) {
			break
		}
		i += size
	}
	if n := newlineLen(src, i); n > 0 {
		return i + n
	}
	return -1
}

// atLineStart reports whether i begins a line of a here-string whose
// content starts at start.
func atLineStart(src string, start, i int) bool {
	return i == start || src[i-1] == '\n' || src[i-1] == '\r'
}

// trimNewline drops the line break that ends a single-quoted here-string's
// source content.
func trimNewline(v string) string {
	if strings.HasSuffix(v, "\r\n") {
		return v[:len(v)-2]
	}
	if strings.HasSuffix(v, "\n") || strings.HasSuffix(v, "\r") {
		return v[:len(v)-1]
	}
	return v
}

func (s *scanner) scanHereSingle(start int) {
	src := s.src
	for i := start; i < len(src); i++ {
		if !atLineStart(src, start, i) {
			continue
		}
		if q := singleQuoteAt(src, i); q > 0 && i+q < len(src) && src[i+q] == '@' {
			s.emit(StringLit, i+q+1, trimNewline(src[start:i]))
			return
		}
	}
	s.emit(Opaque, len(src), "")
}

// scanHereDouble scans an expandable here-string whose content starts at
// start. Its footer counts only at the start of a line, and a line break
// that a backtick or an expansion consumed starts none.
func (s *scanner) scanHereDouble(start int) {
	src := s.src
	var b strings.Builder
	var parts partList
	lineStart := true
	for i := start; i < len(src); {
		if lineStart {
			if q := doubleQuoteAt(src, i); q > 0 && i+q < len(src) && src[i+q] == '@' {
				v := b.String()
				if i > start {
					// Drop the source line break before the closer. Trimming
					// the decoded text instead would also eat a `r before it.
					n := 1
					if parts.crlf {
						n = 2
					}
					v = v[:len(v)-n]
					parts.trimLiteral(n)
				}
				parts.flush()
				s.emitParts(ExpandString, i+q+1, v, parts.parts)
				return
			}
		}
		c := src[i]
		next, ok := s.expandable(&b, &parts, i)
		if !ok {
			break
		}
		parts.crlf = c == '\n' && parts.cr
		parts.cr = c == '\r'
		lineStart = c == '\n' || c == '\r'
		i = next
	}
	s.emit(Opaque, len(src), "")
}
