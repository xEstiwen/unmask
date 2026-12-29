// Package ps reads PowerShell source without ever running it.
package ps

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind classifies a token.
type Kind int

const (
	StringLit    Kind = iota // '…' and @'…'@
	ExpandString             // "…" and @"…"@
	Number                   // 42, 0x5A, 1kb, 1.5e3
	Variable                 // $a, ${a b}, $env:X
	Type                     // [char], [char[]]
	Word                     // command names, bare arguments, member names
	Operator                 // -f, -replace, +, =, .. (any letter case)
	Param                    // -Name after a command
	Punct                    // ( ) [ ] { } @( @{ $( , ; | || && & . :: : > <
	Comment                  // # … and <# … #>
	Space                    // blanks and backtick line continuations
	Newline                  // runs of \r and \n
	Opaque                   // anything unclassifiable, unterminated or not UTF-8
)

var kindNames = [...]string{"StringLit", "ExpandString", "Number", "Variable", "Type", "Word", "Operator", "Param", "Punct", "Comment", "Space", "Newline", "Opaque"}

func (k Kind) String() string {
	if k >= 0 && int(k) < len(kindNames) {
		return kindNames[k]
	}
	return "Kind(?)"
}

// Token is one span of source. Text is always src[Pos:End].
//
// Value is the decoded content for strings (escapes applied; embedded
// $var and $(…) are kept as their source text), the lowercase name without
// "$" and braces for variables ("env:comspec"), the lowercase name without
// the dash for dash operators and params ("replace"), the text with
// backticks removed for words, the name inside the brackets for types, the
// ASCII spelling for symbol operators ("-", "-=", "..") and Text otherwise.
type Token struct {
	Kind     Kind
	Text     string
	Value    string
	Pos, End int
	Parts    []Part // ExpandString only: its literal text and expansions, in order
}

// Part is one piece of an expandable string. A run of literal text is one
// Part holding its decoded text (an escaped `$ is literal). Each expansion
// ($name, $scope:name, ${…}, $(…), and $$ $? $^) is one Part with Expr set
// and Lit its exact source text. Pos and End are the source range.
type Part struct {
	Lit      string
	Expr     bool
	Pos, End int
}

// Tokenize splits src into tokens. It never fails: the tokens are
// contiguous, cover all of src, and whatever cannot be classified, is left
// unterminated or is not valid UTF-8 becomes Opaque.
func Tokenize(src string) []Token {
	s := newScanner(src, 0, true, 0)
	s.run()
	return s.toks
}

// mode is what the scanner expects next in the current frame.
type mode uint8

const (
	modeStart mode = iota // start of a statement or pipeline element
	modeExpr              // inside an expression: -x is an operator
	modeArgs              // a command's arguments: -x is a parameter
)

// frame is an open bracket and the mode inside it.
type frame struct {
	closer byte // ')', '}' or ']'; 0 for the outermost frame
	mode   mode
}

const (
	maxNesting = 100 // "$( "$( … ) " )" nesting beyond this is Opaque
	maxTypeLen = 256 // longer bracketed text is never a type literal
)

type scanner struct {
	src     string
	pos     int
	keep    bool // record tokens (false while only skipping a $(…) inside a string)
	toks    []Token
	stack   []frame
	prev    Token // last token emitted
	prevSig Token // last token that is not Space, Newline or Comment
	member  bool  // the previous token was a member-access . or ::
	// stopAtParen ends the scan after an unmatched ")": used to find the end
	// of a $(…) inside a double-quoted string.
	stopAtParen bool
	stopped     bool
	depth       int
}

func newScanner(src string, pos int, keep bool, depth int) *scanner {
	return &scanner{src: src, pos: pos, keep: keep, stack: []frame{{}}, depth: depth}
}

func (s *scanner) run() {
	for s.pos < len(s.src) && !s.stopped {
		before := s.pos
		s.step()
		if s.pos <= before { // cannot happen; keeps Tokenize total regardless
			s.pos = before
			s.emit(Opaque, before+1, "")
		}
	}
}

// emit records src[s.pos:end] as a token and advances past it. A token
// whose text is not valid UTF-8 becomes Opaque. An empty value means Text.
func (s *scanner) emit(k Kind, end int, value string) { s.emitParts(k, end, value, nil) }

// emitParts is emit for an ExpandString, which carries its Parts.
func (s *scanner) emitParts(k Kind, end int, value string, parts []Part) {
	if end <= s.pos {
		end, k = s.pos+1, Opaque
	}
	if end > len(s.src) {
		end = len(s.src)
	}
	text := s.src[s.pos:end]
	if k != Opaque && !utf8.ValidString(text) {
		k = Opaque
	}
	if k == Opaque || (value == "" && !hasValue(k)) {
		value = text
	}
	if k != ExpandString {
		parts = nil
	}
	t := Token{Kind: k, Text: text, Value: value, Pos: s.pos, End: end, Parts: parts}
	if s.keep {
		s.toks = append(s.toks, t)
	}
	s.prev = t
	if k != Space && k != Newline && k != Comment {
		s.prevSig = t
	}
	s.pos = end
}

// hasValue reports kinds whose Value may legitimately be empty: an empty
// string literal or ${}.
func hasValue(k Kind) bool {
	return k == StringLit || k == ExpandString || k == Variable || k == Word
}

func (s *scanner) top() *frame { return &s.stack[len(s.stack)-1] }

func (s *scanner) setMode(m mode) { s.top().mode = m }

// operand notes that a value starts here: at statement start that makes the
// statement an expression.
func (s *scanner) operand() {
	if f := s.top(); f.mode == modeStart {
		f.mode = modeExpr
	}
}

func (s *scanner) push(closer byte) { s.stack = append(s.stack, frame{closer: closer}) }

// close handles ")", "}" or "]": it pops back to the matching opener, or
// ignores a closer that matches nothing.
func (s *scanner) close(c byte) {
	for i := len(s.stack) - 1; i > 0; i-- {
		if s.stack[i].closer == c {
			s.stack = s.stack[:i]
			s.emit(Punct, s.pos+1, "")
			return
		}
	}
	s.emit(Punct, s.pos+1, "")
	if c == ')' && s.stopAtParen {
		s.stopped = true
	}
}

// afterOperand reports whether the token just before s.pos ends a value, so
// that "[" indexes it and "." accesses a member.
func (s *scanner) afterOperand() bool {
	if s.prev.End != s.pos || s.prev.Text == "" {
		return false
	}
	switch s.prev.Kind {
	case Variable, StringLit, ExpandString, Number, Word, Type:
		return true
	case Punct:
		return s.prev.Text == ")" || s.prev.Text == "]" || s.prev.Text == "}"
	}
	return false
}

func (s *scanner) step() {
	src, i := s.src, s.pos
	member := s.member
	s.member = false
	m := s.top().mode
	r, size := utf8.DecodeRuneInString(src[i:])
	c := src[i]

	switch {
	case isSpace(r) || (c == '`' && newlineLen(src, i+1) > 0):
		s.scanSpace()
		return
	case c == '\r' || c == '\n':
		j := i
		for j < len(src) && (src[j] == '\r' || src[j] == '\n') {
			j++
		}
		s.emit(Newline, j, "")
		if s.top().closer != ']' {
			s.setMode(modeStart)
		}
		return
	case c == '#':
		j := i
		for j < len(src) && src[j] != '\r' && src[j] != '\n' {
			j++
		}
		s.emit(Comment, j, "")
		return
	case c == '<' && strings.HasPrefix(src[i:], "<#"):
		end := len(src)
		if k := strings.Index(src[i+2:], "#>"); k >= 0 {
			end = i + 2 + k + 2
		}
		s.emit(Comment, end, "")
		return
	case member && (isIdent(r) || (c == '`' && i+1 < len(src))):
		end, v := s.identWord(i)
		s.emit(Word, end, v)
		return
	}

	if q := singleQuoteAt(src, i); q > 0 {
		s.operand()
		s.scanSingle(i + q)
		return
	}
	if q := doubleQuoteAt(src, i); q > 0 {
		s.operand()
		s.scanDouble(i + q)
		return
	}
	if dash := dashAt(src, i); dash > 0 {
		s.scanDash(i, dash, m)
		return
	}

	switch c {
	case '@':
		s.scanAt(i)
		return
	case '$':
		s.scanDollar(i)
		return
	case '(', '{':
		s.operand()
		s.emit(Punct, i+1, "")
		if c == '(' {
			s.push(')')
		} else {
			s.push('}')
		}
		return
	case ')', '}', ']':
		s.close(c)
		return
	case '[':
		s.scanBracket(i)
		return
	case ',':
		s.emit(Punct, i+1, "")
		return
	case ';':
		s.emit(Punct, i+1, "")
		s.setMode(modeStart)
		return
	case '|':
		end := i + 1
		if strings.HasPrefix(src[i:], "||") {
			end++
		}
		s.emit(Punct, end, "")
		s.setMode(modeStart)
		return
	case '&':
		if strings.HasPrefix(src[i:], "&&") {
			s.emit(Punct, i+2, "")
			s.setMode(modeStart)
		} else if m == modeStart { // call operator: a command name follows
			s.emit(Punct, i+1, "")
			s.setMode(modeArgs)
		} else { // background operator
			s.emit(Punct, i+1, "")
			s.setMode(modeStart)
		}
		return
	case '>':
		end := i + 1
		switch {
		case strings.HasPrefix(src[i:], ">>"):
			end = i + 2
		case strings.HasPrefix(src[i:], ">&1"), strings.HasPrefix(src[i:], ">&2"):
			end = i + 3
		}
		s.emit(Punct, end, "")
		return
	case '<':
		s.emit(Punct, i+1, "")
		return
	case '.':
		s.scanDot(i, m)
		return
	case ':':
		if strings.HasPrefix(src[i:], "::") {
			s.emit(Punct, i+2, "")
			s.member = true
		} else {
			s.emit(Punct, i+1, "")
		}
		return
	}

	if c >= '0' && c <= '9' {
		s.scanNumberOrWord(i, m)
		return
	}

	lastBacktick := c == '`' && i+1 >= len(src)
	switch m {
	case modeExpr:
		if strings.IndexByte("+*/%=!?", c) >= 0 {
			s.scanSymbolOperator(i)
			return
		}
		if isIdent(r) || (c == '`' && !lastBacktick) {
			end, v := s.identWord(i)
			s.emit(Word, end, v)
			return
		}
	case modeStart:
		// % and ? here are the ForEach-Object and Where-Object aliases,
		// so they start a command word below.
		if strings.IndexByte("+*/=!", c) >= 0 {
			s.scanSymbolOperator(i)
			return
		}
		if isGenericChar(src, i) && !lastBacktick {
			afterPipe := s.prevSig.Kind == Punct && s.prevSig.Text == "|"
			end, v := s.genericWord(i)
			s.emit(Word, end, v)
			if keywords[strings.ToLower(v)] && !afterPipe {
				s.setMode(modeStart)
			} else {
				s.setMode(modeArgs)
			}
			return
		}
	case modeArgs:
		if isGenericChar(src, i) && !lastBacktick {
			end, v := s.genericWord(i)
			s.emit(Word, end, v)
			return
		}
	}
	s.emit(Opaque, i+size, "")
}

// keywords keep statement-start position: what follows them is not their
// argument list.
var keywords = map[string]bool{
	"if": true, "elseif": true, "else": true, "while": true, "do": true, "until": true,
	"for": true, "foreach": true, "switch": true, "try": true, "catch": true, "finally": true,
	"function": true, "filter": true, "param": true, "return": true, "throw": true,
	"break": true, "continue": true, "exit": true, "trap": true, "begin": true,
	"process": true, "end": true, "data": true, "dynamicparam": true,
}

func (s *scanner) scanSpace() {
	src, j := s.src, s.pos
	for j < len(src) {
		if src[j] == '`' {
			if n := newlineLen(src, j+1); n > 0 {
				j += 1 + n
				continue
			}
			break
		}
		r, size := utf8.DecodeRuneInString(src[j:])
		if !isSpace(r) {
			break
		}
		j += size
	}
	s.emit(Space, j, "")
}

// scanDash handles a token starting with a dash (ASCII or typographic).
func (s *scanner) scanDash(i, dash int, m mode) {
	src := s.src
	j := i + dash
	if m == modeArgs {
		if j < len(src) && (isASCIILetter(src[j]) || src[j] == '_') {
			k := j
			for k < len(src) && (isASCIILetter(src[k]) || isASCIIDigit(src[k]) || src[k] == '_') {
				k++
			}
			name := strings.ToLower(src[j:k])
			if k < len(src) && src[k] == ':' && !strings.HasPrefix(src[k:], "::") {
				k++
			}
			s.emit(Param, k, name)
			return
		}
		end, v := s.genericWord(i)
		s.emit(Word, end, v)
		return
	}
	switch {
	case j < len(src) && isASCIILetter(src[j]):
		k := j
		for k < len(src) && isASCIILetter(src[k]) {
			k++
		}
		s.emit(Operator, k, strings.ToLower(src[j:k]))
		s.operand()
	case j < len(src) && src[j] == '=':
		s.emit(Operator, j+1, "-=")
		s.setMode(modeStart)
	case dashAt(src, j) > 0:
		s.emit(Operator, j+dashAt(src, j), "--")
	default:
		s.emit(Operator, j, "-")
		s.operand()
	}
}

// scanSymbolOperator handles + * / % = ! ? and their compound forms. An
// assignment returns to statement start: a command may follow it.
func (s *scanner) scanSymbolOperator(i int) {
	src := s.src
	c := src[i]
	next := byte(0)
	if i+1 < len(src) {
		next = src[i+1]
	}
	switch {
	case c == '?' && strings.HasPrefix(src[i:], "??="):
		s.emit(Operator, i+3, "")
		s.setMode(modeStart)
		return
	case c == '?' && next == '?':
		s.emit(Operator, i+2, "")
	case c == '+' && next == '+':
		s.emit(Operator, i+2, "")
	case next == '=' && c != '!' && c != '?' && c != '=':
		s.emit(Operator, i+2, "")
		s.setMode(modeStart)
		return
	case c == '=':
		s.emit(Operator, i+1, "")
		s.setMode(modeStart)
		return
	default:
		s.emit(Operator, i+1, "")
	}
	s.operand()
}

func (s *scanner) scanDot(i int, m mode) {
	src := s.src
	next := byte(0)
	if i+1 < len(src) {
		next = src[i+1]
	}
	if s.afterOperand() {
		if next == '.' {
			s.emit(Operator, i+2, "")
			return
		}
		s.emit(Punct, i+1, "")
		s.member = true
		return
	}
	if isASCIIDigit(next) {
		s.scanNumberOrWord(i, m)
		return
	}
	switch m {
	case modeStart:
		if next == '.' {
			s.emit(Operator, i+2, "")
			s.operand()
			return
		}
		if i+1 >= len(src) || !isGenericChar(src, i+1) {
			// Dot-source operator: a command name follows.
			s.emit(Punct, i+1, "")
			s.setMode(modeArgs)
			return
		}
		end, v := s.genericWord(i)
		s.emit(Word, end, v)
		s.setMode(modeArgs)
	case modeArgs:
		end, v := s.genericWord(i)
		s.emit(Word, end, v)
	default:
		if next == '.' {
			s.emit(Operator, i+2, "")
			return
		}
		s.emit(Punct, i+1, "")
	}
}

func (s *scanner) scanBracket(i int) {
	if s.afterOperand() {
		if s.prev.Kind == Type { // cast chain: [int][char]
			if end := scanType(s.src, i); end > 0 {
				s.emit(Type, end, s.src[i+1:end-1])
				return
			}
		}
		s.emit(Punct, i+1, "")
		s.push(']')
		s.setMode(modeExpr)
		return
	}
	if end := scanType(s.src, i); end > 0 {
		s.operand()
		s.emit(Type, end, s.src[i+1:end-1])
		return
	}
	s.operand()
	s.emit(Punct, i+1, "")
	s.push(']')
	s.setMode(modeExpr)
}

// scanType returns the end of a type literal starting with "[" at i, or -1.
func scanType(src string, i int) int {
	j := i + 1
	r, size := utf8.DecodeRuneInString(src[j:])
	if !(unicode.IsLetter(r) || r == '_') {
		return -1
	}
	j += size
	depth := 1
	for j < len(src) && j-i <= maxTypeLen {
		r, size := utf8.DecodeRuneInString(src[j:])
		switch {
		case r == '[':
			depth++
		case r == ']':
			depth--
			if depth == 0 {
				return j + 1
			}
		case r == ',' || r == ' ':
			if depth < 2 {
				return -1
			}
		case isIdent(r) || r == '.' || r == '+' || r == '`':
		default:
			return -1
		}
		j += size
	}
	return -1
}

func (s *scanner) scanNumberOrWord(i int, m mode) {
	if end := scanNumber(s.src, i); end > 0 {
		terminated := end == len(s.src)
		if !terminated {
			if m == modeArgs {
				terminated = s.wordEndsAt(end) || (s.src[end] == '`' && newlineLen(s.src, end+1) > 0)
			} else {
				r, _ := utf8.DecodeRuneInString(s.src[end:])
				terminated = !isIdent(r) && r != '`'
			}
		}
		if terminated {
			s.operand()
			s.emit(Number, end, "")
			return
		}
	}
	if m == modeExpr {
		end, v := s.identWord(i)
		if end > i {
			s.emit(Word, end, v)
		} else {
			s.emit(Opaque, i+1, "")
		}
		return
	}
	end, v := s.genericWord(i)
	s.emit(Word, end, v)
	if m == modeStart {
		s.setMode(modeArgs)
	}
}

// scanNumber returns the end of a numeric literal at i, or -1.
func scanNumber(src string, i int) int {
	j := i
	digits := func(ok func(byte) bool) int {
		k := j
		for k < len(src) && ok(src[k]) {
			k++
		}
		return k - j
	}
	switch {
	case len(src)-j > 2 && src[j] == '0' && (src[j+1]|0x20) == 'x' && isHexDigit(src[j+2]):
		j += 2
		j += digits(isHexDigit)
	case len(src)-j > 2 && src[j] == '0' && (src[j+1]|0x20) == 'b' && (src[j+2] == '0' || src[j+2] == '1'):
		j += 2
		j += digits(func(b byte) bool { return b == '0' || b == '1' })
	default:
		j += digits(isASCIIDigit)
		if j < len(src)-1 && src[j] == '.' && isASCIIDigit(src[j+1]) {
			j++
			j += digits(isASCIIDigit)
		}
		if j == i {
			return -1
		}
		if j < len(src) && (src[j]|0x20) == 'e' {
			k := j + 1
			if k < len(src) && (src[k] == '+' || src[k] == '-') {
				k++
			}
			if k < len(src) && isASCIIDigit(src[k]) {
				j = k
				j += digits(isASCIIDigit)
			}
		}
	}
	for _, suf := range []string{"ul", "uy", "us", "u", "l", "y", "s", "n", "d"} {
		if hasFoldPrefix(src[j:], suf) {
			j += len(suf)
			break
		}
	}
	for _, mul := range []string{"kb", "mb", "gb", "tb", "pb"} {
		if hasFoldPrefix(src[j:], mul) {
			j += len(mul)
			break
		}
	}
	return j
}

func (s *scanner) scanAt(i int) {
	src := s.src
	if i+1 < len(src) {
		switch src[i+1] {
		case '(':
			s.operand()
			s.emit(Punct, i+2, "")
			s.push(')')
			return
		case '{':
			s.operand()
			s.emit(Punct, i+2, "")
			s.push('}')
			return
		}
		if q := singleQuoteAt(src, i+1); q > 0 {
			if start := hereStart(src, i+1+q); start > 0 {
				s.operand()
				s.scanHereSingle(start)
				return
			}
		}
		if q := doubleQuoteAt(src, i+1); q > 0 {
			if start := hereStart(src, i+1+q); start > 0 {
				s.operand()
				s.scanHereDouble(start)
				return
			}
		}
		if r, _ := utf8.DecodeRuneInString(src[i+1:]); isIdent(r) { // splatting
			j := i + 1
			for j < len(src) {
				r, size := utf8.DecodeRuneInString(src[j:])
				if !isIdent(r) {
					break
				}
				j += size
			}
			s.emit(Opaque, j, "")
			return
		}
	}
	s.emit(Opaque, i+1, "")
}

func (s *scanner) scanDollar(i int) {
	src := s.src
	if i+1 >= len(src) {
		s.emit(Opaque, i+1, "")
		return
	}
	switch src[i+1] {
	case '(':
		s.operand()
		s.emit(Punct, i+2, "")
		s.push(')')
		return
	case '{':
		var b strings.Builder
		j := i + 2
		for j < len(src) && src[j] != '}' {
			if src[j] == '`' && j+1 < len(src) {
				j++
			}
			_, size := utf8.DecodeRuneInString(src[j:])
			b.WriteString(src[j : j+size])
			j += size
		}
		if j >= len(src) {
			s.emit(Opaque, len(src), "")
			return
		}
		s.operand()
		s.emit(Variable, j+1, strings.ToLower(b.String()))
		return
	case '$', '?', '^':
		s.operand()
		s.emit(Variable, i+2, src[i+1:i+2])
		return
	}
	j := varNameEnd(src, i+1)
	if j == i+1 {
		s.emit(Opaque, i+1, "")
		return
	}
	s.operand()
	s.emit(Variable, j, strings.ToLower(src[i+1:j]))
}

// varNameEnd returns the end of a variable name ("name" or "scope:name")
// starting at i, or i if there is none.
func varNameEnd(src string, i int) int {
	j := identEnd(src, i)
	if j > i && j+1 < len(src) && src[j] == ':' {
		if k := identEnd(src, j+1); k > j+1 {
			j = k
		}
	}
	return j
}

// scanSingle scans a single-quoted string whose content starts at i.
func (s *scanner) scanSingle(i int) {
	src := s.src
	var b strings.Builder
	for i < len(src) {
		if q := singleQuoteAt(src, i); q > 0 {
			if q2 := singleQuoteAt(src, i+q); q2 > 0 {
				b.WriteString(src[i+q : i+q+q2])
				i += q + q2
				continue
			}
			s.emit(StringLit, i+q, b.String())
			return
		}
		b.WriteByte(src[i])
		i++
	}
	s.emit(Opaque, len(src), "")
}

// scanDouble scans a double-quoted string whose content starts at i.
func (s *scanner) scanDouble(i int) {
	src := s.src
	var b strings.Builder
	var parts partList
	for i < len(src) {
		if q := doubleQuoteAt(src, i); q > 0 {
			if q2 := doubleQuoteAt(src, i+q); q2 > 0 {
				quote := src[i+q : i+q+q2]
				b.WriteString(quote)
				parts.literal(quote, i, i+q+q2)
				i += q + q2
				continue
			}
			parts.flush()
			s.emitParts(ExpandString, i+q, b.String(), parts.parts)
			return
		}
		next, ok := s.expandable(&b, &parts, i)
		if !ok {
			break
		}
		i = next
	}
	s.emit(Opaque, len(src), "")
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
// inside a double-quoted string: $(…), ${…}, $$, $?, $^, $name or
// $scope:name. It returns i when the "$" is literal and -1 when the
// expansion is cut off.
func (s *scanner) expansionEnd(i int) int {
	src := s.src
	if i+1 >= len(src) {
		return i
	}
	switch src[i+1] {
	case '(':
		return s.skipSubexpression(i + 2)
	case '{':
		j := i + 2
		for j < len(src) && src[j] != '}' {
			if src[j] == '`' {
				j++
			}
			j++
		}
		if j >= len(src) {
			return -1
		}
		return j + 1
	case '$', '?', '^':
		return i + 2
	}
	if j := varNameEnd(src, i+1); j > i+1 {
		return j
	}
	return i
}

// partList collects the Parts of an expandable string, merging adjacent
// literal units into one Part.
type partList struct {
	parts    []Part
	lit      []byte
	open     bool
	pos, end int // source range of the pending literal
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
		p.parts = append(p.parts, Part{Lit: string(p.lit), Pos: p.pos, End: p.end})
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

// skipSubexpression returns the index just past the ")" that closes a $(
// whose content starts at i, or -1.
func (s *scanner) skipSubexpression(i int) int {
	if s.depth >= maxNesting {
		return -1
	}
	sub := newScanner(s.src, i, false, s.depth+1)
	sub.stopAtParen = true
	sub.run()
	if !sub.stopped {
		return -1
	}
	return sub.pos
}

// decodeEscape appends the character a backtick escape at i stands for and
// returns the index after it. src[i] is '`' and src[i+1] exists.
func decodeEscape(b *strings.Builder, src string, i int) int {
	switch src[i+1] {
	case '0':
		b.WriteByte(0)
	case 'a':
		b.WriteByte('\a')
	case 'b':
		b.WriteByte('\b')
	case 'e':
		b.WriteByte(0x1b)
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
			b.WriteRune(r)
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
	if j == i+1 || j >= len(src) || src[j] != '}' || r > unicode.MaxRune || (r >= 0xd800 && r <= 0xdfff) {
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

func (s *scanner) scanHereDouble(start int) {
	src := s.src
	var b strings.Builder
	var parts partList
	for i := start; i < len(src); {
		if atLineStart(src, start, i) {
			if q := doubleQuoteAt(src, i); q > 0 && i+q < len(src) && src[i+q] == '@' {
				v := b.String()
				if i > start {
					// Drop the source line break before the closer. Trimming
					// the decoded text instead would also eat a `r before it.
					n := 1
					if i-2 >= start && src[i-2:i] == "\r\n" {
						n = 2
					}
					n = min(n, len(v))
					v = v[:len(v)-n]
					parts.trimLiteral(n)
				}
				parts.flush()
				s.emitParts(ExpandString, i+q+1, v, parts.parts)
				return
			}
		}
		next, ok := s.expandable(&b, &parts, i)
		if !ok {
			break
		}
		i = next
	}
	s.emit(Opaque, len(src), "")
}

// genericWord scans a command name or bare argument: everything up to a
// blank, a newline, a quote, a variable or ( ) { } ; , | & < >. Backticks
// escape the next character and are dropped from the value.
func (s *scanner) genericWord(i int) (int, string) {
	src := s.src
	var b strings.Builder
	for i < len(src) {
		if src[i] == '`' {
			if i+1 >= len(src) {
				return len(src), b.String()
			}
			if newlineLen(src, i+1) > 0 {
				break
			}
			_, size := utf8.DecodeRuneInString(src[i+1:])
			b.WriteString(src[i+1 : i+1+size])
			i += 1 + size
			continue
		}
		if s.wordEndsAt(i) {
			break
		}
		_, size := utf8.DecodeRuneInString(src[i:])
		b.WriteString(src[i : i+size])
		i += size
	}
	return i, b.String()
}

// wordEndsAt reports whether a bare command word cannot continue at i: a
// non-word character, or the "]" that closes the innermost open index.
func (s *scanner) wordEndsAt(i int) bool {
	return !isGenericChar(s.src, i) || (s.src[i] == ']' && s.top().closer == ']')
}

// identWord scans a member name or other bareword in an expression: letters,
// digits, "_" and backtick escapes.
func (s *scanner) identWord(i int) (int, string) {
	src := s.src
	var b strings.Builder
	for i < len(src) {
		if src[i] == '`' {
			if i+1 >= len(src) || newlineLen(src, i+1) > 0 {
				break
			}
			_, size := utf8.DecodeRuneInString(src[i+1:])
			b.WriteString(src[i+1 : i+1+size])
			i += 1 + size
			continue
		}
		r, size := utf8.DecodeRuneInString(src[i:])
		if !isIdent(r) {
			break
		}
		b.WriteString(src[i : i+size])
		i += size
	}
	return i, b.String()
}

func identEnd(src string, i int) int {
	for i < len(src) {
		r, size := utf8.DecodeRuneInString(src[i:])
		if !isIdent(r) {
			break
		}
		i += size
	}
	return i
}

func isIdent(r rune) bool {
	return r == '_' || (r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r)))
}

// isGenericChar reports whether src[i] can continue a bare command word.
func isGenericChar(src string, i int) bool {
	r, size := utf8.DecodeRuneInString(src[i:])
	if r == utf8.RuneError && size <= 1 {
		return false
	}
	if isSpace(r) || unicode.IsControl(r) {
		return false
	}
	switch r {
	case '(', ')', '{', '}', ';', ',', '|', '&', '<', '>', '$':
		return false
	}
	return singleQuoteAt(src, i) == 0 && doubleQuoteAt(src, i) == 0
}

// isSpace reports whitespace other than \r and \n. PowerShell takes every
// Unicode separator (Zs, Zl, Zp) as a blank; U+2028 and U+2029 do not end
// a line.
func isSpace(r rune) bool {
	switch r {
	case ' ', '\t', '\f', '\v', 0xa0, 0x85, 0xfeff:
		return true
	}
	return r > 0x7f && unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp)
}

func newlineLen(src string, i int) int {
	switch {
	case strings.HasPrefix(src[min(i, len(src)):], "\r\n"):
		return 2
	case i < len(src) && (src[i] == '\n' || src[i] == '\r'):
		return 1
	}
	return 0
}

// singleQuoteAt returns the byte length of a single quote at i (' or a
// typographic one PowerShell accepts), or 0.
func singleQuoteAt(src string, i int) int {
	if i >= len(src) {
		return 0
	}
	if src[i] == '\'' {
		return 1
	}
	switch r, size := utf8.DecodeRuneInString(src[i:]); r {
	case '\u2018', '\u2019', '\u201a', '\u201b':
		return size
	}
	return 0
}

// doubleQuoteAt is singleQuoteAt for double quotes.
func doubleQuoteAt(src string, i int) int {
	if i >= len(src) {
		return 0
	}
	if src[i] == '"' {
		return 1
	}
	switch r, size := utf8.DecodeRuneInString(src[i:]); r {
	case '\u201c', '\u201d', '\u201e':
		return size
	}
	return 0
}

// dashAt returns the byte length of a dash at i (- or the en, em and
// horizontal-bar dashes PowerShell accepts), or 0.
func dashAt(src string, i int) int {
	if i >= len(src) {
		return 0
	}
	if src[i] == '-' {
		return 1
	}
	switch r, size := utf8.DecodeRuneInString(src[i:]); r {
	case '\u2013', '\u2014', '\u2015':
		return size
	}
	return 0
}

func hasFoldPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func isASCIILetter(b byte) bool { return (b|0x20) >= 'a' && (b|0x20) <= 'z' }
func isASCIIDigit(b byte) bool  { return b >= '0' && b <= '9' }
func isHexDigit(b byte) bool    { return isASCIIDigit(b) || ((b|0x20) >= 'a' && (b|0x20) <= 'f') }

func hexVal(b byte) int {
	if isASCIIDigit(b) {
		return int(b - '0')
	}
	return int(b|0x20) - 'a' + 10
}
