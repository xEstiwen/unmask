// Package ps reads PowerShell source without ever running it.
package ps

import (
	"strings"
	"unicode"
	"unicode/utf16"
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
// the dash for dash operators and params ("replace"), the text with its
// quotes removed and its escapes applied for words, the name inside the brackets for types, the
// ASCII spelling for symbol operators ("-", "-=", "..") and Text otherwise.
type Token struct {
	Kind     Kind
	Text     string
	Value    string
	Pos, End int
	Parts    []Part // ExpandString only: its literal text and expansions, in order
	Joined   bool   // Newline only: the statement before it goes on after it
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
//
// Where comments, strings and statements begin and end is PowerShell's own
// reading, which testdata/pwsh-tokens.jsonl holds this one to. PowerShell
// has no single token grammar: its parser switches the tokenizer between
// modes, and what a character means depends on the mode. In a command's
// arguments a word runs through quotes, "$", "#", "@" and "<" up to
// whitespace or one of & ( ) , ; { | }, so the "#" of a'b'#c starts no
// comment; in an expression 'b'#c is a string and a comment. The scanner
// therefore follows the brackets and keywords that decide the mode.
func Tokenize(src string) []Token { return tokenize(src, false) }

// maxTokens is how many tokens are read of one script. What follows is a single
// Opaque one. A token takes some ninety bytes, and a list such as 1,1,1 has one
// for each character.
const maxTokens = 1 << 21

// tokenize is Tokenize for a whole script, or for the content of a $( ),
// where param and begin are ordinary commands.
func tokenize(src string, inner bool) []Token {
	s := &scanner{src: src, stack: []frame{{kind: frameStmts, begun: inner}}}
	for s.pos < len(src) {
		if len(s.toks) >= maxTokens {
			s.emit(Opaque, len(src), "")
			break
		}
		before := s.pos
		s.step()
		if s.pos <= before { // cannot happen; keeps Tokenize total regardless
			s.pos = before
			s.emit(Opaque, before+1, "")
		}
	}
	return s.toks
}

// mode is what the scanner expects next in the current frame.
type mode uint8

const (
	modeStart  mode = iota // start of a statement or pipeline element
	modeExpr               // inside an expression: -x is an operator
	modeArgs               // a command's arguments: -x is a parameter
	modeCall               // after & or .: what to call, then arguments
	modeCalled             // after a quoted "--%" to call: its members, then verbatim text
	modeQuoted             // after a quoted "--%" argument: verbatim text may follow a parameter
	modeLabel              // after break or continue: a label, or a new statement
	modeValue              // after a label that is a value: its members, then a new statement
	modeName               // after data: its name, or its parameters
)

// frameKind is what an open bracket holds.
type frameKind uint8

const (
	frameStmts   frameKind = iota // statements: the script, { }, $( ), @( )
	framePipe                     // one pipeline, where no keyword is known: ( )
	frameForeach                  // foreach ( $x in pipeline )
	frameExpr                     // expressions only: an index, method or attribute arguments, param( )
	frameType                     // a type name or attribute: [ ]
	frameHash                     // @{ }
	frameSwitch                   // the clauses of a switch
	frameClass                    // the members of a class or enum
)

// base is the mode a statement, or the frame's counterpart of one, starts in.
func (k frameKind) base() mode {
	switch k {
	case frameExpr, frameType, frameHash, frameClass:
		return modeExpr
	case frameSwitch:
		return modeArgs
	}
	return modeStart
}

// frame is an open bracket and the state of the scan inside it.
type frame struct {
	closer byte // ')', '}' or ']'; 0 for the outermost frame
	kind   frameKind
	mode   mode
	value  bool  // the group is a value: a "." or "[" right after it applies to it
	member bool  // the group is a member name: a "(" right after it is a call
	list   bool  // the [ ] is a list of type arguments, as in [a[b,c]]
	args   bool  // the ( ) holds arguments: a comma in it starts another expression
	stmt   group // the statement block it is, if any

	// What a keyword before them makes of the next "(" and "{" in this
	// frame. A paren or block set here belongs to the statement and is no
	// value.
	paren, block group
	begun        bool // neither param( ) nor begin { } can come any more
	params       bool // a param( ) was seen

	// The expression the frame is in.
	ternary int  // how many "?" still lack their ":"
	broken  bool // a line ended while one did: only a ":" goes on with the expression
	chained bool // it has got past an operator, a cast or a comma
	signed  bool // it is a label with an operator or a type before it
}

// start sets the mode a statement or pipeline element begins in.
func (f *frame) start(m mode) {
	f.mode = m
	f.ternary, f.broken, f.chained, f.signed = 0, false, false, false
}

// group is the bracket a keyword expects.
type group uint8

const (
	groupNone    group = iota // an ordinary value
	groupPipe                 // ( condition )
	groupForeach              // ( $x in pipeline )
	groupParams               // ( $x = 1, … )
	groupBlock                // { statements }
	groupBody                 // { statements }, which param( ) or begin { } may start
	groupDo                   // { statements } while or until
	groupIf                   // { statements } else or elseif
	groupTry                  // { statements } catch or finally
	groupSwitch               // { clauses }
	groupClass                // { members }
)

const maxTypeLen = 256 // longer bracketed text is never a type literal

type scanner struct {
	src     string
	pos     int
	toks    []Token
	stack   []frame
	open    [3]int // open frames by closer, see closerIndex
	prev    Token  // last token emitted
	prevSig Token  // last token that is not Space, Newline or Comment

	// All of these describe the last significant token.
	value  bool  // it ends a value
	typed  bool  // it ends a type literal or attribute
	gap    bool  // whitespace has followed it
	called bool  // it is a member name: "(" right after it is a call
	member bool  // it is a member access: a name follows
	redir  bool  // it is a redirection: its target follows, as an argument
	leads  bool  // that redirection starts a command
	dashed bool  // it is a command's name that looks like a parameter
	header bool  // it is a keyword
	prefix bool  // it is an operator that a value must follow
	closed group // the statement block it closed, if any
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
	member := s.member
	switch k {
	case Space, Newline:
		s.gap, s.called = true, false
	case Comment: // PowerShell reads $x<# #>.Length as $x.Length
		s.called = false
	default:
		s.gap, s.member, s.redir, s.header, s.called, s.dashed = false, false, false, false, false, false
		s.closed = groupNone
		s.called = k == Number && member // $a.1(2) is a call
		s.prefix = k == Operator && !(s.value && !s.typed && (value == "--" || s.src[s.pos:end] == "++"))
		s.value = k == Variable || k == StringLit || k == ExpandString || k == Number || k == Type
		s.typed = k == Type
		if k == Operator || k == Type {
			s.top().chained = true
		}
	}
	text := s.src[s.pos:end]
	value = joinSurrogates(value)
	if k != Opaque && !(utf8.ValidString(text) && utf8.ValidString(value)) {
		k = Opaque
	}
	if k == Opaque || (value == "" && !hasValue(k)) {
		value = text
	}
	if k != ExpandString {
		parts = nil
	}
	t := Token{Kind: k, Text: text, Value: value, Pos: s.pos, End: end, Parts: parts}
	s.toks = append(s.toks, t)
	s.prev = t
	if k != Space && k != Newline && k != Comment {
		s.prevSig = t
	}
	s.pos = end
}

// emitName emits a word that ends at end and is its own value.
func (s *scanner) emitName(end int) { s.emit(Word, end, s.src[s.pos:end]) }

// hasValue reports kinds whose Value may legitimately be empty: an empty
// string literal or ${}.
func hasValue(k Kind) bool {
	return k == StringLit || k == ExpandString || k == Variable || k == Word
}

func (s *scanner) top() *frame { return &s.stack[len(s.stack)-1] }

// operand notes that a value starts here: at statement start that makes the
// statement an expression.
func (s *scanner) operand() {
	if f := s.top(); f.mode == modeStart {
		f.start(modeExpr)
	}
}

// afterOperand reports whether the text before s.pos ends a value with no
// whitespace after it, so that "[" indexes it and "." accesses a member.
func (s *scanner) afterOperand() bool { return s.value && !s.gap }

func closerIndex(c byte) int {
	switch c {
	case ')':
		return 0
	case '}':
		return 1
	}
	return 2
}

// push opens a group whose text ends at end.
func (s *scanner) push(end int, f frame) {
	f.mode = f.kind.base()
	s.emit(Punct, end, "")
	s.stack = append(s.stack, f)
	s.open[closerIndex(f.closer)]++
}

// close handles ")", "}" or "]": it pops back to the matching opener, or
// ignores a closer that matches nothing. A group left open inside the one
// that ends is dropped, so no closer looks at an opener twice. A "]" closes
// nothing past an open ( or {, where it is a word of its own.
func (s *scanner) close(c byte) {
	if s.open[closerIndex(c)] == 0 || c == ']' && s.top().closer != c {
		f := s.top()
		if c == ']' && f.mode == modeStart {
			f.mode = modeArgs // the name of a command
		}
		s.operand()
		s.emit(Punct, s.pos+1, "")
		return
	}
	for {
		f := *s.top()
		s.stack = s.stack[:len(s.stack)-1]
		s.open[closerIndex(f.closer)]--
		if f.closer == c {
			s.emit(Punct, s.pos+1, "")
			s.value, s.called, s.closed = f.value, f.member, f.stmt
			if s.typed = f.kind == frameType; s.typed {
				s.top().chained = true
			}
			return
		}
	}
}

// openParen handles "(".
func (s *scanner) openParen() {
	f := s.top()
	fr := frame{closer: ')', kind: framePipe, value: true, member: s.member}
	switch {
	case s.called:
		fr.kind, fr.args = frameExpr, true
	case f.kind == frameType: // an attribute, which is no value
		fr.kind, fr.args, fr.value, f.value = frameExpr, true, false, false
	case f.paren != groupNone:
		fr.value = false
		switch f.paren {
		case groupForeach:
			fr.kind = frameForeach
		case groupParams:
			fr.kind = frameExpr
		}
		f.paren, f.mode = groupNone, modeStart
	case f.kind == frameClass && s.prevSig.Kind == Word: // a method, or : base(…)
		fr.kind, fr.args, fr.value = frameExpr, true, false
		f.block = groupBody
	default:
		s.operand()
	}
	s.push(s.pos+1, fr)
}

// openBrace handles "{".
func (s *scanner) openBrace() {
	f := s.top()
	fr := frame{closer: '}', kind: frameStmts, begun: true}
	switch {
	case f.block != groupNone:
		switch f.block {
		case groupBlock, groupDo, groupIf, groupTry:
			fr.stmt = f.block
		case groupBody:
			fr.begun = false
		case groupSwitch:
			fr.kind = frameSwitch
		case groupClass:
			fr.kind = frameClass
		}
		// Another statement may follow the block with no separator.
		f.paren, f.block, f.mode = groupNone, groupNone, modeStart
		if f.kind == frameClass {
			f.mode = modeExpr
		}
	case f.kind == frameSwitch:
		if p := s.prevSig.Text; p == "{" || p == ";" || s.closed == groupBlock {
			fr.begun = false // the condition of a clause
		} else {
			fr.stmt = groupBlock
		}
	default:
		fr.value, fr.member, fr.begun = true, s.member, false
		s.operand()
	}
	s.push(s.pos+1, fr)
}

// openIndex handles a "[" that indexes the value before it.
func (s *scanner) openIndex() {
	s.push(s.pos+1, frame{closer: ']', kind: frameExpr, value: true})
}

// next ends a statement or pipeline element with the separator that ends at
// end, and starts the next one.
func (s *scanner) next(end int, m mode) {
	s.emit(Punct, end, "")
	s.top().start(m)
}

// postfix reports whether the text at i goes on with the value before it,
// in the arguments of a command.
func (s *scanner) postfix(i int) bool {
	src := s.src
	switch {
	case s.member:
		return true
	case !s.afterOperand():
		return false
	case src[i] == '(' || src[i] == '{':
		return s.called
	case src[i] == '[' || strings.HasPrefix(src[i:], "?."):
		return true
	case strings.HasPrefix(src[i:], "?["):
		return !s.typed
	case src[i] == '.':
		return !blankAt(src, i+1) && src[i+1] != '.'
	}
	return strings.HasPrefix(src[i:], "::") && !blankAt(src, i+2)
}

func (s *scanner) step() {
	src, i := s.src, s.pos
	c := src[i]
	r, _ := utf8.DecodeRuneInString(src[i:])

	if f := s.top(); f.mode == modeCalled && newlineLen(src, i) == 0 && !s.postfix(i) && (s.gap || !strings.HasPrefix(src[i:], "<#")) {
		f.mode = modeArgs
		if s.scanVerbatim(); s.pos > i {
			return
		}
	}
	switch {
	case isSpace(r) || c == '`' && blankAfter(src, i+1):
		s.scanSpace()
		return
	case c == '\r' || c == '\n':
		s.scanNewline()
		return
	case s.assemblyNext():
		j := i
		for j < len(src) && !blankAt(src, j) && strings.IndexByte(",=]", src[j]) < 0 {
			j++
		}
		if j > i {
			s.emitName(j)
			return
		}
	}
	switch {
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
	}

	f := s.top()
	if f.broken {
		if f.broken = false; c != ':' {
			f.start(f.kind.base())
		} else {
			for k := len(s.toks) - 1; s.toks[k].Kind == Newline || s.toks[k].Kind == Space || s.toks[k].Kind == Comment; k-- {
				s.toks[k].Joined = s.toks[k].Kind == Newline
			}
		}
	}
	switch f.mode {
	case modeName:
		f.mode = modeArgs
		if isLetter(r) || r == '_' {
			s.emitName(identEnd(src, i))
			return
		}
	case modeCall:
		f.mode = modeArgs
		s.scanToken(i, r)
		switch {
		case s.quotedVerbatim():
			f.mode = modeCalled
		case s.prev.Kind == Number && strings.HasPrefix(src[s.pos:], ">"):
			f.mode = modeCall // the 2 of 2>
		case s.redir:
			s.leads = true
		}
		s.dashed = s.prev.Kind == Param
		return
	case modeArgs:
		whole := !s.member && s.argument()
		if s.scanToken(i, r); whole && s.quotedVerbatim() {
			f.mode = modeQuoted
		}
		return
	case modeQuoted:
		// a '--%' -b takes the text after -b as it is; a '--%' b does not.
		if s.prefix || s.postfix(i) {
			break
		}
		f.mode = modeArgs
		if s.scanToken(i, r); s.prev.Kind == Param {
			s.toks[len(s.toks)-1].Kind = Opaque // no parameter then, but text
			s.scanVerbatim()
		}
		return
	case modeLabel:
		switch op := labelOp(src, i); {
		case !f.signed && (isLetter(r) || r == '_'):
			f.start(modeStart)
			s.emitName(identEnd(src, i))
			return
		case op > 0:
			f.signed = true
			s.emit(Operator, op, "")
			return
		case c == '[' && (s.typed || endsWord(src, i+1)):
			f.signed = true // a type, maybe to cast the value after it
		case s.typed && c != '[' && s.postfix(i), s.labelValue(i):
			f.mode = modeValue
		default:
			f.start(modeStart)
		}
	case modeValue:
		switch {
		case s.member && labelOp(src, i) > 0:
			f.mode, f.signed = modeLabel, true
			s.emit(Operator, labelOp(src, i), "")
			return
		case !s.postfix(i):
			f.start(modeStart)
			if op := labelOp(src, i); op > i+1 && dashAt(src, i) != op-i { // $a.b++
				s.emit(Operator, op, "")
				return
			}
		}
	}
	s.scanToken(i, r)
}

// PowerShell reads the label of a break or continue as an argument of a
// command, not as an expression: a name, or one value with its members and
// the operators and [ type ]s that stand alone beside it. What follows is a
// new statement: the b#c of break 'a'b#c is a command, and so is the *2 of
// break $a.b*2. If no such value is there, as in break 1*2, there is no
// label, and the new statement starts right away.

// labelOp returns the end of an operator that stands alone at i, or 0. A
// member name can start with one too.
func labelOp(src string, i int) int {
	j := i
	if d := dashAt(src, i); d > 0 {
		j += d
		j += dashAt(src, j)
	} else if strings.HasPrefix(src[i:], "++") {
		j += 2
	} else if src[i] == '+' || src[i] == '!' {
		j++
	}
	if j == i || !endsWord(src, j) {
		return 0
	}
	return j
}

// labelValue reports whether a label's value starts at i.
func (s *scanner) labelValue(i int) bool {
	src := s.src
	switch src[i] {
	case '(', '{':
		return true
	case '$', '@':
		if i+1 < len(src) && (src[i+1] == '(' || src[i] == '@' && src[i+1] == '{') {
			return true
		}
	}
	if src[i] == '@' {
		q := singleQuoteAt(src, i+1) + doubleQuoteAt(src, i+1)
		return q > 0 && hereStart(src, i+1+q) > 0
	}
	if singleQuoteAt(src, i) > 0 || doubleQuoteAt(src, i) > 0 {
		return true
	}
	if end, _, ok := scanVariable(src, i); src[i] == '$' {
		return end > 0 && (!ok || s.argEnds(i, end))
	}
	if s.top().signed {
		if d := dashAt(src, i); d > 0 {
			i += d
		} else if src[i] == '+' {
			i++
		}
	}
	if i >= len(src) || !isASCIIDigit(src[i]) && src[i] != '.' {
		return false
	}
	end := scanNumber(src, i)
	return end > 0 && endsWord(src, end)
}

// scanToken scans a token that is neither trivia nor a label.
func (s *scanner) scanToken(i int, r rune) {
	src := s.src
	c := src[i]
	f := s.top()
	if f.mode == modeExpr && c != '[' && !s.typed {
		f.begun = true // an expression, not the attributes of a param( )
	}
	switch c {
	case '(':
		s.openParen()
		return
	case '{':
		s.openBrace()
		return
	case ')', '}':
		s.close(c)
		return
	case ',':
		s.operand()
		s.emit(Punct, i+1, "")
		f.chained = !f.args
		return
	case ';':
		f.paren, f.block, f.begun = groupNone, groupNone, true
		s.next(i+1, f.kind.base())
		return
	case '|':
		end := i + 1
		if strings.HasPrefix(src[i:], "||") {
			end++
		}
		s.next(end, modeStart)
		return
	case '&':
		switch {
		case strings.HasPrefix(src[i:], "&&"):
			s.next(i+2, modeStart)
		case f.mode == modeStart: // call operator: a command name follows
			f.begun = true
			s.next(i+1, modeCall)
		default: // background operator
			s.next(i+1, modeStart)
		}
		return
	}
	if c == '>' || c == '<' || c == '*' && strings.HasPrefix(src[i:], "*>") {
		s.scanRedirect(i)
		return
	}
	if q := singleQuoteAt(src, i); q > 0 {
		s.operand()
		s.named(func() { s.scanSingle(i + q) })
		return
	}
	if q := doubleQuoteAt(src, i); q > 0 {
		s.operand()
		s.named(func() { s.scanDouble(i + q) })
		return
	}
	if strings.HasPrefix(src[i:], "$(") {
		member := s.member
		s.operand()
		s.push(i+2, frame{closer: ')', value: true, member: member, begun: true})
		return
	}
	if c == '@' && s.scanAt(i) {
		return
	}

	switch {
	case s.redir || f.mode == modeArgs || f.mode == modeCalled || f.mode == modeQuoted || f.mode == modeValue:
		s.scanArg(i, r)
	case f.mode == modeExpr:
		s.scanExpr(i, r)
	default:
		s.scanStart(i, r)
	}
}

// named runs scan, which emits one token, and lets that token be a member
// name if one is expected.
func (s *scanner) named(scan func()) {
	member := s.member
	scan()
	s.called = member
}

// scanNewline ends a statement, unless what precedes it is unfinished. A
// ternary may be, and the next token tells.
func (s *scanner) scanNewline() {
	j := s.pos
	for j < len(s.src) && (s.src[j] == '\r' || s.src[j] == '\n') {
		j++
	}
	f := s.top()
	unfinished := s.header || s.member
	switch p := s.prevSig; p.Kind {
	case Punct:
		unfinished = unfinished || p.Text == "," || p.Text == "|" || p.Text == "||" || p.Text == "&&" || p.Text == ":" && f.chained
	case Operator:
		unfinished = unfinished || s.prefix
	}
	joined := unfinished && !s.header
	s.emit(Newline, j, "")
	s.toks[len(s.toks)-1].Joined = joined
	s.redir, s.header = false, false
	switch {
	case unfinished:
	case f.ternary > 0 && f.mode == modeExpr:
		f.broken = true
	default:
		f.start(f.kind.base())
	}
}

// scanStart scans the first token of a statement or pipeline element, which
// decides whether it is an expression or a command.
func (s *scanner) scanStart(i int, r rune) {
	src := s.src
	f := s.top()
	c := src[i]
	if c != '[' && !isLetter(r) {
		f.begun = true
	}
	if c >= '1' && c <= '6' && (strings.HasPrefix(src[i+1:], ">&1") || strings.HasPrefix(src[i+1:], ">&2")) {
		f.mode = modeArgs // a command that starts with a redirection
		s.emit(Number, i+1, "")
		return
	}
	if n := s.numberAt(i); n > 0 {
		s.operand()
		s.emit(Number, n, "")
		return
	}
	if dash := dashAt(src, i); dash > 0 {
		j := i + dash
		k := j
		for k < len(src) && isASCIILetter(src[k]) {
			k++
		}
		r, _ := utf8.DecodeRuneInString(src[j:])
		switch {
		case unaryDash[strings.ToLower(src[j:k])], dashAt(src, j) > 0, s.numberAt(j) > 0:
			f.mode = modeExpr
			s.scanDashOperator(i, dash)
		case isParamStart(r):
			f.mode = modeArgs
			s.scanParam(i, dash)
			s.dashed = true
		case r == '=' || r == '.' || unicode.IsDigit(r):
			s.command(i)
		default:
			f.mode = modeExpr
			s.scanDashOperator(i, dash)
		}
		return
	}
	next := byte(0)
	if i+1 < len(src) {
		next = src[i+1]
	}
	switch c {
	case '+', '!':
		word := next == '=' && c == '+'
		n, _ := utf8.DecodeRuneInString(src[i+1:])
		if (n == '.' || unicode.IsDigit(n)) && s.numberAt(i+1) == 0 {
			word = true
		}
		if c == '!' && (isLetter(n) || n == '_' || isRadix(src, i+1)) {
			word = true
		}
		if word {
			s.command(i)
			return
		}
		f.mode = modeExpr
		s.scanSymbolOperator(i)
	case '$':
		if end, name, ok := scanVariable(src, i); end > 0 {
			f.mode = modeExpr
			s.emitVariable(end, name, ok)
			return
		}
		s.command(i)
	case '@':
		s.emit(Opaque, identEnd(src, i+1), "")
	case '[':
		s.scanBracket(i)
	case ']':
		s.close(c)
	case '.':
		if next == '$' || next == '\'' || next == '"' || endsWord(src, i+1) {
			s.next(i+1, modeCall) // dot-source operator: a command name follows
			return
		}
		s.command(i)
	case ':':
		j := labelEnd(src, i)
		if j > 0 && endsWord(src, j) {
			// A label. A loop may follow it; anything else is read as
			// arguments.
			s.emit(Opaque, j, "")
			k := skipTrivia(src, j)
			if !loops[strings.ToLower(src[k:identEnd(src, k)])] {
				f.mode = modeArgs
			}
			return
		}
		if j > 0 {
			f.mode = modeArgs
			s.colonWord(i, j)
			return
		}
		s.command(i)
	default:
		s.command(i)
	}
}

// labelEnd returns the end of the ":name" at i, or 0.
func labelEnd(src string, i int) int {
	if r, _ := utf8.DecodeRuneInString(src[i+1:]); !isLetter(r) && r != '_' {
		return 0
	}
	return identEnd(src, i+1)
}

// colonWord scans a word that starts with ":" and a name ending at j.
// PowerShell first tries it as a label, and goes on past the character that
// says it is none: that one is text even if it is a quote or a backtick.
func (s *scanner) colonWord(i, j int) {
	src := s.src
	if endsWord(src, j) || src[j] != '`' && src[j] != '$' && singleQuoteAt(src, j) == 0 && doubleQuoteAt(src, j) == 0 {
		s.word(i)
		return
	}
	_, size := utf8.DecodeRuneInString(src[j:])
	s.emit(Opaque, s.scanWord(j+size).end, "")
}

// unaryDash are the dash operators an expression can start with.
var unaryDash = map[string]bool{
	"not": true, "bnot": true, "join": true, "split": true, "csplit": true, "isplit": true,
}

var loops = map[string]bool{"while": true, "do": true, "for": true, "foreach": true, "switch": true}

// command scans the word that starts a command, or a keyword.
func (s *scanner) command(i int) {
	f := s.top()
	f.mode = modeArgs
	afterPipe := s.prevSig.Kind == Punct && (s.prevSig.Text == "|" || s.prevSig.Text == "||" || s.prevSig.Text == "&&") ||
		s.header // return, throw, exit
	closed := s.closed
	w := s.word(i)
	if !w.plain || afterPipe || f.kind != frameStmts && f.kind != frameHash || !s.keyword(strings.ToLower(w.value), closed) {
		f.begun = true
	}
}

// keyword sets what follows the keyword just emitted, and reports false for
// a word that is an ordinary command name here. closed is the statement
// block that ended right before it.
func (s *scanner) keyword(kw string, closed group) bool {
	f := s.top()
	brace := func() bool { k := skipTrivia(s.src, s.pos); return k < len(s.src) && s.src[k] == '{' }
	paren, block, m := groupNone, groupNone, modeStart
	begun := true
	switch kw {
	case "elseif", "else":
		if closed != groupIf {
			return false
		}
	case "catch", "finally":
		if closed != groupTry {
			return false
		}
	}
	switch kw {
	case "if", "elseif":
		paren, block = groupPipe, groupIf
	case "for":
		paren, block = groupPipe, groupBlock
	case "while":
		paren = groupPipe
		if closed != groupDo {
			block = groupBlock
		}
	case "until":
		if closed != groupDo {
			return false
		}
		paren = groupPipe
	case "foreach":
		paren, block = groupForeach, groupBlock
	case "switch":
		paren, block, m = groupPipe, groupSwitch, modeArgs
	case "do":
		block = groupDo
	case "try", "catch":
		block = groupTry
	case "else", "finally", "trap":
		block = groupBlock
	case "data":
		block, m = groupBlock, modeName
	case "function", "filter", "workflow":
		paren, block, m = groupParams, groupBody, modeArgs
	case "class", "enum":
		block, m = groupClass, modeExpr
	case "param":
		// Anywhere but first it is a command.
		if k := skipTrivia(s.src, s.pos); f.begun || f.params || k >= len(s.src) || s.src[k] != '(' {
			return false
		}
		paren, begun, f.params = groupParams, false, true
	case "begin", "process", "end", "clean", "dynamicparam":
		if f.begun || !brace() {
			return false
		}
		block, begun = groupBlock, false
	case "return", "throw", "exit":
	case "break", "continue":
		m = modeLabel
	default:
		return false
	}
	f.paren, f.block, f.mode, f.begun = paren, block, m, begun
	s.header = kw != "break" && kw != "continue"
	return true
}

// scanArg scans a token of a command's arguments, or a redirection's
// target.
func (s *scanner) scanArg(i int, r rune) {
	src := s.src
	c := src[i]
	next := byte(0)
	if i+1 < len(src) {
		next = src[i+1]
	}
	switch {
	case s.member && (isLetter(r) || r == '_'):
		s.emitName(identEnd(src, i))
		s.value, s.called = true, true
		return
	case s.member && labelOp(src, i) > 0: // $a.- 'b'
		if f := s.top(); f.mode == modeCalled {
			f.mode = modeQuoted
		}
		s.emit(Operator, labelOp(src, i), "")
		return
	case c >= '1' && c <= '6' && next == '>': // 2>&1, 2>file
		s.emit(Number, i+1, "")
		return
	case isASCIIDigit(c) || c == '.' && isASCIIDigit(next):
		if s.afterOperand() && c == '.' {
			break
		}
		if end := scanNumber(src, i); end > 0 && endsWord(src, end) {
			s.emit(Number, end, "")
			return
		}
	}
	if dash := dashAt(src, i); dash > 0 {
		j := i + dash
		r, _ := utf8.DecodeRuneInString(src[j:])
		switch {
		case isParamStart(r):
			s.scanParam(i, dash)
		case dashAt(src, j) > 0 && endsWord(src, j+dashAt(src, j)):
			// "--": every later argument is positional, -Name included.
			// The parser does not model that.
			s.emit(Opaque, j+dashAt(src, j), "")
		default:
			s.word(i)
		}
		return
	}
	switch c {
	case '$':
		end, name, ok := scanVariable(src, i)
		if end > 0 && (!ok || s.argEnds(i, end)) {
			s.emitVariable(end, name, ok)
			return
		}
	case '@':
		end := varNameEnd(src, i+1)
		if next == '$' || next == '?' || next == '^' {
			end = i + 2
		}
		if end == i+1 || s.argEnds(i, end) { // splatting
			s.emit(Opaque, end, "")
			return
		}
	case '?':
		if s.afterOperand() && next == '.' {
			s.emit(Operator, i+2, "")
			s.member = true
			return
		}
		if s.afterOperand() && next == '[' {
			s.push(i+2, frame{closer: ']', kind: frameExpr, value: true})
			return
		}
	case '[':
		if s.afterOperand() {
			s.openIndex()
			return
		}
	case ']':
		if s.top().closer == c {
			s.close(c)
		} else {
			s.emitName(i + 1)
		}
		return
	case '.':
		if s.afterOperand() {
			if next != '.' && !blankAt(src, i+1) {
				s.emit(Punct, i+1, "")
				s.member = true
				return
			}
		} else if next == '$' || next == '\'' || next == '"' {
			s.emitName(i + 1)
			return
		}
	case ':':
		if s.afterOperand() && next == ':' && !blankAt(src, i+2) {
			s.emit(Punct, i+2, "")
			s.member = true
			return
		}
		if j := labelEnd(src, i); j > 0 {
			s.colonWord(i, j)
			return
		}
	}
	s.word(i)
}

// argEnds reports whether a variable or splat from i to end stands alone as
// an argument. Any other character after it makes both part of one word, as
// in $a-$b.
func (s *scanner) argEnds(i, end int) bool {
	src := s.src
	if endsWord(src, end) {
		return true
	}
	if n := src[i+1]; n == '$' || n == '?' || n == '^' {
		return false
	}
	return src[end] == '.' || src[end] == '[' || src[i+1] != '{' && (src[end] == '=' || strings.HasPrefix(src[end:], "::"))
}

// scanExpr scans a token inside an expression.
func (s *scanner) scanExpr(i int, r rune) {
	src := s.src
	f := s.top()
	c := src[i]
	next := byte(0)
	if i+1 < len(src) {
		next = src[i+1]
	}
	switch {
	case c == '`' && next == 0, c == 0:
		s.emit(Opaque, i+1, "")
		return
	case s.member && (isLetter(r) || r == '_' || c == '`'):
		end, v := identWord(src, i)
		s.emit(Word, end, v)
		s.value, s.called = true, true
		return
	case f.kind == frameType && isIdent(r),
		f.block == groupClass && isIdent(r) && s.prevSig.Kind == Punct: // class A : B
		s.typeWord(i)
		return
	case s.value && c >= '1' && c <= '6' && next == '>': // 'a' 2>file
		s.emit(Number, i+1, "")
		return
	case c != '.' || !s.afterOperand():
		end := s.numberAt(i)
		if end == 0 && f.chained { // the first number of an expression runs on through "?" and ":"
			if end = scanNumber(src, i); end < 0 || end >= len(src) || src[end] != '?' && src[end] != ':' {
				end = 0
			}
		}
		if end > 0 {
			s.emit(Number, end, "")
			return
		}
	}
	if dash := dashAt(src, i); dash > 0 {
		s.scanDashOperator(i, dash)
		return
	}
	switch c {
	case '+', '*', '/', '%', '=', '!', '?':
		s.scanSymbolOperator(i)
	case '$':
		if end, name, ok := scanVariable(src, i); end > 0 {
			s.emitVariable(end, name, ok)
			return
		}
		s.opaqueWord(i)
	case '@':
		s.emit(Opaque, identEnd(src, i+1), "")
	case '[':
		s.scanBracket(i)
	case ']':
		s.close(c)
	case '.':
		switch {
		case next == '.':
			s.emit(Operator, i+2, "")
		case s.afterOperand():
			s.emit(Punct, i+1, "")
			s.member = true
		default:
			s.emit(Punct, i+1, "")
		}
	case ':':
		if next != ':' {
			s.emit(Punct, i+1, "")
			f.ternary, f.chained = max(f.ternary-1, 0), true
			return
		}
		member := s.afterOperand()
		s.emit(Punct, i+2, "")
		s.member = member
	default:
		if !isLetter(r) && r != '_' {
			s.opaqueWord(i)
			return
		}
		attributed := s.typed
		end, v := identWord(src, i)
		s.emit(Word, end, v)
		s.value = true
		switch {
		case f.kind == frameForeach && strings.EqualFold(v, "in"):
			f.mode, s.value = modeStart, false
		case f.kind == frameStmts && attributed && strings.EqualFold(v, "param"):
			s.keyword("param", groupNone) // [CmdletBinding()] param(…)
			s.value = false
		}
	}
}

// opaqueWord makes a word PowerShell has no use for in an expression one
// Opaque token.
func (s *scanner) opaqueWord(i int) {
	w := s.scanWord(i)
	s.emit(Opaque, w.end, "")
}

// assemblyNext reports whether an assembly name or a property of one comes
// next, as in [a, b, Version=1]. It is any text, "#" and quotes included.
func (s *scanner) assemblyNext() bool {
	f := s.top()
	return f.kind == frameType && !f.list && (s.prevSig.Text == "," || s.prevSig.Text == "=")
}

// typeWord scans a name inside [ ], where "#" is a name character.
func (s *scanner) typeWord(i int) {
	src := s.src
	j := i
	for j < len(src) {
		r, size := utf8.DecodeRuneInString(src[j:])
		if !isIdent(r) && strings.IndexByte(".`+#\\", src[j]) < 0 {
			break
		}
		j += size
	}
	s.emitName(j)
	s.value = true
}

// scanRedirect scans >, >>, *>, < and the merging forms.
func (s *scanner) scanRedirect(i int) {
	src := s.src
	f := s.top()
	end := i + 1
	if src[i] == '*' {
		end++
	}
	merge := false
	if src[i] != '<' {
		switch {
		case strings.HasPrefix(src[end:], ">"):
			end++
		case (src[i] == '*' || s.prev.Kind == Number) && (strings.HasPrefix(src[end:], "&1") || strings.HasPrefix(src[end:], "&2")):
			end += 2 // without a stream before it, ">" lacks its target and "&" is an operator
			merge = true
		}
	}
	leads := f.mode == modeStart
	if leads {
		f.mode = modeArgs
	}
	s.emit(Punct, end, "")
	s.redir, s.leads = !merge, leads
}

func (s *scanner) scanSpace() {
	src, j := s.src, s.pos
	for j < len(src) {
		if src[j] == '`' && blankAfter(src, j+1) {
			j++
			if n := newlineLen(src, j); n > 0 {
				j += n
				continue
			}
		}
		r, size := utf8.DecodeRuneInString(src[j:])
		if !isSpace(r) {
			break
		}
		j += size
	}
	s.emit(Space, j, "")
}

// scanParam scans a -Name parameter. It runs to the end of the word or to a
// ".", "[" or ":", the last included; a quote makes it an ordinary word.
func (s *scanner) scanParam(i, dash int) {
	src := s.src
	j := i + dash
	for j < len(src) && !endsWord(src, j) && src[j] != '.' && src[j] != '[' && src[j] != ':' {
		if singleQuoteAt(src, j) > 0 || doubleQuoteAt(src, j) > 0 {
			if strings.ContainsAny(src[i:j], "`$") { // text by now, not an escape or a variable
				s.emit(Opaque, s.scanWord(j).end, "")
				return
			}
			s.word(i)
			return
		}
		_, size := utf8.DecodeRuneInString(src[j:])
		j += size
	}
	name := strings.ToLower(src[i+dash : j])
	if j < len(src) && src[j] == ':' {
		j++
	}
	s.emit(Param, j, name)
}

func isParamStart(r rune) bool { return isLetter(r) || r == '_' || r == '?' }

// scanDashOperator handles an operator starting with a dash (ASCII or
// typographic).
func (s *scanner) scanDashOperator(i, dash int) {
	src := s.src
	j := i + dash
	switch {
	case j < len(src) && isASCIILetter(src[j]):
		k := j
		for k < len(src) && isASCIILetter(src[k]) {
			k++
		}
		s.emit(Operator, k, strings.ToLower(src[j:k]))
	case j < len(src) && src[j] == '=':
		s.emit(Operator, j+1, "-=")
		s.assigned()
	case dashAt(src, j) > 0:
		s.emit(Operator, j+dashAt(src, j), "--")
	default:
		s.emit(Operator, j, "-")
	}
}

// scanSymbolOperator handles + * / % = ! ? and their compound forms.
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
		s.assigned()
	case c == '?' && next == '.' && s.afterOperand():
		s.emit(Operator, i+2, "")
		s.member = true
	case c == '?' && next == '[' && s.afterOperand() && !s.typed: // no index follows a type
		s.push(i+2, frame{closer: ']', kind: frameExpr, value: true})
	case c == '?' && next == '?', c == '+' && next == '+':
		s.emit(Operator, i+2, "")
	case next == '=' && c != '!' && c != '?' && c != '=':
		s.emit(Operator, i+2, "")
		s.assigned()
	case c == '=':
		s.emit(Operator, i+1, "")
		s.assigned()
	default:
		s.emit(Operator, i+1, "")
		if c == '?' {
			s.top().ternary++
		}
	}
}

// assigned follows an assignment operator: a statement comes next, except
// where only an expression can.
func (s *scanner) assigned() {
	switch f := s.top(); f.kind {
	case frameExpr, frameType, frameClass:
		f.start(f.mode)
	default:
		f.start(modeStart)
	}
}

// scanBracket handles a "[" in an expression: an index, a type literal, or
// the start of a type or attribute scanType does not cover.
func (s *scanner) scanBracket(i int) {
	f := s.top()
	if s.afterOperand() && !s.typed && f.kind != frameType {
		s.openIndex()
		return
	}
	if end := scanType(s.src, i); end > 0 && f.kind != frameType {
		s.operand()
		s.emit(Type, end, s.src[i+1:end-1])
		return
	}
	if s.afterOperand() && f.kind != frameType {
		// [a][b#c] is a second type; no index follows a type.
		if r, _ := utf8.DecodeRuneInString(s.src[skipTrivia(s.src, i+1):]); !isIdent(r) {
			s.openIndex()
			return
		}
	}
	s.operand()
	s.push(i+1, frame{closer: ']', kind: frameType, value: true, list: f.kind == frameType && s.prevSig.Kind == Word})
}

// scanType returns the end of a type literal starting with "[" at i, or -1.
// Blanks may stand around the name and its brackets, not within the name.
func scanType(src string, i int) int {
	j := skipBlanks(src, i+1)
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
		case r == ' ' || r == '\t':
			j = skipBlanks(src, j)
			if depth < 2 && (j == len(src) || src[j] != '[' && src[j] != ']') {
				return -1
			}
			continue
		case r == ',':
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

// skipBlanks returns the index of the first byte from i on that is no space
// or tab.
func skipBlanks(src string, i int) int {
	for i < len(src) && (src[i] == ' ' || src[i] == '\t') {
		i++
	}
	return i
}

// numberAt returns the end of the number at i as an expression reads it, or
// 0: one that runs into other text is no number.
func (s *scanner) numberAt(i int) int {
	src := s.src
	if i >= len(src) || !isASCIIDigit(src[i]) && src[i] != '.' {
		return 0
	}
	end := scanNumber(src, i)
	if end <= 0 {
		return 0
	}
	if endsWord(src, end) || src[end] == 0 || strings.IndexByte("!#%*+,-./<=>]", src[end]) >= 0 || dashAt(src, end) > 0 {
		return end
	}
	return 0
}

// isRadix reports a 0x or 0b number at i.
func isRadix(src string, i int) bool {
	return i+1 < len(src) && src[i] == '0' && (src[i+1]|0x20 == 'x' || src[i+1]|0x20 == 'b')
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
	case len(src)-j >= 2 && src[j] == '0' && (src[j+1]|0x20) == 'x':
		j += 2 // 0x alone is a number too: 0
		j += digits(isHexDigit)
	case len(src)-j > 2 && src[j] == '0' && (src[j+1]|0x20) == 'b' && (src[j+2] == '0' || src[j+2] == '1'):
		j += 2
		j += digits(func(b byte) bool { return b == '0' || b == '1' })
	default:
		j += digits(isASCIIDigit)
		if j < len(src) && src[j] == '.' && (j > i && !strings.HasPrefix(src[j+1:], ".") || j+1 < len(src) && isASCIIDigit(src[j+1])) {
			j++
			j += digits(isASCIIDigit)
		}
		if j == i {
			return -1
		}
		if j < len(src) && (src[j]|0x20) == 'e' {
			k := j + 1
			if k < len(src) && src[k] == '+' {
				k++
			} else {
				k += dashAt(src, k)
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

// scanAt handles @(, @{ and here-strings, and reports false for any other
// "@".
func (s *scanner) scanAt(i int) bool {
	src := s.src
	if i+1 >= len(src) {
		return false
	}
	switch src[i+1] {
	case '(':
		member := s.member
		s.operand()
		s.push(i+2, frame{closer: ')', value: true, member: member, begun: true})
		return true
	case '{':
		s.operand()
		s.push(i+2, frame{closer: '}', kind: frameHash, value: true})
		return true
	}
	if q := singleQuoteAt(src, i+1); q > 0 {
		if start := hereStart(src, i+1+q); start > 0 {
			s.operand()
			s.scanHereSingle(start)
			return true
		}
	}
	if q := doubleQuoteAt(src, i+1); q > 0 {
		if start := hereStart(src, i+1+q); start > 0 {
			s.operand()
			s.scanHereDouble(start)
			return true
		}
	}
	return false
}

// emitVariable emits the variable that ends at end; ok is false when its
// ${ is not closed.
func (s *scanner) emitVariable(end int, name string, ok bool) {
	k := Variable
	if !ok {
		k = Opaque
	}
	member := s.member
	if name = joinSurrogates(name); !utf8.ValidString(name) {
		k = Opaque // before ToLower, which would make it valid
	}
	s.emit(k, end, strings.ToLower(name))
	s.called = member
}

// scanVariable reads the variable at the "$" at i: ${name}, $$, $?, $^,
// $name or $scope:name. It returns its end, or 0 if there is none, and its
// name. ok is false when a ${ is not closed; it then runs to the end of
// src.
func scanVariable(src string, i int) (end int, name string, ok bool) {
	if i+1 >= len(src) {
		return 0, "", false
	}
	switch src[i+1] {
	case '{':
		var b strings.Builder
		j := i + 2
		for j < len(src) && src[j] != '}' {
			if src[j] == '`' && j+1 < len(src) {
				j = decodeEscape(&b, src, j)
				continue
			}
			b.WriteByte(src[j])
			j++
		}
		if j >= len(src) {
			return len(src), "", false
		}
		return j + 1, b.String(), true
	case '$', '?', '^':
		return i + 2, src[i+1 : i+2], true
	}
	if j := varNameEnd(src, i+1); j > i+1 {
		return j, src[i+1 : j], true
	}
	return 0, "", false
}

// varNameEnd returns the end of a variable name starting at i, or i if
// there is none. "?" is a name character. So is a ":" that no other ":"
// follows: the first needs a name after it, and any later one belongs to
// the name, as in "$env:a: b".
func varNameEnd(src string, i int) int {
	at := func(k int) rune {
		r, _ := utf8.DecodeRuneInString(src[min(k, len(src)):])
		return r
	}
	named := func(r rune) bool { return isIdent(r) || r == '?' }
	if strings.HasPrefix(src[i:], "::") && at(i+2) != ':' {
		if i++; !named(at(i + 1)) {
			return i + 1 // $::
		}
	}
	j, scoped := i, false
	for {
		r := at(j)
		if r == ':' {
			if n := at(j + 1); n == ':' || !scoped && !named(n) {
				return j
			}
			scoped = true
		} else if !named(r) {
			return j
		}
		j += utf8.RuneLen(r)
	}
}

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

// bareWord is a scanned word: where it ends, its decoded text, whether that
// text is all of it (no expansion, nothing cut off), and whether the source
// spells it without quotes or backticks.
type bareWord struct {
	end          int
	value        string
	exact, plain bool
}

// word emits the word at i: a Word whose Value is its decoded text, or
// Opaque if that is not known.
func (s *scanner) word(i int) bareWord {
	member := s.member
	w := s.scanWord(i)
	k := Word
	if !w.exact || member {
		k = Opaque
	}
	verbatim := w.exact && w.value == "--%" && s.argument()
	s.emit(k, w.end, w.value)
	if verbatim {
		s.scanVerbatim()
	}
	return w
}

// argument reports whether the next token starts an argument of its own, and
// not a redirection's target, the value of a -Name: or more of a list.
func (s *scanner) argument() bool {
	p := s.prevSig
	return (!s.redir || s.leads) && p.Text != "," && !(p.Kind == Param && !s.dashed && strings.HasSuffix(p.Text, ":"))
}

// quotedVerbatim reports whether the last token is a string that reads --%.
func (s *scanner) quotedVerbatim() bool {
	return (s.prev.Kind == StringLit || s.prev.Kind == ExpandString) && s.prev.Value == "--%"
}

// scanWord reads a command name or bare argument. It runs to whitespace or
// one of & ( ) , ; { | }. Quoted pieces, escapes and expansions inside it
// are decoded as in a string; "#", "@", "<" and ">" are text.
func (s *scanner) scanWord(i int) bareWord {
	src := s.src
	var b strings.Builder
	w := bareWord{exact: true, plain: true}
	for !endsWord(src, i) {
		next := 0
		if src[i] == '`' && i+1 < len(src) {
			next = decodeEscape(&b, src, i)
		} else if q := singleQuoteAt(src, i); q > 0 {
			next = singleBody(&b, src, i+q)
		} else if q := doubleQuoteAt(src, i); q > 0 {
			var parts partList
			next = s.doubleBody(&b, &parts, i+q)
			for _, p := range parts.parts {
				w.exact = w.exact && !p.Expr
			}
		} else if src[i] == '$' && s.expansionEnd(i) != i {
			next = s.expansionEnd(i)
			w.exact = false
		} else {
			_, size := utf8.DecodeRuneInString(src[i:])
			b.WriteString(src[i : i+size])
			i += size
			continue
		}
		w.plain = false
		if next < 0 { // cut off
			w.exact = false
			i = len(src)
			break
		}
		i = next
	}
	w.end, w.value = i, b.String()
	return w
}

// scanVerbatim makes what follows --% (however it is spelled) Opaque:
// PowerShell passes the rest of the line as it is, up to a | or && outside
// double quotes.
func (s *scanner) scanVerbatim() {
	src := s.src
	quoted := false
	j := s.pos
	for ; j < len(src) && newlineLen(src, j) == 0; j++ {
		if doubleQuoteAt(src, j) > 0 {
			quoted = !quoted
		} else if !quoted && (src[j] == '|' || strings.HasPrefix(src[j:], "&&")) {
			break
		}
	}
	if j > s.pos {
		s.emit(Opaque, j, "")
	}
}

// endsWord reports whether a bare word cannot continue at i.
func endsWord(src string, i int) bool {
	if i >= len(src) || strings.IndexByte("&(),;{|}", src[i]) >= 0 {
		return true
	}
	return blankAt(src, i)
}

// blankAt reports whether i is at whitespace, a line break or the end.
func blankAt(src string, i int) bool {
	if i >= len(src) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(src[i:])
	return isSpace(r) || r == '\r' || r == '\n'
}

// blankAfter is blankAt after a backtick: with it, the backtick is
// whitespace too.
func blankAfter(src string, i int) bool { return i < len(src) && blankAt(src, i) }

// skipTrivia returns the index of the first token at or after i that is
// not whitespace, a line break or a comment.
func skipTrivia(src string, i int) int {
	for i < len(src) {
		r, size := utf8.DecodeRuneInString(src[i:])
		switch {
		case blankAt(src, i):
			i += size
		case r == '`' && blankAfter(src, i+1):
			i++
		case r == '#':
			for i < len(src) && newlineLen(src, i) == 0 {
				i++
			}
		case strings.HasPrefix(src[i:], "<#"):
			k := strings.Index(src[i+2:], "#>")
			if k < 0 {
				return len(src)
			}
			i += 2 + k + 2
		default:
			return i
		}
	}
	return i
}

// identWord scans a member name or other bareword in an expression: letters,
// digits, "_" and backtick escapes.
func identWord(src string, i int) (int, string) {
	var b strings.Builder
	for i < len(src) {
		if src[i] == '`' {
			if i+1 >= len(src) || blankAt(src, i+1) {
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

// isLetter and isIdent see what .NET's char does: one UTF-16 unit, so a
// letter outside the BMP is none.
func isLetter(r rune) bool { return r < 0x10000 && r != utf8.RuneError && unicode.IsLetter(r) }

func isIdent(r rune) bool { return r == '_' || isLetter(r) || r < 0x10000 && unicode.IsDigit(r) }

// isSpace reports whitespace other than \r and \n. PowerShell takes every
// Unicode separator (Zs, Zl, Zp) as a blank; U+2028 and U+2029 do not end
// a line.
func isSpace(r rune) bool {
	switch r {
	case ' ', '\t', '\f', '\v', 0xa0, 0x85:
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
