package ps

import (
	"math"
	"math/bits"
	"strings"
)

// Node is one parsed construct. Span is its byte range in the source the
// script was parsed from: src[pos:end].
type Node interface{ Span() (pos, end int) }

// Extent is a node's byte range in the source.
type Extent struct{ Pos, End int }

func (e Extent) Span() (pos, end int) { return e.Pos, e.End }

// Str is a string literal or a bare command word. When Expand is false,
// Value is the decoded text. When Expand is true the string is an
// expandable one with at least one expansion: Parts holds its pieces in
// order (*Str literal chunks, *Var for $name and ${…}, *SubExpr for $(…))
// and Value is empty.
type Str struct {
	Extent
	Value  string
	Expand bool
	Parts  []Node
}

// Num is an integer literal, with any kb…pb multiplier applied.
type Num struct {
	Extent
	Value int64
}

// Var is a variable: Name is lower case, without "$" and braces
// ("env:comspec", "a b", "_").
type Var struct {
	Extent
	Name string
}

// TypeLit is a type literal not applied as a cast: [string] in
// [string]::Join, or the [int] in $x -as [int].
type TypeLit struct {
	Extent
	Name string
}

// Binary is L Op R. Op is the operator's lower-case name without the dash
// ("f", "replace", "creplace", "join", "eq", "band", "and") or its symbol
// ("+", "-", "*", "/", "%").
type Binary struct {
	Extent
	Op   string
	L, R Node
}

// Unary is Op X: "-", "+", "!", "not", "bnot", "join", "split", "++", "--".
type Unary struct {
	Extent
	Op string
	X  Node
}

// Index is X[I]; I may be an *ArrayLit or *Range.
type Index struct {
	Extent
	X, I Node
}

// Range is From..To.
type Range struct {
	Extent
	From, To Node
}

// Member is X.Name, or X::Name when Static. Name is a *Str for a plain
// name, or the expression that computes it ($x.("Down"+"load")). Call
// reports a method call X.Name(Args...).
type Member struct {
	Extent
	X      Node
	Name   Node
	Static bool
	Args   []Node
	Call   bool
}

// Cast is [Type]X. Type is the text inside the brackets ("char[]").
type Cast struct {
	Extent
	Type string
	X    Node
}

// ArrayLit is a comma list a,b,c, or the one-element unary ,a.
type ArrayLit struct {
	Extent
	Elems []Node
}

// ArrayExpr is @( … ): its statements' output, always as an array.
type ArrayExpr struct {
	Extent
	Stmts []Node
}

// Paren is ( … ) holding one statement (an expression, command, pipeline
// or assignment).
type Paren struct {
	Extent
	X Node
}

// SubExpr is $( … ), also inside expandable strings.
type SubExpr struct {
	Extent
	Stmts []Node
}

// Block is a script block { … }.
type Block struct {
	Extent
	Stmts []Node
}

// Command is a command invocation. Invoke is "", "&" or ".". Name is a
// *Str for a bare command word, or the expression after & or ..
type Command struct {
	Extent
	Invoke string
	Name   Node
	Args   []Node
}

// ParamArg is a -Name parameter in a command's arguments. Name is lower
// case, without the dash or a trailing colon.
type ParamArg struct {
	Extent
	Name string
}

// Pipeline is two or more stages joined by "|".
type Pipeline struct {
	Extent
	Stages []Node
}

// Assign is Target Op X with Op one of = += -= *= /= %= ??=. X is a
// statement: an expression, command or pipeline. Type is a type in front of
// Target, "" for none; only those of varTypes are parsed.
type Assign struct {
	Extent
	Type   string
	Target *Var
	Op     string
	X      Node
}

// OpaqueNode is source the parser does not model: a construct outside the
// subset (if, function, …), a malformed statement or anything past the
// nesting cap.
type OpaqueNode struct{ Extent }

// Script is a parsed source.
type Script struct {
	Src   string
	Stmts []Node
}

// maxDepth caps nesting: beyond it the rest of the enclosing group is
// Opaque.
const maxDepth = 256

// Parse parses src. It never fails: whatever it does not understand
// becomes Opaque over its full balanced span, and every span is a range of
// src. A group ( { [ @( $( left open ends where its content ends.
func Parse(src string) *Script {
	rescan := 16*len(src) + 1<<16
	p := newParser(Tokenize(src), 0, &rescan, offsets{})
	return &Script{Src: src, Stmts: p.statements()}
}

type parser struct {
	toks []Token // significant tokens: no Space or Comment
	// For an opening ( [ { @( @{ $( token: the index of its closer or,
	// when unclosed, of the token that cut it off. -1 for other tokens.
	close []int
	shut  []bool // the opener at this index is closed by its own closer
	i     int
	lim   int // end of the group being parsed
	depth int
	// rescan is how many more bytes of $( … ) inside strings may be
	// tokenized. Each nesting level reads its content again, so without a
	// bound the work would grow with depth times length.
	rescan *int
	// src maps offsets in the tokenized text to the script, for the Parts
	// of a token; the tokens themselves are already mapped.
	src offsets
}

func newParser(all []Token, depth int, rescan *int, src offsets) *parser {
	toks := make([]Token, 0, len(all))
	for _, t := range all {
		if t.Kind != Space && t.Kind != Comment {
			toks = append(toks, t)
		}
	}
	p := &parser{toks: toks, lim: len(toks), depth: depth, rescan: rescan, src: src}
	p.matchGroups()
	return p
}

// matchGroups pairs brackets the way the tokenizer does: a closer closes
// the innermost open group it matches, cutting off any groups opened inside
// that one; a closer that matches nothing is a stray token, and so is a "]"
// inside an open ( or {.
func (p *parser) matchGroups() {
	p.close = make([]int, len(p.toks))
	p.shut = make([]bool, len(p.toks))
	type open struct {
		at     int
		closer byte
	}
	var stack []open
	var count [3]int // open groups by closer, so a stray one is known at once
	push := func(at int, closer byte) {
		stack = append(stack, open{at, closer})
		count[closerIndex(closer)]++
	}
	for i, t := range p.toks {
		p.close[i] = -1
		if t.Kind != Punct {
			continue
		}
		switch t.Text {
		case "(", "@(", "$(":
			push(i, ')')
		case "{", "@{":
			push(i, '}')
		case "[", "?[":
			push(i, ']')
		case ")", "}", "]":
			if n := len(stack); t.Text == "]" && (n == 0 || stack[n-1].closer != ']') {
				break
			}
			for count[closerIndex(t.Text[0])] > 0 {
				o := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				count[closerIndex(o.closer)]--
				p.close[o.at] = i
				if o.closer == t.Text[0] {
					p.shut[o.at] = true
					break
				}
			}
		}
	}
	for _, o := range stack {
		p.close[o.at] = len(p.toks)
	}
}

// ---- token helpers

func (p *parser) more() bool { return p.i < p.lim }

func (p *parser) punctAt(j int, s string) bool {
	return j < p.lim && p.toks[j].Kind == Punct && p.toks[j].Text == s
}

func (p *parser) at(s string) bool { return p.punctAt(p.i, s) }

func (p *parser) atNewline() bool { return p.more() && p.toks[p.i].Kind == Newline }

func (p *parser) skipNewlines() {
	for p.atNewline() {
		p.i++
	}
}

// nextSig returns the index of the first token at or after j that is not a
// Newline.
func (p *parser) nextSig(j int) int {
	for j < p.lim && p.toks[j].Kind == Newline {
		j++
	}
	return j
}

// adjacent reports whether the next token starts right where the last
// consumed one ended.
func (p *parser) adjacent() bool {
	return p.more() && p.i > 0 && p.toks[p.i].Pos == p.toks[p.i-1].End
}

// skipOne consumes one token, or a whole group if it is an opener.
func (p *parser) skipOne() {
	if c := p.close[p.i]; c >= 0 {
		end := min(c, p.lim)
		if p.shut[p.i] && end < p.lim {
			end++
		}
		p.i = max(end, p.i+1)
		return
	}
	p.i++
}

// atStmtEnd reports whether a statement may end here.
func (p *parser) atStmtEnd() bool {
	return !p.more() || p.atNewline() && !p.toks[p.i].Joined || p.at(";")
}

// skipStmt consumes tokens up to the end of the statement.
func (p *parser) skipStmt() {
	for !p.atStmtEnd() {
		p.skipOne()
	}
}

// opaqueFrom returns an Opaque over the tokens consumed since start,
// consuming one token if there are none.
func (p *parser) opaqueFrom(start int) Node {
	if p.i <= start {
		if start >= p.lim {
			pos := 0
			if start > 0 && start <= len(p.toks) {
				pos = p.toks[start-1].End
			}
			return &OpaqueNode{Extent{pos, pos}}
		}
		p.i = start + 1
	}
	return &OpaqueNode{Extent{p.toks[start].Pos, p.toks[p.i-1].End}}
}

// opaqueRest returns an Opaque over the rest of the current group.
func (p *parser) opaqueRest() Node {
	start := p.i
	p.i = p.lim
	return p.opaqueFrom(start)
}

func spanEnd(n Node) int {
	_, end := n.Span()
	return end
}

func spanPos(n Node) int {
	pos, _ := n.Span()
	return pos
}

// enter starts parsing the content of the group opened at p.i and returns
// the outer limit for leave.
func (p *parser) enter() (open, outer int) {
	open, outer = p.i, p.lim
	c := p.close[open]
	if c < 0 {
		c = open + 1
	}
	p.lim = min(c, outer)
	p.i = open + 1
	return open, outer
}

// leave ends the group opened at open: it moves past its closer and returns
// the group's extent. An unclosed group ends where its content ends.
func (p *parser) leave(open, outer int) Extent {
	c := p.lim
	p.lim = outer
	p.i = c
	end := p.toks[open].End
	switch {
	case p.shut[open] && c < outer:
		end = p.toks[c].End
		p.i = c + 1
	case c-1 > open:
		end = p.toks[c-1].End
	}
	return Extent{p.toks[open].Pos, end}
}

// ---- statements

// statements parses statements up to the end of the current group.
func (p *parser) statements() []Node {
	var out []Node
	for {
		for p.atNewline() || p.at(";") {
			p.i++
		}
		if !p.more() {
			return out
		}
		out = append(out, p.statement())
	}
}

// statement parses one statement; a statement it cannot parse becomes
// Opaque up to its end.
func (p *parser) statement() Node {
	if p.depth >= maxDepth {
		return p.opaqueRest()
	}
	start := p.i
	t := p.toks[p.i]
	if kw := strings.ToLower(t.Value); t.Kind == Word && keywords[kw] {
		return p.keywordStatement()
	}
	var n Node
	p.depth++
	if t.Kind == Variable && p.i+1 < p.lim && isAssignOp(p.toks[p.i+1]) {
		n = p.assignment("")
	} else if t.Kind == Type && p.i+2 < p.lim && p.toks[p.i+1].Kind == Variable && isAssignOp(p.toks[p.i+2]) && varTypes[canonType(t.Value)] {
		p.i++
		n = p.assignment(t.Value)
	} else {
		n = p.pipeline()
	}
	p.depth--
	if n == nil || !p.atStmtEnd() {
		p.i = start
		p.skipStmt()
		return p.opaqueFrom(start)
	}
	return n
}

// keywords start statements outside the subset.
var keywords = map[string]bool{
	"if": true, "elseif": true, "else": true, "while": true, "do": true, "until": true,
	"for": true, "foreach": true, "switch": true, "try": true, "catch": true, "finally": true,
	"function": true, "filter": true, "param": true, "return": true, "throw": true,
	"break": true, "continue": true, "exit": true, "trap": true, "begin": true,
	"process": true, "end": true, "clean": true, "data": true, "dynamicparam": true,
	"class": true, "enum": true, "using": true, "workflow": true, "configuration": true,
}

// continuations are the keywords that may continue a compound statement
// after its block, also on a later line.
var continuations = map[string][]string{
	"if": {"elseif", "else"}, "elseif": {"elseif", "else"},
	"try": {"catch", "finally"}, "catch": {"catch", "finally"},
	"do": {"while", "until"},
}

// keywordStatement makes a statement outside the subset Opaque over its
// whole span: for compound statements that includes their blocks and any
// else/elseif/catch/finally, or the while/until of a do, on later lines.
// Whatever follows the last block or param(…) starts the next statement.
func (p *parser) keywordStatement() Node {
	start := p.i
	kw := strings.ToLower(p.toks[p.i].Value)
	p.i++
	switch kw {
	case "return", "throw", "exit", "break", "continue", "using":
		p.skipStmt() // they take the rest of the statement
	case "elseif", "else", "catch", "finally", "until":
		p.skipStmt() // a command: the real ones are part of the statement they continue
	case "begin", "process", "end", "clean", "dynamicparam":
		if p.punctAt(p.nextSig(p.i), "{") {
			p.skipCompound(kw)
		} else {
			p.skipStmt() // a command
		}
	case "function", "filter", "workflow", "class", "enum":
		p.skipNewlines() // the name may be on the next line
		p.skipCompound(kw)
	case "param":
		if j := p.nextSig(p.i); p.punctAt(j, "(") {
			p.i = j
			p.skipOne()
		} else {
			p.skipStmt() // a command of that name
		}
	default:
		p.skipCompound(kw)
	}
	return p.opaqueFrom(start)
}

func (p *parser) skipCompound(kw string) {
	needBlock := true
	for p.more() {
		if needBlock {
			switch {
			case p.atNewline() && p.toks[p.i].Joined:
				p.i++
			case p.atNewline():
				// A block or condition may start on the next line.
				j := p.nextSig(p.i)
				if !p.punctAt(j, "{") && !p.punctAt(j, "(") {
					return
				}
				p.i = j
			case p.at(";"):
				return
			case p.at("{"):
				p.skipOne()
				needBlock = false
			default:
				p.skipOne()
			}
			continue
		}
		j := p.nextSig(p.i)
		if j >= p.lim || p.toks[j].Kind != Word || !hasString(continuations[kw], strings.ToLower(p.toks[j].Value)) {
			return
		}
		p.i = j + 1
		if kw == "do" {
			if k := p.nextSig(p.i); p.punctAt(k, "(") {
				p.i = k
				p.skipOne()
			}
			return
		}
		needBlock = true
	}
}

func hasString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func isAssignOp(t Token) bool {
	if t.Kind != Operator {
		return false
	}
	switch t.Value {
	case "=", "+=", "-=", "*=", "/=", "%=", "??=":
		return true
	}
	return false
}

func (p *parser) assignment(typ string) Node {
	pos := p.toks[p.i].Pos
	if typ != "" {
		pos = p.toks[p.i-1].Pos
	}
	v, op := p.toks[p.i], p.toks[p.i+1]
	p.i += 2
	p.skipNewlines()
	if p.atStmtEnd() {
		return nil
	}
	x := p.statement()
	target := &Var{Extent{v.Pos, v.End}, v.Value}
	return &Assign{Extent{pos, spanEnd(x)}, typ, target, op.Value, x}
}

func (p *parser) pipeline() Node {
	first := p.stage()
	if first == nil {
		return nil
	}
	stages := []Node{first}
	for p.at("|") || p.pipeOnNextLine() {
		p.i++
		p.skipNewlines()
		if p.atStmtEnd() {
			return nil
		}
		s := p.stage()
		if s == nil {
			return nil
		}
		stages = append(stages, s)
	}
	if len(stages) == 1 {
		return first
	}
	return &Pipeline{Extent{spanPos(first), spanEnd(stages[len(stages)-1])}, stages}
}

// pipeOnNextLine moves to a "|" that starts a later line. PowerShell 7
// carries the pipeline on there; Windows PowerShell refuses the script.
func (p *parser) pipeOnNextLine() bool {
	j := p.nextSig(p.i)
	if j == p.i || !p.punctAt(j, "|") {
		return false
	}
	p.i = j
	return true
}

// stage parses a command, or an expression, at command position.
func (p *parser) stage() Node {
	t := p.toks[p.i]
	switch {
	case t.Kind == Word:
		return p.command()
	case t.Kind == Punct && (t.Text == "&" || t.Text == "."):
		// At command position the tokenizer only makes "." Punct where it
		// is the dot-source operator.
		return p.command()
	}
	return p.expression(false)
}

// ---- commands

func (p *parser) command() Node {
	start := p.i
	t := p.toks[p.i]
	invoke := ""
	var name Node
	if t.Kind == Word {
		p.i++
		name = &Str{Extent: Extent{t.Pos, t.End}, Value: t.Value}
	} else {
		invoke = t.Text
		p.i++
		if !p.more() {
			return nil
		}
		if n := p.toks[p.i]; n.Kind == Number && p.i+1 < p.lim && isRedirect(p.toks[p.i+1]) && p.toks[p.i+1].Pos == n.End {
			return nil // & 2>a: PowerShell takes the 2> for the name
		} else if n.Kind == Word {
			p.i++
			name = &Str{Extent: Extent{n.Pos, n.End}, Value: n.Value}
		} else if name = p.postfix(false); name == nil {
			return nil
		}
	}
	if p.mergeable() {
		return nil // a name glued to more text, like foo$x
	}
	var args []Node
	for !p.atArgsEnd() {
		a := p.arg()
		if a == nil {
			return nil
		}
		args = append(args, a)
	}
	return &Command{Extent{p.toks[start].Pos, p.toks[p.i-1].End}, invoke, name, args}
}

func (p *parser) atArgsEnd() bool {
	if !p.more() || p.atNewline() {
		return true
	}
	t := p.toks[p.i]
	if t.Kind != Punct {
		return false
	}
	switch t.Text {
	case ";", "|", "||", "&&", "&", ")", "}", "]":
		return true
	}
	return false
}

func isRedirect(t Token) bool {
	if t.Kind != Punct {
		return false
	}
	switch t.Text {
	case ">", ">>", "*>", "*>>", "<":
		return true
	}
	return isMerge(t)
}

// isMerge reports a redirection that names its target stream itself.
func isMerge(t Token) bool {
	return t.Kind == Punct && (strings.HasSuffix(t.Text, ">&1") || strings.HasSuffix(t.Text, ">&2"))
}

// arg parses one command argument: a parameter, a redirection, or an
// element or comma list of elements.
func (p *parser) arg() Node {
	t := p.toks[p.i]
	switch {
	case t.Kind == Param:
		if prev := p.toks[p.i-1]; prev.Kind == Param && strings.HasSuffix(prev.Text, ":") {
			return nil // -a:-b passes the text -b to -a
		}
		p.i++
		return &ParamArg{Extent{t.Pos, t.End}, t.Value}
	case isRedirect(t):
		return p.redirect(p.i)
	}
	first := p.argElem()
	if first == nil || !p.at(",") {
		return first
	}
	elems := []Node{first}
	for p.at(",") {
		p.i++
		p.skipNewlines()
		if p.atArgsEnd() {
			return nil
		}
		e := p.argElem()
		if e == nil {
			return nil
		}
		elems = append(elems, e)
	}
	return &ArrayLit{Extent{spanPos(first), spanEnd(elems[len(elems)-1])}, elems}
}

// argElem parses a bare word (a *Str) or a value. A value glued to more
// text (a$b, 'a'.Length) is one argument PowerShell builds from both, and
// becomes Opaque.
func (p *parser) argElem() Node {
	if t := p.toks[p.i]; t.Kind == Number && p.i+1 < p.lim && isRedirect(p.toks[p.i+1]) && p.toks[p.i+1].Pos == t.End {
		start := p.i
		p.i++
		return p.redirect(start) // 2>&1, 2>$null
	}
	return p.argValue()
}

// argValue is argElem without the numbered redirection, so that a
// redirection's target never starts another redirection: in 2>2>x the
// second 2> is the next argument, not part of the first.
func (p *parser) argValue() Node {
	start := p.i
	t := p.toks[p.i]
	var n Node
	switch t.Kind {
	case Word:
		p.i++
		n = &Str{Extent: Extent{t.Pos, t.End}, Value: t.Value}
	default:
		n = p.postfix(true)
	}
	if n == nil {
		return nil
	}
	if !p.mergeable() {
		return n
	}
	for p.mergeable() {
		p.skipOne()
	}
	return p.opaqueFrom(start)
}

// mergeable reports whether the next token is glued to the previous one and
// would be part of the same argument.
func (p *parser) mergeable() bool {
	if !p.adjacent() {
		return false
	}
	t := p.toks[p.i]
	if t.Kind == Newline || isRedirect(t) {
		return false
	}
	if t.Kind == Punct {
		switch t.Text {
		case ";", "|", "||", "&&", "&", ",", ")", "}", "]", "(", "{":
			return false
		}
	}
	return true
}

// redirect makes a redirection starting at token start, with its target,
// Opaque. p.i is at the redirection operator.
func (p *parser) redirect(start int) Node {
	t := p.toks[p.i]
	p.i++
	if !isMerge(t) && !p.atArgsEnd() && !isRedirect(p.toks[p.i]) {
		if p.argValue() == nil { // also for > -a, a file of that name
			return nil
		}
	}
	return p.opaqueFrom(start)
}

// ---- expressions

// Binary precedence levels, loosest first, as in PowerShell's parser.
const (
	levelLogical  = iota // -and -or -xor
	levelBitwise         // -band -bor -bxor
	levelCompare         // -eq … -replace -split -join -is -as -shl -shr
	levelAdd             // + -
	levelMultiply        // * / %
	levelFormat          // -f
	levelRange           // ..
	levelComma           // , then unary
)

var compareOps = map[string]bool{
	"eq": true, "ne": true, "gt": true, "ge": true, "lt": true, "le": true,
	"like": true, "notlike": true, "match": true, "notmatch": true,
	"contains": true, "notcontains": true, "in": true, "notin": true,
	"replace": true, "split": true, "join": true,
}

func binaryLevel(t Token) int {
	if t.Kind != Operator {
		return -1
	}
	switch v := t.Value; v {
	case "and", "or", "xor":
		return levelLogical
	case "band", "bor", "bxor":
		return levelBitwise
	case "is", "isnot", "as", "shl", "shr":
		return levelCompare
	case "+", "-":
		return levelAdd
	case "*", "/", "%":
		return levelMultiply
	case "f":
		return levelFormat
	case "..":
		return levelRange
	default:
		if compareOps[v] || len(v) > 1 && (v[0] == 'c' || v[0] == 'i') && compareOps[v[1:]] {
			return levelCompare
		}
	}
	return -1
}

var unaryOps = map[string]bool{
	"-": true, "+": true, "!": true, "not": true, "bnot": true,
	"join": true, "split": true, "++": true, "--": true,
}

// expression parses a full expression. noComma excludes the comma
// operator, for method-call arguments, where commas separate arguments.
func (p *parser) expression(noComma bool) Node { return p.binary(levelLogical, noComma) }

func (p *parser) binary(level int, noComma bool) Node {
	if level == levelComma {
		return p.array(noComma)
	}
	l := p.binary(level+1, noComma)
	if l == nil {
		return nil
	}
	for p.more() && binaryLevel(p.toks[p.i]) == level {
		op := p.toks[p.i].Value
		p.i++
		p.skipNewlines()
		r := p.binary(level+1, noComma)
		if r == nil {
			return nil
		}
		e := Extent{spanPos(l), spanEnd(r)}
		if level == levelRange {
			l = &Range{e, l, r}
		} else {
			l = &Binary{e, op, l, r}
		}
	}
	return l
}

func (p *parser) array(noComma bool) Node {
	first := p.unary()
	if first == nil || noComma || !p.at(",") {
		return first
	}
	elems := []Node{first}
	for p.at(",") {
		p.i++
		p.skipNewlines()
		e := p.unary()
		if e == nil {
			return nil
		}
		elems = append(elems, e)
	}
	return &ArrayLit{Extent{spanPos(first), spanEnd(elems[len(elems)-1])}, elems}
}

// unary parses prefix operators, the unary comma and casts, which bind
// tighter than any binary operator but looser than member access and
// indexing.
func (p *parser) unary() Node {
	if !p.more() {
		return nil
	}
	t := p.toks[p.i]
	prefix := t.Kind == Operator && unaryOps[t.Value] ||
		t.Kind == Punct && t.Text == "," ||
		t.Kind == Type && p.i+1 < p.lim && startsOperand(p.toks[p.i+1])
	if !prefix {
		return p.postfix(false)
	}
	if p.depth >= maxDepth {
		return p.opaqueRest()
	}
	p.i++
	p.depth++
	x := p.unary()
	p.depth--
	if x == nil {
		return nil
	}
	e := Extent{t.Pos, spanEnd(x)}
	switch t.Kind {
	case Operator:
		return &Unary{e, t.Value, x}
	case Type:
		return &Cast{e, t.Value, x}
	}
	return &ArrayLit{e, []Node{x}}
}

// startsOperand reports whether t can begin the operand of a cast.
func startsOperand(t Token) bool {
	switch t.Kind {
	case Variable, StringLit, ExpandString, Number, Type, Opaque:
		return true
	case Operator:
		return unaryOps[t.Value]
	case Punct:
		switch t.Text {
		case "(", "$(", "@(", "@{":
			return true
		}
	}
	return false
}

// postfix parses a primary followed by member access, static member access
// and indexing, none of which allow a space before them. In command
// arguments (args) only variables and bracketed values take them.
func (p *parser) postfix(args bool) Node {
	x := p.primary()
	if x == nil {
		return nil
	}
	if args {
		switch x.(type) {
		case *Var, *Paren, *SubExpr, *ArrayExpr:
		default:
			return x
		}
	}
	for p.adjacent() {
		switch {
		case p.at("."), p.at("::"):
			if x = p.member(x); x == nil {
				return nil
			}
		case p.at("["):
			if x = p.index(x); x == nil {
				return nil
			}
		default:
			return x
		}
	}
	return x
}

func (p *parser) member(x Node) Node {
	static := p.at("::")
	p.i++
	if !p.adjacent() {
		return nil
	}
	var name Node
	switch t := p.toks[p.i]; {
	case t.Kind == Word:
		p.i++
		name = &Str{Extent: Extent{t.Pos, t.End}, Value: t.Value}
	case t.Kind == StringLit, t.Kind == ExpandString, t.Kind == Variable, p.at("("), p.at("$("):
		name = p.primary()
	}
	if name == nil {
		return nil
	}
	m := &Member{X: x, Name: name, Static: static}
	if p.adjacent() && p.at("(") {
		m.Call = true
		m.Args = p.callArgs()
	}
	m.Extent = Extent{spanPos(x), p.toks[p.i-1].End}
	return m
}

// callArgs parses (a, b, …) after a method name. If the arguments do not
// parse, or the nesting cap is reached, they become a single Opaque over the
// content.
func (p *parser) callArgs() []Node {
	open, outer := p.enter()
	args := []Node{}
	ok := true
	p.skipNewlines()
	capped := p.depth >= maxDepth
	p.depth++
	for !capped && p.more() {
		a := p.expression(true)
		if a == nil {
			ok = false
			break
		}
		args = append(args, a)
		p.skipNewlines()
		if !p.at(",") {
			break
		}
		p.i++
		p.skipNewlines()
		if !p.more() {
			ok = false
		}
	}
	p.depth--
	if p.more() {
		ok = false
	}
	content := p.lim
	p.leave(open, outer)
	if !ok {
		e := Extent{p.toks[open+1].Pos, p.toks[content-1].End}
		return []Node{&OpaqueNode{e}}
	}
	return args
}

func (p *parser) index(x Node) Node {
	open, outer := p.enter()
	p.skipNewlines()
	var i Node
	if p.more() {
		i = p.statement()
	}
	p.skipNewlines()
	ok := i != nil && !p.more()
	e := p.leave(open, outer)
	e.Pos = spanPos(x)
	if !ok {
		return &OpaqueNode{e}
	}
	return &Index{e, x, i}
}

func (p *parser) primary() Node {
	if !p.more() {
		return nil
	}
	t := p.toks[p.i]
	e := Extent{t.Pos, t.End}
	switch t.Kind {
	case StringLit:
		p.i++
		return &Str{Extent: e, Value: t.Value}
	case ExpandString:
		p.i++
		return p.expandString(t)
	case Number:
		p.i++
		if v, ok := parseNumber(t.Text); ok {
			return &Num{e, v}
		}
		return &OpaqueNode{e}
	case Variable:
		p.i++
		return &Var{e, t.Value}
	case Type:
		p.i++
		return &TypeLit{e, t.Value}
	case Opaque:
		p.i++
		return &OpaqueNode{e}
	case Punct:
		switch t.Text {
		case "(":
			return p.paren()
		case "$(":
			open, outer := p.enter()
			stmts := p.statements()
			return &SubExpr{p.leave(open, outer), stmts}
		case "@(":
			open, outer := p.enter()
			stmts := p.statements()
			return &ArrayExpr{p.leave(open, outer), stmts}
		case "{":
			open, outer := p.enter()
			stmts := p.statements()
			return &Block{p.leave(open, outer), stmts}
		case "@{":
			// Hashtables are outside the subset.
			open, outer := p.enter()
			return &OpaqueNode{p.leave(open, outer)}
		}
	}
	return nil
}

// paren parses ( statement ). Anything else inside, or nothing, makes the
// whole group Opaque.
func (p *parser) paren() Node {
	open, outer := p.enter()
	p.skipNewlines()
	var x Node
	if p.more() {
		x = p.statement()
	}
	p.skipNewlines()
	ok := x != nil && !p.more()
	e := p.leave(open, outer)
	if !ok {
		return &OpaqueNode{e}
	}
	return &Paren{e, x}
}

// expandString builds a *Str from an ExpandString token's parts.
func (p *parser) expandString(t Token) Node {
	e := Extent{t.Pos, t.End}
	expand := false
	for _, part := range t.Parts {
		expand = expand || part.Expr
	}
	if !expand {
		return &Str{Extent: e, Value: t.Value}
	}
	parts := make([]Node, 0, len(t.Parts))
	for _, part := range t.Parts {
		pe := Extent{p.src.of(part.Pos), p.src.of(part.End)}
		if part.Expr {
			parts = append(parts, p.expansion(part, !strings.HasPrefix(t.Text, "@")))
		} else {
			parts = append(parts, &Str{Extent: pe, Value: part.Lit})
		}
	}
	return &Str{Extent: e, Expand: true, Parts: parts}
}

// expansion parses one $name, ${…} or $(…) of an expandable string from
// its source text, with spans in the original source. In a "…" string
// (doubled) PowerShell takes the escapes of double quotes out of the code
// before it parses it.
func (p *parser) expansion(part Part, doubled bool) Node {
	e := Extent{p.src.of(part.Pos), p.src.of(part.End)}
	lit := part.Lit
	if strings.HasPrefix(lit, "$(") && strings.HasSuffix(lit, ")") && len(lit) >= 3 {
		if *p.rescan -= len(lit); p.depth >= maxDepth || *p.rescan < 0 {
			return &OpaqueNode{e}
		}
		code := lit[2 : len(lit)-1]
		src := offsets{off: p.src.off + part.Pos + 2}
		if doubled || p.src.at != nil {
			at := make([]int, len(code)+1)
			for k := range at {
				at[k] = k
			}
			if doubled {
				code, at = unescapeQuotes(code)
			}
			for k := range at {
				at[k] = p.src.of(part.Pos + 2 + at[k])
			}
			src = offsets{at: at}
		}
		toks := tokenize(code, true)
		if n := len(toks); n > 0 && toks[n-1].Kind == Comment && !strings.HasSuffix(toks[n-1].Text, "#>") {
			return &OpaqueNode{e} // the comment takes the ")" too: an error
		}
		for i := range toks {
			toks[i].Pos, toks[i].End = src.of(toks[i].Pos), src.of(toks[i].End)
		}
		sub := newParser(toks, p.depth+1, p.rescan, src)
		return &SubExpr{e, sub.statements()}
	}
	if toks := Tokenize(lit); len(toks) == 1 && toks[0].Kind == Variable {
		return &Var{e, toks[0].Value}
	}
	return &OpaqueNode{e}
}

// offsets maps offsets in a tokenized text to the script it is from: by
// at, or if that is nil by adding off.
type offsets struct {
	off int
	at  []int
}

func (o offsets) of(k int) int {
	if o.at != nil {
		return o.at[k]
	}
	return o.off + k
}

// unescapeQuotes returns code as PowerShell parses it when it stands in a
// "…" string: each pair of double quotes is one, and a backtick right before
// a double quote is dropped. at maps the offsets of the result to code, a
// quote to the start of its pair or escape.
func unescapeQuotes(code string) (out string, at []int) {
	var b strings.Builder
	at = make([]int, 0, len(code)+1)
	for i := 0; i < len(code); {
		size := 1
		skip := doubleQuoteAt(code, i)
		if code[i] == '`' {
			skip = 1
		}
		if q := doubleQuoteAt(code, i+skip); skip > 0 && q > 0 {
			size = q
		} else {
			skip = 0
		}
		for k := i + skip; k < i+skip+size; k++ {
			b.WriteByte(code[k])
			at = append(at, i)
			if skip == 0 {
				at[len(at)-1] = k
			}
		}
		i += skip + size
	}
	return b.String(), append(at, len(code))
}

// parseNumber returns the value of an integer literal: decimal, 0x hex or
// 0b binary, an optional l suffix, and an optional kb…pb multiplier. Hex
// and binary literals without the l suffix that fit in 32 bits are int32
// (0xFFFFFFFF is -1), and 64-bit ones wrap to int64, as in PowerShell.
// Fractions, exponents, other type suffixes and overflow are not
// supported.
func parseNumber(text string) (int64, bool) {
	s := strings.ToLower(text)
	mult := int64(1)
	for k, m := range []string{"kb", "mb", "gb", "tb", "pb"} {
		if strings.HasSuffix(s, m) {
			mult = 1 << (10 * (k + 1))
			s = s[:len(s)-2]
			break
		}
	}
	long := strings.HasSuffix(s, "l")
	if long {
		s = s[:len(s)-1]
	}
	var v int64
	switch {
	case strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0b"):
		base, digits := uint(16), s[2:]
		if s[1] == 'b' {
			base = 2
		}
		u, ok := parseUint(digits, base)
		if digits == "" && base == 16 {
			ok = true // 0x is 0
		}
		if !ok {
			return 0, false
		}
		if !long && u <= math.MaxUint32 {
			v = int64(int32(uint32(u)))
		} else {
			v = int64(u)
		}
	default:
		u, ok := parseUint(s, 10)
		if !ok || u > math.MaxInt64 {
			return 0, false
		}
		v = int64(u)
	}
	if mult == 1 {
		return v, true
	}
	if r := v * mult; r/mult == v {
		return r, true
	}
	return 0, false
}

// parseUint parses digits in base 2, 10 or 16, failing on anything else or
// on overflow.
func parseUint(s string, base uint) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	var u uint64
	for i := 0; i < len(s); i++ {
		c := s[i]
		var d uint
		switch {
		case c >= '0' && c <= '9':
			d = uint(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint(c-'a') + 10
		default:
			return 0, false
		}
		if d >= base {
			return 0, false
		}
		hi, lo := bits.Mul64(u, uint64(base))
		if hi != 0 {
			return 0, false
		}
		u = lo + uint64(d)
		if u < lo {
			return 0, false
		}
	}
	return u, true
}
