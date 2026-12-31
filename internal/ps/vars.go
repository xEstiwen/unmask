package ps

import (
	"maps"
	"strings"
	"unicode/utf8"
)

// Statements. Exec runs a script's statements in order without running
// anything. It runs a statement exactly only when every node in it is on
// a closed allowlist of shapes whose side effects it understands:
//
//   - pure expressions: literals, variable reads, operators, casts other
//     than [ref], property reads, and the methods of strings, numbers and
//     pure types called with scalar arguments;
//   - assignment, = or a compound operator, to a plain variable or an
//     environment variable that is not automatic or a preference;
//   - the modelled variable commands, with arguments that bind to the
//     parameters the model handles;
//   - ForEach-Object and Where-Object with a literal block, & { … } and
//     . { … }, whose bodies are held to the same rules;
//   - the inert commands, which write no variable, and New-Object;
//   - as statements of the script itself, the few of harmless.go.
//
// Anything else kills the Env (die): from then on no variable is known,
// for good, and only constants ($null, $true, $false, $ShellId, $PSHome)
// and literals still fold.
//
// The rule that keeps the values honest: a side effect is never skipped.
// Eval short-circuits (once a left operand is Unknown the right one is not
// evaluated), so in Exec every node that evaluates to Unknown is walked
// (taint) at once, before anything after it runs. The walk holds what was
// not evaluated to the same allowlist, judged from the nodes alone: an
// assignment to a plain variable, or a modelled writer with literal names,
// makes its targets Unknown; any other shape kills.
//
// The scope model is flat: script:, global:, local: and private: name the
// same variable, as they do when a script runs at the global scope
// (powershell -Command, Invoke-Expression at the prompt).

// ---- variable names

type refKind uint8

const (
	refNone refKind = iota // not tracked: using:, a file or registry drive, a malformed name
	refVar                 // a variable, by lower-case name; $PSItem is "_"
	refEnv                 // an environment variable, by lower-case name
	refCode                // function: or alias:, which define commands
)

type varRef struct {
	kind  refKind
	name  string
	drive bool // written with the variable: drive
}

var scopePrefixes = []string{"script:", "global:", "local:", "private:"}

// parseRef resolves a lower-case variable name as the parser gives it
// ("env:comspec", "script:x", "a b").
func parseRef(name string) varRef {
	for _, p := range scopePrefixes {
		if strings.HasPrefix(name, p) {
			name = name[len(p):]
			break
		}
	}
	kind, drive := refVar, false
	switch {
	case strings.HasPrefix(name, "variable:"):
		name, drive = name[len("variable:"):], true
	case strings.HasPrefix(name, "env:"):
		kind, name = refEnv, name[len("env:"):]
	case strings.HasPrefix(name, "function:"):
		kind, name = refCode, name[len("function:"):]
	case strings.HasPrefix(name, "alias:"):
		kind, name = refCode, name[len("alias:"):]
	}
	if name == "" || strings.ContainsRune(name, ':') {
		return varRef{}
	}
	if kind == refVar && name == "psitem" {
		name = "_"
	}
	return varRef{kind, name, drive}
}

func (e *Env) ref(name string) varRef {
	if !e.bytes(len(name)) {
		return varRef{}
	}
	return parseRef(name)
}

// Lookup is a variable's value after the statements run so far: name is
// case-insensitive, with or without "$" and braces, and may carry a scope
// or the variable: or env: drive ("x", "$script:x", "env:ComSpec").
func (e *Env) Lookup(name string) Value {
	n := strings.ToLower(strings.TrimPrefix(name, "$"))
	if len(n) >= 2 && n[0] == '{' && n[len(n)-1] == '}' {
		n = n[1 : len(n)-1]
	}
	return e.get(parseRef(n))
}

// ---- the variable table

func (e *Env) get(r varRef) Value {
	switch r.kind {
	case refVar:
		n := r.name
		if a, ok := autoVars[n]; ok && a.fixed {
			return a.v // Constant and AllScope: no code can change them
		}
		if e.dead {
			return unknown
		}
		if n == "_" {
			if e.item != nil {
				return *e.item
			}
			return unknown
		}
		if n == "input" && e.input != nil && e.item == nil {
			return *e.input // the block of a ForEach-Object has its own
		}
		if engineVars[n] {
			return unknown
		}
		if v, ok := e.vars[n]; ok {
			return v
		}
		if e.gone[n] {
			if e.strict {
				return unknown
			}
			return nullV
		}
		return autoVars[n].v // Unknown when not predefined, and for an enum
	case refEnv:
		if e.dead {
			return unknown
		}
		if v, ok := e.vars["env:"+r.name]; ok {
			return v
		}
		if s, ok := autoEnv[r.name]; ok {
			return strV(s)
		}
	}
	return unknown
}

// isInput reports n to be $input itself, an enumerator. What converts it to a
// string or reads it as a pipeline sees the text the Env holds for it, but
// its members and elements are not the string's.
func (e *Env) isInput(n Node) bool {
	v, ok := unparen(n).(*Var)
	return ok && e.input != nil && parseRef(v.Name) == varRef{kind: refVar, name: "input"}
}

// enumName is the name of an enum-valued predefined variable, which is
// what its .ToString() returns, as long as the script has not set it.
func (e *Env) enumName(name string) (string, bool) {
	r := parseRef(name)
	a, ok := autoVars[r.name]
	if _, set := e.vars[r.name]; r.kind != refVar || !ok || a.enum == "" || e.dead || set {
		return "", false
	}
	return a.enum, true
}

// writable reports a variable a script may write without killing the
// Env: a plain variable that is not automatic or a preference, or an
// environment variable. $null = … discards.
func writable(r varRef) bool {
	switch r.kind {
	case refEnv:
		return true
	case refVar:
		return !r.drive && !protectedVars[r.name]
	}
	return false // $using:x, ${c:\file}, $function:f, $alias:a
}

// set assigns v as PowerShell would. Unknown v makes the variable
// Unknown; a variable that is not writable kills the Env.
func (e *Env) set(r varRef, v Value) {
	e.writes++
	if !writable(r) {
		e.die()
		return
	}
	if noSuchType(v) {
		v = unknown // the write throws, or stores a type that does exist
	}
	if r.kind == refEnv {
		k := "env:" + r.name
		s, ok := scalarStr(v)
		switch {
		case !ok:
			e.vars[k] = unknown
		case s == "":
			// Setting an environment variable to "" or $null removes it.
			e.vars[k] = nullV
		default:
			e.vars[k] = strV(s)
		}
		return
	}
	if r.name == "null" {
		return // $null = … discards
	}
	if t := e.types[r.name]; t == unsureType {
		v = unknown
	} else if t != "" {
		v = e.cast(t, v) // where it fails, the variable stays as it was
	}
	e.vars[r.name] = v
	delete(e.gone, r.name)
}

const unsureType = "?"

// setTyped is set for the assignment n, which has a type in front. It kills
// the Env where r is no plain variable.
//
// The variable keeps the type if n is a statement of the script itself and
// the conversion succeeds. Any other n may run in another scope or not at all.
func (e *Env) setTyped(n *Assign, r varRef, v Value) {
	if r.kind != refVar || !writable(r) {
		e.die()
		return
	}
	if r.name == "null" {
		return
	}
	t := canonType(n.Type)
	delete(e.types, r.name)
	v = e.cast(t, v)
	e.set(r, v)
	if n != e.top || isUnknown(v) {
		t = unsureType
	}
	e.types[r.name] = t
}

// markType is mark where the type that r may have been given is no longer
// certain either.
func (e *Env) markType(r varRef) {
	if r.kind == refVar && e.types[r.name] != "" {
		e.types[r.name] = unsureType
	}
	e.mark(r)
}

// mark makes the variable r names Unknown from here on.
func (e *Env) mark(r varRef) { e.set(r, unknown) }

// remove is Remove-Variable: afterwards $x is $null and New-Variable can
// create it again.
func (e *Env) remove(r varRef) {
	if r.kind != refVar || !writable(r) {
		e.mark(r)
		return
	}
	if r.name == "null" {
		return // a Constant: Remove-Variable fails
	}
	e.writes++
	delete(e.vars, r.name)
	delete(e.types, r.name)
	e.gone[r.name] = true
}

// exists reports whether variable n exists (known) and whether that is
// certain (sure).
func (e *Env) exists(n string) (known, sure bool) {
	if _, ok := e.vars[n]; ok {
		return true, true
	}
	if e.gone[n] {
		return false, true
	}
	if _, ok := autoVars[n]; ok || protectedVars[n] {
		return true, true
	}
	// A script is taken to start with no variables of its own.
	return false, !e.dead
}

// die kills the Env: code it does not follow has run, or may run, and
// could have written, constrained or redefined anything. No variable is
// known from then on and no command is modelled; constants survive. It
// acts only in Exec: Eval never changes the Env.
func (e *Env) die() {
	if !e.exec {
		return
	}
	e.writes++
	clear(e.vars)
	clear(e.gone)
	e.dead = true
}

func (e *Env) exhausted() bool { return e.steps > e.b.Steps }

// ---- Exec

// Exec runs s's statements in order: assignments and the modelled
// variable commands update the Env's variables; a statement off the
// allowlist kills the Env. Exec calls on one Env continue from one
// another, so a caller may run a script one statement at a time and Eval
// sub-expressions in between. s.Src must be the whole script: the words
// trap, class, enum and using, and --%, anywhere in it outside literal
// text, or in literal text that reads like such a definition, kill the Env
// from the start. Nothing is ever run for real.
func (e *Env) Exec(s *Script) {
	if s == nil {
		return
	}
	savedExec, savedSrc := e.exec, e.src
	e.exec, e.src = true, s.Src
	defer func() { e.exec, e.src = savedExec, savedSrc }()
	if !e.dead && s.Src != e.trapSrc {
		// trap, class, enum and using statements act before the first
		// statement runs, wherever they are written.
		e.trapSrc = s.Src
		if !e.bytes(len(s.Src)) || e.hoisted(s.Src) {
			e.die()
		}
	}
	for _, st := range s.Stmts {
		if e.dead {
			return
		}
		if len(e.done) > 1<<16 {
			e.done = map[Node]uint64{}
		}
		if e.harmless(st) {
			continue
		}
		e.newGen()
		e.depth, e.top = 0, st
		e.stmtValues(st)
	}
}

// ExecValue runs n as Exec runs a statement of the script it last saw, side
// effects included, and returns its value.
func (e *Env) ExecValue(n Node) Value {
	if e.dead {
		return e.Eval(n)
	}
	saved := e.exec
	e.exec = true
	defer func() { e.exec = saved }()
	e.newGen()
	e.depth = 0
	return e.eval(n)
}

// newGen starts a new execution instance: a statement, or one element of
// a ForEach-Object body. done marks from other instances do not count.
func (e *Env) newGen() {
	e.gens++
	e.gen = e.gens
}

// markDone records that n's side effects are accounted for in this
// instance: performed, or walked and made Unknown.
func (e *Env) markDone(n Node) {
	if e.exec {
		e.done[n] = e.gen
	}
}

// stmtValues runs one statement and returns its pipeline output. An
// assignment, or a command or pipeline that writes nothing, outputs
// nothing. ok is false when the output is Unknown.
func (e *Env) stmtValues(s Node) ([]Value, bool) {
	if a, ok := s.(*Assign); ok {
		if !e.exec {
			return nil, false
		}
		e.eval(a)
		return nil, true
	}
	e.noOut = false
	v := e.eval(s)
	inner := unparen(s)
	switch inner.(type) {
	case *Command, *Pipeline:
		if e.noOut && !isUnknown(v) {
			e.noOut = false
			return nil, true
		}
	}
	switch v.Kind {
	case VUnknown:
		return nil, false
	case VArray, VMatches:
		return v.A, true
	case VBytes:
		v = e.flat(v)
		return v.A, !isUnknown(v)
	}
	return []Value{v}, !noSuchType(v)
}

func unparen(n Node) Node {
	for {
		p, ok := n.(*Paren)
		if !ok {
			return n
		}
		n = p.X
	}
}

// assign is $x = …, $x += … and the other assignment operators. It runs
// only in Exec; Eval leaves assignments Unknown.
func (e *Env) assign(n *Assign) Value {
	r := e.ref(n.Target.Name)
	if !writable(r) || n.Op == "??=" {
		// ??= exists only in PowerShell 7, where it skips its right side
		// when the variable is set.
		e.die()
		return unknown
	}
	before := e.writes
	v := e.eval(n.X)
	if noSuchType(v) || e.isInput(n.X) {
		v = unknown // the assignment throws, or stores the enumerator
	}
	if n.Op != "=" {
		old := e.get(r)
		switch {
		case e.writes != before:
			// The right side wrote a variable, perhaps this one: which
			// value the operator reads is not modelled.
			v = unknown
		case isUnknown(v), isUnknown(old):
			v = unknown
		case n.Op == "+=":
			v = e.add(old, v)
		case n.Op == "*=":
			v = e.mul(old, v)
		case n.Op == "-=", n.Op == "/=", n.Op == "%=":
			v = arith(n.Op[:1], old, v)
		default:
			v = unknown
		}
	}
	if n.Type != "" {
		e.setTyped(n, r, v)
		v = unknown // the value before or after it is converted
	} else {
		e.set(r, v)
	}
	e.markDone(n)
	return v
}

// ---- pipelines and ForEach-Object

// forEachBlock is the script block of a ForEach-Object stage written as
// `% { … }` or `ForEach-Object -Process { … }`; nil for any other stage.
func (e *Env) forEachBlock(st Node) *Block {
	c, ok := st.(*Command)
	if !ok || c.Invoke != "" {
		return nil
	}
	name, ok := staticName(c.Name)
	if !ok || e.classify(name, "") != clForEach {
		return nil
	}
	return blockArg(clForEach, c.Args)
}

// blockArg is the literal block of `% { … }`, `ForEach-Object -Process
// { … }`, `? { … }` or `Where-Object -FilterScript { … }`; nil for any
// other form (a block in a variable, -MemberName, -Begin …).
func blockArg(cls cmdClass, args []Node) *Block {
	switch len(args) {
	case 1:
		b, _ := args[0].(*Block)
		return b
	case 2:
		p, ok := args[0].(*ParamArg)
		if !ok {
			return nil
		}
		if cls == clForEach {
			if n, ok := specs[clForEach].resolve(p.Name); !ok || n != "process" {
				return nil
			}
		} else if p.Name == "" || !strings.HasPrefix("filterscript", p.Name) {
			return nil
		}
		b, _ := args[1].(*Block)
		return b
	}
	return nil
}

// stage is a command of a pipeline that runs its block for each item, and
// outputs what that does; or, for a Where-Object, the item if that is true.
type stage struct {
	*Block
	filter bool
}

// stageOf is the stage st makes; one without a block for any other command.
func (e *Env) stageOf(st Node) stage {
	if b := e.forEachBlock(st); b != nil {
		return stage{Block: b}
	}
	if c, ok := st.(*Command); ok && c.Invoke == "" {
		if name, ok := staticName(c.Name); ok && e.classify(name, "") == clBlocks {
			return stage{blockArg(clBlocks, c.Args), true}
		}
	}
	return stage{}
}

// pipeline evaluates `input | ForEach-Object { … } | Where-Object { … } | …`.
// Any other stage is Unknown. Elements stream through the stages one at a time, as in
// PowerShell, so the side effects of the stages interleave as they would.
func (e *Env) pipeline(p *Pipeline) Value {
	var stages []stage
	for _, st := range p.Stages[1:] {
		s := e.stageOf(st)
		if s.Block == nil || !e.charge(1) {
			return unknown
		}
		stages = append(stages, s)
	}
	in := e.flat(e.eval(p.Stages[0]))
	// $null runs a ForEach-Object block once, but an empty result
	// (AutomationNull, which $() also gives) runs it zero times; Null
	// stands for both, so it is not modelled.
	if isUnknown(in) || in.Kind == VNull || noSuchType(in) {
		return unknown
	}
	out := []Value{}
	lastUnknown := false
	if !e.feed(stages, 0, elements(in), &out, &lastUnknown) {
		return unknown
	}
	e.markDone(p)
	if lastUnknown {
		return unknown
	}
	e.noOut = len(out) == 0
	switch len(out) {
	case 0:
		return nullV
	case 1:
		return out[0]
	}
	return arrV(out)
}

// feed runs stages[i:] on each item of in, appending the last stage's
// output to out. It reports false when the pipeline cannot go on exactly.
// In Exec, an Unknown output of the last stage only makes the result
// Unknown (lastUnknown): the side effects of later elements still run.
func (e *Env) feed(stages []stage, i int, in []Value, out *[]Value, lastUnknown *bool) bool {
	if i == len(stages) {
		if !e.arrOK(len(*out)+len(in)) || !e.elems(len(in)) {
			return false
		}
		*out = append(*out, in...)
		return true
	}
	if e.depth >= e.b.MaxDepth {
		return false
	}
	e.depth++
	defer func() { e.depth-- }()
	savedItem, savedGen := e.item, e.gen
	defer func() { e.item, e.gen = savedItem, savedGen }()
	for _, el := range in {
		if !e.charge(callSteps) {
			return false
		}
		cur := el
		e.item = &cur
		e.newGen()
		if stages[i].filter {
			keep, ok := e.holds(stages[i].Stmts)
			if !ok || keep && !e.feed(stages, i+1, []Value{el}, out, lastUnknown) {
				return false
			}
			continue
		}
		for _, st := range stages[i].Stmts {
			vs, ok := e.stmtValues(st)
			if !ok {
				if !e.exec || i < len(stages)-1 || e.exhausted() || e.dead {
					return false
				}
				*lastUnknown = true
				continue
			}
			if len(vs) > 0 && !e.feed(stages, i+1, vs, out, lastUnknown) {
				return false
			}
		}
	}
	return true
}

// holds reports whether what stmts output is true, as Where-Object asks.
func (e *Env) holds(stmts []Node) (yes, ok bool) {
	out := []Value{}
	for _, st := range stmts {
		vs, ok := e.stmtValues(st)
		if !ok || !e.arrOK(len(out)+len(vs)) || !e.elems(len(vs)) {
			return false, false
		}
		out = append(out, vs...)
	}
	return truth(arrV(out))
}

// ---- member special cases

// objectMember handles (Get-Variable x).Value and its kin: base is the
// chain's base and m its first member access. ok reports that it applied;
// v is then the result of base.m.
func (e *Env) objectMember(base Node, m *Member) (v Value, ok bool) {
	p, isParen := base.(*Paren)
	if !isParen || m.Static || m.Call {
		return unknown, false
	}
	c, isCmd := p.X.(*Command)
	if !isCmd {
		return unknown, false
	}
	if e.depth >= e.b.MaxDepth || !e.charge(2) {
		return unknown, true
	}
	e.depth++
	e.objName, e.objRef = "", varRef{}
	out, _, isObj := e.runCommand(c, true)
	objName := e.objName
	e.depth--
	if !isObj {
		return e.member(m, out), true
	}
	name, nameOK := e.memberName(m)
	if nameOK && name == "name" && objName != "" {
		return strV(objName), true
	}
	if !nameOK || name != "value" {
		return unknown, true
	}
	return out, true
}

// evalAfter is the value n has once first has run. The Env is unchanged.
func (e *Env) evalAfter(first, n Node) Value {
	if e.dead || !e.elems(len(e.vars)+len(e.gone)+len(e.used)+len(e.types)) {
		return unknown
	}
	c := *e
	c.vars, c.gone, c.done = maps.Clone(e.vars), maps.Clone(e.gone), map[Node]uint64{}
	c.types = maps.Clone(e.types)
	c.used, c.usedLog = maps.Clone(e.used), nil
	c.ExecValue(first)
	v := unknown
	if !c.dead {
		v = c.Eval(n)
	}
	e.steps, e.rxInsts, e.gens = c.steps, c.rxInsts, c.gens
	return v
}

// enumMember handles $VerbosePreference.ToString(): an enum value has no
// other modelled use.
func (e *Env) enumMember(base Node, m *Member) (Value, bool) {
	vr, ok := base.(*Var)
	if !ok || m.Static || !m.Call || len(m.Args) != 0 {
		return unknown, false
	}
	name, ok := e.enumName(vr.Name)
	if !ok || !e.charge(2) {
		return unknown, false
	}
	if s, ok := e.memberName(m); !ok || s != "tostring" {
		return unknown, true
	}
	return strV(name), true
}

// memberName is a member's name, lower case, computing it if need be.
func (e *Env) memberName(m *Member) (string, bool) {
	var name string
	if s, ok := m.Name.(*Str); ok && !s.Expand {
		name = s.Value
	} else if v := e.eval(m.Name); v.Kind == VStr {
		name = v.S
	} else {
		return "", false
	}
	if !e.bytes(len(name)) {
		return "", false
	}
	return strings.ToLower(name), true
}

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
