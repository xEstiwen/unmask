package ps

import (
	"maps"
	"slices"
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

// ---- the walk of what was not evaluated

// taint accounts for the side effects of n, which evaluated to Unknown:
// everything under it that was not already performed or walked is held to
// the allowlist now. Assignments to plain variables and modelled writers
// make their targets Unknown; any other effect kills. It walks with an
// explicit stack, at a step per node, so no tree is too deep for it.
func (e *Env) taint(n Node) {
	if n == nil || e.dead || e.done[n] == e.gen || e.pure[n] {
		return
	}
	if e.exhausted() {
		e.die()
		return
	}
	effects, pruned := false, false
	var deferred []*Member
	stack := []Node{n}
	push := func(ns ...Node) {
		for _, c := range ns {
			if c != nil {
				stack = append(stack, c)
			}
		}
	}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !e.charge(1) {
			e.die()
			return
		}
		if e.done[x] == e.gen {
			pruned = true
			continue
		}
		switch x := x.(type) {
		case *Str:
			push(x.Parts...)
		case *Binary:
			push(x.L, x.R)
		case *Unary:
			if x.Op == "++" || x.Op == "--" {
				effects = true
				if v, ok := unparen(x.X).(*Var); ok {
					e.mark(e.ref(v.Name))
				} else {
					e.die() // $a[0]++ and $o.p++ write into an object
				}
			}
			push(x.X)
		case *Index:
			push(x.X, x.I)
		case *Range:
			push(x.From, x.To)
		case *Member:
			if x.Call {
				effects = true
				switch callShape(x) {
				case shapeKill:
					e.die()
				case shapeDefer:
					deferred = append(deferred, x)
				case shapeBlocks:
					for _, a := range x.Args {
						if b, ok := a.(*Block); ok {
							push(b.Stmts...)
						} else {
							push(a)
						}
					}
					push(x.X)
					continue
				}
			} else if v, ok := unparen(x.X).(*Var); ok {
				effects = true // a property may read a stream
				if val := e.walkVar(v.Name); val.Kind == VStream || val.Kind == VReader {
					e.giveAway(val)
				}
			}
			push(x.X)
			if _, ok := x.Name.(*Str); !ok {
				push(x.Name)
			}
			push(x.Args...)
		case *Cast:
			if strings.EqualFold(strings.TrimSpace(x.Type), "ref") {
				e.die() // [ref]$x aliases the variable
			}
			push(x.X)
		case *ArrayLit:
			push(x.Elems...)
		case *ArrayExpr:
			push(x.Stmts...)
		case *SubExpr:
			push(x.Stmts...)
		case *Paren:
			push(x.X)
		case *Block:
			// A script block as a value: whatever receives it may run it.
			e.die()
		case *Command:
			effects = true
			e.cmdEffect(x, push)
		case *Pipeline:
			push(x.Stages...)
		case *Assign:
			effects = true
			switch r := e.ref(x.Target.Name); {
			case x.Op == "??=":
				e.die()
			case x.Type != "":
				e.setTyped(x, r, unknown)
			default:
				e.mark(r) // kills when the target is not writable
			}
			push(x.X)
		case *OpaqueNode:
			// A keyword statement (if, foreach, switch, try, function,
			// trap …), an index or property assignment, a multiple
			// assignment, one with a type that is not modelled, a hashtable, or source past the
			// parser's cap.
			e.die()
		}
		if e.dead {
			return
		}
	}
	// Method calls on variables are judged once the walk's own writes are
	// applied: a variable the subtree may write is then Unknown.
	for _, m := range deferred {
		if !e.plainCall(m) {
			e.die()
			return
		}
	}
	if !effects && !pruned {
		e.pure[n] = true
	}
	e.markDone(n)
}

// ---- methods

// invokers are methods that run a script block or a string as code.
var invokers = map[string]bool{
	"invoke": true, "invokereturnasis": true, "invokescript": true, "invokewithcontext": true,
	"begininvoke": true, "invokeasync": true, "addscript": true,
}

// pureStatics are the types whose static methods and properties cannot
// reach PowerShell's variables, run code or change process state.
var pureStatics = map[string]bool{
	"string": true, "char": true, "int": true, "long": true, "short": true,
	"byte": true, "bool": true, "convert": true, "math": true, "text.encoding": true, "regex": true,
}

// pureScalarTypes are the casts whose result is a string, a character or
// a number.
var pureScalarTypes = map[string]bool{
	"string": true, "char": true, "int": true, "long": true, "short": true, "byte": true, "bool": true,
}

type shape uint8

const (
	shapeKill   shape = iota
	shapePure         // cannot write a variable
	shapeDefer        // cannot, if the variables it reads hold scalars (plainCall)
	shapeBlocks       // .ForEach({ … }) or .Where({ … }): the walk follows the blocks
)

// callShape judges a method call from its nodes. A call cannot write a
// variable when the method belongs to a string, a number or a pure type
// and every argument is a scalar: no such method reaches a PowerShell
// variable or runs code. Arrays are refused because some write into an
// array argument (String.CopyTo, Encoding.GetBytes, Convert.ToBase64CharArray).
func callShape(m *Member) shape {
	s, ok := m.Name.(*Str)
	if !ok || s.Expand {
		return shapeKill // a method named at run time may be any, Invoke included
	}
	name := strings.ToLower(s.Value)
	switch {
	case invokers[name]:
		return shapeKill
	case name == "foreach" || name == "where":
		if len(m.Args) == 0 {
			return shapeKill
		}
		if _, ok := m.Args[0].(*Block); !ok {
			return shapeKill // .ForEach($sb), .ForEach('Invoke')
		}
		for _, a := range m.Args[1:] {
			switch unparen(a).(type) {
			case *Str, *Num:
			default:
				return shapeKill
			}
		}
		return shapeBlocks
	}
	sh := shapePure
	switch x := unparen(m.X).(type) {
	case *Str, *Num:
		if m.Static {
			return shapeKill
		}
	case *Var:
		sh = shapeDefer
	case *TypeLit:
		if !m.Static || !pureStatics[canonType(x.Name)] {
			return shapeKill
		}
	case *Cast:
		if m.Static || !pureScalarTypes[canonType(x.Type)] {
			return shapeKill
		}
	case *Member:
		// [Text.Encoding]::UTF8.GetString(…)
		t, ok := x.X.(*TypeLit)
		if m.Static || !ok || !x.Static || x.Call || !pureStatics[canonType(t.Name)] {
			return shapeKill
		}
	default:
		return shapeKill
	}
	for _, a := range m.Args {
		switch unparen(a).(type) {
		case *Str, *Num:
		case *Var:
			sh = shapeDefer
		default:
			return shapeKill
		}
	}
	return sh
}

// plainCall finishes callShape for a call that reads variables: the
// receiver must hold a string, a character, a number or a Boolean (or a
// pure type, for a static call), and every variable argument a scalar.
func (e *Env) plainCall(m *Member) bool {
	if !e.charge(1 + len(m.Args)) {
		return false
	}
	if v, ok := unparen(m.X).(*Var); ok {
		val := e.walkVar(v.Name)
		if m.Static {
			if val.Kind != VTypeName || !pureStatics[val.S] {
				return false
			}
		} else if val.Kind == VNull || !scalarArg(val) {
			return false
		}
	}
	for _, a := range m.Args {
		if v, ok := unparen(a).(*Var); ok && !scalarArg(e.walkVar(v.Name)) {
			return false
		}
	}
	return true
}

// walkVar is a variable's value as the walk may use it. $_ and $PSItem
// are Unknown: the walk follows blocks that rebind them (%, ?, .ForEach,
// .Where) to items it does not know, so the item Exec bound outside is
// not theirs.
func (e *Env) walkVar(name string) Value {
	if !e.bytes(len(name)) {
		return unknown
	}
	r := parseRef(name)
	if r.kind == refVar && r.name == "_" {
		return unknown
	}
	return e.get(r)
}

func scalarArg(v Value) bool {
	switch v.Kind {
	case VStr, VChar, VInt, VBool, VNull:
		return true
	}
	return false
}

// reverse is [array]::Reverse(a) for an array that is a variable's value,
// written $x, (Get-Variable x).Value or (Get-Variable x -ValueOnly): it turns the array itself around.
// Which other variables hold the same array is not tracked, so every array
// in one is Unknown from here on. Any other call is left to the walk, which
// kills.
func (e *Env) reverse(m *Member, a Value) {
	if !e.exec || e.dead || e.item != nil || a.Kind != VArray && a.Kind != VBytes || !e.elems(len(a.A)+len(e.vars)) || !e.bytes(4*len(a.S)) {
		return
	}
	var r varRef
	switch x := unparen(m.Args[0]).(type) {
	case *Var:
		r = e.ref(x.Name)
	case *Command:
		r = e.objRef // (Get-Variable x -ValueOnly)
	case *Member:
		// The argument has just been evaluated, so what its command read
		// last is this variable.
		if c, ok := x.X.(*Paren); ok && !x.Static && !x.Call {
			if _, ok := c.X.(*Command); ok {
				r = e.objRef
			}
		}
	}
	if r.kind != refVar || r.name == "null" || !writable(r) {
		return
	}
	if v := e.get(r); v.Kind != a.Kind || v.S != a.S || len(v.A) != len(a.A) || len(a.A) > 0 && &v.A[0] != &a.A[0] {
		return // not this variable's array
	}
	for n, v := range e.vars {
		switch v.Kind {
		case VArray, VBytes, VStream, VReader:
			e.vars[n] = unknown
		}
	}
	if a.Kind == VBytes {
		b := []byte(a.S)
		slices.Reverse(b)
		e.set(r, bytesV(string(b)))
	} else {
		out := slices.Clone(a.A)
		slices.Reverse(out)
		a.A = out
		e.set(r, a)
	}
	e.markDone(m)
}

// called is run after a method call in Exec. Every method Eval models is
// pure, so a known result has no side effect. Any other call is left to
// the walk of the enclosing Unknown, which judges it by callShape.
func (e *Env) called(m *Member, result Value) {
	if !isUnknown(result) {
		e.markDone(m)
	}
}

// ---- commands

type cmdClass uint8

const (
	clUnknown      cmdClass = iota // not modelled: kills
	clCode                         // runs code from strings, files or modules, or redefines commands: kills
	clInert                        // writes no variable
	clBlocks                       // Where-Object: runs only the literal block it is given
	clForEach                      // ForEach-Object
	clSetVar                       // Set-Variable
	clNewVar                       // New-Variable
	clClearVar                     // Clear-Variable
	clRemoveVar                    // Remove-Variable
	clSetItem                      // Set-Item
	clGetVar                       // Get-Variable
	clGetItem                      // Get-Item
	clGetChildItem                 // Get-ChildItem
)

var cmdClasses = map[string]cmdClass{}

func init() {
	add := func(c cmdClass, names string) {
		for _, n := range strings.Fields(names) {
			cmdClasses[n] = c
		}
	}
	// Names and aliases are Windows PowerShell 5.1's; a cmdlet's Get- verb
	// may be omitted ("variable", "item", "childitem").
	add(clSetVar, "set-variable sv set")
	add(clNewVar, "new-variable nv")
	add(clClearVar, "clear-variable clv")
	add(clRemoveVar, "remove-variable rv")
	add(clSetItem, "set-item si")
	add(clGetVar, "get-variable gv variable")
	add(clGetItem, "get-item gi item")
	add(clGetChildItem, "get-childitem gci dir ls childitem")
	add(clForEach, "foreach-object % foreach")
	add(clBlocks, "where-object ? where")
	// Built-in cmdlets that take no script block to run, evaluate no
	// string as code and write no variable, given only the parameters
	// inertParams lists.
	for c, a := range inertAliases {
		add(clInert, c+" "+a)
		for _, n := range strings.Fields(a) {
			inertCmdlet[n] = c
		}
		inertCmdlet[c] = c
	}
	// Listed so that the report can name them; any unlisted name kills too.
	add(clCode, `invoke-expression iex invoke-command icm import-module ipmo new-module nmo
		set-alias sal new-alias nal import-alias ipal add-member update-typedata
		register-objectevent register-engineevent register-wmievent set-psbreakpoint sbp
		new-item ni remove-item ri rm rmdir del erase rd clear-item cli rename-item rni ren
		copy-item cpi copy cp move-item mi move mv set-content sc add-content ac
		clear-content clc new-psdrive ndr mount`)
}

// inertAliases are the inert cmdlets, each with its Windows PowerShell 5.1
// aliases.
var inertAliases = map[string]string{
	"new-object": "", "write-host": "", "write-output": "echo write", "write-verbose": "",
	"write-debug": "", "write-warning": "", "write-information": "", "write-error": "",
	"write-progress": "", "out-null": "", "out-host": "oh", "out-default": "", "out-string": "",
	"out-file": "", "start-sleep": "sleep", "get-date": "", "get-random": "", "test-path": "",
	"invoke-webrequest": "iwr wget curl", "invoke-restmethod": "irm", "start-process": "start saps",
	"get-content": "gc cat type", "get-command": "gcm", "get-alias": "gal",
}

// inertCmdlet maps an inert command name or alias to its cmdlet.
var inertCmdlet = map[string]string{}

// inertParams are the parameters an inert cmdlet may be given, each
// written out in full (a prefix or an alias might bind a parameter that
// stores into a variable: Invoke-WebRequest's -SV is -SessionVariable).
// The common parameters that change no value are allowed on all of them.
var inertParams = map[string]string{
	"new-object":        "typename argumentlist comobject strict",
	"write-host":        "object nonewline separator foregroundcolor backgroundcolor",
	"write-output":      "inputobject noenumerate",
	"write-verbose":     "message",
	"write-debug":       "message",
	"write-warning":     "message",
	"write-information": "messagedata tags",
	"write-error":       "message category errorid targetobject recommendedaction",
	"write-progress":    "activity status id percentcomplete secondsremaining currentoperation parentid completed",
	"out-null":          "inputobject",
	"out-host":          "paging inputobject",
	"out-default":       "inputobject",
	"out-string":        "stream width inputobject",
	"out-file":          "filepath literalpath encoding append force noclobber width nonewline inputobject",
	"start-sleep":       "seconds milliseconds",
	"get-date":          "date format uformat year month day hour minute second millisecond displayhint",
	"get-random":        "minimum maximum count inputobject setseed",
	"test-path":         "path literalpath pathtype isvalid",
	"invoke-webrequest": "uri method body contenttype outfile usebasicparsing useragent timeoutsec maximumredirection",
	"invoke-restmethod": "uri method body contenttype outfile usebasicparsing useragent timeoutsec maximumredirection",
	"start-process":     "filepath argumentlist windowstyle wait nonewwindow verb workingdirectory",
	"get-content":       "path literalpath encoding raw totalcount tail readcount",
	"get-command":       "name commandtype",
	"get-alias":         "name definition",
}

var inertCommon = map[string]bool{"verbose": true, "debug": true, "erroraction": true, "warningaction": true,
	"informationaction": true, "outbuffer": true, "vb": true, "db": true, "ea": true, "wa": true, "infa": true, "ob": true}

// inertOK reports that every parameter of an inert command is one
// inertParams lists for its cmdlet, in full.
func inertOK(name string, args []Node) bool {
	allowed := " " + inertParams[inertCmdlet[name]] + " "
	for _, a := range args {
		p, ok := a.(*ParamArg)
		if ok && !inertCommon[p.Name] && (p.Name == "" || !strings.Contains(allowed, " "+p.Name+" ")) {
			return false
		}
	}
	return true
}

// cmdletModule is the module of each modelled cmdlet, for a qualified
// name such as Microsoft.PowerShell.Utility\Set-Variable.
var cmdletModule = map[string]string{}

func init() {
	for m, names := range map[string]string{
		"microsoft.powershell.utility": `set-variable new-variable clear-variable remove-variable
			get-variable new-object write-host write-output write-verbose write-debug write-warning
			write-information write-error write-progress out-string out-file start-sleep get-date
			get-random invoke-webrequest invoke-restmethod`,
		"microsoft.powershell.management": "set-item get-item get-childitem test-path start-process get-content",
		"microsoft.powershell.core":       "foreach-object where-object out-null out-host out-default",
	} {
		for _, n := range strings.Fields(names) {
			cmdletModule[n] = m
		}
	}
}

// classify names the class of command name (lower case) invoked with
// invoke ("", "&" or "."), and the name without its module. A dead Env
// models no command. A module-qualified name must be the cmdlet's full
// name in its own module: an alias or another module is not modelled.
func (e *Env) classify(name, invoke string) cmdClass {
	c, _ := e.resolveCmd(name)
	return c
}

func (e *Env) resolveCmd(name string) (cmdClass, string) {
	if e.dead {
		return clCode, ""
	}
	if m, rest, ok := strings.Cut(name, `\`); ok && !strings.ContainsAny(rest, `\/`) {
		if cmdletModule[rest] != m {
			return clCode, ""
		}
		name = rest
	}
	if strings.ContainsAny(name, `\/`) || strings.HasSuffix(name, ".ps1") {
		return clCode, "" // a script file
	}
	c, ok := cmdClasses[name]
	if !ok {
		return clUnknown, ""
	}
	return c, name
}

// staticName is a command name written as a literal.
func staticName(n Node) (string, bool) {
	if s, ok := n.(*Str); ok && !s.Expand {
		return strings.ToLower(s.Value), true
	}
	return "", false
}

// captureNames are parameters that store a command's output, errors or
// session in a variable named by their argument.
var captureNames = []string{"outvariable", "errorvariable", "warningvariable", "informationvariable",
	"pipelinevariable", "sessionvariable", "responseheadersvariable", "statuscodevariable"}

// captureParam reports a parameter that may be one of captureNames: an
// alias, or any prefix (prefixes resolve per command, so a short one is
// taken as a capture).
func captureParam(p string) bool {
	switch p {
	case "ov", "ev", "wv", "iv", "pv", "sv", "rhv":
		return true
	}
	for _, n := range captureNames {
		if p != "" && strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// hasCapture reports -OutVariable or one of its kin among args. Any
// command given one kills the Env.
func hasCapture(args []Node) bool {
	for _, a := range args {
		if p, ok := a.(*ParamArg); ok && captureParam(p.Name) {
			return true
		}
	}
	return false
}

func hasBlockArg(args []Node) bool {
	for _, a := range args {
		if _, ok := a.(*Block); ok {
			return true
		}
	}
	return false
}

// cmdEffect judges a command that was not evaluated, from its nodes: the
// arguments it binds are the literal ones. push walks nodes further.
func (e *Env) cmdEffect(c *Command, push func(...Node)) {
	if b, ok := c.Name.(*Block); ok {
		if c.Invoke != "&" && c.Invoke != "." {
			e.die()
			return
		}
		push(b.Stmts...)
		push(c.Args...)
		return
	}
	name, ok := staticName(c.Name)
	if !ok || hasCapture(c.Args) {
		e.die() // a command named at run time
		return
	}
	cls, name := e.resolveCmd(name)
	switch cls {
	case clCode, clUnknown:
		e.die()
		return
	case clForEach, clBlocks:
		b := blockArg(cls, c.Args)
		if b == nil {
			e.die()
			return
		}
		push(b.Stmts...)
		return
	case clInert:
		if !inertOK(name, c.Args) {
			e.die()
			return
		}
		push(c.Args...) // a block among them kills
		return
	}
	vals := make([]Value, len(c.Args))
	for i, a := range c.Args {
		vals[i] = literalValue(a)
	}
	bound, st := bind(specs[cls], c.Args, vals)
	switch cls {
	case clGetVar:
		if _, ok := bound["valueonly"]; !ok {
			e.die() // the PSVariable object
			return
		}
	case clGetItem, clGetChildItem:
		e.die() // the item object
		return
	default:
		ts, ok := e.writerTargets(cls, bound, st)
		if !ok {
			return
		}
		for _, t := range ts {
			e.markType(t.r)
		}
	}
	push(c.Args...)
}

// literalValue is an argument's value when it is written as a constant.
func literalValue(n Node) Value {
	switch n := n.(type) {
	case *Str:
		if !n.Expand {
			return strV(n.Value)
		}
	case *Num:
		return intV(n.Value)
	case *ArrayLit:
		out := make([]Value, 0, len(n.Elems))
		for _, x := range n.Elems {
			v := literalValue(x)
			if isUnknown(v) || v.Kind == VArray {
				return unknown
			}
			out = append(out, v)
		}
		return arrV(out)
	case *Paren:
		return literalValue(n.X)
	}
	return unknown
}

// ---- parameter binding

type cmdSpec struct {
	params   []string // the command's own parameters
	aliases  map[string]string
	switches map[string]bool
	pos      []string        // positional order
	ok       map[string]bool // parameters the model handles
	process  bool            // has -WhatIf and -Confirm
}

var commonParams = []string{"verbose", "debug", "erroraction", "warningaction", "informationaction",
	"errorvariable", "warningvariable", "informationvariable", "outvariable", "outbuffer", "pipelinevariable"}

var commonAliases = map[string]string{"vb": "verbose", "db": "debug", "ea": "erroraction",
	"wa": "warningaction", "infa": "informationaction", "ev": "errorvariable", "wv": "warningvariable",
	"iv": "informationvariable", "ov": "outvariable", "ob": "outbuffer", "pv": "pipelinevariable"}

// commonOK are the common parameters that change no value. The captures
// (-OutVariable …) kill before binding.
var commonOK = []string{"verbose", "debug", "erroraction", "warningaction", "informationaction", "outbuffer"}

func spec(params, switches, pos, ok string, process bool, aliases map[string]string) *cmdSpec {
	s := &cmdSpec{params: strings.Fields(params), pos: strings.Fields(pos), process: process,
		switches: map[string]bool{"verbose": true, "debug": true, "whatif": true, "confirm": true},
		ok:       map[string]bool{}, aliases: map[string]string{}}
	for _, n := range strings.Fields(switches) {
		s.switches[n] = true
	}
	for _, n := range append(strings.Fields(ok), commonOK...) {
		s.ok[n] = true
	}
	for k, v := range commonAliases {
		s.aliases[k] = v
	}
	if process {
		s.aliases["wi"], s.aliases["cf"] = "whatif", "confirm"
	}
	for k, v := range aliases {
		s.aliases[k] = v
	}
	s.params = append(s.params, commonParams...)
	if process {
		s.params = append(s.params, "whatif", "confirm")
	}
	return s
}

// specs are the Windows PowerShell 5.1 parameters of the modelled cmdlets.
// ok lists the ones the model follows; binding any other kills (-PassThru
// among them: the object it returns is the variable).
var specs = map[cmdClass]*cmdSpec{
	clSetVar: spec("name value include exclude description option force visibility passthru scope",
		"force passthru", "name value", "name value description force scope", true, nil),
	clNewVar: spec("name value description option visibility force passthru scope",
		"force passthru", "name value", "name value description force scope", true, nil),
	clClearVar: spec("name include exclude force passthru scope",
		"force passthru", "name", "name force scope", true, nil),
	clRemoveVar: spec("name include exclude force scope", "force", "name", "name force scope", true, nil),
	clSetItem: spec("path literalpath value force passthru filter include exclude credential usetransaction",
		"force passthru usetransaction", "path value", "path literalpath value force", true,
		map[string]string{"pspath": "literalpath", "lp": "literalpath", "usetx": "usetransaction"}),
	clGetVar: spec("name valueonly include exclude scope", "valueonly", "name", "name valueonly", false, nil),
	clGetItem: spec("path literalpath filter include exclude force credential usetransaction stream",
		"force usetransaction", "path", "path literalpath force", false,
		map[string]string{"pspath": "literalpath", "lp": "literalpath", "usetx": "usetransaction"}),
	clGetChildItem: spec("path literalpath filter include exclude recurse depth force name usetransaction "+
		"attributes directory file hidden readonly system",
		"recurse force name usetransaction directory file hidden readonly system", "path filter",
		"path literalpath", false,
		map[string]string{"pspath": "literalpath", "lp": "literalpath", "s": "recurse", "ad": "directory",
			"af": "file", "ah": "hidden", "ar": "readonly", "as": "system", "usetx": "usetransaction"}),
	clForEach: spec("process begin end remainingscripts inputobject membername argumentlist",
		"", "process", "process", true, map[string]string{"args": "argumentlist"}),
}

// resolve finds the parameter p (lower case, no dash) names: an alias or
// a full name, else a unique prefix, as PowerShell's binder does.
func (s *cmdSpec) resolve(p string) (string, bool) {
	if n, ok := s.aliases[p]; ok {
		return n, true
	}
	found := ""
	for _, n := range s.params {
		if n == p {
			return n, true
		}
		if strings.HasPrefix(n, p) && p != "" {
			if found != "" {
				return "", false // ambiguous
			}
			found = n
		}
	}
	return found, found != ""
}

type bindStatus uint8

const (
	bindOK     bindStatus = iota
	bindExtra             // a parameter the model does not handle is bound
	bindFailed            // PowerShell would refuse the call, or the model cannot tell how it binds
)

// bind binds arguments to parameters: named ones first, then the rest by
// position. vals holds each argument's value (ignored for parameters).
func bind(s *cmdSpec, args []Node, vals []Value) (map[string]Value, bindStatus) {
	bound := map[string]Value{}
	var positional []Value
	for i := 0; i < len(args); i++ {
		p, ok := args[i].(*ParamArg)
		if !ok {
			positional = append(positional, vals[i])
			continue
		}
		name, ok := s.resolve(p.Name)
		if _, dup := bound[name]; !ok || dup {
			return nil, bindFailed
		}
		if s.switches[name] {
			// -Switch:$false binds a value to a switch; the argument
			// starts right where the parameter ends.
			if i+1 < len(args) {
				if pos, _ := args[i+1].Span(); pos == p.End {
					return nil, bindFailed
				}
			}
			bound[name] = boolV(true)
			continue
		}
		if i+1 >= len(args) {
			return nil, bindFailed
		}
		if _, isParam := args[i+1].(*ParamArg); isParam {
			return nil, bindFailed
		}
		bound[name] = vals[i+1]
		i++
	}
	k := 0
	for _, n := range s.pos {
		if k == len(positional) {
			break
		}
		if _, ok := bound[n]; !ok {
			bound[n] = positional[k]
			k++
		}
	}
	if k < len(positional) {
		return nil, bindFailed
	}
	for n := range bound {
		if !s.ok[n] {
			return bound, bindExtra
		}
	}
	return bound, bindOK
}

// names is a -Name argument: one name or several, without wildcards.
func (e *Env) names(v Value) ([]string, bool) {
	var out []string
	for _, it := range items(v) {
		s, ok := scalarStr(it)
		if !ok || it.Kind == VNull || s == "" || strings.ContainsAny(s, "*?[]") || !e.bytes(len(s)) {
			return nil, false
		}
		out = append(out, strings.ToLower(s))
	}
	return out, len(out) > 0
}

// itemPath resolves a provider path for Set-Item, Get-Item and
// Get-ChildItem. It reports the variable it names, or how to treat it:
// none (a path on another drive, which names no variable), unknown (no
// drive, a wildcard, a bad name) or code (function: and alias:).
type pathKind uint8

const (
	pathVar pathKind = iota
	pathNone
	pathUnknown
	pathCode
)

func (e *Env) itemPath(v Value, literal bool) (varRef, pathKind) {
	s, ok := scalarStr(v)
	if !ok || v.Kind == VNull || !e.bytes(len(s)) {
		return varRef{}, pathUnknown
	}
	s = strings.ToLower(s)
	drive, rest, ok := strings.Cut(s, ":")
	if !ok || drive == "" || strings.ContainsAny(drive, `\/`) {
		return varRef{}, pathUnknown // relative to a location the model does not follow
	}
	rest = strings.TrimLeft(rest, `\/`)
	kind := refVar
	switch drive {
	case "variable":
	case "env":
		kind = refEnv
	case "function", "alias":
		return varRef{}, pathCode
	default:
		return varRef{}, pathNone
	}
	if rest == "" || strings.ContainsAny(rest, `\/:`) || !literal && strings.ContainsAny(rest, "*?[]") {
		return varRef{}, pathUnknown
	}
	if kind == refVar && rest == "psitem" {
		rest = "_"
	}
	return varRef{kind: kind, name: rest}, pathVar
}

// target is a variable a writer changes. markOnly is set when the command
// names it in a form the model does not follow (Set-Variable 'script:x'),
// so it only becomes Unknown.
type target struct {
	r        varRef
	markOnly bool
}

// writerTargets are the variables a modelled writer changes, judged from
// its bound arguments. ok is false, and the Env dead, when the call is
// not one the model follows: an unhandled parameter (-Option, -WhatIf,
// -PassThru …), a scope other than the current one, a name it cannot
// read, a path off the variable: and env: drives, or a variable that is
// not writable.
func (e *Env) writerTargets(cls cmdClass, bound map[string]Value, st bindStatus) ([]target, bool) {
	if st != bindOK {
		e.die()
		return nil, false
	}
	if scope, ok := bound["scope"]; ok {
		s, _ := scalarStr(scope)
		switch strings.ToLower(s) {
		case "global", "script", "local", "private", "0":
		default:
			e.die()
			return nil, false
		}
	}
	var ts []target
	if cls == clSetItem {
		v, literal := bound["path"], false
		if lp, ok := bound["literalpath"]; ok {
			if _, both := bound["path"]; both {
				e.die()
				return nil, false
			}
			v, literal = lp, true
		}
		for _, p := range items(v) {
			r, k := e.itemPath(p, literal)
			if k != pathVar {
				e.die()
				return nil, false
			}
			ts = append(ts, target{r: r})
		}
	} else {
		ns, ok := e.names(bound["name"])
		if !ok || cls == clNewVar && len(ns) != 1 {
			// New-Variable takes one name: an array becomes one name, "a b".
			e.die()
			return nil, false
		}
		for _, n := range ns {
			r := parseRef(n)
			ts = append(ts, target{r: r, markOnly: r.kind != refVar || r.name != n})
		}
	}
	for _, t := range ts {
		if !writable(t.r) {
			e.die()
			return nil, false
		}
	}
	return ts, true
}

// runCommand evaluates a command. obj is set when the caller reads .Value
// of the result: then a variable reader returns the variable's value and
// isObj. none reports a command that writes nothing to the pipeline.
func (e *Env) runCommand(c *Command, obj bool) (out Value, none, isObj bool) {
	if !e.charge(callSteps) { // binding allocates and scans the arguments
		return unknown, false, false
	}
	if _, ok := c.Name.(*Block); ok {
		return unknown, false, false // the walk follows & { … } and . { … }
	}
	var name string
	if n, ok := staticName(c.Name); ok {
		name = n
	} else if v := e.eval(c.Name); v.Kind == VStr && e.bytes(len(v.S)) {
		name = strings.ToLower(v.S)
	} else {
		e.die() // a command named at run time: Invoke-Expression, perhaps
		return unknown, false, false
	}
	cls, name := e.resolveCmd(name)
	switch cls {
	case clGetVar, clGetItem, clGetChildItem:
	case clSetVar, clNewVar, clClearVar, clRemoveVar, clSetItem, clInert:
		if !e.exec && (name != "new-object" || !e.makes(c.Args)) {
			return unknown, false, false
		}
	default:
		// Unmodelled and code-running commands, and ForEach-Object or
		// Where-Object outside a modelled pipeline: the walk of the
		// enclosing Unknown follows a literal block or kills.
		return unknown, false, false
	}
	if hasCapture(c.Args) || hasBlockArg(c.Args) || cls == clInert && !inertOK(name, c.Args) {
		e.die()
		return unknown, false, false
	}
	// PowerShell evaluates every argument, in order, before binding.
	vals := make([]Value, len(c.Args))
	for i, a := range c.Args {
		if _, ok := a.(*ParamArg); !ok {
			vals[i] = e.eval(a)
		}
	}
	if e.exec {
		defer e.markDone(c)
	}
	if name == "new-object" {
		if v := e.newObject(c.Args, vals); !isUnknown(v) {
			return v, false, false
		}
	}
	if cls == clInert {
		for _, v := range vals {
			e.giveAway(v)
		}
		return unknown, false, false
	}
	bound, st := bind(specs[cls], c.Args, vals)
	switch cls {
	case clGetVar, clGetItem, clGetChildItem:
		return e.readVar(cls, bound, st, obj)
	}
	return e.writeVar(cls, bound, st)
}

// readVar is Get-Variable, Get-Item or Get-ChildItem on one variable.
// Unless the caller reads .Value of it, or Get-Variable has -ValueOnly,
// the result is the PSVariable (or item) object, through which the
// variable can be set: it escapes, and the Env dies.
func (e *Env) readVar(cls cmdClass, bound map[string]Value, st bindStatus, obj bool) (Value, bool, bool) {
	_, valueOnly := bound["valueonly"]
	if !obj && !(cls == clGetVar && valueOnly) {
		e.die()
		return unknown, false, false
	}
	if st != bindOK {
		return unknown, false, false
	}
	if cls == clGetVar {
		if !valueOnly {
			var wild bool
			if e.objName, wild = e.defaultVar(bound["name"]); wild && e.objName != "" {
				return unknown, false, true // only its name is known
			}
		}
		ns, ok := e.names(bound["name"])
		if !ok || len(ns) != 1 {
			return unknown, false, false
		}
		r := parseRef(ns[0])
		if r.kind != refVar || r.name != ns[0] && ns[0] != "psitem" {
			return unknown, false, false
		}
		v := e.get(r)
		e.objRef = r
		if valueOnly {
			if v.Kind == VArray && len(v.A) < 2 || v.Kind == VBytes && len(v.S) < 2 {
				// Whether -ValueOnly enumerates an array value is not
				// modelled; that makes a difference here.
				return unknown, false, false
			}
			return v, false, false
		}
		return v, false, true
	}
	v, literal := bound["path"], false
	if lp, ok := bound["literalpath"]; ok {
		if _, both := bound["path"]; both {
			return unknown, false, false
		}
		v, literal = lp, true
	}
	r, k := e.itemPath(v, literal)
	if k != pathVar {
		return unknown, false, false
	}
	e.objRef = r
	return e.get(r), false, true
}

// defaultVar is the name, as PowerShell spells it, of the one variable a
// Get-Variable argument finds, if that is a default variable whose spelling
// is modelled. wild reports a pattern with *, the only wildcard followed.
func (e *Env) defaultVar(v Value) (name string, wild bool) {
	if v.Kind != VStr || len(v.S) > maxTypeLen || !e.bytes(len(v.S)) || strings.ContainsAny(v.S, "?[]`") {
		return "", false
	}
	pat := strings.ToLower(v.S)
	wild = strings.Contains(pat, "*")
	if !e.charge(len(protectedVars) + len(e.vars)) {
		return "", wild
	}
	for n, spelled := range varSpelling {
		if !matchStars(pat, n) {
			continue
		}
		for other := range protectedVars {
			if other != n && matchStars(pat, other) {
				return "", wild
			}
		}
		for other := range e.vars {
			if other != n && !strings.HasPrefix(other, "env:") && matchStars(pat, other) {
				return "", wild
			}
		}
		return spelled, wild
	}
	return "", wild
}

// matchStars matches s against pat, in which * stands for any text.
func matchStars(pat, s string) bool {
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return pat == s
	}
	last := len(parts) - 1
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1:last] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[last])
}

// writeVar performs Set-Variable, New-Variable, Clear-Variable,
// Remove-Variable or Set-Item.
func (e *Env) writeVar(cls cmdClass, bound map[string]Value, st bindStatus) (Value, bool, bool) {
	ts, ok := e.writerTargets(cls, bound, st)
	if !ok {
		return unknown, false, false
	}
	value, hasValue := bound["value"]
	_, force := bound["force"]
	for _, t := range ts {
		r := t.r
		switch {
		case t.markOnly:
			e.markType(r)
		case cls == clSetVar || cls == clSetItem:
			if !hasValue {
				e.mark(r)
			} else {
				e.set(r, value)
			}
		case cls == clNewVar:
			if !hasValue {
				value = nullV
			}
			if r.kind != refVar {
				e.mark(r)
				break
			}
			if exists, sure := e.exists(r.name); force && e.types[r.name] != "" {
				e.markType(r) // whether it keeps its type is not modelled
			} else if force || sure && !exists {
				e.set(r, value)
			} else if !sure {
				e.mark(r)
			} // else it exists: New-Variable fails and changes nothing
		case cls == clClearVar:
			if r.kind != refVar {
				e.mark(r)
			} else if exists, sure := e.exists(r.name); exists {
				e.set(r, nullV)
			} else if !sure {
				e.mark(r)
			}
		case cls == clRemoveVar:
			e.remove(r)
		}
	}
	return nullV, true, false
}

// command is a command as an expression or statement.
func (e *Env) command(c *Command) Value {
	v, none, _ := e.runCommand(c, false)
	e.noOut = none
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
