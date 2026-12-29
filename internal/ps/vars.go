package ps

import "strings"

// Statements. Exec runs a script's statements in order without running
// anything: it performs the assignments and the variable commands it
// models, and for everything else it works out which variables the code
// could have changed and makes them Unknown from that point on.
//
// The rule that keeps the values honest: a side effect is never skipped.
// Eval short-circuits (once a left operand is Unknown the right one is not
// evaluated), so in Exec every node that evaluates to Unknown is scanned
// (taint) for what it could have done: an assignment makes its target
// Unknown, a variable command its targets, and code the scan cannot see
// (a command or method from outside the script, Invoke-Expression, a
// script block run by name) makes every variable Unknown.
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
	kind refKind
	name string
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
	kind := refVar
	switch {
	case strings.HasPrefix(name, "variable:"):
		name = name[len("variable:"):]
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
	return varRef{kind, name}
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
		if a, ok := autoVars[n]; ok && a.fixed && !e.stuck[n] {
			return a.v
		}
		if n == "_" {
			if e.item != nil {
				return *e.item
			}
			return unknown
		}
		if engineVars[n] || e.stuck[n] || e.dead {
			return unknown
		}
		if v, ok := e.vars[n]; ok {
			return v
		}
		if e.gone[n] {
			return nullV
		}
		if e.reset {
			return unknown
		}
		return autoVars[n].v // Unknown when not predefined, and for an enum
	case refEnv:
		if e.dead {
			return unknown
		}
		if v, ok := e.vars["env:"+r.name]; ok {
			return v
		}
		if s, ok := autoEnv[r.name]; ok && !e.reset {
			return strV(s)
		}
	}
	return unknown
}

// enumName is the name of an enum-valued predefined variable, which is
// what its .ToString() returns, while the script has not changed it.
func (e *Env) enumName(name string) (string, bool) {
	r := parseRef(name)
	a, ok := autoVars[r.name]
	if r.kind != refVar || !ok || a.enum == "" || e.dead || e.reset || e.stuck[r.name] || e.gone[r.name] {
		return "", false
	}
	if _, set := e.vars[r.name]; set {
		return "", false
	}
	return a.enum, true
}

// set assigns v as PowerShell would. Unknown v makes the variable Unknown.
func (e *Env) set(r varRef, v Value) {
	e.writes++
	switch r.kind {
	case refNone:
		// $using:x, ${c:\file} or a name this model cannot place: it may
		// name any variable.
		e.resetVars()
	case refCode:
		// $function:name = { … } defines a command.
		e.shadowName(r.name)
	case refEnv:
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
	case refVar:
		n := r.name
		switch _, auto := autoVars[n]; {
		case n == "null", n == "true", n == "false":
			// $null discards; $true and $false are constants.
		case n == "_":
			if e.item != nil {
				*e.item = v
			}
		case engineVars[n]:
		case auto:
			// PowerShell refuses to change a Constant ($ShellId, $PSHome)
			// and converts a value assigned to a typed preference variable
			// ($VerbosePreference is an ActionPreference). Either way the
			// script's value is not what the variable holds.
			e.stuck[n] = true
		default:
			e.vars[n] = v
			delete(e.gone, n)
		}
	}
}

// mark makes the variable r names Unknown from here on.
func (e *Env) mark(r varRef) { e.set(r, unknown) }

// stick makes a variable Unknown for good: it was given a type constraint
// or options (ReadOnly, a validation attribute) that change what later
// assignments do.
func (e *Env) stick(r varRef) {
	e.writes++
	switch r.kind {
	case refVar:
		if a, ok := autoVars[r.name]; !ok || !a.fixed || r.name == "shellid" || r.name == "pshome" {
			e.stuck[r.name] = true
		}
	default:
		e.mark(r)
	}
}

// remove is Remove-Variable: afterwards $x is $null and New-Variable can
// create it again.
func (e *Env) remove(r varRef) {
	if r.kind != refVar {
		e.mark(r)
		return
	}
	n := r.name
	e.writes++
	switch a, auto := autoVars[n]; {
	case auto && a.fixed, n == "_", engineVars[n]:
		// Constants cannot be removed; the engine's variables stay Unknown.
	case auto:
		e.stuck[n] = true
	default:
		delete(e.vars, n)
		e.gone[n] = true
	}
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
	if _, ok := autoVars[n]; ok || engineVars[n] || n == "_" {
		return true, true
	}
	// A script is taken to start with no variables of its own; once code
	// the scan cannot see has run, any name may exist.
	return false, !e.reset && !e.dead
}

// resetVars is the effect of code the scan cannot see but that is assumed
// not to redefine commands or constrain variables: a cmdlet, function or
// script from outside the script, or an unmodelled method on an object
// that might be the engine's. It may have written any variable.
func (e *Env) resetVars() {
	e.writes++
	clear(e.vars)
	clear(e.gone)
	e.reset = true
}

// die is the effect of code the scan cannot see at all (Invoke-Expression,
// a script block or command named at run time, dot-sourcing, running out
// of budget): it may have written, constrained or redefined anything, so
// no variable and no command model is trusted again. Constants survive.
func (e *Env) die() {
	e.resetVars()
	e.dead = true
}

func (e *Env) exhausted() bool { return e.steps > e.b.Steps }

// ---- Exec

// Exec runs s's statements in order: assignments and the modelled
// variable commands update the Env's variables, everything else makes the
// variables it could change Unknown. Exec calls on one Env continue from
// one another, so a caller may run a script one statement at a time and
// Eval sub-expressions in between. Nothing is ever run for real.
func (e *Env) Exec(s *Script) {
	if s == nil {
		return
	}
	savedExec, savedSrc := e.exec, e.src
	e.exec, e.src = true, s.Src
	for _, st := range s.Stmts {
		if len(e.done) > 1<<16 {
			e.done = map[Node]uint64{}
		}
		e.newGen()
		e.depth = 0
		e.stmtValues(st)
	}
	e.exec, e.src = savedExec, savedSrc
}

// newGen starts a new execution instance: a statement, or one element of
// a ForEach-Object body. done marks from other instances do not count.
func (e *Env) newGen() {
	e.gens++
	e.gen = e.gens
}

// markDone records that n's side effects are accounted for in this
// instance: performed, or scanned and made Unknown.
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
	inner := s
	for p, ok := inner.(*Paren); ok; p, ok = inner.(*Paren) {
		inner = p.X
	}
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
	case VArray:
		return v.A, true
	}
	return []Value{v}, true
}

// assign is $x = …, $x += … and the other assignment operators. It runs
// only in Exec; Eval leaves assignments Unknown.
func (e *Env) assign(n *Assign) Value {
	r := e.ref(n.Target.Name)
	before := e.writes
	v := e.eval(n.X)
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
		default: // ??= exists only in PowerShell 7
			v = unknown
		}
	}
	e.set(r, v)
	e.markDone(n)
	return v
}

// ---- side effects of what is not evaluated

// taint accounts for the side effects of n, which evaluated to Unknown:
// everything under it that was not already performed or scanned is
// scanned now, and what it could change becomes Unknown. It walks with an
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
				e.markBase(x.X)
			}
			push(x.X)
		case *Index:
			push(x.X, x.I)
		case *Range:
			push(x.From, x.To)
		case *Member:
			if x.Call {
				effects = true
				e.methodEffect(x)
			}
			push(x.X)
			if _, ok := x.Name.(*Str); !ok {
				push(x.Name)
			}
			push(x.Args...)
		case *Cast:
			if strings.EqualFold(strings.TrimSpace(x.Type), "ref") {
				effects = true
				e.markBase(x.X)
			}
			push(x.X)
		case *ArrayLit:
			push(x.Elems...)
		case *ArrayExpr:
			push(x.Stmts...)
		case *SubExpr:
			push(x.Stmts...)
		case *Block:
			push(x.Stmts...)
		case *Paren:
			push(x.X)
		case *Command:
			effects = true
			e.cmdEffect(x)
			if _, ok := x.Name.(*Str); !ok {
				push(x.Name)
			}
			push(x.Args...)
		case *Pipeline:
			push(x.Stages...)
		case *Assign:
			effects = true
			e.mark(parseRef(x.Target.Name))
			push(x.X)
		case *OpaqueNode:
			effects = true
			e.opaqueEffect(x)
		}
		if e.dead {
			return
		}
	}
	if !effects && !pruned {
		e.pure[n] = true
	}
	e.markDone(n)
}

// markBase makes the variable under x[…], x.y and casts Unknown: the
// target of ++, -- and [ref].
func (e *Env) markBase(x Node) {
	for {
		switch n := x.(type) {
		case *Var:
			e.mark(parseRef(n.Name))
			return
		case *Paren:
			x = n.X
		case *Index:
			x = n.X
		case *Member:
			x = n.X
		case *Cast:
			x = n.X
		default:
			return
		}
	}
}

// invokers are methods that run a script block or a string as code.
var invokers = map[string]bool{
	"invoke": true, "invokereturnasis": true, "invokescript": true, "invokewithcontext": true,
	"begininvoke": true, "invokeasync": true, "addscript": true,
}

// safeStatics are the types whose static methods and properties cannot
// reach PowerShell's variables or run code.
var safeStatics = map[string]bool{
	"string": true, "char": true, "int": true, "long": true, "short": true,
	"byte": true, "bool": true, "convert": true, "math": true, "text.encoding": true,
}

// methodEffect is the effect of a method call that was not evaluated: its
// receiver is not known to be harmless.
func (e *Env) methodEffect(m *Member) {
	s, ok := m.Name.(*Str)
	switch {
	case !ok || s.Expand:
		e.die() // a method named at run time may be any, Invoke included
	case invokers[strings.ToLower(s.Value)]:
		e.die()
	case safeReceiverNode(m.X):
	default:
		// An object of unknown origin may be the engine's
		// ($ExecutionContext.SessionState.PSVariable.Set).
		e.resetVars()
	}
}

// safeReceiverNode reports a receiver that cannot be one of the engine's
// objects: a string or number literal, a cast to a safe type, or a static
// property of a safe type, such as [Text.Encoding]::UTF8.
func safeReceiverNode(x Node) bool {
	for {
		p, ok := x.(*Paren)
		if !ok {
			break
		}
		x = p.X
	}
	switch x := x.(type) {
	case *Str, *Num:
		return true
	case *Cast:
		return safeStatics[canonType(x.Type)]
	case *Member:
		t, ok := x.X.(*TypeLit)
		return ok && x.Static && !x.Call && safeStatics[canonType(t.Name)]
	}
	return false
}

// called is run after a method call in Exec. A call on a value that
// cannot reach the engine (a string, a number, a safe type) has no side
// effect of its own, even when it is not modelled; its arguments are
// accounted for here.
func (e *Env) called(m *Member, recv, result Value) {
	if !isUnknown(result) {
		e.markDone(m)
		return
	}
	s, _ := m.Name.(*Str)
	safe := false
	switch recv.Kind {
	case VStr, VChar, VInt, VBool, VNull:
		safe = !m.Static
	case VTypeName:
		safe = m.Static && safeStatics[recv.S]
	}
	if !safe || s == nil || s.Expand || invokers[strings.ToLower(s.Value)] {
		return // the enclosing Unknown is scanned, and methodEffect applies
	}
	for _, a := range m.Args {
		e.taint(a)
	}
	e.markDone(m)
}

// ---- commands

type cmdClass uint8

const (
	clUnknown      cmdClass = iota // may write any variable: resetVars
	clCode                         // runs code from strings, files or modules, or redefines commands: die
	clInert                        // writes no variable (but for -OutVariable and the like)
	clBlocks                       // runs only the script blocks it is given, which are visible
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
	// string as code and write no variable except through the common
	// -OutVariable parameters (and iwr's -SessionVariable), which are
	// handled for every command.
	add(clInert, `new-object write-host write-output echo write write-verbose write-debug
		write-warning write-information write-error write-progress out-null out-host
		out-default out-string out-file start-sleep sleep get-date get-random test-path
		invoke-webrequest iwr wget curl invoke-restmethod irm start-process start saps
		get-content gc cat type`)
	add(clCode, `invoke-expression iex invoke-command icm import-module ipmo new-module nmo
		set-alias sal new-alias nal import-alias ipal add-member update-typedata
		register-objectevent register-engineevent register-wmievent set-psbreakpoint sbp
		new-item ni remove-item ri rm rmdir del erase rd clear-item cli rename-item rni ren
		copy-item cpi copy cp move-item mi move mv set-content sc add-content ac
		clear-content clc new-psdrive ndr mount`)
}

var cmdModules = []string{"microsoft.powershell.utility\\", "microsoft.powershell.core\\", "microsoft.powershell.management\\"}

// classify names the class of command name (lower case) invoked with
// invoke ("", "&" or ".").
func (e *Env) classify(name, invoke string) cmdClass {
	if e.dead {
		return clCode
	}
	for _, m := range cmdModules {
		if strings.HasPrefix(name, m) {
			name = name[len(m):]
			break
		}
	}
	if strings.ContainsAny(name, `\/`) || strings.HasSuffix(name, ".ps1") {
		return clCode // a script file
	}
	c, ok := cmdClasses[name]
	if !ok || e.shadow[name] || e.shadowCls[c] {
		c = clUnknown
	}
	if invoke == "." && c == clUnknown {
		c = clCode // dot-sourced: runs in this scope
	}
	return c
}

// shadowName records a function or alias the script defines. A function
// named Set-Variable also captures its alias sv, so the whole class of a
// modelled name stops being modelled.
func (e *Env) shadowName(n string) {
	e.shadow[n] = true
	if c, ok := cmdClasses[n]; ok {
		e.shadowCls[c] = true
	}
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
var captureNames = []string{"outvariable", "errorvariable", "warningvariable", "informationvariable", "pipelinevariable", "sessionvariable"}

// captureParam reports a parameter that may be one of captureNames: an
// alias, or any prefix (prefixes resolve per command, so a short one is
// taken as a capture; marking a variable too many is harmless).
func captureParam(p string) bool {
	switch p {
	case "ov", "ev", "wv", "iv", "pv":
		return true
	}
	for _, n := range captureNames {
		if p != "" && strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// markNames makes the variables v names Unknown (for -OutVariable x and
// -OutVariable +x), reporting false when v is not a name.
func (e *Env) markNames(v Value) bool {
	for _, it := range items(v) {
		s, ok := scalarStr(it)
		if !ok || it.Kind == VNull || !e.bytes(len(s)) {
			return false
		}
		e.mark(parseRef(strings.ToLower(strings.TrimPrefix(s, "+"))))
	}
	return true
}

// cmdEffect is the effect of a command that was not evaluated, judged from
// its literal text alone.
func (e *Env) cmdEffect(c *Command) {
	if _, ok := c.Name.(*Block); ok {
		return // & { … } and . { … }: the block is visible and scanned
	}
	name, ok := staticName(c.Name)
	if !ok {
		e.die()
		return
	}
	vals := make([]Value, len(c.Args))
	for i, a := range c.Args {
		vals[i] = literalValue(a)
	}
	e.captures(c.Args, vals)
	cls := e.classify(name, c.Invoke)
	switch cls {
	case clCode:
		e.die()
	case clUnknown:
		e.resetVars()
	case clSetVar, clNewVar, clClearVar, clRemoveVar, clSetItem:
		bound, st := bind(specs[cls], c.Args, vals)
		if st == bindFailed {
			e.resetVars()
			return
		}
		ts, ok := e.writeTargets(cls, bound)
		if !ok {
			return
		}
		for _, t := range ts {
			e.mark(t.r)
		}
	}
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

// captures applies -OutVariable x and its kin: the next argument names a
// variable that the command writes.
func (e *Env) captures(args []Node, vals []Value) {
	for i, a := range args {
		p, ok := a.(*ParamArg)
		if !ok || !captureParam(p.Name) {
			continue
		}
		if i+1 >= len(args) || !e.markNames(vals[i+1]) {
			e.resetVars()
		}
	}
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

// commonOK are the common parameters that change no value: the preference
// ones, and the captures, which captures handles.
var commonOK = []string{"verbose", "debug", "erroraction", "warningaction", "informationaction",
	"errorvariable", "warningvariable", "informationvariable", "outvariable", "outbuffer"}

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
var specs = map[cmdClass]*cmdSpec{
	clSetVar: spec("name value include exclude description option force visibility passthru scope",
		"force passthru", "name value", "name value description force passthru scope", true, nil),
	clNewVar: spec("name value description option visibility force passthru scope",
		"force passthru", "name value", "name value description force passthru scope", true, nil),
	clClearVar: spec("name include exclude force passthru scope",
		"force passthru", "name", "name force passthru scope", true, nil),
	clRemoveVar: spec("name include exclude force scope", "force", "name", "name force scope", true, nil),
	clSetItem: spec("path literalpath value force passthru filter include exclude credential usetransaction",
		"force passthru usetransaction", "path value", "path literalpath value force passthru", true,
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
	return varRef{kind, rest}, pathVar
}

// target is a variable a writer changes. markOnly is set when the command
// names it in a form the model does not follow (Set-Variable 'script:x'),
// so it only becomes Unknown.
type target struct {
	r        varRef
	markOnly bool
}

// writeTargets are the variables a modelled writer changes, judged from
// its bound arguments. ok is false when the targets are not known; then
// the effect (resetVars or die) has been applied.
func (e *Env) writeTargets(cls cmdClass, bound map[string]Value) ([]target, bool) {
	if cls == clSetItem {
		v, literal := bound["path"], false
		if lp, ok := bound["literalpath"]; ok {
			v, literal = lp, true
		}
		var ts []target
		for _, p := range items(v) {
			r, k := e.itemPath(p, literal)
			switch k {
			case pathCode:
				e.die()
				return nil, false
			case pathUnknown:
				e.resetVars()
				return nil, false
			case pathVar:
				ts = append(ts, target{r: r})
			}
		}
		return ts, true
	}
	ns, ok := e.names(bound["name"])
	if !ok || cls == clNewVar && len(ns) != 1 {
		// New-Variable takes one name: an array becomes one name, "a b".
		e.resetVars()
		return nil, false
	}
	ts := make([]target, len(ns))
	for i, n := range ns {
		r := parseRef(n)
		ts[i] = target{r: r, markOnly: r.kind != refVar || r.name != n}
	}
	return ts, true
}

// command evaluates a command. obj is set when the caller reads .Value of
// the result: then a variable reader returns the variable's value and
// isObj. none reports a command that writes nothing to the pipeline.
func (e *Env) runCommand(c *Command, obj bool) (out Value, none, isObj bool) {
	if !e.charge(callSteps) { // binding allocates and scans the arguments
		return unknown, false, false
	}
	if _, ok := c.Name.(*Block); ok {
		return unknown, false, false // the enclosing scan walks the block
	}
	var name string
	if n, ok := staticName(c.Name); ok {
		name = n
	} else if v := e.eval(c.Name); v.Kind == VStr && e.bytes(len(v.S)) {
		name = strings.ToLower(v.S)
	} else {
		if e.exec {
			e.die() // a command named at run time: Invoke-Expression, perhaps
		}
		return unknown, false, false
	}
	cls := e.classify(name, c.Invoke)
	if !e.exec {
		switch cls {
		case clGetVar, clGetItem, clGetChildItem:
		default:
			return unknown, false, false
		}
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
		e.captures(c.Args, vals)
	}
	sp := specs[cls]
	switch cls {
	case clCode:
		e.die()
		return unknown, false, false
	case clUnknown:
		e.resetVars()
		return unknown, false, false
	case clGetVar, clGetItem, clGetChildItem:
		bound, st := bind(sp, c.Args, vals)
		if st != bindOK {
			return unknown, false, false
		}
		return e.readVar(cls, bound, obj)
	case clSetVar, clNewVar, clClearVar, clRemoveVar, clSetItem:
		bound, st := bind(sp, c.Args, vals)
		return e.writeVar(cls, bound, st)
	}
	return unknown, false, false // inert, ForEach-Object outside a pipeline, Where-Object
}

// readVar is Get-Variable, Get-Item or Get-ChildItem on one variable.
func (e *Env) readVar(cls cmdClass, bound map[string]Value, obj bool) (Value, bool, bool) {
	if cls == clGetVar {
		ns, ok := e.names(bound["name"])
		if !ok || len(ns) != 1 {
			return unknown, false, false
		}
		r := parseRef(ns[0])
		if r.kind != refVar || r.name != ns[0] && ns[0] != "psitem" {
			return unknown, false, false
		}
		v := e.get(r)
		if _, valueOnly := bound["valueonly"]; valueOnly {
			if v.Kind == VArray {
				// Whether -ValueOnly enumerates an array value is not
				// modelled; a one-element array would differ.
				return unknown, false, false
			}
			return v, false, false
		}
		if !obj {
			return unknown, false, false // a PSVariable object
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
	if k != pathVar || !obj {
		return unknown, false, false
	}
	return e.get(r), false, true
}

// writeVar performs Set-Variable, New-Variable, Clear-Variable,
// Remove-Variable or Set-Item.
func (e *Env) writeVar(cls cmdClass, bound map[string]Value, st bindStatus) (Value, bool, bool) {
	if st == bindFailed {
		e.resetVars()
		return unknown, false, false
	}
	ts, ok := e.writeTargets(cls, bound)
	if !ok {
		return unknown, false, false
	}
	value, hasValue := bound["value"]
	scope, hasScope := bound["scope"]
	if hasScope {
		s, _ := scalarStr(scope)
		switch strings.ToLower(s) {
		case "global", "script", "local", "private", "0":
		default:
			st = bindExtra
		}
	}
	_, force := bound["force"]
	_, passThru := bound["passthru"]
	for _, t := range ts {
		r := t.r
		switch {
		case t.markOnly:
			e.mark(r)
		case st == bindExtra:
			e.stick(r)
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
			if exists, sure := e.exists(r.name); force || sure && !exists {
				e.set(r, value)
			} else if !sure {
				e.mark(r)
			} // else it exists: New-Variable fails and changes nothing
		case cls == clClearVar:
			if r.kind != refVar {
				e.mark(r)
			} else if a, auto := autoVars[r.name]; auto && a.fixed {
				// Constants cannot be cleared.
			} else if exists, sure := e.exists(r.name); exists {
				e.set(r, nullV)
			} else if !sure {
				e.mark(r)
			}
		case cls == clRemoveVar:
			e.remove(r)
		}
	}
	if passThru {
		return unknown, false, false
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
	switch len(c.Args) {
	case 1:
		b, _ := c.Args[0].(*Block)
		return b
	case 2:
		p, ok := c.Args[0].(*ParamArg)
		if !ok {
			return nil
		}
		if n, ok := specs[clForEach].resolve(p.Name); !ok || n != "process" {
			return nil
		}
		b, _ := c.Args[1].(*Block)
		return b
	}
	return nil
}

// pipeline evaluates `input | ForEach-Object { … } | …`. Any other stage
// is Unknown. Elements stream through the stages one at a time, as in
// PowerShell, so the side effects of the stages interleave as they would.
func (e *Env) pipeline(p *Pipeline) Value {
	blocks := make([]*Block, 0, len(p.Stages)-1)
	for _, st := range p.Stages[1:] {
		b := e.forEachBlock(st)
		if b == nil {
			return unknown
		}
		blocks = append(blocks, b)
	}
	in := e.eval(p.Stages[0])
	// $null runs a ForEach-Object block once, but an empty result
	// (AutomationNull, which $() also gives) runs it zero times; Null
	// stands for both, so it is not modelled.
	if isUnknown(in) || in.Kind == VNull {
		return unknown
	}
	out := []Value{}
	lastUnknown := false
	if !e.feed(blocks, 0, items(in), &out, &lastUnknown) {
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
func (e *Env) feed(stages []*Block, i int, in []Value, out *[]Value, lastUnknown *bool) bool {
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
	out, _, isObj := e.runCommand(c, true)
	e.depth--
	if !isObj {
		return e.member(m, out), true
	}
	name, nameOK := e.memberName(m)
	if !nameOK || name != "value" {
		return unknown, true
	}
	return out, true
}

// enumMember handles $VerbosePreference.ToString(): an enum value has no
// other modelled use.
func (e *Env) enumMember(base Node, m *Member) (Value, bool) {
	vr, ok := base.(*Var)
	s, isStr := m.Name.(*Str)
	if !ok || !isStr || s.Expand || m.Static || !m.Call || len(m.Args) != 0 || !strings.EqualFold(s.Value, "tostring") {
		return unknown, false
	}
	name, ok := e.enumName(vr.Name)
	if !ok || !e.charge(2) {
		return unknown, false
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

// ---- Opaque source

// opaqueFx is what an Opaque span of source could do, judged from its
// tokens. It is computed once per node.
type opaqueFx struct {
	marks, stuck, shadow []string
	cmds                 []string // command names in command position
	dots                 []bool   // the matching command is dot-sourced
	reset, dead          bool
}

// scanKeywords are words after which a command name may follow, or that
// introduce a definition, rather than commands themselves.
var scanKeywords = map[string]bool{
	"class": true, "enum": true, "using": true, "workflow": true, "configuration": true,
	"hidden": true, "static": true,
}

func init() {
	for k := range keywords {
		scanKeywords[k] = true
	}
}

var assignOps = map[string]bool{"=": true, "+=": true, "-=": true, "*=": true, "/=": true, "%=": true, "??=": true}

// opaqueEffect applies the effects of an Opaque node.
func (e *Env) opaqueEffect(o *OpaqueNode) {
	fx := e.opq[o]
	if fx == nil {
		if o.Pos < 0 || o.End > len(e.src) || o.Pos > o.End {
			e.die()
			return
		}
		fx = e.scanOpaque(e.src[o.Pos:o.End])
		if fx == nil {
			e.die()
			return
		}
		e.opq[o] = fx
	}
	if fx.dead {
		e.die()
		return
	}
	if !e.charge(len(fx.marks) + len(fx.stuck) + len(fx.shadow) + len(fx.cmds)) {
		e.die()
		return
	}
	for i, c := range fx.cmds {
		inv := ""
		if fx.dots[i] {
			inv = "."
		}
		switch e.classify(c, inv) {
		case clCode:
			e.die()
			return
		case clUnknown, clSetVar, clNewVar, clClearVar, clRemoveVar, clSetItem:
			// A writer's target is not followed through tokens.
			e.resetVars()
		}
	}
	if fx.reset {
		e.resetVars()
	}
	for _, n := range fx.shadow {
		e.shadowName(n)
	}
	for _, n := range fx.marks {
		e.mark(parseRef(n))
	}
	for _, n := range fx.stuck {
		e.stick(parseRef(n))
	}
}

// scanOpaque tokenizes text, and the $( … ) parts of its expandable
// strings, and records what the code could do. It returns nil when the
// budget does not pay for the scan. Tokenizing measured up to 285ns a
// byte, so it costs 3 steps per 2 bytes.
func (e *Env) scanOpaque(text string) *opaqueFx {
	fx := &opaqueFx{}
	work := []string{text}
	for len(work) > 0 {
		src := work[len(work)-1]
		work = work[:len(work)-1]
		if !e.charge(len(src) + len(src)/2) {
			return nil
		}
		var sig []Token
		for _, t := range Tokenize(src) {
			if t.Kind != Space && t.Kind != Comment {
				sig = append(sig, t)
			}
		}
		if !e.charge(len(sig)) {
			return nil
		}
		work = fx.scanTokens(sig, work)
	}
	return fx
}

func isPunct(t Token, s string) bool { return t.Kind == Punct && t.Text == s }

// scanTokens records the effects of one token stream and returns work
// with the expansions of its strings added.
func (fx *opaqueFx) scanTokens(sig []Token, work []string) []string {
	cmdPos, start := true, 0
	at := func(i int) Token {
		if i >= 0 && i < len(sig) {
			return sig[i]
		}
		return Token{Kind: Opaque}
	}
	for i := 0; i < len(sig); i++ {
		t := sig[i]
		prevCmd := cmdPos
		cmdPos = false
		switch t.Kind {
		case Newline:
			cmdPos, start = true, i+1
		case Punct:
			switch t.Text {
			case ";", "{", "}", "|", "||", "&&":
				cmdPos, start = true, i+1
			case "(", "$(", "@(", "@{", "[":
				cmdPos = t.Text != "["
			case "&", ".":
				switch nx := at(i + 1); {
				case !prevCmd && t.Text == ".":
					i = fx.member(sig, i)
				case !prevCmd:
					// & at the end of a pipeline (a background job).
				case nx.Kind == Word || nx.Kind == StringLit:
					fx.cmds = append(fx.cmds, strings.ToLower(nx.Value))
					fx.dots = append(fx.dots, t.Text == ".")
					i++
				case isPunct(nx, "{"):
					cmdPos = true // a visible block, scanned with the rest
				default:
					fx.dead = true // a command or block named at run time
				}
			case "::":
				i = fx.member(sig, i)
			}
		case Operator:
			switch {
			case assignOps[t.Value]:
				// The targets: every variable in the statement so far
				// ($a, $b = …, $x[$i] = …, $x.p = …).
				for j := start; j < i; j++ {
					if sig[j].Kind == Variable {
						fx.marks = append(fx.marks, sig[j].Value)
					}
				}
				cmdPos = true
			case t.Value == "++" || t.Value == "--":
				for _, j := range []int{i - 1, i + 1} {
					if at(j).Kind == Variable {
						fx.marks = append(fx.marks, at(j).Value)
					}
				}
			}
		case Type:
			if nx := at(i + 1); nx.Kind == Variable {
				// [int]$x = … constrains $x; [ref]$x passes it to be set.
				fx.stuck = append(fx.stuck, nx.Value)
			}
		case Variable:
			if isPunct(at(i-1), "]") {
				fx.stuck = append(fx.stuck, t.Value) // [ValidateSet(…)]$x
			}
			if isPunct(at(i-1), "(") && at(i-2).Kind == Word && strings.EqualFold(at(i-2).Value, "foreach") {
				fx.marks = append(fx.marks, t.Value) // the foreach loop variable
			}
		case Param:
			if captureParam(t.Value) {
				if nx := at(i + 1); nx.Kind == Word || nx.Kind == StringLit {
					fx.marks = append(fx.marks, strings.ToLower(strings.TrimPrefix(nx.Value, "+")))
				} else {
					fx.reset = true
				}
			}
		case Word:
			v := strings.ToLower(t.Value)
			switch {
			case prevCmd && scanKeywords[v]:
				cmdPos = true
				switch v {
				case "function", "filter", "workflow", "configuration":
					if nx := at(i + 1); nx.Kind == Word {
						fx.shadow = append(fx.shadow, strings.ToLower(nx.Value))
						i++
						cmdPos = false
					}
				}
			case prevCmd && (at(i+1).Kind == Word || at(i+1).Kind == Operator) && at(i+1).Value == "=":
				// A hashtable key, `@{a = …}`: a statement follows.
				i++
				cmdPos = true
			case prevCmd && strings.Contains(v, "="):
				// `@{a=…}` lexes as one word: the key, then the value.
				switch _, rest, _ := strings.Cut(v, "="); {
				case rest == "":
					cmdPos = true
				case isASCIILetter(rest[0]):
					fx.cmds = append(fx.cmds, rest)
					fx.dots = append(fx.dots, false)
				}
			case prevCmd:
				fx.cmds = append(fx.cmds, v)
				fx.dots = append(fx.dots, false)
			case v == "in":
				cmdPos = true
			}
		case ExpandString:
			for _, p := range t.Parts {
				if p.Expr {
					work = append(work, p.Lit)
				}
			}
		}
	}
	return work
}

// member handles the member access at sig[i] ("." or "::") and returns
// the index of the last token it used.
func (fx *opaqueFx) member(sig []Token, i int) int {
	if i+1 >= len(sig) {
		return i
	}
	nx := sig[i+1]
	var name string
	switch nx.Kind {
	case Word, StringLit:
		name = strings.ToLower(nx.Value)
	default:
		fx.dead = true // a member named at run time
		return i
	}
	if i+2 >= len(sig) || !isPunct(sig[i+2], "(") {
		return i + 1 // a property
	}
	switch {
	case invokers[name]:
		fx.dead = true
	case sig[i].Text == "::" && i > 0 && sig[i-1].Kind == Type && safeStatics[canonType(sig[i-1].Value)]:
	default:
		fx.reset = true
	}
	return i + 1
}
