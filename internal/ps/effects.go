package ps

import (
	"slices"
	"strings"
)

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
