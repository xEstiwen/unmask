package ps

import (
	"sort"
	"strings"
)

// Folding chains: member accesses, calls, indexes and operators.

func isChain(n Node) bool { return under(n) != nil }

// under is the left side a chain goes on with: a in a+b, a.b and a[b].
func under(n Node) Node {
	switch n := n.(type) {
	case *Binary:
		return n.L
	case *Member:
		return n.X
	case *Index:
		return n.X
	}
	return nil
}

// chain folds the left-associative chain that ends in n, whose value v is
// not one to write out: the largest part of it from the left that is, and
// then the right side of every link after that.
func (w *folder) chain(n Node, v Value, at place) {
	var links []Node // from the outside in
	base := n
	for next := under(base); next != nil; next = under(base) {
		if !w.e.charge(1) {
			w.clean = false
			return
		}
		links = append(links, base)
		base = next
	}
	if at != inExpr {
		at = inBase
	}
	inner := 1 // links[inner:] has a value
	if isUnknown(v) {
		// Unknown spreads outwards, so the links with a value are the
		// innermost ones.
		inner += sort.Search(len(links)-1, func(i int) bool { return !isUnknown(w.eval(links[1+i])) })
	}
	done := len(links)
	for i := inner; i < len(links); i++ {
		if b, ok := links[i].(*Binary); ok && b.Op == "+" && i > inner {
			if up, ok := links[i-1].(*Binary); ok && up.Op == "+" {
				continue // a sum is a string only if its left side is
			}
		}
		if w.constant(links[i], w.eval(links[i]), at) {
			done = i
			break
		}
	}
	if done == len(links) {
		if m, ok := links[done-1].(*Member); ok && !m.Call && !m.Static {
			if name, ok := w.literalName(m.Name); ok && strings.EqualFold(name, "value") {
				w.valueOf, _ = unparen(base).(*Command)
			}
		}
		w.node(base, at)
	}
	for i := done - 1; i >= 0; i-- {
		switch l := links[i].(type) {
		case *Binary:
			w.node(l.R, inExpr)
		case *Index:
			w.stmt(l.I)
		case *Member:
			w.member(l)
		}
	}
}

// member folds the name and arguments of x.Name(…); x itself has been seen.
func (w *folder) member(m *Member) {
	if s, ok := w.literalName(m.Name); ok && isOpaque(m.X) {
		// What comes after code that is not modelled, such as @x, may read
		// as something else without the parentheses.
	} else if ok && w.isMethodInvoke(m) {
		// The name goes away.
	} else if ok {
		if pos, end := m.Name.Span(); identName(s) {
			if w.src[pos:end] != s {
				w.replace(pos, end, s, inBase, w.hides(m.Name, strV(s)) || strings.Contains(w.src[pos:end], "`"))
			}
		} else if _, lit := m.Name.(*Str); !lit {
			w.replace(pos, end, quoteLit(s), inBase, w.hides(m.Name, strV(s)))
		}
	} else {
		w.node(m.Name, inExpr)
	}
	if !m.Call {
		return
	}
	start := w.clean
	if !w.writeOut(m) {
		w.nodes(m.Args, inExpr)
	}
	if w.isMethodInvoke(m) {
		_, pos := m.X.Span()
		_, end := m.Name.Span()
		w.replace(pos, end, "", inBase, false)
	}
	if arg, runs := w.codeArg(m); arg != nil && w.code(arg, start, false) {
		if runs {
			w.ran = m
		} else {
			w.script = m
		}
	} else if s, ok := m.Name.(*Str); ok && w.script != nil && w.script == unparen(m.X) && invokers[strings.ToLower(s.Value)] {
		w.ran = m // [scriptblock]::Create('…').Invoke()
	}
	switch callShape(m) {
	case shapePure:
	case shapeDefer:
		w.clean = w.clean && w.e.plainCall(m)
	default:
		w.clean = false
	}
}

func isOpaque(n Node) bool {
	_, ok := n.(*OpaqueNode)
	return ok
}

// writeOut writes the known string that is given to FromBase64String in its
// place, also where that is only a variable: what the call is part of has no
// known value, but a decoder that looks for a literal may still make sense of
// it.
func (w *folder) writeOut(m *Member) bool {
	if name, ok := w.literalName(m.Name); !ok || !m.Static || len(m.Args) != 1 || !strings.EqualFold(name, "frombase64string") {
		return false
	}
	if s, ok := unparen(m.Args[0]).(*Str); ok && !s.Expand || w.eval(m.X).S != "convert" {
		return false
	}
	v := w.eval(m.Args[0])
	if v.Kind != VStr || w.read {
		return false
	}
	pos, end := m.Args[0].Span()
	return w.replace(pos, end, quoteLit(v.S), inExpr, true)
}

// webClientMethods are methods of System.Net.WebClient, whose names no
// property of it has.
var webClientMethods = map[string]bool{
	"downloadstring": true, "downloadfile": true, "downloaddata": true, "openread": true,
	"uploadstring": true, "uploadfile": true, "uploaddata": true, "uploadvalues": true, "openwrite": true,
}

// isMethodInvoke reports (New-Object Net.WebClient).DownloadString.Invoke(…),
// which calls the method with the same arguments. A sole argument has to be
// a scalar, because Invoke takes an array for the whole list.
func (w *folder) isMethodInvoke(m *Member) bool {
	in, ok := m.X.(*Member)
	if !ok || !m.Call || m.Static || in.Call || in.Static {
		return false
	}
	if s, ok := w.literalName(m.Name); !ok || !strings.EqualFold(s, "invoke") {
		return false
	}
	if s, ok := w.literalName(in.Name); !ok || !webClientMethods[strings.ToLower(s)] {
		return false
	}
	c, ok := unparen(in.X).(*Command)
	if !ok || len(c.Args) == 0 || !isTypeName(c.Args, len(c.Args)-1) {
		return false
	}
	if s, ok := w.literalName(c.Name); !ok || !strings.EqualFold(s, "new-object") || w.defines("new-object") {
		return false
	}
	typ := w.eval(c.Args[len(c.Args)-1])
	if t := strings.ToLower(typ.S); typ.Kind != VStr && typ.Kind != VTypeName || t != "net.webclient" && t != "system.net.webclient" {
		return false
	}
	if len(m.Args) == 1 {
		if _, ok := m.Args[0].(*Str); ok {
			return true
		}
		return scalarArg(w.eval(m.Args[0]))
	}
	return true
}

// literalName is the string a command or member name evaluates to.
func (w *folder) literalName(n Node) (string, bool) {
	if s, ok := n.(*Str); ok && !s.Expand {
		return s.Value, true
	}
	if _, ok := n.(*Block); ok {
		return "", false
	}
	v := w.eval(n)
	return v.S, v.Kind == VStr
}
