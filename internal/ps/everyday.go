package ps

import (
	"slices"
	"strings"
	"unicode"

	"github.com/xEstiwen/unmask/internal/ioc"
)

// What is hidden and what is not.

// everyday reports an expression over constants that people write without
// hiding anything: text and variables taking turns in a sum, an expandable
// string or a -f in order, a line of dashes ('-'*40), one operator or method
// applied to a variable.
func everyday(n Node) bool {
	switch n := unparen(n).(type) {
	case *Var:
		return true
	case *Str:
		if !n.Expand {
			return true
		}
	case *Cast:
		_, ok := unparen(n.X).(*Var)
		return ok
	case *Index:
		_, ok := unparen(n.X).(*Var)
		return ok && plain(n.I)
	case *Member:
		_, ok := unparen(n.X).(*Var)
		s, lit := n.Name.(*Str)
		return ok && lit && !s.Expand && !slices.ContainsFunc(n.Args, func(a Node) bool { return !plain(a) })
	case *Binary:
		switch n.Op {
		case "f":
			return everydayFormat(n)
		case "*":
			return plain(n.L) && plain(n.R)
		case "+":
		default:
			if _, ok := unparen(n.L).(*Var); !ok {
				return false
			}
			if l, ok := unparen(n.R).(*ArrayLit); ok {
				return !slices.ContainsFunc(l.Elems, func(a Node) bool { return !plain(a) })
			}
			return plain(n.R)
		}
	}
	var t turns
	return t.add(n) && t.n > 1
}

// hides reports that n, which is to be replaced by its value v, does not
// show it: neither is n everyday code nor can v be read in it, or v holds an
// indicator that n does not show.
func (w *folder) hides(n Node, v Value) bool {
	return !everyday(n) && !w.readable(n, v) || w.decodes(n) || w.hidesIndicator(n, v)
}

// scanCost is how much more it takes to look for indicators in a string than
// to copy it.
const scanCost = 4

// hidesIndicator reports that a URL, an IP address or a domain stands in v,
// but in no literal or variable of n. Case does not count.
func (w *folder) hidesIndicator(n Node, v Value) bool {
	if v.Kind != VStr || !strings.Contains(v.S, ".") && !strings.Contains(v.S, "://") {
		return false
	}
	if !w.e.bytes(scanCost * len(v.S)) {
		return true
	}
	var found []string
	ioc.Find([]string{v.S}, func(_, s string) { found = append(found, strings.ToLower(s)) })
	if len(found) == 0 {
		return false
	}
	var b strings.Builder
	w.texts(n, &b)
	if !w.e.bytes(scanCost * b.Len()) {
		return true
	}
	shown := map[string]bool{}
	ioc.Find([]string{b.String()}, func(_, s string) { shown[strings.ToLower(s)] = true })
	for _, s := range found {
		if shown[s] {
			continue
		}
		// It may still be part of a longer one, as a URL's host is.
		if !w.e.bytes(b.Len()) || !ioc.Shows(b.String(), s) {
			return true
		}
		shown[s] = true
	}
	return false
}

// texts writes the strings that the literals and variables of n hold, a line
// each.
func (w *folder) texts(n Node, b *strings.Builder) {
	each := func(ns []Node) {
		for _, n := range ns {
			w.texts(n, b)
		}
	}
	for n != nil {
		switch x := unparen(n).(type) {
		case *Str:
			if x.Expand {
				each(x.Parts)
				return
			}
			w.text(x, b)
			return
		case *Var:
			w.text(x, b)
			return
		case *ArrayLit:
			each(x.Elems)
			return
		case *Cast:
			n = x.X
		case *Index:
			n = x.X
		case *Member:
			each(x.Args)
			n = x.X
		case *Binary: // a long sum leans left
			w.texts(x.R, b)
			n = x.L
		default:
			return
		}
	}
}

func (w *folder) text(n Node, b *strings.Builder) {
	v := w.eval(n)
	vs := []Value{v}
	if v.Kind == VArray {
		vs = v.A
	}
	for _, v := range vs {
		if v.Kind == VStr && w.e.bytes(len(v.S)) {
			b.WriteString(v.S)
			b.WriteByte('\n')
		}
	}
}

// readable reports one operation that puts no word together: every run of
// letters and digits in v stands, in whatever case, in one of its operands.
// The operands are literals and variables, and the operation is an
// expandable string or a sum in which no two literals meet, a -join with a
// separator, a -replace, or a property or method of one of them. A -f is
// not one: it can put whole words in any order. Nor is a static method,
// which may decode.
func (w *folder) readable(n Node, v Value) bool {
	var from []Node
	n = unparen(n)
	if b, ok := n.(*Binary); ok && b.Op != "+" {
		sep, ok := unparen(b.R).(*Str)
		switch b.Op {
		case "join":
			if !ok || sep.Expand || sep.Value == "" {
				return false
			}
		case "replace", "ireplace", "creplace":
		default:
			return false
		}
		from = append(operands(b.L), operands(b.R)...)
	} else if m, ok := n.(*Member); ok {
		name, lit := m.Name.(*Str)
		if !lit || name.Expand || m.Static && m.Call {
			return false
		}
		from = append(from, m.X)
		for _, a := range m.Args {
			from = append(from, operands(a)...)
		}
	} else {
		if from, ok = summands(n); !ok {
			return false
		}
	}
	words := map[string]bool{}
	size := len(v.S)
	for _, x := range from {
		if _, ok := unparen(x).(*TypeLit); ok {
			continue
		}
		if !plain(x) {
			return false
		}
		s, ok := scalarStr(w.eval(x))
		if size += len(s); !ok || !w.e.charge(1) || !w.e.bytes(len(s)) {
			return false
		}
		for _, word := range wordsOf(s) {
			words[word] = true
		}
	}
	if !w.e.bytes(size) {
		return false
	}
	return !slices.ContainsFunc(wordsOf(v.S), func(s string) bool { return !words[s] })
}

func wordsOf(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// operands is n, or the elements of a list.
func operands(n Node) []Node {
	if l, ok := unparen(n).(*ArrayLit); ok {
		return l.Elems
	}
	return []Node{n}
}

// summands is what a sum or an expandable string is put together from. ok
// is false when two literals meet or n is something else.
func summands(n Node) (out []Node, ok bool) {
	lit := false // the last one was a literal
	add := func(n Node) bool {
		_, isVar := unparen(n).(*Var)
		meet := lit && !isVar
		lit = !isVar
		out = append(out, n)
		return !meet && plain(n)
	}
	one := func(n Node) bool {
		s, ok := unparen(n).(*Str)
		if !ok || !s.Expand {
			return add(n)
		}
		for i := len(s.Parts) - 1; i >= 0; i-- {
			if !add(s.Parts[i]) {
				return false
			}
		}
		return true
	}
	for {
		b, ok := unparen(n).(*Binary)
		if !ok {
			ok := one(n)
			return out, ok
		}
		if b.Op != "+" || !one(b.R) {
			return nil, false
		}
		n = b.L
	}
}

// everydayFormat reports '{0} … {1}' -f $a,$b: the arguments are variables
// or numbers, used in order and with text between them.
func everydayFormat(n *Binary) bool {
	f, ok := unparen(n.L).(*Str)
	if !ok || f.Expand {
		return false
	}
	args := []Node{n.R}
	if l, ok := unparen(n.R).(*ArrayLit); ok {
		args = l.Elems
	}
	for _, a := range args {
		if _, isStr := unparen(a).(*Str); isStr || !plain(a) {
			return false
		}
	}
	last := byte('0')
	for i := 0; i+1 < len(f.Value); i++ {
		if f.Value[i] == '}' && f.Value[i+1] == '{' {
			return false
		}
		if f.Value[i] == '{' && isASCIIDigit(f.Value[i+1]) {
			if f.Value[i+1] < last {
				return false
			}
			last = f.Value[i+1]
		}
	}
	return true
}

// turns checks that text and variables take turns.
type turns struct {
	n    int
	text bool // what the last piece was
}

func (t *turns) piece(text bool) bool {
	ok := t.n == 0 || t.text != text
	t.n++
	t.text = text
	return ok
}

func (t *turns) add(n Node) bool {
	for {
		// a+b+c leans left: walk it from the right, which alternates as well.
		b, ok := unparen(n).(*Binary)
		if !ok || b.Op != "+" {
			break
		}
		if !t.one(b.R) {
			return false
		}
		n = b.L
	}
	return t.one(n)
}

func (t *turns) one(n Node) bool {
	switch n := unparen(n).(type) {
	case *Var:
		return t.piece(false)
	case *Str:
		if !n.Expand {
			return t.piece(true)
		}
		for i := len(n.Parts) - 1; i >= 0; i-- {
			switch n.Parts[i].(type) {
			case *Var:
				if !t.piece(false) {
					return false
				}
			case *Str:
				if !t.piece(true) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return false
}
