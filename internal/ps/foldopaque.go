package ps

import (
	"slices"
	"sort"
	"strings"
)

// Folding inside what the parser leaves Opaque.

// opaque folds inside a statement outside the parser's subset: the contents
// of its groups, and what stands right of an assignment. No variable is
// known there, or after it.
func (w *folder) opaque(n *OpaqueNode) {
	w.clean = false
	if w.quoted {
		return // its tokens are not in w.p
	}
	toks := w.p.toks
	lo := sort.Search(len(toks), func(i int) bool { return toks[i].Pos >= n.Pos })
	hi := sort.Search(len(toks), func(i int) bool { return toks[i].Pos >= n.End })
	if lo < hi && toks[lo].Pos == n.Pos {
		w.salvage(lo, hi)
	}
}

// salvage is opaque for the tokens lo to hi.
func (w *folder) salvage(lo, hi int) {
	// Every level of nesting may be parsed once more.
	if w.depth >= maxDepth || !w.e.charge((hi-lo)/16+1) {
		return
	}
	w.depth++
	defer func() { w.depth-- }()
	if kw := w.p.toks[lo]; kw.Kind == Word && lo+1 < hi {
		switch strings.ToLower(kw.Value) {
		case "return", "throw", "exit":
			w.statement(lo+1, hi)
			return
		}
	}
	for i := lo; i < hi; {
		t := w.p.toks[i]
		if isAssignOp(t) && i > lo {
			i = w.statement(i+1, hi)
			continue
		}
		if t.Kind != Punct || w.p.close[i] < 0 {
			i++
			continue
		}
		p := *w.p
		p.i, p.lim, p.depth = i, hi, 0
		open, outer := p.enter()
		switch {
		case t.Text == "[" || t.Text == "?[":
			// An attribute, a type or an index.
		case t.Text == "@{":
			w.hashValues(p.i, p.lim)
		case t.Text == "(" && w.separates(open, p.lim):
			w.list(p.i, p.lim, w.isParams(open))
		default:
			w.stmts(p.statements())
		}
		p.leave(open, outer)
		i = max(p.i, i+1)
	}
}

// statement folds the statement at token i, up to end at most, and returns
// the index after it, which is more than i unless there is none.
func (w *folder) statement(i, end int) int {
	p := *w.p
	p.i, p.lim, p.depth = i, end, 0
	p.skipNewlines()
	if !p.more() {
		return end
	}
	w.stmt(p.statement())
	return max(p.i, i+1)
}

// hashValues folds the values of a hashtable's entries, not the keys.
func (w *folder) hashValues(lo, hi int) {
	for i := lo; i < hi; {
		if t := w.p.toks[i]; !isAssignOp(t) {
			i = w.past(i, hi)
			continue
		}
		i = w.statement(i+1, hi)
	}
}

// past is the index after the token at i, or after the group it opens.
func (w *folder) past(i, hi int) int {
	p := *w.p
	p.i, p.lim = i, hi
	p.skipOne()
	return p.i
}

// separates reports whether the commas in the parentheses opened at open
// may separate arguments, which hold whole expressions, rather than make an
// array, which binds tighter than any operator. Only the keywords that take
// a condition are known not to.
func (w *folder) separates(open, hi int) bool {
	if open == 0 || w.p.toks[open-1].End != w.p.toks[open].Pos && !w.isParams(open) {
		return false
	}
	switch prev := w.p.toks[open-1]; prev.Kind {
	case Operator:
		return false
	case Word:
		switch strings.ToLower(prev.Value) {
		case "if", "elseif", "while", "until", "switch", "for", "foreach", "in", "return", "throw":
			return false
		}
	case Punct:
		if prev.Text != ")" && prev.Text != "]" && prev.Text != "}" {
			return false
		}
	}
	for i := open + 1; i < hi; i = w.past(i, hi) {
		if w.p.punctAt(i, ",") {
			return true
		}
	}
	return false
}

// isParams reports a parameter list: param( … ) or function name( … ).
func (w *folder) isParams(open int) bool {
	word := func(i int, names ...string) bool {
		return i >= 0 && w.p.toks[i].Kind == Word && slices.Contains(names, strings.ToLower(w.p.toks[i].Value))
	}
	i := open - 1
	for i > 0 && w.p.toks[i].Kind == Newline {
		i--
	}
	return word(i, "param") || word(i-1, "function", "filter")
}

// list folds comma-separated items. The default of a parameter is an
// expression up to the next comma; in any other list only what stands in
// brackets of its own is sure to be one.
func (w *folder) list(lo, hi int, params bool) {
	for lo < hi {
		end := lo
		eq := -1
		for end < hi && !w.p.punctAt(end, ",") {
			if eq < 0 && isAssignOp(w.p.toks[end]) {
				eq = end
			}
			end = max(w.past(end, hi), end+1)
		}
		switch {
		case eq < 0:
			w.salvage(lo, end)
		case params:
			w.salvage(lo, eq)
			w.statement(eq+1, end)
		}
		lo = end + 1
	}
}
