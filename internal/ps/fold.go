package ps

import "strings"

// Folding. Fold replaces every largest part of a script whose value is one
// known string (or type) by that value, written out, and leaves the rest of
// the source as it is, byte for byte.
//
// Top-level statements are taken in order: each is folded with the
// variables as they are before it runs, then run with Exec. Within a
// statement parts are visited in the order PowerShell evaluates them. Once
// something that may write a variable has been passed, and anywhere inside
// a script block or a statement the parser does not model (if, foreach,
// function …), no variable is trusted (clean is false) and only what is
// constant by itself folds.
//
// What is not folded: a part with side effects (Eval gives it no value); a
// value that is not a string or a type, such as a number or a character,
// which a string literal could not stand for; a variable on its own; an
// assignment's target, a [ref] operand, a hashtable's keys.

// Fold rewrites every maximal constant sub-expression of src in place and
// returns the constant strings that reach an invocation sink.
func Fold(src string, b Budget) (out string, sinks []string) {
	f := FoldScript(src, b)
	return f.Out, f.Sinks
}

// Folded is a folded script.
type Folded struct {
	// Out is the script rewritten. It is the source itself when nothing in
	// it was hidden: when all there was to fold is what people write every
	// day (see everyday).
	Out string
	// Sinks are the constant strings the script runs as code, in source
	// order.
	Sinks []string
	// Whole reports that the script does nothing but run Sinks.
	Whole bool
	// Result is the string the script outputs, when all it does before that
	// is assign variables.
	Result string
	// Rest is what else the script holds when it runs Sinks: each statement
	// folded, with '' where it has the code of a sink.
	Rest []string
	// Decoded are the strings in Out that the script makes of bytes or of
	// numbers, with those it makes and Out does not show, in source order.
	Decoded []Decoded
	// Steps is what the work took from the budget. More than there was means
	// that it ran out, and that parts of the script were left as they are.
	Steps int
}

// Decoded is a string that a script makes of something else.
type Decoded struct {
	Text  string
	Bytes bool // of bytes, rather than of numbers and text
}

// FoldScript is Fold, reporting also whether the sinks are all there is.
func FoldScript(src string, b Budget) Folded { return FoldGiven(src, nil, b) }

// FoldGiven is FoldScript for a script started with given: environment
// variables ("env:x"), and the text piped to it ("input"), which $input
// reads. Any other name is ignored.
func FoldGiven(src string, given map[string]string, b Budget) Folded {
	_, f := foldScript(src, given, b)
	return f
}

func foldScript(src string, given map[string]string, b Budget) (*folder, Folded) {
	e := NewEnv(b)
	for name, s := range given {
		if r := parseRef(strings.ToLower(name)); r.kind == refEnv {
			e.set(r, strV(s))
		} else if r.kind == refVar && r.name == "input" {
			v := strV(s)
			e.input = &v
		}
	}
	w := &folder{e: e, src: src}
	if !e.bytes(len(src)) {
		return w, Folded{Out: src}
	}
	rescan := 16*len(src) + 1<<16
	p := newParser(Tokenize(src), 0, &rescan, offsets{})
	stmts := p.statements()
	w.p = p
	e.Exec(&Script{Src: src}) // a trap or a class acts before the first statement
	out := Folded{Out: src}
	silent := true
	for i, st := range stmts {
		w.clean, w.ahead = true, false
		if i == len(stmts)-1 && silent {
			if v := w.eval(st); v.Kind == VStr {
				out.Result = v.S
			}
		}
		_, assigns := st.(*Assign)
		silent = silent && assigns
		w.stmt(st)
		if !w.setAlias(st) {
			e.Exec(&Script{Src: src, Stmts: []Node{st}})
		}
		if w.ahead {
			e.dead = true // it may not be what the statement did
		}
	}
	out.Sinks = w.sinks
	out.Decoded = w.decoded
	out.Steps = e.steps
	out.Whole = len(stmts) == 1 && w.ran != nil && unparen(stmts[0]) == w.ran
	if w.telling {
		out.Out = w.splice(w.edits, 0, len(src))
	}
	if len(w.sinks) > 0 && !out.Whole {
		out.Rest = w.rest(stmts)
	}
	return w, out
}

type folder struct {
	e   *Env
	src string
	p   *parser // over the whole of src, for what the parser left Opaque
	// clean: nothing passed so far in this statement can have changed a
	// variable, so the Env holds what the next part will read.
	clean bool
	// ahead: a part of this statement has been run already, for its value.
	ahead bool
	// quoted: inside a $( … ) of an expandable string, whose code
	// PowerShell reads after the string's own quotes.
	quoted  bool
	depth   int
	edits   []edit
	size    int  // bytes in edits
	telling bool // an edit uncovers something hidden
	sinks   []string
	decoded []Decoded
	made    origin            // what the last eval made characters of
	sunk    []edit            // takes the code of the sinks out
	first   Node              // what runs before the next command's name is read, if that may change a variable
	ran     Node              // the last node that does nothing but run sinks
	script  Node              // the last node that makes a script block of one, to be run
	read    bool              // the last eval read a stream that a variable holds
	valueOf *Command          // the X of the last X.Value: only that is read of what it returns
	funcs   map[string]bool   // functions the script defines, once needed
	named   map[string]int    // how often it defines an alias of a name, once needed
	aliases map[string]string // what the aliases made so far stand for
}

type edit struct {
	pos, end int
	text     string
}

// place is where in the syntax a node stands.
type place uint8

const (
	inExpr place = iota
	inArgs       // a command argument, where text side by side is one word
	inBase       // the X of x.Name or x[i] in a command argument, which needs its parentheses
)

// eval is n's value now, with no variable but the constant ones when the
// rest cannot be trusted.
func (w *folder) eval(n Node) Value {
	dead := w.e.dead
	w.e.dead = dead || !w.clean
	v := w.e.Eval(n)
	w.e.dead = dead
	w.read, w.made = w.e.readOld, w.e.made
	return v
}

func (w *folder) nodes(ns []Node, at place) {
	for _, n := range ns {
		w.node(n, at)
	}
}

func (w *folder) stmts(ns []Node) {
	for _, n := range ns {
		w.stmt(n)
	}
}

func (w *folder) stmt(n Node) { w.node(n, inExpr) }

// node folds n, or what it can of n's parts.
func (w *folder) node(n Node, at place) {
	if n == nil || w.depth >= maxDepth || !w.e.charge(1) {
		w.clean = false
		return
	}
	w.depth++
	defer func() { w.depth-- }()
	switch x := n.(type) {
	case *Num, *TypeLit, *ParamArg:
		return
	case *Var:
		w.unbrace(x)
		return
	case *Str:
		if !x.Expand {
			w.word(x)
			return
		}
	case *OpaqueNode:
		w.opaque(x)
		return
	case *Block:
		w.block(x)
		return
	}
	if plain(n) {
		w.children(n, at)
		return
	}
	if v := w.eval(n); w.constant(n, v, at) {
		return
	} else if isChain(n) {
		w.chain(n, v, at)
		return
	}
	w.children(n, at)
}

// plain reports a value already written as simply as it can be: a literal
// or a variable, in any number of parentheses.
func plain(n Node) bool {
	switch n := unparen(n).(type) {
	case *Str:
		return !n.Expand
	case *Num, *Var, *TypeLit:
		return true
	}
	return false
}

// constant replaces n by its value v, just worked out, if v can be written
// there.
func (w *folder) constant(n Node, v Value, at place) bool {
	if v.Kind == VStr && w.made != fromText && w.e.charge(1) {
		w.decoded = append(w.decoded, Decoded{v.S, w.made == fromBytes})
	}
	if w.read {
		return false // the text would not say that the stream has been read
	}
	var text string
	switch {
	case v.Kind == VStr:
		text = quoteLit(v.S)
	case v.Kind == VTypeName && typeNameText(v.S):
		text = "[" + v.S + "]"
		if at == inArgs {
			at = inBase // a bare [name] is a word there
		}
	default:
		return false
	}
	pos, end := n.Span()
	if at == inBase {
		if p, ok := n.(*Paren); ok {
			pos, end = p.X.Span()
			at = inExpr
		} else {
			text = "(" + text + ")"
			at = inArgs
		}
	}
	return w.replace(pos, end, text, at, w.hides(n, v))
}

// children folds the parts of n, which itself stays, in the order they are
// evaluated, and notes what running n may change.
func (w *folder) children(n Node, at place) {
	switch n := n.(type) {
	case *Str:
		quoted := w.quoted
		w.quoted = true
		for _, p := range n.Parts {
			if s, ok := p.(*SubExpr); ok {
				w.stmts(s.Stmts)
			}
		}
		w.quoted = quoted
	case *Unary:
		if n.Op == "++" || n.Op == "--" {
			w.clean = false
			return
		}
		w.node(n.X, inExpr)
	case *Range:
		w.node(n.From, inExpr)
		w.node(n.To, inExpr)
	case *Cast:
		if canonType(n.Type) == "ref" {
			w.clean = false
			return
		}
		w.node(n.X, inExpr)
	case *ArrayLit:
		if at != inArgs {
			at = inExpr
		}
		w.nodes(n.Elems, at)
	case *ArrayExpr:
		w.stmts(n.Stmts)
	case *SubExpr:
		w.stmts(n.Stmts)
	case *Paren:
		w.stmt(n.X)
	case *Assign:
		w.unbrace(n.Target)
		w.stmt(n.X)
		w.clean = false
	case *Command:
		w.command(n, nil, false)
	case *Pipeline:
		w.pipeline(n)
	case *Binary, *Member, *Index:
		w.chain(n, unknown, at)
	}
}

// block folds a script block's statements. When and how often they run is
// not known, so no variable is.
func (w *folder) block(b *Block) {
	clean := w.clean
	w.clean = false
	w.stmts(b.Stmts)
	w.clean = clean
}
