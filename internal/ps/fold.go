package ps

import (
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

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
	// Steps is what the work took from the budget. More than there was means
	// that it ran out, and that parts of the script were left as they are.
	Steps int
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
	sunk    []edit            // takes the code of the sinks out
	first   Node              // what runs before the next command's name is read, if that may change a variable
	ran     Node              // the last node that does nothing but run sinks
	made    Node              // the last node that makes a script block of one, to be run
	valueOf *Command          // the X of the last X.Value: only that is read of what it returns
	funcs   map[string]int    // how often the script defines a function or alias of a name, once needed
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
	if w.clean {
		return w.e.Eval(n)
	}
	dead := w.e.dead
	w.e.dead = true
	v := w.e.Eval(n)
	w.e.dead = dead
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

// constant replaces n by v if v can be written there.
func (w *folder) constant(n Node, v Value, at place) bool {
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

// ---- chains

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
	if s, ok := w.literalName(m.Name); ok && w.isMethodInvoke(m) {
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
	w.nodes(m.Args, inExpr)
	if w.isMethodInvoke(m) {
		_, pos := m.X.Span()
		_, end := m.Name.Span()
		w.replace(pos, end, "", inBase, false)
	}
	if arg, runs := w.codeArg(m); arg != nil && w.code(arg, start, false) {
		if runs {
			w.ran = m
		} else {
			w.made = m
		}
	} else if s, ok := m.Name.(*Str); ok && w.made != nil && w.made == unparen(m.X) && invokers[strings.ToLower(s.Value)] {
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

// ---- commands and pipelines

// command folds a command's name and arguments. in is the pipeline it reads
// from, if any, and inClean what clean was before that.
func (w *folder) command(c *Command, in Node, inClean bool) {
	start, sinks := w.clean, len(w.sinks)
	name, named := "", false
	first := w.first
	w.first = nil
	if b, ok := c.Name.(*Block); ok {
		w.nodes(c.Args, inArgs)
		w.block(b)
	} else {
		if name, named = w.literalName(c.Name); !named && first != nil {
			v := w.e.evalAfter(first, c.Name)
			name, named = v.S, v.Kind == VStr
		}
		if named {
			w.name(c, name)
		} else {
			w.node(c.Name, inExpr)
		}
		start = start && w.clean
		name = strings.ToLower(name)
		for i, a := range c.Args {
			if named && name == "new-object" && isTypeName(c.Args, i) {
				if v := w.eval(a); v.Kind == VTypeName && !plain(a) && typeNameText(v.S) {
					pos, end := a.Span()
					w.replace(pos, end, v.S, inArgs, true)
					continue
				}
			}
			w.node(a, inArgs)
		}
	}
	if named && w.runsIex(name) {
		arg, only, ok := w.iexArg(c.Args)
		piped := arg == nil
		if piped {
			arg, start = in, inClean
		}
		if ok && piped == (in != nil) && arg != nil && w.code(oneString(arg), start, piped) && only {
			w.ran = c
		}
	}
	if b := w.e.forEachBlock(c); b != nil && in != nil && len(w.sinks) == sinks && len(b.Stmts) == 1 {
		// … | %{ iex $_ } runs what … | %{ $_ } gives.
		if arg, only := w.iexOf(b.Stmts[0]); arg != nil {
			each := &Command{Extent: c.Extent, Name: c.Name, Args: []Node{&Block{Extent: b.Extent, Stmts: []Node{arg}}}}
			if w.code(&Pipeline{Extent{spanPos(in), c.End}, []Node{in, each}}, inClean, true) && only {
				w.ran = c
			}
		}
	}
	if c.Invoke != "" && len(c.Args) == 0 && w.made != nil && w.made == unparen(c.Name) {
		w.ran = c // & ([scriptblock]::Create('…'))
	}
	cls, short := w.e.resolveCmd(name)
	quiet := false
	switch cls {
	case clInert:
		quiet = inertOK(short, c.Args)
	case clGetVar, clGetItem, clGetChildItem:
		// No one gets hold of the object it returns.
		quiet = w.valueOf == c || cls == clGetVar && slices.ContainsFunc(c.Args, isValueOnly)
	}
	if !named || !quiet || hasCapture(c.Args) || hasBlockArg(c.Args) {
		w.clean = false
	}
}

// isValueOnly reports Get-Variable's -ValueOnly, which gives the value
// without the variable object.
func isValueOnly(arg Node) bool {
	p, ok := arg.(*ParamArg)
	return ok && len(p.Name) >= 2 && strings.HasPrefix("valueonly", p.Name)
}

// name writes out a command's name: bare when the call operator is then not
// needed, else as a string after it.
func (w *folder) name(c *Command, s string) {
	pos, end := c.Name.Span()
	hidden := w.hides(c.Name, strV(s))
	if n, ok := c.Name.(*Str); ok && !n.Expand {
		hidden = strings.Contains(w.src[pos:end], "`")
	}
	switch {
	case !bareName(s):
		if !plain(c.Name) {
			w.replace(pos, end, quoteLit(s), inArgs, hidden)
		}
	case c.Invoke == "":
		if w.src[pos:end] != s {
			w.replace(pos, end, s, inArgs, true) // backticks or quotes inside a word
		}
	default:
		if c.Invoke == "." && w.defines(s) {
			s = ". " + s // it leaves its variables behind, which a plain call does not
		}
		if w.src[c.Pos:end] != s {
			w.replace(c.Pos, end, s, inArgs, hidden)
		}
	}
}

// bareName reports a command name that can stand without a call operator.
func bareName(s string) bool {
	if s == "" || !isASCIILetter(s[0]) || keywords[strings.ToLower(s)] {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !wordByte(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}

// identName reports a name that can stand after a "." or "::".
func identName(s string) bool {
	return bareName("x"+s) && !strings.Contains(s, "-") && s != "" && !isASCIIDigit(s[0])
}

// defines reports whether the script defines a function or an alias named s,
// anywhere in it.
func (w *folder) defines(s string) bool { return w.definitions(s) > 0 }

// definitions counts them. A path such as alias:iex or $function:iex counts
// as one, whatever is done with it.
func (w *folder) definitions(s string) int {
	if w.funcs == nil {
		w.funcs = map[string]int{}
		toks := w.p.toks
		for i, t := range toks {
			v := strings.ToLower(t.Value)
			if drive, name, ok := strings.Cut(v, ":"); ok && (drive == "function" || drive == "alias") {
				w.funcs[strings.TrimLeft(name, `\/`)]++
			}
			if t.Kind != Word || i+1 == len(toks) {
				continue
			}
			switch {
			case v == "function" || v == "filter":
				name := strings.ToLower(toks[i+1].Value)
				w.funcs[name[strings.LastIndexByte(name, ':')+1:]]++
			case aliasCmds[v]:
				w.funcs[aliasName(toks[i+1:])]++
			}
		}
	}
	return w.funcs[strings.ToLower(s)]
}

var aliasCmds = map[string]bool{"set-alias": true, "sal": true, "new-alias": true, "nal": true}

var aliasSpec = spec("name value description option passthru scope force", "passthru force", "name value",
	"name value description option passthru scope force", true, nil)

// aliasName is the name that Set-Alias, whose arguments args begins with,
// defines, as far as the tokens tell.
func aliasName(args []Token) string {
	for i := 0; i < len(args) && i < 16; i++ {
		switch t := args[i]; t.Kind {
		case Space:
		case Param:
			name, ok := aliasSpec.resolve(strings.ToLower(strings.Trim(t.Value, "-:")))
			if !ok || name == "name" || aliasSpec.switches[name] {
				continue
			}
			for i++; i < len(args) && args[i].Kind == Space; i++ {
			}
		default:
			return strings.ToLower(t.Value)
		}
	}
	return ""
}

// setAlias notes the alias that the statement n makes. It reports whether n
// does no more than that, and gives no command that Env models a new
// meaning.
func (w *folder) setAlias(n Node) bool {
	c, ok := n.(*Command)
	if !ok {
		return false
	}
	w.clean = !w.ahead
	if name, ok := w.literalName(c.Name); !ok || !aliasCmds[strings.ToLower(name)] {
		return false
	}
	vals := make([]Value, len(c.Args))
	for i, a := range c.Args {
		if _, ok := a.(*ParamArg); !ok {
			vals[i] = w.eval(a)
		}
	}
	bound, st := bind(aliasSpec, c.Args, vals)
	name, to := bound["name"], bound["value"]
	if st != bindOK || name.Kind != VStr || to.Kind != VStr {
		return false
	}
	if w.aliases == nil {
		w.aliases = map[string]string{}
	}
	alias := strings.ToLower(name.S)
	w.aliases[alias] = strings.ToLower(to.S)
	_, modelled := cmdClasses[alias]
	return !modelled && !w.e.dead && len(bound) == 2
}

// runsIex reports whether the command name runs Invoke-Expression, which it
// does not where the script gives the name another meaning. An alias made in
// a top-level statement is followed if the script makes no other of its name.
func (w *folder) runsIex(name string) bool {
	for range 8 {
		to, ok := w.aliases[name]
		if !ok {
			break
		}
		if w.definitions(name) > 1 {
			return false
		}
		if name = to; w.aliases[name] == name {
			return false
		}
	}
	if strings.Contains(name, `\`) {
		return isIex(name)
	}
	_, seen := w.aliases[name]
	return isIex(name) && !seen && !w.defines(name) && !w.defines("invoke-expression")
}

// isTypeName reports that args[i] is the type New-Object makes: the value of
// -TypeName, or else the first argument.
func isTypeName(args []Node, i int) bool {
	if i == 0 {
		return true
	}
	p, ok := args[i-1].(*ParamArg)
	return ok && p.Name != "" && strings.HasPrefix("typename", p.Name)
}

func (w *folder) pipeline(p *Pipeline) {
	start := w.clean
	for i, st := range p.Stages {
		c, ok := st.(*Command)
		if !ok || i == 0 {
			w.stmt(st)
			continue
		}
		in := p.Stages[0]
		if i > 1 {
			in = &Pipeline{Extent{p.Pos, spanEnd(p.Stages[i-1])}, p.Stages[:i]}
		}
		if _, cmd := in.(*Command); i == 1 && !cmd && start && !w.clean && !w.ahead {
			w.first = in
		}
		w.command(c, in, start)
	}
	if n := len(p.Stages); w.ran != nil && w.ran == p.Stages[n-1] && (n == 2 || n == 3 && isOutString(p.Stages[1])) {
		w.ran = p // 'code' | iex
	}
}

// ---- sinks

// A sink is a place that runs a string as code: Invoke-Expression, by any
// name and with its argument given or piped in, [scriptblock]::Create,
// InvokeScript and NewScriptBlock of $ExecutionContext.InvokeCommand, and
// AddScript.

func isIex(name string) bool {
	return name == "iex" || name == "invoke-expression" || name == `microsoft.powershell.utility\invoke-expression`
}

// iexArg is the code Invoke-Expression is given as an argument, nil when it
// is left to come from the pipeline. only is false when there are other
// parameters. ok is false for a call PowerShell would refuse.
// A redirection is no argument; one to $null hides nothing.
func (w *folder) iexArg(args []Node) (arg Node, only, ok bool) {
	only = true
	for i := 0; i < len(args); i++ {
		if n, ok := args[i].(*OpaqueNode); ok {
			if to := strings.TrimLeft(w.src[n.Pos:n.End], "*123456"); strings.HasPrefix(to, ">") {
				only = only && strings.EqualFold(strings.TrimLeft(to, "> \t"), "$null")
				continue
			}
		}
		p, isParam := args[i].(*ParamArg)
		switch {
		case !isParam && arg != nil:
			return nil, false, false
		case !isParam:
			arg = args[i]
		case p.Name != "" && strings.HasPrefix("command", p.Name):
		case p.Name == "verbose" || p.Name == "vb" || p.Name == "debug" || p.Name == "db":
			only = false
		default:
			only = false
			i++ // its value
		}
	}
	return arg, only, true
}

// iexOf is the code that n runs if n is a call of Invoke-Expression and
// nothing else: iex X or X | iex.
func (w *folder) iexOf(n Node) (arg Node, only bool) {
	var in Node
	if p, ok := n.(*Pipeline); ok && len(p.Stages) == 2 {
		in, n = p.Stages[0], p.Stages[1]
	}
	c, ok := n.(*Command)
	if !ok {
		return nil, false
	}
	if name, ok := w.literalName(c.Name); !ok || !w.runsIex(strings.ToLower(name)) {
		return nil, false
	}
	arg, only, ok = w.iexArg(c.Args)
	switch {
	case !ok || (arg == nil) != (in != nil):
		return nil, false
	case arg == nil:
		arg = in
	}
	return arg, only
}

// oneString is arg without the Out-String that ends it. That makes one
// string of the lines it is given; their line ends are all it adds.
func oneString(arg Node) Node {
	p, ok := unparen(arg).(*Pipeline)
	if !ok || !isOutString(p.Stages[len(p.Stages)-1]) {
		return arg
	}
	in := p.Stages[0]
	if n := len(p.Stages) - 1; n > 1 {
		in = &Pipeline{p.Extent, p.Stages[:n]}
	}
	return &Binary{Extent: p.Extent, Op: "join", L: in, R: &Str{Extent: p.Extent, Value: "\n"}}
}

func isOutString(n Node) bool {
	c, ok := n.(*Command)
	if !ok || len(c.Args) > 0 {
		return false
	}
	name, ok := c.Name.(*Str)
	return ok && !name.Expand && strings.EqualFold(name.Value, "out-string")
}

// codeArg is the argument of a method that runs it as code: X.M(code) or
// X.M.Invoke(code). It is nil for any other call. runs is false when the
// method only makes something to run.
func (w *folder) codeArg(m *Member) (arg Node, runs bool) {
	if len(m.Args) == 0 {
		return nil, false
	}
	name, ok := w.literalName(m.Name)
	if in, isMember := m.X.(*Member); isMember && ok && strings.EqualFold(name, "invoke") && !in.Call && !m.Static {
		m = &Member{Extent: m.Extent, X: in.X, Name: in.Name, Static: in.Static, Args: m.Args, Call: true}
		name, ok = w.literalName(m.Name)
	}
	if !ok {
		return nil, false
	}
	switch name = strings.ToLower(name); name {
	case "create":
		if v := w.eval(m.X); m.Static && v.Kind == VTypeName && v.S == "scriptblock" {
			return m.Args[0], false
		}
	case "invokescript", "newscriptblock":
		if x, ok := unparen(m.X).(*Member); ok && !x.Call {
			if of, ok := w.literalName(x.Name); ok && strings.EqualFold(of, "invokecommand") {
				return m.Args[0], name == "invokescript"
			}
		}
	case "addscript":
		return m.Args[0], false
	}
	return nil, false
}

// code records the strings that arg gives a sink. When arg has side effects
// of its own (it sets $OFS, say) only running it gives the value. That is
// done if clean says the Env still was what arg reads; the statement goes on
// to run code, after which no variable is known. A list is taken only from a
// pipeline, which hands the strings over one by one.
func (w *folder) code(arg Node, clean, list bool) bool {
	now := w.clean
	w.clean = clean && !w.ahead
	v := w.eval(arg)
	if isUnknown(v) && w.clean {
		v = w.e.ExecValue(arg)
		w.ahead = true
	}
	w.clean = now
	if v.Kind == VArray && !list {
		return false
	}
	var code []string
	for _, it := range items(v) {
		if it.Kind != VStr && it.Kind != VChar || !w.e.bytes(len(it.S)) {
			return false
		}
		if strings.TrimSpace(it.S) != "" {
			code = append(code, it.S)
		}
	}
	w.sinks = append(w.sinks, code...)
	if pos, end := arg.Span(); len(code) > 0 {
		w.sunk = append(w.sunk, edit{pos, end, "''"})
	}
	return len(code) > 0
}

// ---- what the parser leaves Opaque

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
	// rest folds the statement at i, up to end, and returns where it ends.
	rest := func(i, end int) int {
		p := *w.p
		p.i, p.lim, p.depth = i, end, 0
		p.skipNewlines()
		if !p.more() {
			return end
		}
		w.stmt(p.statement())
		return max(p.i, i+1)
	}
	if kw := w.p.toks[lo]; kw.Kind == Word && lo+1 < hi {
		switch strings.ToLower(kw.Value) {
		case "return", "throw", "exit":
			rest(lo+1, hi)
			return
		}
	}
	for i := lo; i < hi; {
		t := w.p.toks[i]
		if isAssignOp(t) && i > lo {
			i = rest(i+1, hi)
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

// hashValues folds the values of a hashtable's entries, not the keys.
func (w *folder) hashValues(lo, hi int) {
	for i := lo; i < hi; {
		if t := w.p.toks[i]; !isAssignOp(t) {
			i = w.past(i, hi)
			continue
		}
		p := *w.p
		p.i, p.lim, p.depth = i+1, hi, 0
		if p.skipNewlines(); p.more() {
			w.stmt(p.statement())
		}
		i = max(p.i, i+1)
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
			p := *w.p
			p.i, p.lim, p.depth = eq+1, end, 0
			if p.skipNewlines(); p.more() {
				w.stmt(p.statement())
			}
		}
		lo = end + 1
	}
}

// ---- what is hidden and what is not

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
// show it: neither is n everyday code nor can v be read in it.
func (w *folder) hides(n Node, v Value) bool {
	return !everyday(n) && !w.readable(n, v)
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

// ---- spelling

// unbrace writes ${name} as $name where that names the same variable.
func (w *folder) unbrace(v *Var) {
	text := w.src[v.Pos:v.End]
	if w.quoted || !strings.HasPrefix(text, "${") || !strings.HasSuffix(text, "}") {
		return
	}
	name := strings.ReplaceAll(text[2:len(text)-1], "`", "")
	if v.End < len(w.src) && (wordByte(w.src[v.End]) || strings.IndexByte(":?", w.src[v.End]) >= 0 || w.src[v.End] >= utf8.RuneSelf) {
		return
	}
	scope, rest, ok := strings.Cut(name, ":")
	if !ok {
		scope, rest = "x", name
	}
	if strings.EqualFold(name, v.Name) && identName(scope) && identName(rest) {
		w.replace(v.Pos, v.End, "$"+name, inBase, false)
	}
}

// word writes a bare argument without the backticks and quotes that change
// nothing in it.
func (w *folder) word(s *Str) {
	text := w.src[s.Pos:s.End]
	if text == s.Value || w.quoted || singleQuoteAt(text, 0)+doubleQuoteAt(text, 0) > 0 || strings.HasPrefix(text, "@") {
		return
	}
	for i := 0; i < len(s.Value); i++ {
		if c := s.Value[i]; !wordByte(c) && (i == 0 || strings.IndexByte(`-.\:/`, c) < 0) || i == 0 && isASCIIDigit(c) {
			return
		}
	}
	if s.Value != "" {
		w.replace(s.Pos, s.End, s.Value, inBase, strings.Contains(text, "`"))
	}
}

// quoteLit is s as a single-quoted string. PowerShell takes the typographic
// single quotes for ' as well, so each of them is doubled too.
func quoteLit(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('\'')
	for i := 0; i < len(s); {
		if q := singleQuoteAt(s, i); q > 0 {
			b.WriteString(s[i : i+q])
			b.WriteString(s[i : i+q])
			i += q
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	b.WriteByte('\'')
	return b.String()
}

// ---- edits

// replace writes text over src[pos:end], with a space where it would
// otherwise run into its neighbours. hidden says that it uncovers
// something. It reports false when the text cannot stand there.
func (w *folder) replace(pos, end int, text string, at place, hidden bool) bool {
	if w.quoted && hasDoubleQuote(text) {
		return false // it would end the string around it
	}
	if at != inBase {
		if pos > 0 && gluesLeft(w.src[:pos], at) {
			text = " " + text
		}
		if end < len(w.src) && gluesRight(w.src[end], at) && !(strings.HasSuffix(text, ")") && accesses(w.src[end:])) {
			text += " "
		}
	}
	if w.size += len(text); w.size > w.e.b.MaxString || !w.e.bytes(len(text)) {
		w.size -= len(text)
		return false
	}
	w.edits = append(w.edits, edit{pos, end, text})
	w.telling = w.telling || hidden
	return true
}

// accesses reports that a member access or an index of what stands before
// goes on with rest.
func accesses(rest string) bool {
	return rest[0] == '.' || rest[0] == '[' || strings.HasPrefix(rest, "::")
}

func hasDoubleQuote(s string) bool {
	for i := 0; i < len(s); i++ {
		if doubleQuoteAt(s, i) > 0 {
			return true
		}
	}
	return false
}

// gluesLeft reports that a literal or a word right after before would read
// as one with it.
func gluesLeft(before string, at place) bool {
	c := before[len(before)-1]
	if at == inExpr {
		return wordByte(c) || c == '\'' || c == '"' || c >= utf8.RuneSelf
	}
	if c == ':' { // -Name:value
		i := len(before) - 1
		for i > 0 && (wordByte(before[i-1]) || before[i-1] == '-') {
			i--
		}
		return before[i] != '-' || i > 0 && !strings.Contains(" \t\r\n`(", before[i-1:i])
	}
	return !strings.Contains(" \t\r\n(,{;|&", string(c))
}

func gluesRight(c byte, at place) bool {
	if at == inExpr {
		return wordByte(c) || c == '\'' || c == '"' || c == '$' || c == '@' || c >= utf8.RuneSelf
	}
	return strings.IndexByte(" \t\r\n(),;}|&", c) < 0
}

// rest is the statements folded and without the code of the sinks.
func (w *folder) rest(stmts []Node) []string {
	edits := append(w.sunk, w.edits...) // sunk goes first where both start
	byPos(edits)
	out := make([]string, 0, len(stmts))
	for _, st := range stmts {
		pos, end := st.Span()
		k := 0
		for k < len(edits) && edits[k].pos < end {
			k++
		}
		out = append(out, w.splice(edits[:k], pos, end))
		edits = edits[k:]
	}
	return out
}

func byPos(edits []edit) {
	slices.SortStableFunc(edits, func(a, b edit) int { return a.pos - b.pos })
}

// splice applies edits to src[at:to], which holds them all.
func (w *folder) splice(edits []edit, at, to int) string {
	byPos(edits)
	from := at
	var b strings.Builder
	for _, e := range edits {
		if e.pos < at {
			continue // inside one already made
		}
		b.WriteString(w.src[at:e.pos])
		b.WriteString(e.text)
		at = e.end
	}
	b.WriteString(w.src[at:to])
	if b.Len() > max(len(w.src), w.e.b.MaxString) {
		return w.src[from:to]
	}
	return b.String()
}
