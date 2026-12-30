package ps

import (
	"math"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Budget bounds one Env. Exceeding any limit makes the expression being
// evaluated Unknown; nothing aborts or panics. A zero limit allows nothing.
type Budget struct {
	// Steps is shared by every Eval on the Env and paid by the cost model
	// below, before the work it pays for. Once spent, everything
	// evaluates to Unknown.
	Steps int
	// MaxString is the longest string, in bytes, a value may hold.
	MaxString int
	// MaxArray is the most elements an array value may hold.
	MaxArray int
	// MaxDepth bounds evaluation nesting. Left-associative chains
	// ('a'+'b'+…, .M().M()…, x[0][1]…) are iterated and count once.
	MaxDepth int
}

// DefaultBudget returns the budget unmask uses unless told otherwise.
func DefaultBudget() Budget {
	return Budget{Steps: 200_000, MaxString: 4 << 20, MaxArray: 1 << 16, MaxDepth: 256}
}

// Env evaluates nodes to Values without running anything. It holds the
// budget counters and the variable scope.
type Env struct {
	b     Budget
	steps int
	depth int
	// vars holds the variables the script has set, by lower-case name
	// ("x", "env:path"); the value may be Unknown. See vars.go.
	vars map[string]Value
	// input is what $input holds, when the caller knows (FoldGiven).
	input *Value
	// rx caches analysed patterns (nil records "not modelled") and
	// rxInsts counts the estimated size of the programs it holds.
	rx      map[string]*netRegex
	rxInsts int

	// Statement state (vars.go).
	exec    bool            // in Exec: assignments and variable commands run
	src     string          // the source Exec's script was parsed from
	gone    map[string]bool // removed by Remove-Variable: $null, and New-Variable succeeds
	dead    bool            // killed: code off the allowlist ran; no variable or command model is trusted
	writes  int             // counts variable writes
	item    *Value          // $_ in a ForEach-Object block
	noOut   bool            // the last command or pipeline wrote nothing
	objRef  varRef          // the variable that Get-Variable, Get-Item or Get-ChildItem last read
	objName string          // the name of the variable object last read, when its spelling is known
	done    map[Node]uint64 // node -> execution instance in which its side effects were accounted for
	gen     uint64          // the current execution instance
	gens    uint64          // instances handed out
	pure    map[Node]bool   // scanned nodes with no side effects
	trapSrc string          // the source last checked for trap statements

	// Streams (stream.go).
	streams int64          // how many there are, which is the number of the last
	used    map[int64]bool // those that have been read, or may have been
	usedLog []int64        // what Eval has put there
	readOld bool           // the last Eval read a stream made before it
	last    inflated

	strict bool // Set-StrictMode: what would be $null may be an error

	// types are the canonical names of the types that variables have been given:
	// [int]$x converts whatever $x is set to from then on. unsureType is one
	// that the variable may not have.
	types map[string]string
	top   Node // the statement that Exec runs

	made origin // what the last Eval made characters of
}

// NewEnv returns an Env with budget b and no variables.
func NewEnv(b Budget) *Env {
	return &Env{b: b, vars: map[string]Value{}, rx: map[string]*netRegex{},
		gone: map[string]bool{},
		done: map[Node]uint64{}, pure: map[Node]bool{}, used: map[int64]bool{}, types: map[string]string{}}
}

// Eval evaluates n. Anything it does not model exactly, or that touches
// such a value, is Unknown.
func (e *Env) Eval(n Node) Value {
	logged, made := len(e.usedLog), e.streams
	e.made = fromText
	v := e.eval(n)
	e.readOld = e.restore(logged, made)
	return v
}

// The cost model. Every operation charges before it does the work, so
// whatever the input, an Env does no more work than its budget pays for.
// A step pays for up to about 250ns of work at the rates measured below,
// and the rates err high: across TestHostileProbes the work done is at
// most about 0.4µs a step (2µs under the race detector), so the default
// budget is well under a second of work.
//   - Every node visited costs 1 step.
//   - Every array element read, converted or produced costs 1 step
//     (elems), and every 64 bytes of string read or produced 1 step
//     (bytes).
//   - Every call that scans a string (a regex search over one string, a
//     string method) costs callSteps, so an operator over an array pays
//     for each element.
//   - A regex search costs, beyond that, its scan and its matches: see
//     matches.
const (
	callSteps = 4
	// Go's NFA steps every live thread over every rune: measured at 9-12ns
	// per rune and instruction, so scanPerStep of them make a step.
	scanPerStep = 16
	// Each thread also copies its capture slots (two per group, plus two)
	// at every rune: measured at 18-21ns per rune and instruction with 66
	// slots. A search with n slots costs (capSlotUnit+n)/capSlotUnit times
	// the plain scan.
	capSlotUnit = 32
	// A match costs about 250ns, and up to 650ns when Go's backtracker
	// clears its 32 KB visited set for each one.
	matchSteps = 4
	// maxGroups bounds the capture groups of a -replace pattern.
	// Obfuscators use a handful.
	maxGroups = 32
)

// charge spends n steps, reporting whether the budget still holds. Once it
// fails every later charge fails too.
func (e *Env) charge(n int) bool {
	if n < 0 || n > e.b.Steps-e.steps {
		e.steps = e.b.Steps + 1
		return false
	}
	e.steps += n
	return true
}

// bytes charges for producing or scanning n bytes of string.
func (e *Env) bytes(n int) bool { return e.charge(n / 64) }

// elems charges for reading or producing n array elements.
func (e *Env) elems(n int) bool { return e.charge(n) }

func (e *Env) strOK(n int) bool { return n >= 0 && n <= e.b.MaxString }
func (e *Env) arrOK(n int) bool { return n >= 0 && n <= e.b.MaxArray }

// eval evaluates n. In Exec, a node that comes out Unknown may not have
// evaluated all its parts, so its side effects are accounted for at once
// (taint), before anything after it reads a variable.
func (e *Env) eval(n Node) Value {
	if n == nil {
		return unknown
	}
	if e.depth >= e.b.MaxDepth || !e.charge(1) {
		if e.exec {
			e.taint(n)
		}
		return unknown
	}
	e.depth++
	v := e.node(n)
	e.depth--
	if e.exec && isUnknown(v) {
		e.taint(n)
	}
	return v
}

func (e *Env) node(n Node) Value {
	switch n := n.(type) {
	case *Str:
		return e.str(n)
	case *Num:
		return intV(n.Value)
	case *Var:
		return e.lookupVar(n.Name)
	case *TypeLit:
		if !e.bytes(len(n.Name)) {
			return unknown
		}
		return typeV(canonType(n.Name))
	case *Binary, *Member, *Index:
		return e.chain(n)
	case *Unary:
		return e.unary(n)
	case *Range:
		return e.rangeV(n)
	case *Cast:
		if !e.bytes(len(n.Type)) {
			return unknown
		}
		if vr, ok := unparen(n.X).(*Var); ok && canonType(n.Type) == "string" {
			if name, ok := e.enumName(vr.Name); ok {
				return strV(name)
			}
		}
		return e.cast(canonType(n.Type), e.eval(n.X))
	case *ArrayLit:
		if !e.arrOK(len(n.Elems)) || !e.elems(len(n.Elems)) {
			return unknown
		}
		out := make([]Value, 0, len(n.Elems))
		for _, x := range n.Elems {
			v := e.eval(x)
			if isUnknown(v) || noSuchType(v) {
				return unknown
			}
			out = append(out, v)
		}
		return arrV(out)
	case *ArrayExpr:
		return e.output(n.Stmts, true)
	case *SubExpr:
		return e.output(n.Stmts, false)
	case *Paren:
		return e.eval(n.X)
	case *Assign:
		if !e.exec {
			return unknown
		}
		return e.assign(n)
	case *Command:
		return e.command(n)
	case *Pipeline:
		return e.pipeline(n)
	}
	// *Block, *ParamArg, *OpaqueNode.
	return unknown
}

// lookupVar is a variable's value: Unknown unless it is known constant.
func (e *Env) lookupVar(name string) Value {
	if !e.bytes(len(name)) {
		return unknown
	}
	return e.get(parseRef(name))
}

// ofs is $OFS, the separator PowerShell puts between array elements when
// it converts an array to a string ([string]$a, "$a"). Unset or $null it
// is a space; any other value is converted to a string, as PowerShell
// does (an array's own conversion is not modelled). -join does not read
// it.
func (e *Env) ofs() (string, bool) {
	v := e.get(varRef{kind: refVar, name: "ofs"})
	switch v.Kind {
	case VUnknown:
		if e.dead {
			return "", false
		}
		if _, set := e.vars["ofs"]; set {
			return "", false
		}
		return " ", true // unset, or removed
	case VNull:
		return " ", true
	case VArray, VTypeName:
		return "", false
	}
	s, ok := scalarStr(v)
	return s, ok && e.bytes(len(s))
}

// output collects the pipeline output of statements, as $( … ) and @( … )
// do: each statement's value is enumerated one level. @( … ) is always an
// array; $( … ) is $null for no output and the value itself for one.
func (e *Env) output(stmts []Node, always bool) Value {
	out := []Value{}
	for _, s := range stmts {
		vs, ok := e.stmtValues(s)
		if !ok || !e.arrOK(len(out)+len(vs)) || !e.elems(len(vs)) || slices.ContainsFunc(vs, noSuchType) {
			return unknown
		}
		out = append(out, vs...)
	}
	if always {
		return arrV(out)
	}
	switch len(out) {
	case 0:
		return nullV
	case 1:
		return out[0]
	}
	return arrV(out)
}

// str evaluates a string literal, expanding $var and $( … ) parts.
func (e *Env) str(n *Str) Value {
	if !n.Expand {
		if !e.strOK(len(n.Value)) {
			return unknown
		}
		return strV(n.Value)
	}
	var b strings.Builder
	for _, p := range n.Parts {
		s, ok := e.toStr(e.eval(p))
		if !ok || !e.strOK(b.Len()+len(s)) || !e.bytes(len(s)) {
			return unknown
		}
		b.WriteString(s)
	}
	return strV(b.String())
}

// ---- conversions

// scalarStr converts a non-array value to a string as PowerShell does.
func scalarStr(v Value) (string, bool) {
	switch v.Kind {
	case VStr, VChar, VMatch:
		return v.S, true
	case VInt:
		return strconv.FormatInt(v.I, 10), true
	case VBool:
		if v.I != 0 {
			return "True", true
		}
		return "False", true
	case VNull:
		return "", true
	}
	return "", false
}

// toStr converts v to a string as PowerShell does; an array becomes its
// elements joined with $OFS, and so does a MatchCollection.
func (e *Env) toStr(v Value) (string, bool) {
	v = e.flat(v)
	if v.Kind != VArray && v.Kind != VMatches {
		return scalarStr(v)
	}
	sep, ok := e.ofs()
	if !ok {
		return "", false
	}
	return e.join(v.A, sep)
}

// join joins scalar values with sep. A nested array would format as its
// type name, which is not modelled.
func (e *Env) join(a []Value, sep string) (string, bool) {
	if !e.elems(len(a)) {
		return "", false
	}
	parts := make([]string, len(a))
	total := 0
	for i, v := range a {
		s, ok := scalarStr(v)
		if !ok {
			return "", false
		}
		parts[i] = s
		total += len(s)
		if i > 0 {
			total += len(sep)
		}
		if !e.strOK(total) {
			return "", false
		}
	}
	if !e.bytes(total) {
		return "", false
	}
	return strings.Join(parts, sep), true
}

// items is a value as a list: an array's elements, or the value alone.
func items(v Value) []Value {
	if v.Kind == VArray {
		return v.A
	}
	return []Value{v}
}

// elements is items for what enumerates its operand, -join and a pipeline:
// a MatchCollection too is its matches.
func elements(v Value) []Value {
	if v.Kind == VMatches {
		return v.A
	}
	return items(v)
}

// int32Of reports v as an Int in the int32 range, where PowerShell's
// integer arithmetic stays exact and integral.
func int32Of(v Value) (int64, bool) {
	if v.Kind != VInt || v.I < math.MinInt32 || v.I > math.MaxInt32 {
		return 0, false
	}
	return v.I, true
}

func int32V(n int64) Value {
	if n < math.MinInt32 || n > math.MaxInt32 {
		return unknown
	}
	return intV(n)
}

// ---- chains

// chain evaluates a left-associative spine of binary operators, member
// accesses and indexes iteratively, so a long 'a'+'b'+… or .M().M()…
// chain costs steps, not stack. Only the right-hand children recurse.
func (e *Env) chain(n Node) Value {
	var spine []Node
	cur := n
	for {
		var next Node
		switch c := cur.(type) {
		case *Binary:
			next = c.L
		case *Member:
			next = c.X
		case *Index:
			next = c.X
		}
		if next == nil {
			break
		}
		if len(spine) > 0 && !e.charge(1) {
			return unknown
		}
		spine = append(spine, cur)
		cur = next
	}
	// (Get-Variable x).Value and $VerbosePreference.ToString() read a
	// value no Value kind holds, so the base and its first member are
	// evaluated together (vars.go).
	var v Value
	handled := false
	if len(spine) > 0 {
		if m, ok := spine[len(spine)-1].(*Member); ok {
			last := len(spine) - 1
			if v, handled = e.objectMember(cur, m); !handled {
				m, _, last = methodCall(spine, last)
				v, handled = e.enumMember(cur, m)
			}
			if handled {
				spine = spine[:last]
			}
		}
	}
	if !handled {
		v = e.eval(cur)
	}
	if len(spine) > 0 && e.isInput(cur) {
		if b, ok := spine[len(spine)-1].(*Binary); !ok || b.Op == "+" || b.Op == "*" {
			return unknown // a member, an element or more elements of the enumerator
		}
	}
	// A run of string + is appended into one builder, so a long
	// concatenation is linear rather than quadratic.
	var sb strings.Builder
	building := false
	for i := len(spine) - 1; i >= 0; i-- {
		if b, ok := spine[i].(*Binary); ok && b.Op == "+" && (building || v.Kind == VStr) {
			if !building {
				// Copying the left string into the builder: it may be a
				// variable's value, copied again by every statement.
				if !e.bytes(len(v.S)) {
					return unknown
				}
				sb.Reset()
				sb.WriteString(v.S)
				building = true
			}
			r := e.eval(b.R)
			s, ok := e.toStr(r)
			if !ok || r.Kind == VMatches || !e.strOK(sb.Len()+len(s)) || !e.bytes(len(s)) {
				return unknown
			}
			sb.WriteString(s)
			continue
		}
		if building {
			v, building = strV(sb.String()), false
		}
		if isUnknown(v) {
			return unknown
		}
		switch s := spine[i].(type) {
		case *Binary:
			v = e.binary(s.Op, v, s.R)
		case *Member:
			var call *Member
			call, s, i = methodCall(spine, i)
			v = e.member(call, v)
			if e.exec && s.Call {
				e.called(s, v)
			}
		case *Index:
			v = e.index(v, e.eval(s.I))
		}
	}
	if building {
		v = strV(sb.String())
	}
	return v
}

// methodCall is the member access at spine[i]. Written x.Name.Invoke(…) it calls
// the method Name with the same arguments: call is then that call, node the
// .Invoke(…) and next its place. An array as the only argument would be the
// whole list of them, so that is not followed.
func methodCall(spine []Node, i int) (call, node *Member, next int) {
	m := spine[i].(*Member)
	if i == 0 || m.Call {
		return m, m, i
	}
	in, ok := spine[i-1].(*Member)
	if !ok || in.Static || !in.Call {
		return m, m, i
	}
	if name, ok := in.Name.(*Str); !ok || name.Expand || !strings.EqualFold(name.Value, "invoke") {
		return m, m, i
	}
	if len(in.Args) == 1 {
		switch unparen(in.Args[0]).(type) {
		case *Str, *Num:
		default:
			return m, m, i
		}
	}
	return &Member{Extent: in.Extent, X: m.X, Name: m.Name, Static: m.Static, Args: in.Args, Call: true}, in, i - 1
}

// ---- operators

func (e *Env) binary(op string, l Value, rn Node) Value {
	if op == "and" || op == "or" {
		// -and and -or evaluate the right side only when the left one
		// does not decide. When its truth is not known the right side is
		// not evaluated here: in Exec the walk of the Unknown result
		// accounts for it.
		lt, ok := truth(l)
		if !ok {
			return unknown
		}
		if lt == (op == "or") {
			return boolV(lt)
		}
		rt, ok := truth(e.eval(rn))
		if !ok {
			return unknown
		}
		return boolV(rt)
	}
	l, r := e.flat(l), e.flat(e.eval(rn))
	if isUnknown(l) || isUnknown(r) {
		return unknown
	}
	switch op {
	case "+":
		return e.add(l, r)
	case "*":
		return e.mul(l, r)
	case "-", "/", "%", "bxor", "band", "bor":
		return arith(op, l, r)
	case "eq", "ieq", "ceq", "ne", "ine", "cne":
		return e.compare(l, r, op[0] == 'c', strings.HasSuffix(op, "eq"))
	case "as":
		return e.as(l, r)
	case "f":
		return e.format(l, r)
	case "replace", "ireplace", "creplace":
		return e.replace(op == "creplace", l, r)
	case "split", "isplit", "csplit":
		return e.split(op == "csplit", l, r)
	case "join":
		sep, ok := scalarStr(r)
		if !ok {
			return unknown
		}
		s, ok := e.join(elements(l), sep)
		if !ok {
			return unknown
		}
		return strV(s)
	}
	return unknown
}

// truth is PowerShell's conversion to Boolean (LanguagePrimitives.IsTrue):
// $null, $false, 0, ” and an empty array are false, as is a
// one-element array whose element is; any other array, string or number
// is true. A character, and an array holding one array, are not
// modelled.
func truth(v Value) (bool, bool) {
	switch v.Kind {
	case VNull:
		return false, true
	case VBool, VInt:
		return v.I != 0, true
	case VStr:
		return v.S != "", true
	case VTypeName:
		return true, !noSuchType(v)
	case VArray:
		switch len(v.A) {
		case 0:
			return false, true
		case 1:
			if v.A[0].Kind == VArray || v.A[0].Kind == VBytes {
				return false, false
			}
			return truth(v.A[0])
		}
		return true, true
	case VBytes:
		return v.S != "" && v.S != "\x00", true
	}
	return false, false
}

// compare is l -eq r, or l -ne r with want false: a Boolean, or with an array
// on the left those of its elements for which it is true.
func (e *Env) compare(l, r Value, cs, want bool) Value {
	if l.Kind != VArray {
		eq, ok := e.equal(l, r, cs)
		if !ok {
			return unknown
		}
		return boolV(eq == want)
	}
	if !e.elems(len(l.A)) {
		return unknown
	}
	out := []Value{}
	for _, v := range l.A {
		eq, ok := e.equal(v, r, cs)
		if !ok {
			return unknown
		}
		if eq == want {
			out = append(out, v)
		}
	}
	return arrV(out)
}

// equal reports whether two numbers or two strings of plain text are the
// same, but for the case unless cs is set. How others compare depends on the
// culture and on conversions.
func (e *Env) equal(l, r Value, cs bool) (eq, ok bool) {
	switch {
	case l.Kind == VInt && r.Kind == VInt:
		return l.I == r.I, true
	case l.Kind != VStr || r.Kind != VStr || !e.bytes(len(l.S)+len(r.S)) || !printable(l.S) || !printable(r.S):
		return false, false
	case cs:
		return l.S == r.S, true
	}
	return strings.EqualFold(l.S, r.S), true
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

func (e *Env) add(l, r Value) Value {
	l, r = e.flat(l), e.flat(r)
	switch l.Kind {
	case VStr, VChar:
		// PowerShell concatenates when the left side is a string. A char
		// on the left concatenates with a char or string ($ShellId[1]+
		// $ShellId[13]+'x' is 'iex'); with anything else it is numeric,
		// which is not modelled.
		if l.Kind == VChar && r.Kind != VChar && r.Kind != VStr {
			return unknown
		}
		s, ok := e.toStr(r)
		if !ok || r.Kind == VMatches || !e.strOK(len(l.S)+len(s)) || !e.bytes(len(l.S)+len(s)) {
			return unknown
		}
		return strV(l.S + s)
	case VArray:
		add := items(r)
		if r.Kind == VNull {
			return unknown
		}
		n := len(l.A) + len(add)
		if !e.arrOK(n) || !e.elems(n) {
			return unknown
		}
		out := make([]Value, 0, n)
		return arrV(append(append(out, l.A...), add...))
	case VNull:
		return r
	case VInt:
		return arith("+", l, r)
	}
	return unknown
}

func (e *Env) mul(l, r Value) Value {
	l = e.flat(l)
	n, ok := int32Of(r)
	switch {
	case l.Kind == VStr && ok:
		if n < 0 || len(l.S) > 0 && n > int64(e.b.MaxString/len(l.S)) {
			return unknown
		}
		size := len(l.S) * int(n)
		if !e.strOK(size) || !e.bytes(size) {
			return unknown
		}
		if size == 0 {
			return strV("")
		}
		return strV(strings.Repeat(l.S, int(n)))
	case l.Kind == VArray && ok:
		if n < 0 || len(l.A) > 0 && n > int64(e.b.MaxArray/len(l.A)) {
			return unknown
		}
		size := len(l.A) * int(n)
		if !e.arrOK(size) || !e.elems(size) {
			return unknown
		}
		if size == 0 {
			return arrV([]Value{})
		}
		out := make([]Value, 0, size)
		for i := int64(0); i < n; i++ {
			out = append(out, l.A...)
		}
		l.A = out
		return l
	case l.Kind == VInt:
		return arith("*", l, r)
	}
	return unknown
}

// operand is a number an arithmetic operator reads from v: an int32, or a
// string of decimal digits or 0x and up to seven hex digits, which
// PowerShell converts to one.
func operand(v Value) (int64, bool) {
	if v.Kind != VStr {
		return int32Of(v)
	}
	n, ok := numberOf(v.S)
	return n, ok && n >= math.MinInt32 && n <= math.MaxInt32
}

// numberOf is the number PowerShell converts the string s to: 0x and up to
// seven hex digits (eight may be a negative number), or decimal digits.
func numberOf(s string) (int64, bool) {
	if hex, ok := strings.CutPrefix(strings.ToLower(s[:min(len(s), 10)]), "0x"); ok && len(hex) <= 7 {
		u, ok := parseUint(hex, 16)
		return int64(u), ok //nolint:gosec // seven hex digits
	}
	return parseDecimal(s)
}

// charCode is the code of a [char].
func charCode(v Value) (int64, bool) {
	c, n := utf8.DecodeRuneInString(v.S)
	return int64(c), n == len(v.S) && (c != utf8.RuneError || n > 1)
}

// arith is integer arithmetic within int32, where PowerShell's result is
// an exact int. Anything that would widen to long or double is Unknown.
func arith(op string, l, r Value) Value {
	a, ok1 := operand(l)
	b, ok2 := operand(r)
	switch op {
	case "bxor", "band", "bor": // these take a char as its code
		if l.Kind == VChar {
			a, ok1 = charCode(l)
		}
		if r.Kind == VChar {
			b, ok2 = charCode(r)
		}
	}
	if !ok1 || !ok2 {
		return unknown
	}
	switch op {
	case "+":
		return int32V(a + b)
	case "-":
		return int32V(a - b)
	case "*":
		return int32V(a * b)
	case "/":
		if b == 0 || a%b != 0 {
			return unknown
		}
		return int32V(a / b)
	case "%":
		if b == 0 {
			return unknown
		}
		return int32V(a % b)
	case "bxor":
		return intV(int64(int32(a) ^ int32(b)))
	case "band":
		return intV(int64(int32(a) & int32(b)))
	case "bor":
		return intV(int64(int32(a) | int32(b)))
	}
	return unknown
}

func (e *Env) unary(n *Unary) Value {
	x := e.flat(e.eval(n.X))
	if isUnknown(x) {
		return unknown
	}
	switch n.Op {
	case "join":
		s, ok := e.join(elements(x), "")
		if !ok {
			return unknown
		}
		return strV(s)
	case "split":
		var out []Value
		// emit adds one field, paying for it first.
		emit := func(f string) bool {
			if !e.arrOK(len(out)+1) || !e.elems(1) {
				return false
			}
			out = append(out, strV(f))
			return true
		}
		for _, it := range items(x) {
			s, ok := scalarStr(it)
			if !ok || !e.charge(callSteps) || !e.bytes(len(s)) || !stableSpace(s) {
				return unknown
			}
			// PowerShell trims, then splits on \s+: the fields between
			// runs of white space, or one empty field.
			n, start := len(out), -1
			for i, r := range s {
				switch {
				case !unicode.IsSpace(r):
					if start < 0 {
						start = i
					}
				case start >= 0:
					if !emit(s[start:i]) {
						return unknown
					}
					start = -1
				}
			}
			if start >= 0 && !emit(s[start:]) || len(out) == n && !emit("") {
				return unknown
			}
		}
		return arrV(out)
	case "-":
		if x.Kind == VInt && x.I != math.MinInt64 {
			return intV(-x.I)
		}
	case "+":
		if x.Kind == VInt {
			return x
		}
	}
	return unknown
}

// stableSpace reports that s holds no character whose whitespace status
// differs between the Unicode versions of .NET Framework and Go.
func stableSpace(s string) bool { return !strings.ContainsRune(s, '᠎') }

func (e *Env) rangeV(n *Range) Value {
	from, to := e.eval(n.From), e.eval(n.To)
	a, ok1 := int32Of(from)
	b, ok2 := int32Of(to)
	if !ok1 || !ok2 {
		return unknown
	}
	step := int64(1)
	if b < a {
		step = -1
	}
	size := (b-a)*step + 1
	if size > int64(e.b.MaxArray) || !e.elems(int(size)) {
		return unknown
	}
	out := make([]Value, 0, size)
	for i := a; ; i += step {
		out = append(out, intV(i))
		if i == b {
			break
		}
	}
	return arrV(out)
}

// index is x[i]. A negative index counts from the end. A single index out
// of range is $null; out-of-range entries of an index list are skipped.
func (e *Env) index(x, i Value) Value {
	var elems []Value
	var cs []rune
	var b string
	switch x.Kind {
	case VStr:
		var ok bool
		if !e.charge(callSteps) || !e.bytes(len(x.S)) {
			return unknown
		}
		if cs, ok = chars(x.S); !ok {
			return unknown
		}
	case VArray:
		elems = x.A
	case VBytes:
		b = x.S
	default:
		return unknown
	}
	n := int64(len(elems) + len(cs) + len(b))
	at := func(k int64) (Value, bool) {
		if k < 0 {
			k += n
		}
		if k < 0 || k >= n {
			return unknown, false
		}
		if cs != nil {
			return charV(cs[k]), true
		}
		if b != "" {
			return intV(int64(b[k])), true
		}
		return elems[k], true
	}
	switch i = e.flat(i); i.Kind {
	case VInt:
		if v, ok := at(i.I); ok {
			return v
		}
		if e.strict {
			return unknown
		}
		return nullV
	case VArray:
		if !e.elems(len(i.A)) {
			return unknown
		}
		out := make([]Value, 0, len(i.A))
		for _, k := range i.A {
			if k.Kind != VInt {
				return unknown
			}
			if v, ok := at(k.I); ok {
				out = append(out, v)
			} else if e.strict {
				return unknown
			}
		}
		return arrV(out)
	}
	return unknown
}

// ---- casts

// varTypes are the types that a variable may be given: those that cast models.
var varTypes = map[string]bool{
	"string": true, "char": true, "int": true, "long": true, "byte": true, "type": true, "object": true, "array": true,
	"string[]": true, "char[]": true, "int[]": true, "long[]": true, "byte[]": true, "object[]": true,
}

// cast is [t]x, with t a canonical type name.
func (e *Env) cast(t string, x Value) Value {
	if isUnknown(x) {
		return unknown
	}
	if t == "io.memorystream" && x.Kind == VBytes {
		return e.open(t, []Value{x})
	}
	if t != "object" && t != "string" {
		e.giveAway(x) // to the constructor of t
	}
	if el, ok := strings.CutSuffix(t, "[]"); ok {
		switch el {
		case "char", "string", "int", "long", "byte", "object":
		default:
			return unknown
		}
		if el == "byte" {
			if x.Kind == VNull {
				return unknown
			}
			if x.Kind != VBytes {
				x = arrV(items(x))
			}
			if b, ok := e.toBytes(x); ok {
				return bytesV(b)
			}
			return unknown
		}
		x = e.flat(x)
		src := items(x)
		switch {
		case isUnknown(x):
			return unknown
		case x.Kind == VNull:
			return unknown
		case el == "char" && x.Kind == VStr:
			// Counted before converting, so a string too long for an
			// array is refused without allocating its characters.
			if !e.charge(callSteps) || !e.bytes(len(x.S)) {
				return unknown
			}
			n := utf8.RuneCountInString(x.S)
			if !e.arrOK(n) || !e.elems(n) {
				return unknown
			}
			cs, ok := chars(x.S)
			if !ok {
				return unknown
			}
			out := make([]Value, len(cs))
			for i, c := range cs {
				out[i] = charV(c)
			}
			return scalarsV(out)
		}
		if !e.elems(len(src)) {
			return unknown
		}
		out := make([]Value, len(src))
		for i, v := range src {
			if v.Kind == VArray {
				return unknown
			}
			if out[i] = e.cast(el, v); isUnknown(out[i]) {
				return unknown
			}
		}
		if el != "string" && el != "object" {
			return scalarsV(out)
		}
		return arrV(out)
	}
	switch t {
	case "type":
		// [type]'Net.WebClient' names a type. Only plain dotted names are
		// modelled: no generics, assembly names or spaces.
		switch x.Kind {
		case VTypeName:
			return x
		case VStr:
			if typeNameText(x.S) && e.bytes(len(x.S)) {
				return typeV(canonType(x.S))
			}
		}
		return unknown
	case "object":
		return x
	case "array":
		if x.Kind == VNull {
			return unknown
		}
		if x.Kind == VBytes || x.Kind == VArray {
			return x
		}
		return arrV(items(x))
	case "string":
		s, ok := e.toStr(x)
		if !ok {
			return unknown
		}
		return strV(s)
	case "char":
		switch x.Kind {
		case VChar:
			return x
		case VInt:
			e.made = max(e.made, fromNumbers)
			return charFromCode(x.I)
		case VStr:
			if c, ok := oneChar(x.S); ok {
				return charV(c)
			}
		}
		return unknown
	case "int", "long", "byte":
		var n int64
		switch x.Kind {
		case VInt, VChar:
			n = x.I
		case VNull:
			n = 0
		case VStr:
			var ok bool
			if n, ok = numberOf(x.S); !ok {
				return unknown
			}
		default:
			return unknown
		}
		lo, hi := int64(math.MinInt32), int64(math.MaxInt32)
		switch t {
		case "long":
			lo, hi = math.MinInt64, math.MaxInt64
		case "byte":
			lo, hi = 0, 255
		}
		if n < lo || n > hi {
			return unknown
		}
		return intV(n)
	}
	return unknown
}

// as is l -as r. Where the conversion fails PowerShell gives $null; that is
// left Unknown, and so are arrays and $null, which it may convert by other
// rules than a cast.
func (e *Env) as(l, r Value) Value {
	if r.Kind != VTypeName || l.Kind == VArray || l.Kind == VBytes || l.Kind == VNull {
		return unknown
	}
	switch r.S {
	case "char", "int", "long", "byte", "string":
		return e.cast(r.S, l)
	}
	return unknown
}

// convert is [Convert]::ToInt16, ToInt32, ToInt64, ToUInt16, ToUInt32, ToByte
// and ToChar of one value, or of digits in base 2, 8, 10 or 16. In a base other than 10 .NET
// reads digits past the largest value as a negative number; that is not
// modelled.
func (e *Env) convert(name string, args []Value) Value {
	limit := map[string]int64{"toint16": math.MaxInt16, "toint32": math.MaxInt32, "toint64": math.MaxInt64, "tobyte": math.MaxUint8,
		"touint16": math.MaxUint16, "touint32": math.MaxUint32}[name]
	signed := name != "tobyte" && !strings.HasPrefix(name, "tou")
	switch {
	case name == "tochar" && len(args) == 1 && args[0].Kind != VNull:
		if args[0].Kind == VStr || args[0].Kind == VInt {
			return e.cast("char", args[0])
		}
	case limit == 0:
	case len(args) == 1:
		if k := args[0].Kind; k != VStr && k != VInt && k != VChar {
			return unknown
		}
		n := e.cast("long", args[0])
		if d, ok := parseDecimal(args[0].S); args[0].Kind == VStr && (!ok || n.I != d) {
			return unknown // a cast reads more, such as 0x10
		}
		if n.Kind == VInt && n.I <= limit && (n.I >= 0 || signed && n.I >= -limit-1) {
			return n
		}
	case len(args) == 2 && args[0].Kind == VStr && args[1].Kind == VInt:
		s, base := args[0].S, args[1].I
		if base != 2 && base != 8 && base != 10 && base != 16 || len(s) > 66 {
			return unknown
		}
		if s = strings.ToLower(s); base == 16 {
			s = strings.TrimPrefix(s, "0x")
		}
		if u, ok := parseUint(s, uint(base)); ok && u <= uint64(limit) {
			return intV(int64(u)) //nolint:gosec // at most limit
		}
	}
	return unknown
}

// typeNameText reports a dotted .NET type name, optionally an array type.
func typeNameText(s string) bool {
	s = strings.TrimSuffix(s, "[]")
	if s == "" || len(s) > maxTypeLen {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" || isASCIIDigit(part[0]) {
			return false
		}
		for i := 0; i < len(part); i++ {
			if c := part[i]; !isASCIILetter(c) && !isASCIIDigit(c) && c != '_' {
				return false
			}
		}
	}
	return true
}

// parseDecimal accepts only a plain optional sign and decimal digits;
// PowerShell's other numeric string forms (hex, exponents, culture
// separators, surrounding space) are not modelled.
func parseDecimal(s string) (int64, bool) {
	if len(s) > 20 { // a sign and 18 digits; checked before scanning s
		return 0, false
	}
	d := strings.TrimLeft(s, "+-")
	if len(s)-len(d) > 1 || d == "" || len(d) > 18 {
		return 0, false
	}
	for i := 0; i < len(d); i++ {
		if d[i] < '0' || d[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// ---- -f

// format is the -f operator: .NET composite formatting with {n} and
// {n,align} items. Format strings ({n:X}) are culture- and type-specific
// and not modelled.
func (e *Env) format(l, r Value) Value {
	f, ok := scalarStr(l)
	if !ok {
		return unknown
	}
	if r.Kind == VArray && r.I != 0 {
		return unknown // one argument, whose text is the name of its type
	}
	args := items(r)
	// Scanning the format string and copying its literal text.
	if !e.charge(callSteps) || !e.bytes(len(f)) {
		return unknown
	}
	var b strings.Builder
	for i := 0; i < len(f); {
		switch c := f[i]; c {
		case '{':
			if i+1 < len(f) && f[i+1] == '{' {
				b.WriteByte('{')
				i += 2
				continue
			}
			j := strings.IndexByte(f[i:], '}')
			if j < 0 {
				return unknown
			}
			item := f[i+1 : i+j]
			i += j + 1
			if !e.charge(1) { // each item
				return unknown
			}
			idx, align, _ := strings.Cut(item, ",")
			k, ok1 := smallUint(idx, 6)
			w, ok2 := int64(0), true
			if strings.Contains(item, ",") {
				neg := strings.HasPrefix(align, "-")
				if w, ok2 = smallUint(strings.TrimPrefix(align, "-"), 7); neg {
					w = -w
				}
			}
			if !ok1 || !ok2 || k >= int64(len(args)) {
				return unknown
			}
			s, ok := scalarStr(args[k])
			if !ok || !e.strOK(b.Len()+len(s)) {
				return unknown
			}
			pad := 0
			if aw := int(max(w, -w)); aw > 0 {
				if !e.bytes(len(s)) { // measuring s
					return unknown
				}
				if n := utf16Len(s); aw > n {
					pad = aw - n
				}
			}
			if !e.strOK(b.Len()+len(s)+pad) || !e.bytes(len(s)+pad) {
				return unknown
			}
			if w > 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
			b.WriteString(s)
			if w < 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
		case '}':
			if i+1 < len(f) && f[i+1] == '}' {
				b.WriteByte('}')
				i += 2
				continue
			}
			return unknown
		default:
			b.WriteByte(c)
			i++
		}
	}
	return strV(b.String())
}

// smallUint parses 1 to max decimal digits.
func smallUint(s string, max int) (int64, bool) {
	if s == "" || len(s) > max {
		return 0, false
	}
	var n int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int64(s[i]-'0')
	}
	return n, true
}

// ---- members

func (e *Env) member(m *Member, x Value) Value {
	var name string
	if s, ok := m.Name.(*Str); ok && !s.Expand {
		name = s.Value
	} else if v := e.eval(m.Name); v.Kind == VStr {
		name = v.S
	} else {
		return unknown
	}
	if !e.bytes(len(name)) {
		return unknown
	}
	name = strings.ToLower(name)
	var args []Value
	if m.Call {
		args = make([]Value, 0, len(m.Args))
		for _, a := range m.Args {
			if _, ok := a.(*Block); ok {
				// .ForEach({ … }) and the like: in Exec the walk of the
				// Unknown result follows the block or kills.
				return unknown
			}
			v := e.eval(a)
			if isUnknown(v) {
				return unknown
			}
			args = append(args, v)
		}
	}
	if m.Static {
		if x.Kind != VTypeName {
			return unknown
		}
		if x.S == "array" && name == "reverse" && len(args) == 1 {
			e.reverse(m, args[0])
			return unknown // it returns nothing, which has no Value
		}
		return e.static(x.S, name, m.Call, args)
	}
	switch x.Kind {
	case VBytes:
		if !m.Call && (name == "length" || name == "count") {
			return intV(int64(len(x.S)))
		}
	case VStream, VReader:
		if m.Call {
			return e.streamMember(m, x, name, args)
		}
		e.giveAway(x) // EndOfStream reads, BaseStream hands it out
	case VEncoding:
		if m.Call {
			return e.encodingMember(x.S, name, args)
		}
	case VStr:
		return e.strMember(x.S, name, m.Call, args)
	case VArray:
		if !m.Call && (name == "length" || name == "count") {
			return intV(int64(len(x.A)))
		}
	case VMatch:
		if !m.Call && name == "value" || m.Call && name == "tostring" && len(args) == 0 {
			return strV(x.S)
		}
	case VMatches:
		// .Value is taken of each match, which gives an array when there
		// are several.
		if !m.Call && name == "value" && len(x.A) > 1 && e.elems(len(x.A)) {
			out := make([]Value, len(x.A))
			for i, v := range x.A {
				out[i] = strV(v.S)
			}
			return arrV(out)
		}
	case VChar, VInt:
		if m.Call && name == "tostring" && len(args) == 0 {
			s, _ := scalarStr(x)
			return strV(s)
		}
	}
	return unknown
}

// static is [type]::name or [type]::name(args).
func (e *Env) static(t, name string, call bool, args []Value) Value {
	if t == "convert" && call {
		if name == "frombase64string" && len(args) == 1 && args[0].Kind == VStr {
			return e.fromBase64(args[0].S)
		}
		return e.convert(name, args)
	}
	if t == "text.encoding" {
		if !call {
			return encodingV(encodingProps[name])
		}
		if name == "getencoding" {
			return getEncoding(args)
		}
	}
	if t == "io.compression.compressionmode" && !call && (name == "decompress" || name == "compress") {
		return Value{Kind: VEnum, S: name}
	}
	if t == "string" && name == "new" && len(args) == 1 && args[0].Kind == VArray && args[0].I == 1 && len(args[0].A) > 0 && args[0].A[0].Kind == VChar {
		name = "concat" // of a [char[]]
	}
	if call && name == "new" {
		return e.construct(t, args)
	}
	if t == "regex" && call && name == "matches" {
		return e.regexMatches(args)
	}
	if t == "environment" && call && name == "getenvironmentvariable" {
		return e.environment(args)
	}
	if t != "string" {
		return unknown
	}
	switch {
	case !call && name == "empty":
		return strV("")
	case call && name == "join" && len(args) >= 2:
		sep, ok := scalarStr(args[0])
		vals := args[1:]
		if len(vals) == 1 {
			vals = items(vals[0])
		}
		if !ok || len(args) == 2 && args[1].Kind == VNull { // .NET throws on a null array
			return unknown
		}
		if s, ok := e.join(vals, sep); ok {
			return strV(s)
		}
	case call && name == "concat" && len(args) >= 1:
		vals := args
		if len(vals) == 1 {
			vals = items(vals[0])
		}
		if s, ok := e.join(vals, ""); ok {
			return strV(s)
		}
	}
	return unknown
}

// environment is [Environment]::GetEnvironmentVariable(name), or the same
// with the target 'Process': what $env:name reads. The other targets are in
// the registry.
func (e *Env) environment(args []Value) Value {
	if len(args) != 1 && len(args) != 2 || args[0].Kind != VStr || args[0].S == "" || !e.bytes(len(args[0].S)) {
		return unknown
	}
	if len(args) == 2 && (args[1].Kind != VStr || !strings.EqualFold(args[1].S, "process")) {
		return unknown
	}
	return e.get(varRef{kind: refEnv, name: strings.ToLower(args[0].S)})
}

// regexMatches is [regex]::Matches(s, pattern). Of the options only
// 'RightToLeft' is modelled, for the pattern '.': a match for every character
// but a line feed, from the end.
func (e *Env) regexMatches(args []Value) Value {
	if len(args) != 2 && len(args) != 3 || args[0].Kind != VStr || args[1].Kind != VStr {
		return unknown
	}
	if args[1].S != "." {
		if len(args) == 3 {
			return unknown
		}
		return e.allMatches(args[0].S, args[1].S)
	}
	if len(args) == 3 && (args[2].Kind != VStr || !strings.EqualFold(args[2].S, "righttoleft")) {
		return unknown
	}
	s := args[0].S
	if !e.charge(callSteps) || !e.bytes(len(s)) || !utf8.ValidString(s) || !bmpOnly(s) {
		return unknown
	}
	n := utf8.RuneCountInString(s)
	if !e.arrOK(n) || !e.elems(n) {
		return unknown
	}
	out := make([]Value, 0, n)
	for _, c := range s {
		if c != '\n' {
			out = append(out, Value{Kind: VMatch, S: string(c)})
		}
	}
	if len(args) == 3 {
		slices.Reverse(out)
	}
	return Value{Kind: VMatches, A: out}
}

// allMatches is [regex]::Matches(s, pat), which minds the case.
func (e *Env) allMatches(s, pat string) Value {
	rx := e.regex(pat, false)
	if rx == nil {
		return unknown
	}
	re := e.compiled(rx)
	if re == nil {
		return unknown
	}
	ms, ok := e.matches(rx, re, s, false, -1)
	if !ok || !e.arrOK(len(ms)) || !e.elems(len(ms)) {
		return unknown
	}
	out := make([]Value, len(ms))
	for i, m := range ms {
		out[i] = Value{Kind: VMatch, S: s[m[0]:m[1]]}
	}
	return Value{Kind: VMatches, A: out}
}

// strMember is a property or method of a string. Indexes and lengths are
// in UTF-16 code units, as in .NET.
func (e *Env) strMember(s, name string, call bool, args []Value) Value {
	if !call {
		if name == "length" && e.bytes(len(s)) {
			return intV(int64(utf16Len(s)))
		}
		return unknown
	}
	if !e.charge(callSteps) || !e.bytes(len(s)) {
		return unknown
	}
	switch name {
	case "tostring":
		if len(args) == 0 {
			return strV(s)
		}
	case "tolower", "toupper", "tolowerinvariant", "toupperinvariant":
		// Non-ASCII casing depends on culture and Unicode version.
		if len(args) == 0 && isASCII(s) {
			if strings.HasPrefix(name, "tolower") {
				return strV(strings.ToLower(s))
			}
			return strV(strings.ToUpper(s))
		}
	case "trim", "trimstart", "trimend":
		return e.trim(s, name, args)
	case "substring", "remove", "insert":
		return e.slice(s, name, args)
	case "replace":
		return e.strReplace(s, args)
	case "split":
		return e.strSplit(s, args)
	case "tochararray":
		if len(args) == 0 {
			return e.cast("char[]", strV(s))
		}
	}
	return unknown
}

// runeSet is a set of BMP characters.
type runeSet [0x10000 / 64]uint64

func (rs *runeSet) has(r rune) bool { return r < 0x10000 && rs[r/64]&(1<<(r%64)) != 0 }

// charSet reads a .Split/.Trim separator argument: a char, a one-char
// string, or an array of those. For a longer string see strSplit.
func (e *Env) charSet(args []Value) (*runeSet, bool) {
	if len(args) != 1 {
		return nil, false
	}
	vals := items(args[0])
	if !e.elems(len(vals)) {
		return nil, false
	}
	set := new(runeSet)
	for _, v := range vals {
		if v.Kind != VChar && v.Kind != VStr {
			return nil, false
		}
		c, ok := oneChar(v.S)
		if !ok {
			return nil, false
		}
		set[c/64] |= 1 << (c % 64)
	}
	return set, len(vals) > 0
}

func (e *Env) trim(s, name string, args []Value) Value {
	in := unicode.IsSpace
	if len(args) > 0 {
		set, ok := e.charSet(args)
		if !ok {
			return unknown
		}
		in = set.has
	} else if !stableSpace(s) {
		return unknown
	}
	switch name {
	case "trimstart":
		return strV(strings.TrimLeftFunc(s, in))
	case "trimend":
		return strV(strings.TrimRightFunc(s, in))
	}
	return strV(strings.TrimFunc(s, in))
}

// slice is .Substring, .Remove and .Insert. Arguments out of range throw
// in .NET, so they are Unknown here.
func (e *Env) slice(s, name string, args []Value) Value {
	cs, ok := chars(s)
	if !ok || len(args) == 0 || len(args) > 2 {
		return unknown
	}
	n := int64(len(cs))
	start, ok := int32Of(args[0])
	if !ok || start < 0 || start > n {
		return unknown
	}
	if name == "insert" {
		if len(args) != 2 || args[1].Kind != VStr && args[1].Kind != VChar {
			return unknown
		}
		if !e.strOK(len(s)+len(args[1].S)) || !e.bytes(len(s)+len(args[1].S)) {
			return unknown
		}
		return strV(string(cs[:start]) + args[1].S + string(cs[start:]))
	}
	count := n - start
	if len(args) == 2 {
		if count, ok = int32Of(args[1]); !ok || count < 0 || start+count > n {
			return unknown
		}
	} else if name == "remove" && start == n {
		// .NET Framework throws here; .NET Core returns the string.
		return unknown
	}
	if name == "substring" {
		return strV(string(cs[start : start+count]))
	}
	return strV(string(cs[:start]) + string(cs[start+count:]))
}

// strReplace is .Replace(old, new): ordinal and case-sensitive.
func (e *Env) strReplace(s string, args []Value) Value {
	if len(args) != 2 || args[0].Kind != VStr && args[0].Kind != VChar {
		return unknown
	}
	old := args[0].S
	var repl string
	switch args[1].Kind {
	case VStr, VChar:
		repl = args[1].S
	case VNull:
	default:
		return unknown
	}
	if old == "" {
		return unknown // .NET throws
	}
	// Replacing searches again from each match: about 10ns a match.
	n := strings.Count(s, old)
	size := len(s) + n*(len(repl)-len(old))
	if !e.strOK(size) || !e.charge(n/16) || !e.bytes(size) {
		return unknown
	}
	return strV(strings.ReplaceAll(s, old, repl))
}

// strSplit is .Split() on whitespace or .Split(chars). Empty entries are
// kept, as .NET does. Windows PowerShell, whose automatic variables are
// modelled too, turns one longer string into its characters; PowerShell 7
// splits at the whole string. Where s holds that whole string the two give
// different pieces, and the result is Unknown. Where it does not, PowerShell
// 7 would split nothing, which is not what a script that calls Split is for.
func (e *Env) strSplit(s string, args []Value) Value {
	in := unicode.IsSpace
	if len(args) == 1 && args[0].Kind == VStr && len(args[0].S) > 1 {
		cs, ok := chars(args[0].S)
		if !ok || !e.bytes(len(s)+len(args[0].S)) || !e.elems(len(cs)) {
			return unknown
		}
		if len(cs) > 1 && strings.Contains(s, args[0].S) {
			return unknown
		}
		set := make([]Value, len(cs))
		for i, c := range cs {
			set[i] = Value{Kind: VChar, S: string(c)}
		}
		args = []Value{arrV(set)}
	}
	if len(args) > 0 {
		set, ok := e.charSet(args)
		if !ok {
			return unknown
		}
		in = set.has
	} else if !stableSpace(s) {
		return unknown
	}
	var out []Value
	// emit adds one field, paying for it first.
	emit := func(f string) bool {
		if !e.arrOK(len(out)+1) || !e.elems(1) {
			return false
		}
		out = append(out, strV(f))
		return true
	}
	start := 0
	for i, r := range s {
		if in(r) {
			if !emit(s[start:i]) {
				return unknown
			}
			// An invalid byte reads as U+FFFD but is one byte wide.
			_, w := utf8.DecodeRuneInString(s[i:])
			start = i + w
		}
	}
	if !emit(s[start:]) {
		return unknown
	}
	return arrV(out)
}

// ---- -replace and -split

// Regex limits. A pattern is parsed and its program size estimated
// before anything is compiled: a short pattern can compile to millions of
// instructions ('[a-z]{1000}'*3000 is 33 KB and 3,000,002 of them).
const (
	maxPattern = 1 << 16 // bytes of pattern source
	maxInsts   = 1 << 14 // estimated program size of one pattern
	// The per-Env cache keeps at most maxCached patterns and compiled
	// programs of maxCachedInsts estimated instructions in all.
	maxCached      = 256
	maxCachedInsts = 1 << 16
)

// netRegex is a .NET pattern translated to Go, with what the translation
// depends on. Go's RE2 agrees with .NET's backtracking engine on which
// match and which submatches are found for the constructs translate
// accepts; the flags record where the two still differ by input.
type netRegex struct {
	src    string         // Go source: the pattern, after (?i) when case-insensitive
	re     *regexp.Regexp // compiled on first use
	bad    bool           // compiling failed
	cached bool           // held in Env.rx
	insts  int            // estimated program size
	// parseSteps is the charge for one parse of src. regexp.Compile parses
	// again, so a compile pays it too.
	parseSteps int
	groups     int            // capture groups, numbered as Go numbers them
	names      map[string]int // named groups by Go number
	longest    int            // the longest group name
	// stretch bounds, in runes, how far one search can scan past the end
	// of the match it reports; -1 when only the input's end bounds it.
	stretch int
	// fold: case-insensitive in any part, by the operator or an inline
	// (?i). Go's Unicode case folding differs from .NET's, and Go's parser
	// folds a class range character by character, so any non-ASCII
	// pattern or input is not modelled when it is set.
	fold bool
	perl bool // \d \w \s \b and negations: Unicode in .NET, ASCII in Go
	// dollar: $ also matches before a final \n in .NET, only at the end
	// in Go.
	dollar bool
	// mixed: named and unnamed groups. .NET numbers the named ones after
	// all unnamed ones, Go in order of appearance.
	mixed bool
}

// regex analyses pattern without compiling it, or returns nil when it is
// not modelled.
func (e *Env) regex(pat string, ci bool) *netRegex {
	// The key is a copy of the pattern, and hashed to look it up.
	if len(pat) > maxPattern || !e.bytes(len(pat)) {
		return nil
	}
	key := "c" + pat
	if ci {
		key = "i" + pat
	}
	if rx, ok := e.rx[key]; ok {
		if rx == nil || rx.bad {
			return nil
		}
		return rx
	}
	rx := e.analyze(pat, ci)
	if len(e.rx) < maxCached {
		e.rx[key] = rx
		if rx != nil {
			rx.cached = true
		}
	}
	return rx
}

// compiled returns rx's program, compiling it unless the cache holds it.
// regexp.Compile parses the pattern again and then compiles it (about
// 150ns an instruction): both are charged beforehand. A caller matching
// many strings calls this once.
func (e *Env) compiled(rx *netRegex) *regexp.Regexp {
	if rx.re != nil {
		return rx.re
	}
	if rx.bad || !e.charge(rx.insts+rx.parseSteps) {
		return nil
	}
	re, err := regexp.Compile(rx.src)
	if err != nil {
		rx.bad = true
		return nil
	}
	if rx.cached && e.rxInsts+rx.insts <= maxCachedInsts {
		rx.re = re
		e.rxInsts += rx.insts
	}
	return re
}

// analyze checks pat for constructs .NET and Go read differently, parses
// it and estimates its program size. It compiles nothing.
func (e *Env) analyze(pat string, ci bool) *netRegex {
	// The length and prescan checks are linear in the pattern.
	if len(pat) > maxPattern || !e.charge(len(pat)/16+1) || !bmpOnly(pat) {
		return nil
	}
	rx := &netRegex{fold: ci}
	named, unnamed, ok := rx.prescan(pat)
	// Checked before parsing: see fold.
	if !ok || rx.fold && !isASCII(pat) {
		return nil
	}
	rx.mixed = named > 0 && unnamed > 0
	rx.src = pat
	if ci {
		rx.src = "(?i)" + pat
	}
	// Parsing measured about 6ns a byte, but about 1µs a byte when Go
	// case-folds class ranges ((?i)[\x00-\xff] folds each of 256
	// characters; ASCII patterns reach at most \xff, so 9 bytes buy at
	// most about 256 folds). One step is about 250ns of work.
	rx.parseSteps = len(rx.src) + 1
	if rx.fold {
		rx.parseSteps = 8 * len(rx.src)
	}
	if !e.charge(rx.parseSteps) {
		return nil
	}
	tree, err := syntax.Parse(rx.src, syntax.Perl)
	if err != nil {
		return nil
	}
	// .NET and Go step past empty matches differently (Go drops an empty
	// match that abuts the previous one), so patterns that can match
	// empty are not modelled.
	if nullable(tree) {
		return nil
	}
	// +2: the match and fail instructions.
	if rx.insts = progSize(tree) + 2; rx.insts > maxInsts {
		return nil
	}
	rx.names = map[string]int{}
	captures(tree, rx)
	rx.stretch = stretch(tree)
	return rx
}

// progSize bounds the compiled program size of r: repeats multiply their
// body, as compiling expands them. It saturates past maxInsts. It is
// usually up to 2x over the real size.
func progSize(r *syntax.Regexp) int {
	sum := func(subs []*syntax.Regexp) int {
		n := len(subs)
		for _, s := range subs {
			if n += progSize(s); n > maxInsts {
				return maxInsts + 1
			}
		}
		return n
	}
	n := 1
	switch r.Op {
	case syntax.OpLiteral:
		n = max(len(r.Rune), 1)
	case syntax.OpCapture:
		n = 2 + progSize(r.Sub[0])
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest:
		// x* over a nullable x compiles as (x+)?: two more.
		n = 2 + progSize(r.Sub[0])
	case syntax.OpRepeat:
		count := r.Max
		if count < 0 {
			count = r.Min + 1
		}
		body := progSize(r.Sub[0]) + 1
		if count > 0 && body > (maxInsts+1)/count {
			return maxInsts + 1
		}
		n = body * max(count, 1)
	case syntax.OpConcat, syntax.OpAlternate:
		n = sum(r.Sub)
	}
	return min(n, maxInsts+1)
}

// captures records r's capture groups in rx.
func captures(r *syntax.Regexp, rx *netRegex) {
	if r.Op == syntax.OpCapture {
		rx.groups = max(rx.groups, r.Cap)
		if r.Name != "" {
			rx.names[r.Name] = r.Cap
			rx.longest = max(rx.longest, len(r.Name))
		}
	}
	for _, s := range r.Sub {
		captures(s, rx)
	}
}

// prescan rejects .NET constructs that Go lacks or reads differently, and
// counts capture groups. Go rejects most of the rest itself (lookaround,
// atomic groups, conditionals, \G, \k<…>), but some compile in Go with
// another meaning, so they are refused here first.
func (rx *netRegex) prescan(pat string) (named, unnamed int, ok bool) {
	inClass, classStart, quant := false, false, false
	seen := map[string]bool{}
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if c == '\\' {
			if i+1 >= len(pat) {
				return 0, 0, false
			}
			d := pat[i+1]
			switch {
			case d >= '0' && d <= '9': // backreference or octal
				return 0, 0, false
			case strings.IndexByte("pPQE_", d) >= 0: // category names differ; Go-only quoting; .NET rejects \_
				return 0, 0, false
			case d == 'x' && i+2 < len(pat) && pat[i+2] == '{': // Go-only \x{…}
				return 0, 0, false
			case strings.IndexByte("dwsbDWSB", d) >= 0:
				rx.perl = true
				// .NET rejects a class shorthand as a range end: [\d-z].
				if inClass && i+3 < len(pat) && pat[i+2] == '-' && pat[i+3] != ']' {
					return 0, 0, false
				}
			}
			i++
			quant, classStart = false, false
			continue
		}
		if inClass {
			switch {
			case c == '[': // subtraction [a-[b]], POSIX [:x:]: differ in .NET
				return 0, 0, false
			case c == ']' && !classStart:
				inClass = false
			}
			classStart = false
			continue
		}
		wasQuant := quant
		quant = false
		switch c {
		case '[':
			inClass, classStart = true, true
			if i+1 < len(pat) && pat[i+1] == '^' {
				i++
			}
		case '$':
			rx.dollar = true
		case '*', '+', '?', '}':
			if c == '+' && wasQuant { // possessive
				return 0, 0, false
			}
			quant = c != '?' || !wasQuant
		case '(':
			if i+1 >= len(pat) || pat[i+1] != '?' {
				unnamed++
				continue
			}
			rest := pat[i+2:]
			switch {
			case strings.HasPrefix(rest, ":"):
			case strings.HasPrefix(rest, "<") && !strings.HasPrefix(rest, "<=") && !strings.HasPrefix(rest, "<!"):
				end := strings.IndexByte(rest, '>')
				// A repeated name is one shared group in .NET, two in Go.
				if end < 2 || !groupName(rest[1:end]) || seen[rest[1:end]] {
					return 0, 0, false
				}
				seen[rest[1:end]] = true
				named++
			default:
				// Inline flags: only those both engines read the same way.
				end := strings.IndexAny(rest, ":)")
				if end < 1 || strings.Trim(rest[:end], "ims-") != "" {
					return 0, 0, false
				}
				if on, _, _ := strings.Cut(rest[:end], "-"); strings.Contains(on, "i") {
					rx.fold = true
				}
			}
		}
	}
	return named, unnamed, true
}

// groupName is a name both engines accept with the same meaning: .NET
// reads a leading digit as a group number.
func groupName(s string) bool {
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// maxRunes is the most runes r can match, or -1 when that is unbounded.
func maxRunes(r *syntax.Regexp) int {
	const most = 1 << 30
	switch r.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpNoMatch:
		return 0
	case syntax.OpLiteral:
		return len(r.Rune)
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return 1
	case syntax.OpCapture, syntax.OpQuest:
		return maxRunes(r.Sub[0])
	case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		m := maxRunes(r.Sub[0])
		switch {
		case m == 0:
			return 0
		case m < 0 || r.Op != syntax.OpRepeat || r.Max < 0:
			return -1
		}
		return min(m*r.Max, most) // m is at most 1<<30 and Max 1000: no overflow
	case syntax.OpConcat, syntax.OpAlternate:
		n := 0
		for _, s := range r.Sub {
			m := maxRunes(s)
			if m < 0 {
				return -1
			}
			if r.Op == syntax.OpConcat {
				n = min(n+m, most)
			} else {
				n = max(n, m)
			}
		}
		return n
	}
	return -1
}

// stretch bounds how far one search for r can scan past the end of the
// match it reports, in runes, or is -1 when only the input's end bounds
// it. Go's FindAll restarts each search at the previous match's end, and
// a search goes on while a thread that outranks the match it holds is
// alive: 'a[^z]*z|a' over 'aaa…' scans to the end of the input for every
// 'a', so the matches cost the square of its length.
//
// A thread is no older than the match, so a pattern of at most m runes
// stops within m runes. So does a pattern ending in a loop over one
// character, X+ or X*, after a part of at most m runes: a thread inside
// the loop reaches the match at every rune, so it is never alive past
// the end of the match the search reports, and a thread before the loop
// is within m runes of its start.
func stretch(r *syntax.Regexp) int {
	if m := maxRunes(r); m >= 0 {
		return m
	}
	oneRune := func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
			return true
		case syntax.OpLiteral:
			return len(r.Rune) == 1
		}
		return false
	}
	loop := func(r *syntax.Regexp) bool {
		for r.Op == syntax.OpCapture {
			r = r.Sub[0]
		}
		return (r.Op == syntax.OpStar || r.Op == syntax.OpPlus) && oneRune(r.Sub[0])
	}
	switch r.Op {
	case syntax.OpCapture:
		return stretch(r.Sub[0])
	case syntax.OpAlternate: // each branch ends where the pattern does
		n := 0
		for _, s := range r.Sub {
			m := stretch(s)
			if m < 0 {
				return -1
			}
			n = max(n, m)
		}
		return n
	case syntax.OpStar, syntax.OpPlus:
		if loop(r) {
			return 1
		}
	case syntax.OpConcat:
		if last := len(r.Sub) - 1; loop(r.Sub[last]) {
			n := 1
			for _, s := range r.Sub[:last] {
				m := maxRunes(s)
				if m < 0 {
					return -1
				}
				n += m
			}
			return n
		}
	}
	return -1
}

// nullable reports whether r can match the empty string somewhere.
// Assertions (^ $ \b) match empty, so they count.
func nullable(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpNoMatch, syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return false
	case syntax.OpLiteral:
		return len(r.Rune) == 0
	case syntax.OpCapture, syntax.OpPlus:
		return nullable(r.Sub[0])
	case syntax.OpRepeat:
		return r.Min == 0 || nullable(r.Sub[0])
	case syntax.OpConcat:
		for _, s := range r.Sub {
			if !nullable(s) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, s := range r.Sub {
			if nullable(s) {
				return true
			}
		}
		return false
	}
	return true
}

// matches finds at most limit (-1: all) matches of rx in s, with the
// submatches when sub is set, or reports that the input is one where .NET
// and Go would disagree or that the budget does not cover the search.
//
// The search is paid for before it runs. Go's FindAll searches again from
// each match's end, so a search costs the runes from there to its own
// match's end, plus up to rx.stretch runes past it (to the input's end
// when unbounded), each times the program size and the capture factor.
// The runes up to the match ends add up to len(s), charged at once with
// the call; each match is charged matchSteps plus its stretch. The
// matches the budget left can pay for are reserved before searching, and
// those not found are refunded.
func (e *Env) matches(rx *netRegex, re *regexp.Regexp, s string, sub bool, limit int) ([][]int, bool) {
	ncap := 2 // the match's own bounds
	if sub {
		ncap = 2 * (rx.groups + 1)
	}
	scan := func(runes int) int { // at most 4M × 16K × 98: no overflow
		return runes * rx.insts * (capSlotUnit + ncap) / (capSlotUnit * scanPerStep)
	}
	// The input checks below are linear too.
	if !e.charge(callSteps + len(s)/64 + scan(len(s))) {
		return nil, false
	}
	if !bmpOnly(s) || rx.fold && !isASCII(s) ||
		rx.perl && (!isASCII(s) || strings.IndexByte(s, '\v') >= 0) ||
		rx.dollar && strings.IndexByte(s, '\n') >= 0 {
		return nil, false
	}
	past := len(s)
	if rx.stretch >= 0 && rx.stretch < past {
		past = rx.stretch
	}
	per := matchSteps + ncap/16 + scan(past+1) // ncap/16: the match's slots
	n := (e.b.Steps - e.steps) / per
	if limit >= 0 && limit < n {
		n = limit
	}
	if !e.charge(n * per) {
		return nil, false
	}
	var m [][]int
	switch {
	case n == 0:
	case sub:
		m = re.FindAllStringSubmatchIndex(s, n)
	default:
		m = re.FindAllStringIndex(s, n)
	}
	if len(m) == n && n != limit { // the budget ran out before the matches did
		return nil, e.charge(e.b.Steps + 1)
	}
	e.steps -= (n - len(m)) * per
	return m, true
}

// replaceArgs reads the right side of -replace: pattern or pattern,
// replacement.
func replaceArgs(r Value) (pat, repl string, ok bool) {
	vals := items(r)
	if len(vals) < 1 || len(vals) > 2 {
		return "", "", false
	}
	if pat, ok = scalarStr(vals[0]); !ok {
		return "", "", false
	}
	if len(vals) == 2 {
		if repl, ok = scalarStr(vals[1]); !ok {
			return "", "", false
		}
	}
	return pat, repl, true
}

// replace is -replace (cs: -creplace). An array on the left is replaced
// element by element.
func (e *Env) replace(cs bool, l, r Value) Value {
	pat, repl, ok := replaceArgs(r)
	if !ok {
		return unknown
	}
	rx := e.regex(pat, !cs)
	if rx == nil || rx.groups > maxGroups {
		return unknown
	}
	// Reading the replacement, and a segment or two for each $ in it.
	if !e.bytes(len(repl)) || !e.charge(2*strings.Count(repl, "$")+1) {
		return unknown
	}
	segs, ok := parseReplacement(repl, rx)
	if !ok {
		return unknown
	}
	// Submatches cost a copy of every capture slot per thread and rune,
	// so they are asked for only when the replacement uses a group.
	sub := false
	for _, sg := range segs {
		sub = sub || sg.group > 0
	}
	re := e.compiled(rx) // once for every element
	if re == nil {
		return unknown
	}
	one := func(v Value) Value {
		s, ok := scalarStr(v)
		if !ok {
			return unknown
		}
		return e.replaceOne(rx, re, segs, sub, s)
	}
	if l.Kind != VArray {
		return one(l)
	}
	if !e.elems(len(l.A)) {
		return unknown
	}
	out := make([]Value, len(l.A))
	for i, v := range l.A {
		if out[i] = one(v); isUnknown(out[i]) {
			return unknown
		}
	}
	return arrV(out)
}

// replSeg is a piece of a .NET replacement string: literal text, or a
// group (group >= 0) by Go submatch index.
type replSeg struct {
	lit   string
	group int
}

// parseReplacement translates a .NET replacement string, as .NET's
// RegexParser.ScanReplacement reads it:
//   - $$ is $, and $& is the whole match.
//   - $digits reads the whole digit run. A group of that number is used;
//     otherwise the $digits stays literal ('$12' with one group is
//     "$12"). A number past int32 is Unknown.
//   - ${name} and ${digits} name a group, or stay literal.
//   - Any other $ is literal.
//   - $` $' $+ $_ are not modelled.
func parseReplacement(s string, rx *netRegex) ([]replSeg, bool) {
	var segs []replSeg
	var lit strings.Builder
	// brace is the position of the next } at or after the last search,
	// or len(s): each byte is searched once however many ${ there are.
	brace := -1
	nextBrace := func(from int) int {
		if brace < from {
			if k := strings.IndexByte(s[from:], '}'); k >= 0 {
				brace = from + k
			} else {
				brace = len(s)
			}
		}
		return brace
	}
	// ref adds a group reference. A numeric one means a different group
	// in .NET than in Go when named and unnamed groups are mixed.
	ref := func(g int, numeric bool) bool {
		if numeric && g > 0 && rx.mixed {
			return false
		}
		if lit.Len() > 0 {
			segs = append(segs, replSeg{lit: lit.String(), group: -1})
			lit.Reset()
		}
		segs = append(segs, replSeg{group: g})
		return true
	}
	// number reads a digit run as a group number: the group, -1 for no
	// such group, or ok false past int32.
	number := func(digits string) (g int, ok bool) {
		n := int64(0)
		for i := 0; i < len(digits); i++ {
			if n = n*10 + int64(digits[i]-'0'); n > math.MaxInt32 {
				return 0, false
			}
		}
		if n > int64(rx.groups) {
			return -1, true
		}
		return int(n), true
	}
	for i := 0; i < len(s); {
		if s[i] != '$' || i+1 == len(s) {
			lit.WriteByte(s[i])
			i++
			continue
		}
		switch d := s[i+1]; {
		case d == '$':
			lit.WriteByte('$')
			i += 2
			continue
		case d == '&':
			ref(0, true)
			i += 2
			continue
		case d == '`' || d == '\'' || d == '+' || d == '_':
			return nil, false
		case d >= '0' && d <= '9':
			j := i + 1
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			g, ok := number(s[i+1 : j])
			if !ok {
				return nil, false
			}
			if g >= 0 {
				if !ref(g, true) {
					return nil, false
				}
			} else {
				lit.WriteString(s[i:j])
			}
			i = j
			continue
		case d == '{':
			// After ${ a digit starts a number, read (and overflow-checked,
			// as .NET throws) before looking for the closing }.
			j := i + 2
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if j > i+2 {
				g, ok := number(s[i+2 : j])
				if !ok {
					return nil, false
				}
				if g >= 0 && j < len(s) && s[j] == '}' {
					if !ref(g, true) {
						return nil, false
					}
					i = j + 1
					continue
				}
			} else if b := nextBrace(i + 2); b < len(s) && b > i+2 && b-(i+2) <= rx.longest {
				// No longer than a name: hashing it is bounded too.
				if g, ok := rx.names[s[i+2:b]]; ok {
					ref(g, false)
					i = b + 1
					continue
				}
			}
		}
		lit.WriteByte('$')
		i++
	}
	if lit.Len() > 0 {
		segs = append(segs, replSeg{lit: lit.String(), group: -1})
	}
	return segs, true
}

func (e *Env) replaceOne(rx *netRegex, re *regexp.Regexp, segs []replSeg, sub bool, s string) Value {
	ms, ok := e.matches(rx, re, s, sub, -1)
	if !ok {
		return unknown
	}
	// piece is the text a replacement segment writes for match m.
	piece := func(sg replSeg, m []int) string {
		if sg.group < 0 {
			return sg.lit
		}
		if a := m[2*sg.group]; a >= 0 {
			return s[a:m[2*sg.group+1]]
		}
		return ""
	}
	// Size the result, and charge for it, before building it.
	if !e.charge(len(ms) * len(segs) / 8) {
		return unknown
	}
	size := len(s)
	for _, m := range ms {
		size -= m[1] - m[0]
		for _, sg := range segs {
			if size += len(piece(sg, m)); !e.strOK(size) {
				return unknown
			}
		}
	}
	if !e.bytes(size) {
		return unknown
	}
	var b strings.Builder
	b.Grow(size)
	prev := 0
	for _, m := range ms {
		b.WriteString(s[prev:m[0]])
		for _, sg := range segs {
			b.WriteString(piece(sg, m))
		}
		prev = m[1]
	}
	b.WriteString(s[prev:])
	return strV(b.String())
}

// split is -split (cs: -csplit): pattern, or pattern, max-substrings.
func (e *Env) split(cs bool, l, r Value) Value {
	vals := items(r)
	limit := 0
	switch len(vals) {
	case 1:
	case 2:
		n, ok := int32Of(vals[1])
		if !ok || n < 0 { // a negative count splits from the right (PS7 only)
			return unknown
		}
		limit = int(n)
	default:
		return unknown
	}
	pat, ok := scalarStr(vals[0])
	if !ok {
		return unknown
	}
	rx := e.regex(pat, !cs)
	// Regex.Split puts the captured groups into the result, in an order of
	// their own when some have names.
	if rx == nil || rx.groups > maxGroups || rx.mixed {
		return unknown
	}
	re := e.compiled(rx) // once for every element
	if re == nil {
		return unknown
	}
	var out []Value
	for _, it := range items(l) {
		s, ok := scalarStr(it)
		if !ok {
			return unknown
		}
		max := -1
		if limit > 0 {
			max = limit - 1
		}
		ms, ok := e.matches(rx, re, s, rx.groups > 0, max)
		if n := len(ms)*(1+rx.groups) + 1; !ok || !e.arrOK(len(out)+n) || !e.elems(n) {
			return unknown
		}
		prev := 0
		for _, m := range ms {
			out = append(out, strV(s[prev:m[0]]))
			for g := 2; g < len(m); g += 2 {
				if m[g] >= 0 { // else it took no part in the match
					out = append(out, strV(s[m[g]:m[g+1]]))
				}
			}
			prev = m[1]
		}
		out = append(out, strV(s[prev:]))
	}
	return arrV(out)
}
