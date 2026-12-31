package ps

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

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
