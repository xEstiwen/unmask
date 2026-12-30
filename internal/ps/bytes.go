package ps

import (
	"encoding/base64"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Byte arrays and text encodings. A byte array is one string, an element a
// byte, so it may be as long as a string; the operators that read any array
// get its elements as values of their own (flat), as many as an array may have.

// origin tells what the characters of a string were before.
type origin uint8

const (
	fromText    origin = iota
	fromNumbers        // [char]105
	fromBytes          // in some encoding
)

func bytesV(s string) Value { return Value{Kind: VBytes, S: s} }

// flat is v, or the array of numbers that a byte array is.
func (e *Env) flat(v Value) Value {
	if v.Kind != VBytes {
		return v
	}
	if !e.arrOK(len(v.S)) || !e.elems(len(v.S)) {
		return unknown
	}
	out := make([]Value, len(v.S))
	for i := range out {
		out[i] = intV(int64(v.S[i]))
	}
	return scalarsV(out)
}

// toBytes is [byte[]]v for an array: every element is converted by itself.
func (e *Env) toBytes(v Value) (string, bool) {
	if v.Kind != VArray {
		return v.S, v.Kind == VBytes
	}
	if !e.elems(len(v.A)) {
		return "", false
	}
	b := make([]byte, len(v.A))
	for i, x := range v.A {
		n := e.cast("byte", x)
		if isUnknown(n) {
			return "", false
		}
		b[i] = byte(n.I) //nolint:gosec // a [byte]
	}
	return string(b), true
}

// fromBase64 is [Convert]::FromBase64String(s). .NET passes over space, tab,
// line feed and carriage return, and refuses anything else that is not in the
// alphabet, a wrong length and a wrong padding.
func (e *Env) fromBase64(s string) Value {
	if !e.charge(callSteps) || !e.bytes(2*len(s)) {
		return unknown
	}
	if strings.ContainsAny(s, " \t") {
		s = strings.NewReplacer(" ", "", "\t", "").Replace(s)
	}
	raw, err := base64.StdEncoding.DecodeString(s) // passes over \r and \n
	if err != nil || !e.strOK(len(raw)) {
		return unknown
	}
	return bytesV(string(raw))
}

// Encodings, by the name a VEncoding holds. The code pages that are not
// modelled, whose first half is ASCII, are "ansi".
var (
	encodingProps = map[string]string{
		"utf8": "utf-8", "ascii": "us-ascii", "unicode": "utf-16", "bigendianunicode": "utf-16be", "utf32": "utf-32", "default": "ansi",
	}
	encodingNames = map[string]string{
		"utf-8": "utf-8", "us-ascii": "us-ascii", "ascii": "us-ascii", "utf-16": "utf-16", "utf-16le": "utf-16", "unicode": "utf-16",
		"utf-16be": "utf-16be", "utf-32": "utf-32", "iso-8859-1": "latin1", "windows-1252": "ansi",
	}
	encodingPages = map[int64]string{
		65001: "utf-8", 20127: "us-ascii", 1200: "utf-16", 1201: "utf-16be", 12000: "utf-32", 28591: "latin1",
		0: "ansi", 437: "ansi", 850: "ansi", 1250: "ansi", 1251: "ansi", 1252: "ansi", 1253: "ansi", 1254: "ansi",
	}
	encodingTypes = map[string]string{
		"text.utf8encoding": "utf-8", "text.asciiencoding": "us-ascii", "text.unicodeencoding": "utf-16", "text.utf32encoding": "utf-32",
	}
)

func encodingV(name string) Value {
	if name == "" {
		return unknown
	}
	return Value{Kind: VEncoding, S: name}
}

// getEncoding is [Text.Encoding]::GetEncoding(name or code page).
func getEncoding(args []Value) Value {
	if len(args) == 1 {
		switch a := args[0]; a.Kind {
		case VStr:
			return encodingV(encodingNames[strings.ToLower(a.S[:min(len(a.S), 32)])])
		case VInt:
			return encodingV(encodingPages[a.I])
		}
	}
	return unknown
}

// construct is New-Object t args, or [t]::new(args).
func (e *Env) construct(t string, args []Value) Value {
	if streamTypes[t] {
		return e.open(t, args)
	}
	enc := encodingTypes[t]
	if enc == "" || len(args) > 2 || len(args) > 0 && enc != "utf-8" {
		return unknown // the arguments of the others choose the byte order
	}
	for _, a := range args { // a byte order mark or not, an exception or not
		if a.Kind != VBool {
			return unknown
		}
	}
	return encodingV(enc)
}

// typeArg is the value of the argument of New-Object that names the type.
func (e *Env) typeArg(args []Node, value func(i int) Value) string {
	for i, a := range args {
		if _, ok := a.(*ParamArg); !ok && isTypeName(args, i) {
			if v := value(i); (v.Kind == VStr || v.Kind == VTypeName) && e.bytes(len(v.S)) {
				return canonType(v.S)
			}
			return ""
		}
	}
	return ""
}

// makes reports that New-Object with args makes an object of a type that
// construct knows.
func (e *Env) makes(args []Node) bool {
	t := e.typeArg(args, func(i int) Value { return e.eval(args[i]) })
	return streamTypes[t] || encodingTypes[t] != ""
}

// newObject is New-Object with args, whose values are vals.
func (e *Env) newObject(args []Node, vals []Value) Value {
	t := e.typeArg(args, func(i int) Value { return vals[i] })
	bound, st := bind(newObjectSpec, args, vals)
	if t == "" || st != bindOK {
		return unknown
	}
	var list []Value
	if a, ok := bound["argumentlist"]; ok {
		if a = e.flat(a); isUnknown(a) || a.Kind == VNull {
			return unknown
		}
		list = items(a)
	}
	return e.construct(t, list)
}

var newObjectSpec = spec("typename argumentlist property strict comobject", "strict", "typename argumentlist", "typename argumentlist", false, nil)

// encodingMember is a method of the encoding enc.
func (e *Env) encodingMember(enc, name string, args []Value) Value {
	switch {
	case name == "getbytes" && len(args) == 1 && args[0].Kind == VStr:
		if b, ok := e.encode(enc, args[0].S); ok {
			return bytesV(b)
		}
	case name == "getstring" && (len(args) == 1 || len(args) == 3):
		b, ok := e.toBytes(args[0])
		if ok && len(args) == 3 {
			from, ok1 := int32Of(args[1])
			n, ok2 := int32Of(args[2])
			if !ok1 || !ok2 || from < 0 || n < 0 || from+n > int64(len(b)) {
				return unknown
			}
			b = b[from : from+n]
		}
		if !ok {
			return unknown
		}
		if s, ok := e.decode(enc, b); ok {
			e.made = fromBytes
			return strV(s)
		}
	}
	return unknown
}

// decode is the text b is in enc. Bytes that do not decode are replaced in
// .NET, by how many characters depends on its version: ok is false then, and
// for a byte that enc's code page has to tell.
func (e *Env) decode(enc, b string) (string, bool) {
	if !e.charge(callSteps) || !e.bytes(4*len(b)) {
		return "", false
	}
	var out []rune
	switch enc {
	case "utf-8":
		return b, utf8.ValidString(b)
	case "us-ascii", "ansi":
		return b, isASCII(b)
	case "latin1":
		if isASCII(b) {
			return b, true
		}
		for i := 0; i < len(b); i++ {
			out = append(out, rune(b[i]))
		}
	case "utf-16", "utf-16be":
		if len(b)%2 != 0 {
			return "", false
		}
		lo, hi := 0, 1
		if enc == "utf-16be" {
			lo, hi = 1, 0
		}
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i+lo]) | uint16(b[2*i+hi])<<8
		}
		out = utf16.Decode(u)
		if replaced(u, out) {
			return "", false
		}
	case "utf-32":
		if len(b)%4 != 0 {
			return "", false
		}
		for i := 0; i < len(b); i += 4 {
			r := rune(uint32(b[i]) | uint32(b[i+1])<<8 | uint32(b[i+2])<<16 | uint32(b[i+3])<<24) //nolint:gosec // checked next
			if !utf8.ValidRune(r) {
				return "", false
			}
			out = append(out, r)
		}
	}
	s := string(out)
	return s, e.strOK(len(s))
}

// replaced reports a U+FFFD in out that does not stand in u.
func replaced(u []uint16, out []rune) bool {
	n := 0
	for _, c := range u {
		if c == utf8.RuneError {
			n++
		}
	}
	for _, r := range out {
		if r == utf8.RuneError {
			n--
		}
	}
	return n != 0
}

// encode is the bytes of s in enc. ok is false where a character has none.
func (e *Env) encode(enc, s string) (string, bool) {
	if !e.charge(callSteps) || !e.bytes(4*len(s)) || !utf8.ValidString(s) {
		return "", false
	}
	var b []byte
	switch enc {
	case "utf-8":
		return s, true
	case "us-ascii", "ansi", "latin1":
		return s, isASCII(s)
	case "utf-16", "utf-16be":
		if !e.strOK(2 * utf16Len(s)) {
			return "", false
		}
		for _, r := range s {
			for _, u := range utf16.AppendRune(nil, r) {
				if enc == "utf-16" {
					b = append(b, byte(u), byte(u>>8)) //nolint:gosec // the two halves
				} else {
					b = append(b, byte(u>>8), byte(u)) //nolint:gosec // the two halves
				}
			}
		}
		return string(b), true
	}
	return "", false
}

// decodes reports that n reads text out of bytes, which no one can read in
// its source.
func (w *folder) decodes(n Node) bool {
	m, ok := unparen(n).(*Member)
	return ok && m.Call && slices.ContainsFunc(m.Args, func(a Node) bool {
		_, isVar := unparen(a).(*Var)
		return isVar && w.eval(a).Kind == VBytes
	})
}
