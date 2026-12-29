package ps

import (
	"strings"
	"unicode/utf8"
)

// VKind is the kind of a Value. The set is open: kinds such as bytes or
// hashtables are added when a technique needs them.
type VKind int

const (
	// VUnknown is anything not modelled exactly: an unmodelled construct,
	// an exceeded budget, or a value that depends on either. The zero Value
	// is Unknown.
	VUnknown VKind = iota
	VNull
	VBool     // I is 0 or 1
	VInt      // I
	VChar     // I is the UTF-16 code unit, S the character as a string
	VStr      // S
	VArray    // A; never contains an Unknown
	VTypeName // S is the canonical name, see canonType
)

var vkindNames = [...]string{"Unknown", "Null", "Bool", "Int", "Char", "Str", "Array", "TypeName"}

func (k VKind) String() string {
	if k >= 0 && int(k) < len(vkindNames) {
		return vkindNames[k]
	}
	return "VKind(?)"
}

// Value is the result of evaluating a node. Which fields are set depends
// on Kind (see the VKind constants).
type Value struct {
	Kind VKind
	S    string
	I    int64
	A    []Value
}

var (
	unknown = Value{}
	nullV   = Value{Kind: VNull}
)

func strV(s string) Value      { return Value{Kind: VStr, S: s} }
func intV(i int64) Value       { return Value{Kind: VInt, I: i} }
func arrV(a []Value) Value     { return Value{Kind: VArray, A: a} }
func typeV(name string) Value  { return Value{Kind: VTypeName, S: name} }
func charV(r rune) Value       { return Value{Kind: VChar, I: int64(r), S: string(r)} }
func isUnknown(v Value) bool   { return v.Kind == VUnknown }
func isSurrogate(r int64) bool { return r >= 0xD800 && r <= 0xDFFF }

// charFromCode is [char]n: a UTF-16 code unit. Lone surrogates have no
// UTF-8 form, so they are not modelled.
func charFromCode(n int64) Value {
	if n < 0 || n > 0xFFFF || isSurrogate(n) {
		return unknown
	}
	return charV(rune(n))
}

// typeAliases maps names that denote the same type to one spelling.
var typeAliases = map[string]string{
	"int32":   "int",
	"int64":   "long",
	"boolean": "bool",
}

// canonType normalises a type name the way PowerShell resolves it: case
// folded, spaces dropped, the "System." prefix optional, and a few
// accelerator aliases unified. [System.String] and [string] are both
// "string"; [Char[]] is "char[]".
func canonType(name string) string {
	n := strings.ToLower(strings.Join(strings.Fields(name), ""))
	n = strings.TrimPrefix(n, "system.")
	base, suffix := n, ""
	if strings.HasSuffix(base, "[]") {
		base, suffix = base[:len(base)-2], "[]"
	}
	if a, ok := typeAliases[base]; ok {
		base = a
	}
	return base + suffix
}

// chars returns s as UTF-16 code units, which is how .NET indexes and
// measures strings. A character outside the BMP is two code units that a
// Go rune cannot hold apart, so such strings are not modelled.
func chars(s string) ([]rune, bool) {
	r := []rune(s)
	for _, c := range r {
		if c > 0xFFFF {
			return nil, false
		}
	}
	return r, true
}

// utf16Len is .NET's String.Length.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xFFFF {
			n++
		}
	}
	return n
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func bmpOnly(s string) bool {
	for _, r := range s {
		if r > 0xFFFF {
			return false
		}
	}
	return true
}
