package ps

import (
	"strings"
	"unicode/utf8"
)

// VKind is the kind of a Value. The set is open: kinds such as hashtables
// are added when a technique needs them.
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
	VArray    // A; never contains an Unknown. I is 1 for an array of characters or numbers ([char[]]), not of objects
	VTypeName // S is the canonical name, or the name as written when it is not a modelled type; see canonType
	VMatch    // S: a regular expression match, an object that converts to the text it matched
	VMatches  // A holds VMatch values: a MatchCollection, which is enumerated like an array but is none
	VBytes    // S: a byte array, one byte of S an element. See bytes.go
	VEncoding // S: a text encoding, by the name it has here
	VEnum     // S: a value of an enumeration, by its name in lower case
	VStream   // S: the bytes that reading it gives, I: which stream it is, or reads from
	VReader   // S: the text that a StreamReader has to give, I: the stream it reads from
)

var vkindNames = [...]string{"Unknown", "Null", "Bool", "Int", "Char", "Str", "Array", "TypeName", "Match", "Matches", "Bytes", "Encoding", "Enum", "Stream", "Reader"}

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
func scalarsV(a []Value) Value { return Value{Kind: VArray, A: a, I: 1} }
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

// accelerators are the PowerShell type accelerators modelled here, with
// their canonical names. An accelerator takes no "System." prefix:
// [System.Int] is not a type.
var accelerators = map[string]string{
	"string": "string", "char": "char", "int": "int", "long": "long",
	"short": "short", "byte": "byte", "bool": "bool", "object": "object",
	"array": "array", "type": "type", "scriptblock": "scriptblock",
	"regex": "regex",
}

// systemTypes are .NET types modelled here, by full lower-case name, with
// their canonical names.
var systemTypes = map[string]string{
	"system.string": "string", "system.char": "char",
	"system.int16": "short", "system.int32": "int", "system.int64": "long",
	"system.byte": "byte", "system.boolean": "bool", "system.object": "object",
	"system.array": "array", "system.type": "type",
	"system.convert": "convert", "system.math": "math", "system.environment": "environment",
	"system.text.encoding":                     "text.encoding",
	"system.text.utf8encoding":                 "text.utf8encoding",
	"system.text.asciiencoding":                "text.asciiencoding",
	"system.text.unicodeencoding":              "text.unicodeencoding",
	"system.text.utf32encoding":                "text.utf32encoding",
	"system.io.memorystream":                   "io.memorystream",
	"system.io.streamreader":                   "io.streamreader",
	"system.io.compression.gzipstream":         "io.compression.gzipstream",
	"system.io.compression.deflatestream":      "io.compression.deflatestream",
	"system.io.compression.compressionmode":    "io.compression.compressionmode",
	"system.management.automation.scriptblock": "scriptblock",
	"system.text.regularexpressions.regex":     "regex",
}

// canonType resolves a type name the way PowerShell does, case-insensitively:
// an accelerator, else a full name, else the name with "System." in
// front. [System.String], [String] and [string] are all "string",
// [Int32] is "int", [Char[]] is "char[]". A name that does not resolve
// to a modelled type is returned as written, without spaces, and no
// operation models it.
func canonType(name string) string {
	c, _ := resolveType(name)
	return c
}

// noSuchType reports a type that may not exist: PowerShell throws where one
// that does not is used, so nothing computed from it has a value.
func noSuchType(v Value) bool {
	if v.Kind != VTypeName {
		return false
	}
	_, ok := resolveType(v.S)
	return !ok
}

func resolveType(name string) (canon string, ok bool) {
	written := strings.Join(strings.Fields(name), "")
	base, suffix := strings.ToLower(written), ""
	if b, ok := strings.CutSuffix(base, "[]"); ok {
		base, suffix = b, "[]"
	}
	if c, ok := accelerators[base]; ok {
		return c + suffix, true
	}
	if c, ok := systemTypes[base]; ok {
		return c + suffix, true
	}
	if c, ok := systemTypes["system."+base]; ok {
		return c + suffix, true
	}
	return written, false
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

// oneChar reports s as a single UTF-16 code unit, looking at no more than
// one character's bytes.
func oneChar(s string) (rune, bool) {
	if len(s) == 0 || len(s) > utf8.UTFMax {
		return 0, false
	}
	r, n := utf8.DecodeRuneInString(s)
	if n != len(s) || r == utf8.RuneError && n == 1 || r > 0xFFFF { // n == 1: an invalid byte
		return 0, false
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
