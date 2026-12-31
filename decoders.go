package unmask

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// decoder takes a payload out of the text around it.
type decoder struct {
	name string
	run  func(text string) (out, detail string, ok bool)
}

// decoders take over from folding. Each may need the whole script: the key of a
// list, or what else is done with a variable, can be anywhere in it.
var decoders = slices.Concat(literalDecoders, []decoder{
	{name: "encoded-command", run: encodedVariable},
	{name: "base64", run: base64Variable},
	{name: "byte-array", run: byteArray},
})

// literalDecoders need no more than the statement the payload is in.
var literalDecoders = []decoder{
	{name: "encoded-command", run: encodedCommand},
	{name: "base64", run: base64Literal},
}

const inflateLimit = 4 << 20

// encParam is a parameter that begins with e, in quotes or not.
const encParam = `(?i)(?:^|[\s"'])(?:--|[-/\x{2013}-\x{2015}])(e[a-z]*)\\?["']?`

var (
	// encCmdRe is a parameter that may be -EncodedCommand, and its value.
	encCmdRe = regexp.MustCompile(encParam + `(?:\s+|\s*,\s*)\\?["']?([A-Za-z0-9+/=]{8,})`)
	// b64LitRe is a literal, and the quote behind it if it is not cut off.
	b64LitRe = regexp.MustCompile(`(?i)FromBase64String\(\s*(?:'([A-Za-z0-9+/=\s]+)('|$)|"([A-Za-z0-9+/=\s]+)("|$))\s*(?:\)|$)`)
	// wordRe is a word of a script.
	wordRe = regexp.MustCompile(`(?i)https?://|\b(?:(?:iex|iwr|irm)[\s(]|cmd(?:\.exe)?\s*/[ck]\b|(?:powershell|function|foreach|return)\b)|\$env:|\.(?:exe|dll|ps1|bat|com|net)\b|` +
		`\b(?:add|copy|get|import|invoke|new|out|read|remove|set|start|stop|test|write)-[a-z]{3}|` +
		// Names that a script looks up. With upper and lower case swapped they are none.
		`(?-i:\bAmsi[A-Z]|\bamsi[A-Z.]|System\.(?:Management|Reflection|Runtime|Diagnostics|Text|IO)\b|Virtual(?:Alloc|Protect)|GetProcAddress|LoadLibrary|Create(?:Remote)?Thread|WriteProcessMemory|\b(?:kernel32|ntdll)\b)`)
)

func printable(b []byte, min float64) bool {
	if len(b) == 0 {
		return false
	}
	ok := 0
	for _, c := range b {
		if c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c <= 0x7e) {
			ok++
		}
	}
	return float64(ok)/float64(len(b)) >= min
}

// unfinished decodes base64 that is cut off, as far as its bytes are whole.
func unfinished(s string) []byte {
	s = strings.TrimRight(s, "=")
	if len(s)%4 == 1 {
		s = s[:len(s)-1]
	}
	raw, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return raw
}

// isEncodedParam reports that PowerShell takes name for -EncodedCommand.
func isEncodedParam(name string) bool {
	name = strings.ToLower(name)
	return name == "ec" || name != "" && strings.HasPrefix("encodedcommand", name)
}

// encodedCommand decodes the first -EncodedCommand in text that is text. Any
// bytes make UTF-16, and often Chinese, so a command has to start in ASCII.
func encodedCommand(text string) (string, string, bool) {
	for _, m := range encCmdRe.FindAllStringSubmatchIndex(text, -1) {
		if !isEncodedParam(text[m[2]:m[3]]) {
			continue
		}
		last := strings.TrimSpace(text[m[5]:]) == ""
		if s, detail, ok := commandText(text[m[4]:m[5]], last); ok {
			return s, detail, true
		}
	}
	return "", "", false
}

// commandText decodes the value of an -EncodedCommand. If it is the last thing
// in the script it may be cut off.
func commandText(value string, last bool) (string, string, bool) {
	detail := "utf-16le"
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(raw)%2 != 0 {
		if !last {
			return "", "", false
		}
		detail = "cut off"
		raw = unfinished(value)
	}
	s := unmarked(utf16LE(raw))
	if last {
		s = strings.TrimSuffix(s, "\ufffd") // half a character
	}
	return s, detail, isText(s) && s[0] < utf8.RuneSelf
}

// base64Literal decodes the first base64 literal in text that is text, or
// compressed text.
func base64Literal(text string) (string, string, bool) {
	var literals []string
	for _, m := range b64LitRe.FindAllStringSubmatch(text, -1) {
		if m[2]+m[4] == "" { // the last one
			if s, kind, ok := firstText(text, literals, func(string) bool { return true }); ok {
				return s, kind, true
			}
			return cutText(text, m[1]+m[3])
		}
		literals = append(literals, m[1]+m[3])
	}
	return firstText(text, literals, func(string) bool { return true })
}

// firstText decodes the first of the base64 literals of a script that is text,
// or compressed text, and that suits.
func firstText(script string, literals []string, suits func(string) bool) (string, string, bool) {
	compressed := compresses(script)
	left := inflateLimit // what may still be inflated, in bytes
	for _, literal := range literals {
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(literal), ""))
		if err != nil || len(raw) == 0 {
			continue
		}
		if left > 0 && (compressed || bytes.HasPrefix(raw, gzipMark)) {
			inflated, kind, ok := inflate(raw, false)
			if s := unmarked(string(inflated)); ok && suits(s) {
				return s, kind, true
			}
			left -= max(len(inflated), 4<<10) // to start costs something too
		}
		if looksUTF16(raw) {
			if s := unmarked(utf16LE(raw)); isText(s) && suits(s) {
				return s, "utf-16le", true
			}
		}
		if s := unmarked(string(raw)); utf8.ValidString(s) && isText(s) && suits(s) {
			return s, "utf-8", true
		}
	}
	return "", "", false
}

func compresses(script string) bool {
	return strings.Contains(strings.ToLower(script), "compression")
}

// minCut is how many characters a literal that is cut off has to show. The
// start of a program or a key may be a few letters by chance.
const minCut = 8

// cutText is firstText for a literal that is cut off. The code that inflates it
// may be cut off too. A few bytes of text can be inflated, to something else, so
// that comes last here.
func cutText(script, literal string) (string, string, bool) {
	raw := unfinished(strings.Join(strings.Fields(literal), ""))
	if even := raw[:len(raw)&^1]; looksUTF16(even) {
		if s := strings.TrimSuffix(unmarked(utf16LE(even)), "\ufffd"); isText(s) && utf8.RuneCountInString(s) >= minCut {
			return s, "utf-16le, cut off", true
		}
	}
	// Letters that are xored are control characters in part, and the key may be
	// cut off.
	control := func(r rune) bool { return unicode.IsControl(r) && !unicode.IsSpace(r) }
	if s := unmarked(wholeRunes(raw)); utf8.ValidString(s) && isText(s) && !strings.ContainsFunc(s, control) && utf8.RuneCountInString(s) >= minCut {
		return s, "utf-8, cut off", true
	}
	if compresses(script) || bytes.HasPrefix(raw, gzipMark) {
		if out, kind, ok := inflate(raw, true); ok && len(out) >= 2*minCut {
			return unmarked(wholeRunes(out)), kind + ", cut off", true
		}
	}
	return "", "", false
}

// wholeRunes is b without a character that is cut off at its end.
func wholeRunes(b []byte) string {
	for i := len(b) - 1; i >= max(len(b)-utf8.UTFMax, 0); i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				b = b[:i]
			}
			break
		}
	}
	return string(b)
}

var gzipMark = []byte{0x1f, 0x8b}

// inflate returns what it read of raw even when ok is false. If raw is cut off,
// so may be what it holds.
func inflate(raw []byte, cut bool) ([]byte, string, bool) {
	try := func(r io.Reader) ([]byte, bool) {
		out, err := io.ReadAll(io.LimitReader(r, inflateLimit))
		if cut && errors.Is(err, io.ErrUnexpectedEOF) {
			err = nil
		}
		return out, err == nil && len(out) > 0 && printable(out, 0.85)
	}
	if len(raw) > 2 && bytes.HasPrefix(raw, gzipMark) {
		if zr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
			out, ok := try(zr)
			return out, "gzip", ok
		}
	}
	out, ok := try(flate.NewReader(bytes.NewReader(raw)))
	return out, "deflate", ok
}

// unmarked is s without a byte order mark and the NULs that end a C string.
func unmarked(s string) string {
	return strings.TrimRight(strings.TrimPrefix(s, "\ufeff"), "\x00")
}

// isText reports that nearly all of s can be printed, in any script.
func isText(s string) bool {
	n, ok := 0, 0
	for _, r := range s {
		n++
		if unicode.IsSpace(r) || unicode.IsPrint(r) && r != utf8.RuneError {
			ok++
		}
	}
	return n > 0 && ok*10 >= n*9
}

func looksUTF16(b []byte) bool {
	if len(b) < 4 || len(b)%2 != 0 {
		return false
	}
	zeros := 0
	for i := 1; i < len(b); i += 2 {
		if b[i] == 0 {
			zeros++
		}
	}
	return float64(zeros)/float64(len(b)/2) >= 0.4
}

func utf16LE(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// likeScript reports that s has a word of a script in it, and no control
// characters, which text xored with a wrong key hardly ever lacks.
func likeScript(s string) bool {
	return wordRe.MatchString(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && !unicode.IsSpace(r) })
}
