package unmask

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const inflateLimit = 4 << 20

var (
	charRe   = regexp.MustCompile(`(?i)\[char\]\s*(0x[0-9a-f]+|\d+)`)
	encCmdRe = regexp.MustCompile(`(?i)(?:^|\s)-e(?:c|nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{8,})`)
	b64LitRe = regexp.MustCompile(`(?i)FromBase64String\(\s*(?:'([A-Za-z0-9+/=\s]+)'|"([A-Za-z0-9+/=\s]+)")\s*\)`)
	arrayRe  = regexp.MustCompile(`(?i)\b(?:0x[0-9a-f]{1,2}|\d{1,3})(?:\s*,\s*(?:0x[0-9a-f]{1,2}|\d{1,3})){3,}`)
	bxorRe   = regexp.MustCompile(`(?i)-bxor(?:\s*\(?\s*(0x[0-9a-f]+|\d+)\b)?`)
	// arrayHint is what makes characters of numbers.
	arrayHint = regexp.MustCompile(`(?i)-bxor|\[\s*(?:system\.)?char\b|-as\s*['"]?(?:system\.)?char\b|::ToChar\b|::ChrW?\b|\.Get(?:String|Chars)\b`)
)

func parseNumber(s string) (int, bool) {
	n, err := strconv.ParseInt(strings.ToLower(s), 0, 32)
	return int(n), err == nil && n >= 0
}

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

func quote(r rune) string {
	if r == '\'' {
		return "''"
	}
	return string(r)
}

func charCodes(text string) (string, string, bool) {
	changed := false
	out := charRe.ReplaceAllStringFunc(text, func(m string) string {
		n, ok := parseNumber(charRe.FindStringSubmatch(m)[1])
		if !ok || n == 0 || n > unicode.MaxRune || (n >= 0xd800 && n <= 0xdfff) {
			return m
		}
		changed = true
		return "'" + quote(rune(n)) + "'" //nolint:gosec // n is bounded by the checks above
	})
	return out, "", changed
}

func concat(text string) (string, string, bool) {
	out := stripBackticks(text)
	// Joining strings inside a string may bring others together, but hardly
	// more than a few times.
	for range 8 {
		next := joinStrings(joinStrings(out, '\''), '"')
		if next == out {
			break
		}
		out = next
	}
	return out, "", out != text
}

// joinStrings joins the strings in the quotes q that have nothing but a + in
// between. Text may be cut off at either end, so what looks like a string may
// be what stands between two: its closing quote is tried as an opening one.
func joinStrings(text string, q byte) string {
	var b strings.Builder
	done := 0 // text up to here is in b
	for i := 0; i < len(text); {
		if text[i] != q {
			i++
			continue
		}
		end := stringEnd(text, i)
		if end < 0 {
			i++
			continue
		}
		for {
			next := skipSpace(text, end+1)
			if next == len(text) || text[next] != '+' {
				break
			}
			next = skipSpace(text, next+1)
			if next == len(text) || text[next] != q {
				break
			}
			e := stringEnd(text, next)
			if e < 0 {
				break
			}
			b.WriteString(text[done:end])
			done, end = next+1, e
		}
		i = end
	}
	if done == 0 {
		return text
	}
	b.WriteString(text[done:])
	return b.String()
}

// stringEnd is the index of the quote that closes the string opened at i, or
// -1. Two single quotes in a string are one, unless no other quote is left to
// close it. A double-quoted string with a backtick in it is not taken.
func stringEnd(text string, i int) int {
	if text[i] == '"' {
		end := strings.IndexAny(text[i+1:], "\"`")
		if end < 0 || text[i+1+end] == '`' {
			return -1
		}
		return i + 1 + end
	}
	pair := -1
	for i++; i < len(text); i++ {
		if text[i] != '\'' {
			continue
		}
		if i+1 == len(text) || text[i+1] != '\'' {
			return i
		}
		pair = i
		i++
	}
	return pair
}

func skipSpace(text string, i int) int {
	for i < len(text) && strings.IndexByte(" \t\r\n\f", text[i]) >= 0 {
		i++
	}
	return i
}

// stripBackticks removes PowerShell's escape character in front of letters.
// Inside double quotes the real escapes (`n, `t, ...) are kept.
func stripBackticks(s string) string {
	if !strings.Contains(s, "`") {
		return s
	}
	const escapes = "ntrabfv0e"
	var b strings.Builder
	rs := []rune(s)
	inSingle, inDouble := false, false
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case c == '`' && !inSingle && i+1 < len(rs) && unicode.IsLetter(rs[i+1]):
			if !inDouble || !strings.ContainsRune(escapes, unicode.ToLower(rs[i+1])) {
				continue
			}
		}
		b.WriteRune(c)
	}
	return b.String()
}

// encodedCommand decodes the first -EncodedCommand in text that is text. Any
// bytes make UTF-16, and often Chinese, so a command has to start in ASCII.
func encodedCommand(text string) (string, string, bool) {
	for _, m := range encCmdRe.FindAllStringSubmatch(text, -1) {
		raw, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil || len(raw)%2 != 0 {
			continue
		}
		if s := unmarked(utf16LE(raw)); isText(s) && s[0] < utf8.RuneSelf {
			return s, "utf-16le", true
		}
	}
	return "", "", false
}

// base64Literal decodes the first base64 literal in text that is text, or
// compressed text.
func base64Literal(text string) (string, string, bool) {
	left := 0 // what may still be inflated, in bytes
	if strings.Contains(strings.ToLower(text), "compression") {
		left = inflateLimit
	}
	for _, m := range b64LitRe.FindAllStringSubmatch(text, -1) {
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(m[1]+m[2]), ""))
		if err != nil || len(raw) == 0 {
			continue
		}
		if left > 0 {
			inflated, kind, ok := inflate(raw)
			if ok {
				return unmarked(string(inflated)), kind, true
			}
			left -= max(len(inflated), 4<<10) // to start costs something too
		}
		if looksUTF16(raw) {
			if s := unmarked(utf16LE(raw)); isText(s) {
				return s, "utf-16le", true
			}
		}
		if s := unmarked(string(raw)); utf8.ValidString(s) && isText(s) {
			return s, "utf-8", true
		}
	}
	return "", "", false
}

// inflate returns what it read of raw even when ok is false.
func inflate(raw []byte) ([]byte, string, bool) {
	try := func(r io.Reader) ([]byte, bool) {
		out, err := io.ReadAll(io.LimitReader(r, inflateLimit))
		return out, err == nil && len(out) > 0 && printable(out, 0.85)
	}
	if len(raw) > 2 && raw[0] == 0x1f && raw[1] == 0x8b {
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

// byteArray decodes the longest list of small numbers in a text that makes
// characters of numbers. Without the key, or with more than one to choose
// from, what they stand for is not known.
func byteArray(text string) (string, string, bool) {
	if !arrayHint.MatchString(text) {
		return "", "", false
	}
	best := ""
	for _, m := range arrayRe.FindAllString(text, -1) {
		if len(m) > len(best) {
			best = m
		}
	}
	if best == "" {
		return "", "", false
	}

	key, detail := 0, "no key"
	for i, k := range bxorRe.FindAllStringSubmatch(text, -1) {
		n, ok := parseNumber(k[1])
		if !ok || n > 255 || i > 0 && n != key {
			return "", "", false
		}
		key, detail = n, fmt.Sprintf("xor 0x%02x", n)
	}

	var raw []byte
	for _, f := range strings.Split(best, ",") {
		n, ok := parseNumber(strings.TrimSpace(f))
		if !ok || n > 255 {
			return "", "", false
		}
		raw = append(raw, byte(n)^byte(key)) //nolint:gosec // n and key are checked to be at most 255
	}
	s := unmarked(string(raw))
	if len(raw) < 4 || !printable([]byte(s), 0.9) {
		return "", "", false
	}
	return s, detail, true
}
