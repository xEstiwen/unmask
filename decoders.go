package unmask

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"regexp"
	"slices"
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
	// makesRe is a -bxor with its key, or what makes characters of numbers with
	// the start of a number, or of a call, that it is applied to.
	makesRe = regexp.MustCompile(`(?i)-bxor(?:\s*\(?\s*['"]?(0x[0-9a-f]+|\d+)\b)?|` +
		`(?:\[\s*(?:system\.)?char\s*(?:\[\s*\]\s*)?\]|-as\s*['"]?(?:system\.)?char\b|::ToChar\b|::ChrW?\b|\.Get(?:String|Chars)\b)` +
		`(?:[\s(@]*(?:\[[\w.\s]+(?:\[\s*\]\s*)?\][\s(@]*)*(\d)|(\s*\(\s*[a-z_]))?`)
	// joinRe is a -join that puts nothing in between.
	joinRe = regexp.MustCompile(`(?i)-join\s*(?:''|""|[(\[])|::join\(\s*(?:''|"")`)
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

// byteArray decodes the longest list of small numbers that is made into text.
//
// What does that is looked for in the list's own pipeline and right in front of
// the list. When nothing is there, it may be in a function or in a later
// statement: then all of the text counts that is no other list's. A -bxor gives
// the key; a key that is no number, or two that differ, leave the list alone.
//
// A script cut off in the list or in its pipeline may lack all that, but one
// that joins something is likely to have joined this. As there may have been a
// key, the list is then decoded only if it reads like a script.
func byteArray(text string) (string, string, bool) {
	lists := arrayRe.FindAllStringIndex(text, -1)
	if lists == nil {
		return "", "", false
	}
	own := make([]making, len(lists))
	for i, l := range lists {
		own[i].list = text[l[0]:l[1]]
	}
	var others making
	next, end := 0, 0 // the first list not passed, and where the pipeline of the one before it ends
	for _, m := range makesRe.FindAllStringSubmatchIndex(text, -1) {
		for ; next < len(lists) && lists[next][0] < m[0]; next++ {
			to := len(text)
			if next+1 < len(lists) {
				to = lists[next+1][0]
			}
			end = pipelineEnd(text[:to], lists[next][1])
		}
		switch {
		case m[4] >= 0 && next < len(lists) && lists[next][0] == m[4]:
			own[next].add(text, m)
		case m[4] >= 0: // a single character
		case m[0] < end:
			own[next-1].add(text, m)
		default:
			others.add(text, m)
		}
	}

	if i := len(own) - 1; cutOff(text) && pipelineEnd(text, lists[i][1]) == len(text) {
		own[i].cut = true
		own[i].chars = own[i].chars || joinRe.MatchString(text)
	}

	slices.SortStableFunc(own, func(a, b making) int { return len(b.list) - len(a.list) })
	for _, by := range own {
		if !by.keyed && (!by.chars || by.call) {
			by.chars = by.chars || others.chars
			by.keyed, by.unknown, by.key = others.keyed, others.unknown, others.key
		}
		if !by.chars && !by.keyed || by.unknown {
			continue
		}
		s, ok := listText(by.list, by.key)
		if by.cut && !by.keyed {
			// 11 may be what is left of 116: half a number is a control character.
			s = strings.TrimRightFunc(s, unicode.IsControl)
			ok = ok && likeScript(s)
		}
		if ok {
			if by.keyed {
				return s, fmt.Sprintf("xor 0x%02x", by.key), true
			}
			return s, "no key", true
		}
	}
	return "", "", false
}

// making is what is done with a list of numbers.
type making struct {
	list    string
	chars   bool // they are made characters
	call    bool // or what a function returns for them is
	cut     bool // the text ends before all of it is known
	keyed   bool
	unknown bool // the key is
	key     int
}

// add notes the match m of makesRe in text.
func (by *making) add(text string, m []int) {
	if !strings.EqualFold(text[m[0]:min(m[0]+5, m[1])], "-bxor") {
		by.chars = true
		by.call = by.call || m[6] >= 0
		return
	}
	n, ok := 0, false
	if m[2] >= 0 && (m[3] < len(text) || !cutOff(text)) {
		n, ok = parseNumber(text[m[2]:m[3]])
	}
	by.unknown = by.unknown || !ok || n > 255 || by.keyed && n != by.key
	by.keyed, by.key = true, n
}

// pipelineEnd is where the pipeline that goes on at from ends: at the first
// semicolon or line end that is in no bracket opened since.
func pipelineEnd(text string, from int) int {
	depth, least := 0, 0
	for i := from; i < len(text); i++ {
		switch text[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			least = min(least, depth)
		case ';', '\n':
			if depth == least && (text[i] == ';' || !strings.HasSuffix(strings.TrimRight(text[from:i], " \t\r"), "|")) {
				return i
			}
		}
	}
	return len(text)
}

// cutOff reports that text ends inside brackets.
func cutOff(text string) bool {
	return strings.Count(text, "(")+strings.Count(text, "{") > strings.Count(text, ")")+strings.Count(text, "}")
}

// likeScript reports that s has words with blanks in between, and no control
// characters, which xoring a script with a key hardly ever leaves.
func likeScript(s string) bool {
	letters := 0
	for _, r := range s {
		if unicode.IsControl(r) && !unicode.IsSpace(r) {
			return false
		}
		if unicode.IsLetter(r) {
			letters++
		}
	}
	return strings.Contains(s, " ") && letters*2 >= len(s)
}

// listText is the text that the numbers of list, xored with key, stand for.
func listText(list string, key int) (string, bool) {
	var raw []byte
	for f := range strings.SplitSeq(list, ",") {
		n, ok := parseNumber(strings.TrimSpace(f))
		if !ok || n > 255 {
			return "", false
		}
		raw = append(raw, byte(n)^byte(key)) //nolint:gosec // n and key are checked to be at most 255
	}
	s := unmarked(string(raw))
	return s, len(s) >= 4 && printable([]byte(s), 0.9)
}
