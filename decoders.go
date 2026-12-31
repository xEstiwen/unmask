package unmask

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"errors"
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

const (
	inflateLimit = 4 << 20
	unknown      = -1 // a key that is not one number
)

// toChars is an expression for what makes characters of numbers.
const toChars = `(?i)(?:\[\s*(?:system\.)?char\s*(?:\[\s*\]\s*)?\]|-as\s*['"]?(?:system\.)?char\b|::ToChar\b|::ChrW?\b|\.Get(?:String|Chars)\b)`

// operand is an expression for the end of a value that may be calculated with.
const operand = `(?:\$(?:[\w:]+|\{[\w:]+\})(?:\.\w+)*|[\])])`

// encParam is a parameter that begins with e, in quotes or not.
const encParam = `(?i)(?:^|[\s"'])(?:--|[-/\x{2013}-\x{2015}])(e[a-z]*)\\?["']?`

var (
	// encCmdRe is a parameter that may be -EncodedCommand, and its value.
	encCmdRe = regexp.MustCompile(encParam + `(?:\s+|\s*,\s*)\\?["']?([A-Za-z0-9+/=]{8,})`)
	// b64LitRe is a literal, and the quote behind it if it is not cut off.
	b64LitRe = regexp.MustCompile(`(?i)FromBase64String\(\s*(?:'([A-Za-z0-9+/=\s]+)('|$)|"([A-Za-z0-9+/=\s]+)("|$))\s*(?:\)|$)`)
	// arrayRe is a list of numbers, and the brackets closed right behind it.
	arrayRe = regexp.MustCompile(`(?i)\b(?:0x[0-9a-f]{1,2}|\d{1,3})(?:\s*,\s*(?:0x[0-9a-f]{1,2}|\d{1,3})\b){3,}()(?:\s*\))*`)
	// halfRe is a last number that may lack a digit.
	halfRe = regexp.MustCompile(`(?i),\s*(?:0x[0-9a-f]?|1?\d|2[0-5])$`)
	// conversionRe makes characters of more than one written-out number, and
	// frontRe of what follows the text.
	conversionRe = regexp.MustCompile(`(` + toChars + `)(?:[\s(]*[^\s(\d]|$)`)
	frontRe      = regexp.MustCompile(toChars + `[\s(@]*(?:\[[\w.\s]+(?:\[\s*\]\s*)?\][\s(@]*)*$`)
	// xorRe is a -bxor, with its key if that is a number and nothing more.
	xorRe      = regexp.MustCompile(`(?i)-bxor(?:\s*\(?\s*['"]?(0x[0-9a-f]+|\d+)(?:['"]\s*$|['"]?\s*(?:[)};|\n]|-as\b)))?`)
	assignRe   = regexp.MustCompile(`\$\w+\s*=[^;\n]*\s*$`)
	variableRe = regexp.MustCompile(`\$\w+`)
	// orderRe goes through a list backwards.
	orderRe = regexp.MustCompile(`\.\.\s*(?:-|0\b)|-\d+\s*\.\.`)
	// changeRe is a sign that changes bytes, other than -bxor and what mathRe
	// finds: in C# also a ^.
	changeRe = regexp.MustCompile(`(?i)-b(?:and|or|not)\b|-sh[lr]\b|` +
		operand + `\s*(?:[-*/%]=|--(?:\W|$)|\+=\s*(?:0x|1\d|[2-9]))|--\s*\$|\]\s*\+[+=]|` +
		`[\])]\s*\^|\^=|\w\s*\^\s*\d|\b\d+\s*\^\s*\w+\[`)
	// mathRe is a sign between operands, once castRe and lastRe have taken out
	// what stands in the way: types, the + in front of a character, and the 1
	// taken from a length.
	mathRe = regexp.MustCompile(`(?i)` + operand + `\s*[-+*/%]\s*(?:-\s*)?(?:[\d$(]|['"](?:0x[0-9a-f]+|\d+)['"])|\d\s*[-+*/%]\s*[$(]`)
	castRe = regexp.MustCompile(`(?i)\+[\s(]*\[\s*(?:system\.)?char\s*\]|(^|[^\w\]}$])\[\s*[a-z][\w.]*\s*(?:\[\s*\]\s*)?\]`)
	lastRe = regexp.MustCompile(`(?i)(\.(?:length|count)\s*\)?)\s*-\s*1\b`)
	// addRe adds to a variable, which only counts unless that is a character
	// itself: loopRe gives a variable each element of a list, and may name it.
	addRe  = regexp.MustCompile(`(?i)\$\{?(?:\w+:)?(\w+)\}?\s*\+[+=]|\+\+\s*\$(\w+)`)
	loopRe = regexp.MustCompile(`(?i)\bforeach\s*\(\s*\$(\w+)\s+in\b[\s\w.(@[\]]*(?:\$(\w+))?|\$(\w+)\s*=\s*(?:\[\w+\]\s*)?\$(?:(_|psitem)\b|(\w+)\s*\[)`)
	// partRe is a variable, or what ends a statement.
	partRe = regexp.MustCompile(`\$\{?(?:\w+:)?(\w+)|[;\n]`)
	// wordRe is a word of a script.
	wordRe = regexp.MustCompile(`(?i)https?://|\b(?:(?:iex|iwr|irm)[\s(]|cmd(?:\.exe)?\s*/[ck]\b|(?:powershell|function|foreach|return)\b)|\$env:|\.(?:exe|dll|ps1|bat|com|net)\b|` +
		`\b(?:add|copy|get|import|invoke|new|out|read|remove|set|start|stop|test|write)-[a-z]{3}|` +
		// Names that a script looks up. With upper and lower case swapped they are none.
		`(?-i:\bAmsi[A-Z]|\bamsi[A-Z.]|System\.(?:Management|Reflection|Runtime|Diagnostics|Text|IO)\b|Virtual(?:Alloc|Protect)|GetProcAddress|LoadLibrary|Create(?:Remote)?Thread|WriteProcessMemory|\b(?:kernel32|ntdll)\b)`)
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

// byteArray decodes the longest list of small numbers that is text.
//
// What is done with a list stands in its pipeline or right in front of it, else
// in the statements and blocks that go through the variable it is assigned to: a
// -bxor with a number is the key, and a conversion of its elements to characters
// means no key if no other code changes any. In any other case, when something is
// turned round, and when the script is cut off, the list is decoded, plain or with
// the one key found elsewhere, only if that reads like a script. A list xored with
// anything but one number is left alone.
func byteArray(text string) (string, string, bool) {
	lists, rest := numberLists(text)
	slices.SortStableFunc(lists, func(a, b numberList) int { return len(b.numbers) - len(a.numbers) })
	for _, l := range lists {
		all := l.use
		all.add(rest)
		sure := !l.math && (l.key != 0 || l.chars && all.key == 0 && !all.math)
		for _, key := range []int{l.key, all.key} {
			if s, detail, ok := listText(l.numbers, key); ok && (sure || likeScript(s)) {
				return s, detail, true
			}
		}
	}
	return "", "", false
}

// numberList is a list of numbers, and what is done with it.
type numberList struct {
	numbers string
	name    string // the variable it is assigned to
	use
}

// use is what some code does with numbers.
type use struct {
	chars bool // makes characters of them
	math  bool // changes them, or may, other than by -bxor
	key   int  // xors them with this, if not 0
}

func (u *use) add(v use) {
	u.chars = u.chars || v.chars
	u.math = u.math || v.math
	if u.key == 0 {
		u.key = v.key
	} else if v.key != 0 && v.key != u.key {
		u.key = unknown
	}
}

// elements tells of a variable that is given each element of a list which one
// the list is in: "" if in none, and "_" if it is given $_.
type elements map[string]string

// follow adds the variables of code.
func (from elements) follow(code string) {
	if !containsWord(code, "foreach", "=") {
		return
	}
	for _, m := range loopRe.FindAllStringSubmatch(code, -1) {
		from[strings.ToLower(m[1]+m[3])] = strings.ToLower(m[2] + m[4] + m[5])
	}
}

// converted are the variables that code makes characters of, and those that
// their elements are from.
func (from elements) converted(code string) map[string]bool {
	if !containsWord(code, "char", "chr", ".getstring") {
		return nil
	}
	conversions := conversionRe.FindAllStringSubmatchIndex(code, -1)
	if conversions == nil {
		return nil
	}
	names := map[string]bool{}
	parts := partRe.FindAllStringSubmatchIndex(code, -1)
	next := 0
	for _, at := range conversions {
		for next < len(parts) && parts[next][0] < at[3] {
			next++
		}
		i := next
		if strings.Contains(strings.ToLower(code[max(at[2]-8, 0):at[3]]), "-as") { // stands behind
			if i--; i > 0 && code[parts[i][0]-1] == '[' { // an index
				i--
			}
		}
		if i >= 0 && i < len(parts) && parts[i][2] >= 0 {
			name := strings.ToLower(code[parts[i][2]:parts[i][3]])
			names[name] = true
			if list, ok := from[name]; ok {
				names[list] = true
			}
		}
	}
	return names
}

// useIn is what code does, but for the characters that it makes.
func useIn(code string, from elements) use {
	u := use{math: changes(code, from)}
	if !containsWord(code, "-bxor") {
		return u
	}
	for _, m := range xorRe.FindAllStringSubmatch(code, -1) {
		key, ok := parseNumber(m[1])
		if !ok || key == 0 || key > 255 {
			key = unknown
		}
		u.add(use{key: key})
	}
	return u
}

// changes reports that code may work out other bytes from bytes, or put them in
// another order, in any way but by -bxor. To count, and to put characters
// together, is no change.
func changes(code string, from elements) bool {
	if reorders(code) || containsWord(code, "crypt", "transform", "math]::", "::add(", "::subtract(", "::multiply(", "::divide(", "::xor(") {
		return true
	}
	if !strings.ContainsAny(code, "+-*/%^") {
		return false
	}
	if changeRe.MatchString(code) {
		return true
	}
	for _, m := range addRe.FindAllStringSubmatch(code, -1) {
		name := strings.ToLower(m[1] + m[2])
		if _, ok := from[name]; ok || name == "_" {
			return true
		}
	}
	return mathRe.MatchString(castRe.ReplaceAllString(lastRe.ReplaceAllString(code, "$1"), "$1"))
}

// reorders reports that code may put characters in another order.
func reorders(code string) bool {
	return containsWord(code, "reverse", "righttoleft", "-descending") || strings.Contains(code, "..") && orderRe.MatchString(code)
}

// containsWord reports that one of words, in lower case, is in code.
func containsWord(code string, words ...string) bool {
	code = strings.ToLower(code)
	return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(code, word) })
}

// numberLists returns the lists of numbers in text, and what is done in the
// code that is in no list's pipeline.
func numberLists(text string) (lists []numberList, rest use) {
	cut := strings.Count(text, "(")+strings.Count(text, "{") > strings.Count(text, ")")+strings.Count(text, "}")
	named := uses{}
	var others strings.Builder // text without the lists and their pipelines
	done := 0
	for _, at := range arrayRe.FindAllStringSubmatchIndex(text, -1) {
		l := numberList{numbers: text[at[0]:at[2]]}
		if at[1] == len(text) || cut && at[1] == at[2] {
			l.numbers = halfRe.ReplaceAllString(l.numbers, "")
		}
		front := text[max(done, at[0]-64):at[0]]
		l.name = strings.ToLower(strings.TrimPrefix(variableRe.FindString(assignRe.FindString(front)), "$"))
		named[l.name] = &use{}
		others.WriteString(text[done:at[0]])
		done = pipelineEnd(text, at[1])
		pipeline, from := text[at[1]:done], elements{}
		from.follow(front)
		from.follow(pipeline)
		l.use = useIn(pipeline, from)
		made := from.converted(pipeline)
		l.chars = made["_"] || made["psitem"] || made[""] || frontRe.MatchString(front)
		lists = append(lists, l)
	}
	if lists == nil {
		return nil, use{}
	}
	others.WriteString(text[done:])
	rest = named.read(others.String())

	// What is missing may calculate, and what turns text round may do it to any.
	doubt := cut || reorders(others.String())
	for i := range lists {
		l := &lists[i]
		if l.use == (use{}) {
			l.use = *named[l.name]
		}
		l.math = l.math || named[l.name].math || doubt
	}
	return lists, rest
}

// uses is what is done with each variable that has a list.
type uses map[string]*use

// read adds what the statements of code that name a variable do, with the
// blocks that they open behind the name, and returns what all of them do.
func (named uses) read(code string) (rest use) {
	type block struct {
		name  string
		depth int // of the braces in it
	}
	var blocks []block
	depth, from := 0, elements{}
	last := "" // the variable that the statement before names
	for statement := range strings.SplitAfterSeq(strings.ReplaceAll(code, "\n", ";"), ";") {
		from.follow(statement)
		u := useIn(statement, from)
		rest.add(u)
		made := from.converted(statement)
		add := func(name string) {
			u.chars = made[name] || made["_"] || made["psitem"]
			named[name].add(u)
		}
		if len(blocks) > 0 {
			add(blocks[len(blocks)-1].name)
		}
		if s := strings.TrimSpace(statement); strings.HasPrefix(s, "{") && last != "" {
			add(last)
		} else if s != ";" && s != "" {
			last = ""
		}
		behind := statement
		for _, at := range variableRe.FindAllStringIndex(statement, -1) {
			name := strings.ToLower(statement[at[0]+1 : at[1]])
			if named[name] == nil {
				name = from[name]
			}
			if named[name] != nil && name != "" {
				add(name)
				last, behind = name, statement[at[1]:]
			}
		}
		depth += strings.Count(statement, "{") - strings.Count(statement, "}")
		for len(blocks) > 0 && depth < blocks[len(blocks)-1].depth {
			blocks = blocks[:len(blocks)-1]
		}
		if open := strings.Count(behind, "{") - strings.Count(behind, "}"); open > 0 && last != "" {
			blocks = append(blocks, block{last, depth - open + 1})
		}
	}
	return rest
}

// pipelineEnd is where the pipeline that goes on at from ends: at a semicolon
// or line end in no bracket opened since, or at the next list.
func pipelineEnd(text string, from int) int {
	if next := arrayRe.FindStringIndex(text[from:]); next != nil {
		text = text[:from+next[0]]
	}
	depth := 0
	for i := from; i < len(text); i++ {
		switch c := text[i]; c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth = max(depth-1, 0)
		case ';', '\n':
			if depth == 0 && (c == ';' || !strings.HasSuffix(strings.TrimRight(text[from:i], " \t\r"), "|")) {
				return i
			}
		}
	}
	return len(text)
}

// likeScript reports that s has a word of a script in it, and no control
// characters, which text xored with a wrong key hardly ever lacks.
func likeScript(s string) bool {
	return wordRe.MatchString(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && !unicode.IsSpace(r) })
}

// listText is the text that the numbers of list, xored with key, stand for.
func listText(list string, key int) (text, detail string, ok bool) {
	var raw []byte
	for f := range strings.SplitSeq(list, ",") {
		n, ok := parseNumber(strings.TrimSpace(f))
		if !ok || n > 255 || key == unknown {
			return "", "", false
		}
		raw = append(raw, byte(n)^byte(key)) //nolint:gosec // n and key are checked to be at most 255
	}
	text, detail = unmarked(string(raw)), fmt.Sprintf("xor 0x%02x", key)
	if key == 0 {
		detail = "no key"
	}
	return text, detail, len(text) >= 4 && printable([]byte(text), 0.9)
}
