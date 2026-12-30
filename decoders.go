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

	"github.com/xEstiwen/unmask/internal/ps"
)

const (
	inflateLimit = 4 << 20
	unknown      = -1 // a key that is not one number
)

// toChars is an expression for what makes characters of numbers.
const toChars = `(?i)(?:\[\s*(?:system\.)?char\s*(?:\[\s*\]\s*)?\]|-as\s*['"]?(?:system\.)?char\b|::ToChar\b|::ChrW?\b|\.Get(?:String|Chars)\b)`

var (
	charRe   = regexp.MustCompile(`(?i)\[char\]\s*(0x[0-9a-f]+|\d+)`)
	encCmdRe = regexp.MustCompile(`(?i)(?:^|\s)-e(?:c|nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{8,})`)
	b64LitRe = regexp.MustCompile(`(?i)FromBase64String\(\s*(?:'([A-Za-z0-9+/=\s]+)'|"([A-Za-z0-9+/=\s]+)")\s*\)`)
	// arrayRe is a list of numbers, and the brackets closed right behind it.
	arrayRe = regexp.MustCompile(`(?i)\b(?:0x[0-9a-f]{1,2}|\d{1,3})(?:\s*,\s*(?:0x[0-9a-f]{1,2}|\d{1,3})\b){3,}()(?:\s*\))*`)
	// halfRe is a last number that may lack a digit.
	halfRe = regexp.MustCompile(`(?i),\s*(?:0x[0-9a-f]?|1?\d|2[0-5])$`)
	// conversionRe makes characters of more than one written-out number, and
	// frontRe of what follows the text.
	conversionRe = regexp.MustCompile(toChars + `(?:[\s(]*[^\s(\d]|$)`)
	frontRe      = regexp.MustCompile(toChars + `[\s(@]*(?:\[[\w.\s]+(?:\[\s*\]\s*)?\][\s(@]*)*$`)
	// xorRe is a -bxor, with its key if that is a number and nothing more, and
	// mathRe any other calculation.
	xorRe      = regexp.MustCompile(`(?i)-bxor(?:\s*\(?\s*['"]?(0x[0-9a-f]+|\d+)(?:['"]\s*$|['"]?\s*(?:[)};|\n]|-as\b)))?`)
	mathRe     = regexp.MustCompile(`(?i)(?:\$\w+|[\])])\s*[-+*/%]\s*[\d$(]|\d\s*[-+*/%]\s*\$|[-+*/%]=\s*\d|-b(?:and|or|not)\b|-sh[lr]\b`)
	assignRe   = regexp.MustCompile(`\$\w+\s*=[^;\n]*\s*$`)
	variableRe = regexp.MustCompile(`\$\w+`)
	// nameRe is a variable, with its scope if it has one.
	nameRe   = regexp.MustCompile(`\$(?:\w+(?::\w+)?|\{\w+(?::\w+)?\})`)
	scopeRe  = regexp.MustCompile(`^(?:global|script|local|private|using):`)
	stringRe = regexp.MustCompile(`(?i)^(?:system\.)?string$`)
	// autoRe is a variable that PowerShell writes itself.
	autoRe = regexp.MustCompile(`^(?:_|args|error|event|foreach|input|lastexitcode|matches|psitem|sender|switch|this)$`)
	// setsRe is what may write a variable whose name does not show.
	setsRe = regexp.MustCompile(`(?i)(?:^|[\s;{(|&\\])(?:(?:set|new|clear|remove)-variable|sv|nv|clv|rv)(?:$|\s)|psvariable|(?:variable|function|alias):|^class$`)
	// readsRe is what only reads the variable in brackets behind it.
	readsRe = regexp.MustCompile(`(?i)^(?:if|elseif|while|switch|FromBase64String)$`)
	// turnRe is what else than a calculation bytes may go through.
	turnRe = regexp.MustCompile(`(?i)reverse|crypt|transform|\.\.\s*-|-\d+\s*\.\.`)
	// wordRe is a word of a script.
	wordRe = regexp.MustCompile(`(?i)https?://|\b(?:(?:iex|iwr|irm)[\s(]|cmd(?:\.exe)?\s*/[ck]\b|(?:powershell|function|foreach|return)\b)|\$env:|\.(?:exe|dll|ps1|bat|com|net)\b|` +
		`\b(?:add|copy|get|import|invoke|new|out|read|remove|set|start|stop|test|write)-[a-z]{3}`)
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
	var literals []string
	for _, m := range b64LitRe.FindAllStringSubmatch(text, -1) {
		literals = append(literals, m[1]+m[2])
	}
	return firstText(text, literals, func(string) bool { return true })
}

// base64Variable decodes the first variable handed to FromBase64String in the
// script text whose value is known without following the script: see constants.
// If the script calculates or turns something round, that may be done to the
// bytes, and they have to read like a script as they are.
func base64Variable(text string) (string, string, bool) {
	if !strings.Contains(strings.ToLower(text), "frombase64string") {
		return "", "", false
	}
	names, values := constants(text)
	var literals []string
	for _, name := range names {
		if s, ok := values[name]; ok {
			literals = append(literals, s)
			delete(values, name)
		}
	}
	mixed := xorRe.MatchString(text) || mathRe.MatchString(text) || turnRe.MatchString(text)
	return firstText(text, literals, func(s string) bool { return !mixed || likeScript(s) })
}

func init() {
	// Like byteArray this needs the whole script, not only the statement: what
	// else is done with the variable may be anywhere in it.
	d := decoder{name: "base64", run: base64Variable}
	decoders = slices.Insert(decoders, len(decoders)-1, d)
	payloadDecoders = slices.Insert(payloadDecoders, len(payloadDecoders)-1, d)
}

// firstText decodes the first of the base64 literals of a script that is text,
// or compressed text, and that suits.
func firstText(script string, literals []string, suits func(string) bool) (string, string, bool) {
	left := 0 // what may still be inflated, in bytes
	if strings.Contains(strings.ToLower(script), "compression") {
		left = inflateLimit
	}
	for _, literal := range literals {
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(literal), ""))
		if err != nil || len(raw) == 0 {
			continue
		}
		if left > 0 {
			inflated, kind, ok := inflate(raw)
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

// constants returns the variables that script hands to FromBase64String, in
// order, and the values of those that can have only one.
//
// Such a variable is written once: by a statement $name = 'text', or as the only
// parameter of a function that is called once, by f 'text'. Wherever else it is
// named it is only read: see read. Anything more may write it, and so may a
// command that is given its name.
func constants(script string) (names []string, values map[string]string) {
	toks := tokens(slices.DeleteFunc(ps.Tokenize(script), func(t ps.Token) bool { return t.Kind == ps.Space || t.Kind == ps.Comment }))
	values = map[string]string{}
	open := []string{"{"}        // the brackets around a token
	left := map[string]int{}     // how often a variable is named otherwise
	written := map[string]int{}  // how often it is written in one of the two ways
	words := map[string][]int{}  // where a word or a string stands
	param := map[string]string{} // the function that a variable is the parameter of
	for i, t := range toks {
		switch t.Kind {
		case ps.Word, ps.StringLit, ps.ExpandString, ps.Variable, ps.Opaque:
			if setsRe.MatchString(t.Value) {
				return nil, nil
			}
		}
		switch t.Kind {
		case ps.Punct:
			if strings.HasSuffix(t.Value, "(") || strings.HasSuffix(t.Value, "{") || t.Value == "[" {
				open = append(open, t.Value)
			} else if t.Value == ")" || t.Value == "}" || t.Value == "]" {
				open = open[:max(len(open)-1, 1)]
			}
		case ps.Word, ps.StringLit, ps.Opaque:
			word := strings.ToLower(strings.TrimPrefix(t.Value, "+")) // -OutVariable +name
			words[word] = append(words[word], i)
			if t.Kind != ps.Word {
				for _, name := range nameRe.FindAllString(t.Text, -1) {
					left[variableName(name)]++
				}
			}
			if arg := strings.Trim(toks.at(i+2).Text, `"`); word == "frombase64string" && toks.at(i+1).Value == "(" && toks.at(i+3).Value == ")" && nameRe.FindString(arg) == arg {
				names = append(names, variableName(arg))
			}
		case ps.ExpandString:
			for _, p := range t.Parts {
				for _, name := range nameRe.FindAllString(p.Lit, -1) {
					if !p.Expr || name != p.Lit {
						left[variableName(name)]++
					}
				}
			}
		case ps.Variable:
			name, last := variableName(t.Text), i-1
			if toks.at(last).Kind == ps.Type && stringRe.MatchString(toks.at(last).Value) {
				last--
			}
			if function := toks.function(last); function != "" && toks.at(i+1).Value == ")" {
				param[name] = function
				written[name]++
			} else if top := open[len(open)-1]; toks.at(i+1).Value == "=" && (top == "{" || top == "$(") && toks.ends(last) && toks.plain(i+2) && toks.ends(i+3) {
				values[name] = toks.at(i + 2).Value
				written[name]++
			} else if !toks.read(i) {
				left[name]++
			}
		}
	}
	for name, function := range param {
		if calls := words[function]; len(calls) == 2 { // one is the definition
			if s, ok := toks.argument(calls[1]); ok {
				values[name] = s
			}
		}
	}
	for name := range values {
		bare := slices.ContainsFunc(words[name], func(i int) bool { return toks.at(i-1).Value != "." && toks.at(i-1).Value != "::" })
		if written[name] != 1 || left[name] != 0 || bare || autoRe.MatchString(name) {
			delete(values, name)
		}
	}
	return names, values
}

// variableName is the name of a variable as it is written, without its scope.
func variableName(s string) string {
	return scopeRe.ReplaceAllString(strings.ToLower(strings.Trim(s, "${}")), "")
}

// tokens are those of a script without blanks and comments.
type tokens []ps.Token

func (toks tokens) at(i int) ps.Token {
	if i < 0 || i >= len(toks) {
		return ps.Token{Kind: ps.Newline}
	}
	return toks[i]
}

// plain reports that a string without variables is at i.
func (toks tokens) plain(i int) bool {
	t := toks.at(i)
	return t.Kind == ps.StringLit || t.Kind == ps.ExpandString && !slices.ContainsFunc(t.Parts, func(p ps.Part) bool { return p.Expr })
}

// ends reports that no statement goes on over i.
func (toks tokens) ends(i int) bool {
	t := toks.at(i)
	return t.Kind == ps.Newline && !t.Joined || t.Kind == ps.Punct && (t.Value == ";" || t.Value == "{" || t.Value == "}")
}

// read reports that the variable at i is plainly not written there: it is handed
// to FromBase64String, stands in front of a member, or is an argument, a
// condition or all of a value.
func (toks tokens) read(i int) bool {
	last, next := toks.at(i-1), toks.at(i+1)
	word := func(t ps.Token) bool { return t.Kind == ps.Word || t.Kind == ps.Param }
	return next.Value == "." && last.Value != "." ||
		word(last) && (word(next) || toks.ends(i+1) || next.Value == ")" || next.Value == "|") ||
		last.Value == "=" && toks.ends(i+1) || last.Value == "(" && next.Value == ")" && readsRe.MatchString(toks.at(i-2).Value)
}

// function is the name of the function whose parameters begin at i, as in
// function f( or function f { param(, or "".
func (toks tokens) function(i int) string {
	if toks.at(i).Value != "(" {
		return ""
	}
	back := func() { // over a line end
		if i--; toks.at(i).Kind == ps.Newline {
			i--
		}
	}
	if back(); strings.EqualFold(toks.at(i).Value, "param") {
		if back(); toks.at(i).Value != "{" {
			return ""
		}
		back()
	}
	if !strings.EqualFold(toks.at(i-1).Value, "function") {
		return ""
	}
	return strings.ToLower(toks.at(i).Value)
}

// argument is the string that the command at i is called with, if there is
// nothing else on its line.
func (toks tokens) argument(i int) (string, bool) {
	arg, end := i+1, i+2
	if toks.at(arg).Value == "(" && toks.at(arg+2).Value == ")" {
		arg, end = arg+1, end+2
	}
	begins := toks.ends(i-1) || slices.Contains([]string{"(", "$(", "@(", "=", "&"}, toks.at(i-1).Value)
	return toks.at(arg).Value, begins && toks.plain(arg) && (toks.ends(end) || toks.at(end).Value == ")" || toks.at(end).Value == "|")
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

// byteArray decodes the longest list of small numbers that is text.
//
// What is done with a list stands in its pipeline or right in front of it, else
// in the statements that name the variable it is assigned to: a -bxor with a
// number is the key, and a conversion to characters means no key if no other
// code calculates. In any other case, and when the script is cut off, the list is
// decoded, plain or with the one key found elsewhere, only if that reads like a
// script. A list xored with anything but one number is left alone.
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
	math  bool // calculates with them, or may, other than by -bxor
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

func useIn(code string) use {
	u := use{chars: conversionRe.MatchString(code), math: mathRe.MatchString(code)}
	for _, m := range xorRe.FindAllStringSubmatch(code, -1) {
		key, ok := parseNumber(m[1])
		if !ok || key == 0 || key > 255 {
			key = unknown
		}
		u.add(use{key: key})
	}
	return u
}

// numberLists returns the lists of numbers in text, and what is done in the
// code that is in no list's pipeline.
func numberLists(text string) (lists []numberList, rest use) {
	cut := strings.Count(text, "(")+strings.Count(text, "{") > strings.Count(text, ")")+strings.Count(text, "}")
	named := map[string]*use{} // what is done with each variable
	var others strings.Builder // text without the lists and their pipelines
	done := 0
	for _, at := range arrayRe.FindAllStringSubmatchIndex(text, -1) {
		l := numberList{numbers: text[at[0]:at[2]]}
		if at[1] == len(text) || cut && at[1] == at[2] {
			l.numbers = halfRe.ReplaceAllString(l.numbers, "")
		}
		front := text[max(done, at[0]-64):at[0]]
		l.name = strings.ToLower(variableRe.FindString(assignRe.FindString(front)))
		named[l.name] = &use{}
		others.WriteString(text[done:at[0]])
		done = pipelineEnd(text, at[1])
		l.use = useIn(text[at[1]:done])
		l.chars = l.chars || frontRe.MatchString(front)
		lists = append(lists, l)
	}
	if lists == nil {
		return nil, use{}
	}
	others.WriteString(text[done:])

	for statement := range strings.SplitAfterSeq(strings.ReplaceAll(others.String(), "\n", ";"), ";") {
		u := useIn(statement)
		rest.add(u)
		for _, name := range variableRe.FindAllString(statement, -1) {
			if of := named[strings.ToLower(name)]; of != nil {
				of.add(u)
			}
		}
	}
	for i := range lists {
		l := &lists[i]
		if l.use == (use{}) {
			l.use = *named[l.name]
		}
		l.math = l.math || cut // what is missing may calculate
	}
	return lists, rest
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
