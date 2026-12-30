// Package launch reads the command lines that hand a script to PowerShell:
// powershell itself, and cmd, wmic and rundll32 in front of it. It only
// reads text; nothing is run.
package launch

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"

	"github.com/xEstiwen/unmask/internal/ps"
)

// The kinds of launcher Unwrap tells apart.
const (
	kindPS     = "ps"     // powershell -Command …
	kindCmd    = "cmd"    // cmd /c powershell …
	kindWmic   = "wmic"   // wmic process call create "powershell …"
	kindRundll = "rundll" // rundll32 shell32.dll,ShellExec_RunDLL powershell …
	kindVar    = "var"    // cmd /c "set x=…&& powershell iex $env:x"
	kindStdin  = "stdin"  // cmd /c "echo … | powershell -"
)

const (
	// maxNest bounds command lines inside command lines and groups inside
	// groups.
	maxNest = 8
	// maxFold is how many bytes of script and variables one line may have
	// folded to find out what the script runs. Windows allows a command
	// line of 32,767 characters.
	maxFold = 1 << 17
	// foldSteps is the budget of one such fold.
	foldSteps = 50_000
)

// Result is what a command line that starts PowerShell holds.
type Result struct {
	// Kind is the launcher the first script came from.
	Kind string
	// Scripts are the scripts the line has PowerShell run, one for each
	// process, in the order of the line. A script is the text of -Command;
	// the code that a variable or the pipe carries when that text runs it;
	// or "-enc <base64>" for an encoded command, for the decoder of those.
	// Two processes share no variables, so their scripts are not one text.
	Scripts []string
	// Rest is what else the line holds, a command each, with the carets
	// taken out and the variables filled in as cmd does it. What a script
	// already shows, like the value of a variable that it runs, is left out.
	// The text of a -Command that runs a variable or the pipe is here as
	// well, if it does anything else.
	Rest []string
}

// Unwrap is Open for a caller that wants one text: the scripts, a line
// each. inner is never longer than s.
func Unwrap(s string) (inner, kind string, ok bool) {
	r, ok := Open(s)
	return strings.Join(r.Scripts, "\n"), r.Kind, ok
}

// Open reads s as a command line that starts PowerShell. ok is false when it
// is anything else.
func Open(s string) (r Result, ok bool) {
	s = strings.TrimSpace(s)
	if manyLines(s) {
		return Result{}, false
	}
	l := &line{room: len(s), expand: len(s), fold: maxFold}
	if word, _ := firstWord(s); strings.Contains(word, "^") {
		p := parser{l: l, s: s, sh: &shell{}}
		p.list(false)
	} else {
		l.program(s, &shell{})
	}
	if l.failed || len(l.found) == 0 {
		return Result{}, false
	}
	r.Kind = l.found[0].kind
	for _, f := range l.found {
		r.Scripts = append(r.Scripts, f.text)
	}
	for _, p := range l.rest {
		if !p.shown {
			r.Rest = append(r.Rest, p.text)
		}
	}
	return r, true
}

// manyLines reports a line break outside double quotes: a script, not one
// command line.
func manyLines(s string) bool {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			quoted = !quoted
		case '\n', '\r':
			if !quoted {
				return true
			}
		}
	}
	return false
}

// line is one call of Open.
type line struct {
	room   int // bytes of script there may still be: they are no longer than the line, together
	expand int // bytes of %x% and !x! that may still be filled in
	fold   int // bytes that may still be folded
	failed bool
	found  []script
	rest   []part
}

type script struct{ text, kind string }

// part is a command, or a piece of one, that is not handed to PowerShell.
type part struct {
	text  string
	value string // what it stores in a variable or prints
	shown bool   // a script, or another part, holds value
}

func (l *line) add(text, kind string) {
	if text = strings.TrimSpace(text); text == "" {
		return
	}
	if len(l.found) > 0 {
		l.room-- // the line break between the two
	}
	if l.room -= len(text); l.room < 0 {
		l.failed = true
		return
	}
	l.found = append(l.found, script{text, kind})
}

// leave keeps text for Rest.
func (l *line) leave(text, value string) {
	if text = strings.TrimSpace(text); text != "" {
		l.rest = append(l.rest, part{text: text, value: strings.TrimSpace(value)})
	}
}

// shell is what a program is started with.
type shell struct {
	parent  *shell
	vars    map[string]*variable // set by this cmd, by lower-case name; nil is not known, or not set
	delayed bool                 // cmd /v:on: !x! is filled in as well
	in      *input               // the text piped in, when known
	piped   bool                 // something is piped in
	words   bool                 // ShellExec_RunDLL: one quoted argument may hold several
	depth   int
}

type variable struct {
	value string
	part  int // the index in line.rest of the command that sets it
}

// input is text that the commands line.rest[from:to] print.
type input struct {
	text     string
	from, to int
}

// shown marks the parts whose text the script text took from the pipe.
func (l *line) shown(in *input, text string) {
	for ; in.from < in.to; in.from++ {
		if p := &l.rest[in.from]; p.value != "" && strings.Contains(text, p.value) {
			p.shown = true
		}
	}
}

// child is the shell of a program sh starts.
func (sh *shell) child() *shell {
	return &shell{parent: sh, in: sh.in, piped: sh.piped, depth: sh.depth + 1}
}

func (sh *shell) lookup(name string) *variable {
	name = strings.ToLower(name)
	for ; sh != nil; sh = sh.parent {
		if v, ok := sh.vars[name]; ok {
			return v
		}
	}
	return nil
}

func (sh *shell) set(name string, v *variable) {
	if sh.vars == nil {
		sh.vars = map[string]*variable{}
	}
	sh.vars[strings.ToLower(name)] = v
}

// ---- words

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

func trimBlanks(s string) string { return strings.TrimLeft(s, " \t") }

// firstWord splits s at the first blank outside double quotes.
func firstWord(s string) (word, rest string) {
	quoted := false
	for i := 0; i < len(s); i++ {
		if s[i] == '"' {
			quoted = !quoted
		} else if !quoted && isBlank(s[i]) {
			return s[:i], s[i:]
		}
	}
	return s, ""
}

// cutProgram splits a command line into the program it starts, "" if it is
// none of those this package knows, and its arguments. cmd also ends the
// name at a slash or a quote: cmd/c"dir".
func cutProgram(s string) (name, rest string) {
	s = trimBlanks(s)
	word, _ := firstWord(s)
	var b []byte
	base := 0 // where the file name starts in b
	for i := 0; i < len(word) && len(b) < 1024; i++ {
		switch c := word[i]; c {
		case '"':
		case '/', '\\':
			if name := programs[strings.ToLower(string(b[base:]))]; name != "" && c == '/' {
				return name, s[i:]
			}
			b = append(b, c)
			base = len(b)
		default:
			b = append(b, c)
		}
	}
	if strings.Contains(string(b), "://") {
		return "", "" // an address
	}
	return programs[strings.ToLower(string(b[base:]))], s[len(word):]
}

var programs = map[string]string{
	"powershell": "powershell", "powershell.exe": "powershell", "pwsh": "pwsh", "pwsh.exe": "pwsh",
	"cmd": "cmd", "cmd.exe": "cmd", "%comspec%": "cmd", "wmic": "wmic", "wmic.exe": "wmic",
	"rundll32": "rundll32", "rundll32.exe": "rundll32",
}

// program reads a command line as CreateProcess gets it, and adds the
// scripts it has PowerShell run.
func (l *line) program(s string, sh *shell) {
	if sh.depth > maxNest || l.failed {
		return
	}
	name, rest := cutProgram(s)
	first := len(l.found)
	switch name {
	case "powershell", "pwsh":
		l.powershell(name, rest, sh)
	case "cmd":
		l.cmd(rest, sh)
		for i := first; i < len(l.found); i++ {
			if k := l.found[i].kind; k != kindVar && k != kindStdin {
				l.found[i].kind = kindCmd
			}
		}
	case "wmic":
		l.wmic(rest, sh)
		l.mark(first, kindWmic)
	case "rundll32":
		l.rundll32(rest, sh)
		l.mark(first, kindRundll)
	}
}

func (l *line) mark(first int, kind string) {
	for i := first; i < len(l.found); i++ {
		l.found[i].kind = kind
	}
}

// ---- powershell

// argv splits a command line's arguments the way the C runtime does.
type argv struct {
	s     string
	split bool     // hand out the words of an argument that holds options
	next  []string // words left of the last one
}

// arg is the next argument; quoted reports a double quote around some of it.
func (a *argv) arg() (arg string, quoted, ok bool) {
	if len(a.next) > 0 {
		arg, a.next = a.next[0], a.next[1:]
		return arg, false, true
	}
	s := trimBlanks(a.s)
	if s == "" {
		a.s = ""
		return "", false, false
	}
	var b strings.Builder
	in, i := false, 0
	for i < len(s) && (in || !isBlank(s[i])) {
		switch s[i] {
		case '\\':
			n := i
			for i < len(s) && s[i] == '\\' {
				i++
			}
			n = i - n
			if i < len(s) && s[i] == '"' {
				if n%2 == 1 {
					b.WriteString(s[i-n : i-n+n/2])
					b.WriteByte('"')
					i++
					continue
				}
				n /= 2
			}
			b.WriteString(s[i-n : i])
		case '"':
			quoted = true
			if in && i+1 < len(s) && s[i+1] == '"' {
				b.WriteByte('"')
				i++
			} else {
				in = !in
			}
			i++
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	a.s = s[i:]
	arg = b.String()
	if a.split {
		if w := strings.Fields(arg); len(w) > 1 && dashes(w[0]) > 0 {
			arg, a.next = w[0], w[1:]
		}
	}
	return arg, quoted, true
}

// left is the text of the arguments that are left.
func (a *argv) left() string { return strings.Join(a.next, " ") + a.s }

// rest is all arguments that are left, with a space between two.
func (a *argv) rest() (text string, quoted bool) {
	a.split = false
	var b strings.Builder
	for i := 0; ; i++ {
		arg, q, ok := a.arg()
		if !ok {
			return b.String(), quoted
		}
		if i > 0 {
			b.WriteByte(' ')
		} else {
			quoted = q
		}
		b.WriteString(arg)
	}
}

// dashes is the length of what starts a parameter: a dash, two of them, or
// a slash. PowerShell takes the typographic dashes too.
func dashes(s string) int {
	for _, d := range []string{"--", "-", "/", "\u2013", "\u2014", "\u2015"} {
		if strings.HasPrefix(s, d) {
			return len(d)
		}
	}
	return 0
}

type paramKind uint8

const (
	paramNone    paramKind = iota // not a parameter
	paramSwitch                   // stands alone
	paramValue                    // the next argument is its value
	paramCommand                  // the rest is the script
	paramOne                      // the next argument is the script
	paramEncoded                  // the next argument is the script in base64
	paramFile                     // the next argument is a script file
	paramQuit                     // PowerShell prints something and ends
)

// params are the parameters of powershell.exe 5.1 and pwsh, in the order
// both try them: one matches when it starts with what is written, which has
// to be at least min long.
var params = []struct {
	name string
	min  int
	kind paramKind
}{
	{"version", 1, paramValue}, // pwsh prints it and ends
	{"help", 1, paramQuit}, {"?", 1, paramQuit},
	{"login", 1, paramSwitch}, {"noexit", 3, paramSwitch}, {"noprofile", 3, paramSwitch}, {"nologo", 3, paramSwitch},
	{"noninteractive", 4, paramSwitch}, {"noprofileloadtime", 10, paramSwitch},
	{"interactive", 3, paramSwitch}, {"sta", 1, paramSwitch}, {"mta", 1, paramSwitch},
	{"command", 1, paramCommand}, {"commandwithargs", 8, paramOne}, {"cwa", 3, paramOne},
	{"configurationname", 6, paramValue}, {"configurationfile", 14, paramValue}, {"custompipename", 3, paramValue},
	{"windowstyle", 1, paramValue}, {"workingdirectory", 2, paramValue}, {"wd", 2, paramValue},
	{"file", 1, paramFile},
	{"executionpolicy", 2, paramValue}, {"ep", 2, paramValue},
	{"encodedcommand", 1, paramEncoded}, {"ec", 2, paramEncoded},
	{"encodedarguments", 8, paramValue}, {"ea", 2, paramValue},
	{"settingsfile", 8, paramValue},
	{"inputformat", 1, paramValue}, {"if", 2, paramValue}, {"outputformat", 1, paramValue}, {"of", 2, paramValue},
	{"psconsolefile", 1, paramValue},
}

// param is what the argument arg means to the program name.
func param(name, arg string) paramKind {
	n := dashes(arg)
	key := arg[n:]
	if n == 0 || key == "" || len(key) > 32 {
		return paramNone
	}
	key = strings.ToLower(key)
	for _, p := range params {
		if len(key) >= p.min && strings.HasPrefix(p.name, key) {
			switch {
			case p.name == "version" && name == "pwsh":
				return paramQuit
			case key == "i" && name == "pwsh":
				return paramSwitch // -Interactive; powershell.exe has -InputFormat only
			}
			return p.kind
		}
	}
	return paramNone
}

func (l *line) powershell(name, rest string, sh *shell) {
	a := &argv{s: rest, split: sh.words}
	for {
		before := *a
		arg, quoted, ok := a.arg()
		if !ok {
			if sh.piped {
				l.stdin(sh) // PowerShell reads commands from its input
			}
			return
		}
		arg = strings.TrimSpace(arg)
		if arg == "-" {
			l.stdin(sh)
			return
		}
		switch param(name, arg) {
		case paramSwitch:
		case paramValue:
			if _, _, ok := a.arg(); !ok {
				return
			}
		case paramCommand:
			text, quoted := a.rest()
			if strings.TrimSpace(text) == "-" {
				l.stdin(sh)
			} else if quoted || !isProse(text) {
				l.run(text, sh)
			}
			return
		case paramOne:
			if text, _, ok := a.arg(); ok {
				l.run(text, sh)
				l.leave(a.left(), "")
			}
			return
		case paramEncoded:
			if text, _, ok := a.arg(); ok {
				if text = strings.Join(strings.Fields(text), ""); isEncoded(text) {
					l.add("-enc "+text, kindPS)
					l.leave(a.left(), "")
				}
			}
			return
		case paramFile:
			if text, _, _ := a.arg(); strings.TrimSpace(text) == "-" {
				l.stdin(sh)
			}
			return
		case paramQuit:
			return
		default:
			// What is no parameter starts the script, or for pwsh names a
			// script file. A misspelt parameter is a script that fails.
			if name == "pwsh" || dashes(arg) > 0 {
				return
			}
			if text, _ := before.rest(); quoted && strings.ContainsAny(arg, " \t") || isCode(text) {
				l.run(text, sh)
			}
			return
		}
	}
}

// isEncoded reports the base64 of UTF-16LE text that starts with an ASCII
// character, as every script does.
func isEncoded(s string) bool {
	raw, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(raw) >= 2 && len(raw)%2 == 0 && raw[0] < 0x80 && raw[1] == 0
}

// A sentence may start with the word powershell. Text that is not quoted is
// read with some care, because any words would do as a command.

var (
	proseRe = regexp.MustCompile(`(?i)^\s*(?:is|was|are|were|and|or|the|an?|has|have|can|will|may|does|with|by|that|which|to|parameter|option|switch|flag|argument)\s+[a-z]`)
	codeRe  = regexp.MustCompile(`(?i)\$[\w{(]|::|\)\.\w|^[&.]\s*[({'"$]|^['"{\\.]|^[a-z]:\\|^\S+\.(?:ps1|exe|bat|cmd)\b|` +
		`(?:^|[\s;|({=])(?:add|clear|compress|convert|convertfrom|convertto|copy|disable|enable|expand|export|find|foreach|format|get|import|install|invoke|join|measure|move|new|out|read|receive|register|remove|rename|resolve|restart|save|select|send|set|sort|split|start|stop|tee|test|trace|unblock|uninstall|unregister|update|wait|where|write)-[a-z]+|` +
		`^(?:iex|iwr|irm|icm|gc|gci|ls|dir|gi|gv|sv|si|saps|sal|gps|gwmi|curl|wget|whoami|hostname|ipconfig)(?:\s|$)`)
)

// isProse reports that text goes on like a sentence about -Command.
func isProse(text string) bool { return proseRe.MatchString(text) }

// isCode reports that text starts out like PowerShell.
func isCode(text string) bool {
	text = text[:min(len(text), 4096)]
	return !isProse(text) && codeRe.MatchString(text)
}

// stdin adds the text piped to a PowerShell that runs its input.
func (l *line) stdin(sh *shell) {
	if sh.in != nil {
		l.add(sh.in.text, kindStdin)
		l.shown(sh.in, sh.in.text)
	}
}

// run adds the script code; or, if code runs what a variable or the pipe
// carries, that: code is left for Rest then, unless it does nothing else.
// Which it is shows when it is folded with and without them.
func (l *line) run(code string, sh *shell) {
	budget := ps.DefaultBudget()
	budget.Steps = foldSteps
	fold := func(given map[string]string) ps.Folded { return ps.FoldGiven(code, given, budget) }
	if given := l.given(code, sh); given != nil {
		if f := fold(given); len(f.Sinks) > 0 {
			_, piped := given["input"]
			kind := ""
			if delete(given, "input"); piped && !slices.Equal(f.Sinks, fold(given).Sinks) {
				kind = kindStdin
			} else if !slices.Equal(f.Sinks, fold(nil).Sinks) {
				kind = kindVar
			}
			text := strings.Join(f.Sinks, "\n")
			if kind != "" && len(text) < l.room {
				l.add(text, kind)
				l.carried(text, sh)
				if !f.Whole {
					l.leave(code, "")
				}
				return
			}
		}
	}
	l.add(code, kindPS)
}

// carried marks the parts whose text code has in it from a variable or the
// pipe.
func (l *line) carried(code string, sh *shell) {
	if sh.in != nil {
		l.shown(sh.in, code)
	}
	for ; sh != nil; sh = sh.parent {
		for _, v := range sh.vars {
			if v != nil && strings.Contains(code, strings.TrimSpace(v.value)) {
				l.rest[v.part].shown = true
			}
		}
	}
}

// given is what code can read of the line: the variables cmd has set and
// the text piped in. It is nil when there is nothing, or too much.
func (l *line) given(code string, sh *shell) map[string]string {
	given := map[string]string{}
	size := 256 + len(code)
	if sh.in != nil {
		// How $input reads as one string is only plain for one line.
		if text := strings.TrimSuffix(sh.in.text, "\n"); !strings.Contains(text, "\n") {
			given["input"] = text
			size += len(text)
		}
	}
	seen := map[string]bool{}
	for of := sh; of != nil; of = of.parent {
		if size += 16 * len(of.vars); size > l.fold {
			return nil
		}
		for name, v := range of.vars {
			if !seen[name] && v != nil {
				given["env:"+name] = v.value
				size += len(v.value)
			}
			seen[name] = true
		}
	}
	if len(given) == 0 || size > l.fold {
		return nil
	}
	l.fold -= size
	return given
}

// ---- cmd

func (l *line) cmd(s string, sh *shell) {
	sub := sh.child()
	strip := false // /s
	for {
		s = trimBlanks(s)
		if len(s) < 2 || s[0] != '/' {
			// Without a command cmd runs what is piped in.
			if s == "" && sh.in != nil {
				sub.in, sub.piped = nil, false
				for text := range strings.Lines(sh.in.text) {
					p := parser{l: l, s: strings.TrimSuffix(text, "\n"), sh: sub}
					p.list(false)
				}
				l.shown(sh.in, sh.in.text)
			}
			return
		}
		c := s[1] | 0x20
		s = s[2:]
		if c == 'c' || c == 'k' || c == 'r' {
			break
		}
		end := strings.IndexAny(s, " \t/")
		if end < 0 {
			return
		}
		switch c {
		case 's':
			strip = true
		case 'v':
			sub.delayed = !strings.EqualFold(s[:end], ":off")
		}
		s = s[end:]
	}
	s = trimBlanks(s)
	if strings.HasPrefix(s, `"`) && (strip || !onlyProgramQuoted(s)) {
		s = s[1:]
		if i := strings.LastIndexByte(s, '"'); i >= 0 {
			s = s[:i] + s[i+1:]
		}
	}
	p := parser{l: l, s: s, sh: sub}
	p.list(false)
}

// onlyProgramQuoted reports the one case in which cmd keeps the quotes that
// s starts with: they are the only two, around a program's path.
func onlyProgramQuoted(s string) bool {
	path, _, _ := strings.Cut(s[1:], `"`)
	if strings.Count(s, `"`) != 2 || !strings.ContainsAny(path, " \t") || strings.ContainsAny(path, "&<>()@^|") {
		return false
	}
	name, _ := cutProgram(`"` + path + `"`)
	return name != ""
}

// parser reads the commands of one cmd line.
type parser struct {
	l     *line
	s     string
	i     int
	sh    *shell
	depth int // open parentheses
}

// list reads commands up to the end of the line, or of the group when
// nested, and runs each. It returns what they print, nil when not known.
func (p *parser) list(nested bool) *string {
	var out strings.Builder
	known := true
	in, piped := p.sh.in, p.sh.piped // what the list itself reads
	pipe := false                    // the last operator was |
	for !p.l.failed {
		p.skip(" \t@,;=")
		var printed *string
		var text, files string
		from := len(p.l.rest)
		group := p.i < len(p.s) && p.s[p.i] == '('
		if group {
			if p.depth >= maxNest {
				p.l.failed = true
				return nil
			}
			p.i++
			p.depth++
			printed = p.list(true)
			p.depth--
			_, files = p.scan(nested)
			p.l.leave(files, "")
		} else {
			text, files = p.scan(nested)
			if _, ok := builtin(text, "rem"); ok {
				text += files + p.s[p.i:] // all of the line is the remark
				p.i, files = len(p.s), ""
			}
		}
		op := p.operator(nested)
		if !group {
			printed = p.l.command(text, files, p.sh, pipe || op == "|")
		}
		pipe = op == "|"
		if pipe {
			p.sh.in, p.sh.piped = nil, true
			if printed != nil {
				p.sh.in = &input{*printed, from, len(p.l.rest)}
			}
			continue
		}
		p.sh.in, p.sh.piped = in, piped
		if printed == nil {
			known = false
		} else if known {
			out.WriteString(*printed)
		}
		if op == "" || op == ")" {
			break
		}
	}
	if !known {
		return nil
	}
	s := out.String()
	return &s
}

func (p *parser) skip(set string) {
	for p.i < len(p.s) && strings.IndexByte(set, p.s[p.i]) >= 0 {
		p.i++
	}
}

// operator reads what ended a command.
func (p *parser) operator(nested bool) string {
	if p.i >= len(p.s) {
		return ""
	}
	c := p.s[p.i]
	p.i++
	if c != ')' && p.i < len(p.s) && p.s[p.i] == c {
		p.i++
		return "&&" // or ||: both sides are read
	}
	return string(c)
}

// scan reads one command: carets are taken out and variables filled in as
// cmd does it, and redirections put into files.
func (p *parser) scan(nested bool) (text, files string) {
	var b, to []byte
	quoted := false
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '%' || c == '!' && p.sh.delayed:
			if v, end, ok := p.variable(c); ok {
				b = append(b, v...)
				quoted = quoted != (strings.Count(v, `"`)%2 == 1)
				p.i = end
				continue
			}
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '^':
			p.i++
			if p.i < len(p.s) {
				b = append(b, p.s[p.i])
				p.i++
			}
			continue
		case c == '&' || c == '|' || c == ')' && nested:
			return string(b), string(to)
		case c == '<' || c == '>':
			// A digit of its own in front is the stream redirected.
			if n := len(b); n > 0 && b[n-1] >= '0' && b[n-1] <= '9' && (n == 1 || isBlank(b[n-2])) {
				to = append(to, ' ', b[n-1])
				b = b[:n-1]
			} else {
				to = append(to, ' ')
			}
			start := p.i
			p.redirection()
			to = append(to, p.s[start:p.i]...)
			continue
		}
		b = append(b, c)
		p.i++
	}
	return string(b), string(to)
}

// variable is the value of the %x% or !x! at p.i, if the line has set x.
func (p *parser) variable(mark byte) (v string, end int, ok bool) {
	n := strings.IndexByte(p.s[p.i+1:], mark)
	if n <= 0 || n > 256 {
		return "", 0, false
	}
	set := p.sh.lookup(p.s[p.i+1 : p.i+1+n])
	if set == nil {
		return "", 0, false
	}
	if p.l.expand -= len(set.value); p.l.expand < 0 {
		p.l.failed = true
		return "", 0, false
	}
	p.l.rest[set.part].shown = true
	return set.value, p.i + n + 2, true
}

// redirection skips >file, >>file, <file or >&1.
func (p *parser) redirection() {
	p.skip("<>")
	if p.i < len(p.s) && p.s[p.i] == '&' {
		p.i++
	}
	p.skip(" \t")
	quoted := false
	for ; p.i < len(p.s); p.i++ {
		c := p.s[p.i]
		if c == '"' {
			quoted = !quoted
		} else if !quoted && strings.IndexByte(" \t&|<>)", c) >= 0 {
			return
		}
	}
}

// builtin cuts the name of a cmd command off s. cmd ends such a name at
// other characters than blanks too: echo/text.
func builtin(s, name string) (rest string, ok bool) {
	if len(s) < len(name) || !strings.EqualFold(s[:len(name)], name) {
		return "", false
	}
	rest = s[len(name):]
	return rest, rest == "" || strings.IndexByte(" \t/\\.:,;=+([]\"", rest[0]) >= 0
}

// command runs one command of a cmd line, whose redirections are files, and
// returns what it prints, nil when that is not known. In a pipe, set changes
// another process.
func (l *line) command(s, files string, sh *shell, piped bool) *string {
	none := ""
	for {
		s = strings.TrimLeft(s, " \t@,;=")
		if rest, ok := builtin(s, "call"); ok {
			s = rest
		} else if rest, ok := builtin(s, "start"); ok {
			s = startArgs(rest)
		} else {
			break
		}
	}
	if s == "" {
		l.leave(files, "")
		return &none
	}
	if rest, ok := builtin(s, "echo"); ok {
		value := ""
		if files == "" && rest != "" {
			value = rest[1:]
		}
		l.leave(strings.TrimRight(s, " \t")+files, value)
		if files != "" {
			return nil // some of it goes to a file
		}
		switch strings.ToLower(strings.TrimSpace(rest)) {
		case "":
			return nil // prints whether echo is on
		case "on", "off":
			return &none
		}
		rest = strings.TrimRight(rest[1:], " \t") + "\n"
		return &rest
	}
	if rest, ok := builtin(s, "set"); ok {
		l.leave(strings.TrimRight(s, " \t")+files, "")
		if !piped {
			l.setVar(rest, sh)
		}
		return &none
	}
	if _, ok := builtin(s, "rem"); ok {
		l.leave(s, "")
		return &none
	}
	found, rest := len(l.found), len(l.rest)
	l.program(s, sh.child())
	if len(l.found) == found && len(l.rest) == rest {
		l.leave(strings.TrimRight(s, " \t")+files, "")
	} else {
		l.leave(files, "")
	}
	return nil
}

// setVar is cmd's set: set x=text, or set "x=text". Its command is the last
// part of the rest.
func (l *line) setVar(s string, sh *shell) {
	s = trimBlanks(s)
	if strings.HasPrefix(s, "/") { // set /a x=1+1, set /p x=text
		if name, _, ok := strings.Cut(trimBlanks(s[min(2, len(s)):]), "="); ok {
			sh.set(strings.TrimRight(strings.Trim(name, `"`), " \t+-*/%&|^<>"), nil)
		}
		return
	}
	if strings.HasPrefix(s, `"`) {
		s = s[1:]
		if i := strings.LastIndexByte(s, '"'); i >= 0 {
			s = s[:i]
		}
	}
	name, v, ok := strings.Cut(s, "=")
	switch {
	case !ok || name == "":
	case v == "":
		sh.set(name, nil)
	default:
		last := len(l.rest) - 1
		l.rest[last].value = strings.TrimSpace(v)
		sh.set(name, &variable{v, last})
	}
}

// startArgs is the command line that start is given: what follows the
// window's title and the options.
func startArgs(s string) string {
	s = trimBlanks(s)
	if strings.HasPrefix(s, `"`) {
		_, s = firstWord(s)
		s = trimBlanks(s)
	}
	for strings.HasPrefix(s, "/") {
		var word string
		word, s = firstWord(s)
		s = trimBlanks(s)
		switch strings.ToLower(word) {
		case "/d", "/node", "/affinity", "/machine":
			_, s = firstWord(s)
			s = trimBlanks(s)
		}
	}
	return s
}

// ---- wmic and rundll32

// wmic is wmic [/option …] process call create "command line"[, …].
func (l *line) wmic(s string, sh *shell) {
	word := func() string {
		s = trimBlanks(s)
		if s != "" && (s[0] == '"' || s[0] == '\'') {
			w, rest, _ := strings.Cut(s[1:], s[:1])
			s = rest
			return strings.ToLower(strings.TrimSpace(w))
		}
		w, rest := firstWord(s)
		s = rest
		return strings.ToLower(w)
	}
	w := word()
	for strings.HasPrefix(w, "/") {
		w = word()
	}
	if w == "path" {
		w = strings.TrimPrefix(word(), "win32_")
	}
	if w != "process" || word() != "call" || word() != "create" {
		return
	}
	s = strings.TrimSpace(s)
	if s == "" || s[0] != '"' && s[0] != '\'' {
		return
	}
	found, quote := len(l.found), s[0]
	s = s[1:]
	// The text ends at a quote with a comma behind it, else at the last
	// quote: Invoke-Obfuscation puts more of them inside.
	end, after := strings.LastIndexByte(s, quote), ""
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
		} else if s[i] == quote && strings.HasPrefix(trimBlanks(s[i+1:]), ",") {
			end = i
			break
		}
	}
	if end >= 0 {
		s, after = s[:end], s[end+1:]
	}
	if strings.HasPrefix(s, `\"`) {
		s = strings.ReplaceAll(s, `\"`, `"`)
	}
	l.program(s, sh.child())
	if len(l.found) > found {
		l.leave(strings.TrimLeft(after, " \t,"), "")
	}
}

// rundll32 is rundll32 shell32.dll,ShellExec_RunDLL program arguments. The
// program gets its arguments with one level of quotes gone, so that "-w 1"
// is two of them.
func (l *line) rundll32(s string, sh *shell) {
	s = trimBlanks(s)
	end := strings.IndexAny(s, " \t,")
	if end < 0 {
		return
	}
	dll := strings.ToLower(strings.Trim(s[:end], `"`))
	dll = dll[strings.LastIndexAny(dll, `\/`)+1:]
	if strings.TrimSuffix(dll, ".dll") != "shell32" {
		return
	}
	entry, rest := firstWord(strings.TrimLeft(s[end:], " \t,"))
	switch strings.ToLower(entry) {
	case "shellexec_rundll", "shellexec_rundlla", "shellexec_rundllw":
		sub := sh.child()
		sub.words = true
		l.program(rest, sub)
	}
}
