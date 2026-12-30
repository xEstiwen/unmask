// Package launch reads the command lines that hand a script to PowerShell:
// powershell itself, and cmd, wmic and rundll32 in front of it. It only
// reads text; nothing is run.
package launch

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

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
	// foldSteps and stepsPerByte are the budget of one such fold, which is
	// also within that of the caller.
	foldSteps    = 4096
	stepsPerByte = 8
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
	// well, if it does anything else. The options of the launchers themselves
	// are not.
	Rest []string
	// Steps is what folding took from the budget, also when s is no launcher.
	Steps int
}

// Unwrap is Open for a caller that wants one text: the scripts, a line
// each. inner is never longer than s.
func Unwrap(s string) (inner, kind string, ok bool) {
	r, ok := Open(s, ps.DefaultBudget())
	return strings.Join(r.Scripts, "\n"), r.Kind, ok
}

// Open reads s as a command line that starts PowerShell. ok is false when it
// is anything else. b bounds the folding that finds out whether a script runs
// a variable; without steps none does.
func Open(s string, b ps.Budget) (r Result, ok bool) {
	s = strings.TrimSpace(s)
	if manyLines(s) {
		return Result{}, false
	}
	l := &line{room: len(s), expand: 4 * len(s), work: 4*len(s) + 1<<16, fold: maxFold, budget: b}
	if isBatch(s) {
		p := parser{l: l, s: s, sh: &shell{}}
		p.list(false)
	} else {
		l.program(s, &shell{})
	}
	r.Steps = b.Steps - l.budget.Steps
	if l.failed || len(l.found) == 0 {
		return r, false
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
	work   int // bytes that may still be read once more for a loop
	fold   int // bytes that may still be folded
	budget ps.Budget
	failed bool
	found  []script
	rest   []part
	dry    bool // only find out which variables the commands set
	grew   bool // a dry run has made a known value unknown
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
	if text = strings.TrimSpace(text); text != "" && !l.dry {
		l.rest = append(l.rest, part{text: text, value: strings.TrimSpace(value)})
	}
}

// shell is what a program is started with.
type shell struct {
	parent  *shell
	vars    map[string]*variable // set by this cmd, by lower-case name; nil is not known, or not set
	log     []string             // the names set, in order
	lost    bool                 // any name but those in vars is not known
	loops   int                  // the for commands around: %i is not filled in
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
	vague    bool // cmd would have filled in more of it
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
	return &shell{parent: sh, in: sh.in, piped: sh.piped, loops: sh.loops, depth: sh.depth + 1}
}

func (sh *shell) lookup(name string) *variable {
	name = strings.ToLower(name)
	for ; sh != nil; sh = sh.parent {
		if v, ok := sh.vars[name]; ok {
			return v
		}
		if sh.lost {
			break
		}
	}
	return nil
}

func (l *line) set(sh *shell, name string, v *variable) {
	if l.dry {
		if v = nil; sh.lookup(name) != nil {
			l.grew = true
		}
	}
	if sh.vars == nil {
		sh.vars = map[string]*variable{}
	}
	name = strings.ToLower(name)
	sh.vars[name] = v
	sh.log = append(sh.log, name)
}

// forget makes the variables unknown that were set after log had mark names.
func (sh *shell) forget(mark int) {
	for _, name := range sh.log[mark:] {
		sh.vars[name] = nil
	}
}

// lose makes all variables unknown.
func (l *line) lose(sh *shell) {
	l.grew = l.grew || !sh.lost
	for _, v := range sh.vars {
		l.grew = l.grew || v != nil
	}
	sh.vars, sh.lost = map[string]*variable{}, true
}

var unresolvedRe = regexp.MustCompile(`%[A-Za-z_][\w()#$.-]*(?::[^%]*)?%|%~[A-Za-z]*\d`)

// unresolved reports that cmd would have put something else in s: the value
// of a variable that the line does not set.
func (sh *shell) unresolved(s string) bool {
	return sh.delayed && strings.Contains(s, "!") || strings.Contains(s, "%") && (sh.loops > 0 || unresolvedRe.MatchString(s))
}

// ---- words

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

func isLetter(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' }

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
	if sh.depth > maxNest || l.failed || l.dry {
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

// A sentence may start with the word powershell, so text that is not in
// quotes has to pass for a script.
//
// Without -Command it is one if it begins the way PowerShell code does, or
// has a statement behind a semicolon that does: with a cmdlet's name, a
// common alias, a variable, a type, a string, a path or a program, a block or
// an expression in parentheses that begins like that. Behind -Command it is
// one unless it reads as a sentence.
//
// It reads as a sentence if it begins with a word like "is" or "the" and
// another word; if three words or more at its start are plain, the first may
// be a cmdlet, and one of them is a word like "you" or "that"; or if "cmdlet",
// "is", "and" or the like comes right behind a command. The words of a
// command that prints them do not count.

const (
	cmdletName = `(?:add|clear|compress|convert|convertfrom|convertto|copy|disable|enable|expand|export|find|foreach|format|get|import|install|invoke|join|measure|move|new|out|read|receive|register|remove|rename|resolve|restart|save|select|send|set|sort|split|start|stop|tee|test|trace|unblock|uninstall|unregister|update|wait|where|write)-[a-z]+`
	aliasName  = `(?:iex|iwr|irm|icm|ii|cd|gc|cat|type|gci|ls|dir|gi|gp|gv|gcm|gal|sal|sv|si|sp|set|saps|start|sal|gps|ps|kill|gwmi|sleep|echo|write|curl|wget|copy|del|rm|mkdir|md|cmd|whoami|hostname|ipconfig)`
	functional = `(?:is|are|was|were|has|have|can|will|may|does|and|or|the|that|which|by)`
)

var (
	codeRe = regexp.MustCompile(`(?i)^(?:\$[\w{(]|\[[\w.]+\s*[\]\[(,]|['"]|@['"({]|[a-z]:\\|\.{1,2}[\\/]|\S+\.(?:ps1|exe|bat|cmd)\b|` +
		`\d+(?:\.\.|\s*[-+*/%|])|(?:` + cmdletName + `|` + aliasName + `)(?:[\s;|)}]|$)|` +
		`(?:if|foreach|for|while|switch|try|do|function|param|trap)\s*(?:[({]|[\w-]+\s*[({]))`)
	groupRe   = regexp.MustCompile(`^(?:[({\s]|[&.]\s*[({'"$]|[&.]\s+)*`)
	operandRe = regexp.MustCompile(`(?i)^(?:-(?:join|split|not|bnot)\b|[-+!]|\d)`)
	proseRe   = regexp.MustCompile(`(?i)^(?:` + functional + `|an?|with|to|parameter|option|switch|flag|argument)\s+[a-z]|` +
		`^[({]*(?:` + cmdletName + `|` + aliasName + `)[)}]*\s+(?:cmdlets?|` + functional + `)(?:[\s.,;]|$)|^\([\w-]+\)\s+[a-z]`)
	splitRe  = regexp.MustCompile(`([A-Za-z])(?:''|"")+\b`)
	printsRe = regexp.MustCompile(`(?i)^(?:write|out)-|^(?:echo|write)\s`)
	cmdletRe = regexp.MustCompile(`(?i)^` + cmdletName + `$`)
	plainRe  = regexp.MustCompile(`^[A-Za-z]+[.,:!?]?$`)
	linkRe   = regexp.MustCompile(`(?i)^(?:` + functional + `|you|your|lets|to|with|of|it|every)[.,:!?]?$`)
)

// isProse reports that text reads as a sentence.
func isProse(text string) bool {
	text = plainStart(text)
	if printsRe.MatchString(text) {
		return false
	}
	if proseRe.MatchString(text) {
		return true
	}
	words := strings.Fields(text)
	words = words[:min(len(words), 8)]
	links := false
	for i, w := range words {
		if !plainRe.MatchString(w) && (i > 0 || !cmdletRe.MatchString(w)) {
			return links && i >= 3
		}
		links = links || linkRe.MatchString(w)
	}
	return links && len(words) >= 3
}

// isCode reports that text can only be meant as PowerShell.
func isCode(text string) bool {
	if isProse(text) {
		return false
	}
	text = plainStart(text)
	if beginsCode(text) {
		return true
	}
	for {
		_, next, ok := strings.Cut(text, ";")
		if !ok {
			return false
		}
		if text = strings.TrimSpace(next); beginsCode(text) {
			return true
		}
	}
}

// plainStart is the start of text, without the backticks and empty strings
// that hide names.
func plainStart(text string) string {
	text = strings.ReplaceAll(text[:min(len(text), 4096)], "`", "")
	return strings.TrimSpace(splitRe.ReplaceAllString(text, "$1"))
}

func beginsCode(text string) bool {
	open := groupRe.FindString(text)
	text = text[len(open):]
	switch open = strings.TrimSpace(open); {
	case strings.HasSuffix(open, "'"), strings.HasSuffix(open, `"`), strings.HasSuffix(open, "$"):
		return true // & 'name', . $x
	case strings.HasSuffix(open, "("), strings.HasSuffix(open, "{"):
		return operandRe.MatchString(text) || codeRe.MatchString(text)
	}
	return codeRe.MatchString(text)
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
	if given := l.given(code, sh); given != nil {
		size := len(code)
		for _, v := range given {
			size += len(v)
		}
		fold := func(given map[string]string) (f ps.Folded, all bool) {
			b := l.budget
			b.Steps = min(foldSteps+stepsPerByte*size, b.Steps)
			f = ps.FoldGiven(code, given, b)
			l.budget.Steps -= min(f.Steps, b.Steps)
			return f, f.Steps <= b.Steps
		}
		if f, _ := fold(given); len(f.Sinks) > 0 {
			_, piped := given["input"]
			// differs reports that the code runs something else with given.
			differs := func(given map[string]string) bool {
				g, all := fold(given)
				return all && !slices.Equal(f.Sinks, g.Sinks)
			}
			kind := ""
			if delete(given, "input"); piped && differs(given) {
				kind = kindStdin
			} else if differs(nil) {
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
		if text := strings.TrimSuffix(sh.in.text, "\n"); !strings.Contains(text, "\n") && !sh.in.vague {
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
		if of.lost {
			break
		}
	}
	if len(given) == 0 || size > l.fold || l.budget.Steps <= 0 {
		return nil
	}
	l.fold -= size
	return given
}

// ---- cmd

// isBatch reports that s, which may have nothing of cmd in front, is a line
// for cmd: from a batch file, or typed at its prompt.
func isBatch(s string) bool {
	if word, _ := firstWord(s); strings.Contains(word, "^") || strings.HasPrefix(s, "@") && len(s) > 1 && isLetter(s[1]) {
		return true
	}
	for _, name := range []string{"echo", "set", "start", "call"} {
		if _, ok := builtin(s, name); ok {
			return true
		}
	}
	// PowerShell has if ($x) and for ($i …).
	if rest, ok := builtin(s, "if"); ok {
		return !strings.HasPrefix(trimBlanks(rest), "(")
	}
	if rest, ok := builtin(s, "for"); ok {
		rest = trimBlanks(rest)
		return strings.HasPrefix(rest, "%") || strings.HasPrefix(rest, "/")
	}
	name, _ := cutProgram(s)
	return name != "cmd" && hasBatchSyntax(s, name != "")
}

// hasBatchSyntax looks outside all quotes for what cmd reads and PowerShell
// would not take: a caret in front of an operator or inside a word, or an &,
// && or || that ends a command. PowerShell's & starts one, or stands in front
// of a block, a string or a variable. Behind the & has to be a word; one that
// starts PowerShell when s itself does not (launcher is false).
func hasBatchSyntax(s string, launcher bool) bool {
	var quote byte
	last := byte(';')         // the last character that is no blank
	assigns, size := false, 0 // the last word has a $ in it, and its length
	for i := 0; i < len(s); i++ {
		c := s[i]
		before := byte(' ')
		if i > 0 {
			before = s[i-1]
		}
		switch {
		case c == '\\' && quote != '\'':
			if i++; i < len(s) {
				c = s[i]
			}
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' && !isLetter(before):
			quote = c
		case i+1 >= len(s):
		case c == '^':
			if launcher && (strings.IndexByte("|&<>^()", s[i+1]) >= 0 || isLetter(before) && isLetter(s[i+1])) {
				return true
			}
		case c == '&' || c == '|' && s[i+1] == '|':
			ends := strings.IndexByte(";{(|,&<>", last) < 0 && (last != '=' || size > 1 && !assigns) // -enc YQA=
			double := s[i+1] == c
			if double {
				i++
			}
			if !ends {
				break
			}
			next := trimBlanks(s[i+1 : min(i+1+128, len(s))])
			program, _ := cutProgram(next)
			if program != "" || launcher && next != "" && (isLetter(next[0]) || next[0] == '@') &&
				(double || isBlank(before) || before == '"') {
				return true
			}
		}
		if isBlank(c) {
			continue
		}
		if last = c; isBlank(before) {
			assigns, size = false, 0
		}
		size++
		assigns = assigns || c == '$'
	}
	return false
}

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
	depth int // open parentheses, and if in if
	// branched reports that the last item was an if.
	branched bool
}

// list reads commands up to the end of the line, or of the group when
// nested, and runs each. It returns what they print, nil when not known.
func (p *parser) list(nested bool) *string {
	var out strings.Builder
	known := true
	in, piped := p.sh.in, p.sh.piped // what the list itself reads
	loops := p.sh.loops
	branch := -1  // the length of sh.log at the first if or for
	pipe := false // the last operator was |
	chain := -1   // the length of sh.log at the first && or || behind a command that may fail
	for !p.l.failed {
		p.skip(" \t@,;=")
		from, mark := len(p.l.rest), len(p.sh.log)
		printed, _, loop := p.item(nested, pipe)
		if branch < 0 && (loop || p.branched) {
			branch = mark // the commands that follow belong to it
		}
		if loop {
			known = false
			continue
		}
		text, files := p.scan(nested, "") // cmd takes nothing behind a group
		p.l.leave(text+files, "")
		op := p.operator(nested)
		if pipe || op == "|" {
			p.sh.forget(mark) // another process has set them
		}
		pipe = op == "|"
		if pipe {
			p.sh.in, p.sh.piped = nil, true
			if printed != nil {
				p.sh.in = &input{*printed, p.sh.unresolved(*printed), from, len(p.l.rest)}
			}
			continue
		}
		p.sh.in, p.sh.piped = in, piped
		switch {
		case op != "&&" && op != "||":
			if chain >= 0 {
				p.sh.forget(chain) // it is not certain that they were set
			}
			chain = -1
		case chain < 0 && (op == "||" || printed == nil):
			chain = len(p.sh.log)
		}
		if printed == nil {
			known = false
		} else if known {
			out.WriteString(*printed)
		}
		if op == "" || op == ")" {
			break
		}
	}
	p.sh.loops = loops
	if branch >= 0 {
		p.sh.forget(branch)
	}
	p.branched = branch >= 0
	if !known {
		return nil
	}
	s := out.String()
	return &s
}

// item reads a group, an if or one simple command, and runs it. Of a for it
// reads the head only and reports loop: what the loop runs is the rest of
// the list.
func (p *parser) item(nested, pipe bool) (printed *string, group, loop bool) {
	p.branched = false
	switch {
	case p.i < len(p.s) && p.s[p.i] == '(':
		if p.depth >= maxNest {
			p.l.failed = true
			return nil, true, false
		}
		p.i++
		p.depth++
		printed = p.list(true)
		p.depth--
		p.branched = false
		p.l.leave(p.files(), "")
		return printed, true, false
	case p.keyword("if"):
		loop = p.branch(nested, pipe)
		p.branched = true
		return nil, false, loop
	case p.keyword("for"):
		return nil, false, p.loop(nested)
	}
	text, files := p.scan(nested, "")
	if _, ok := builtin(text, "rem"); ok {
		text += files + p.s[p.i:] // all of the line is the remark
		p.i, files = len(p.s), ""
	}
	after := p.s[p.i:]
	pipe = pipe || strings.HasPrefix(after, "|") && !strings.HasPrefix(after, "||")
	return p.l.command(text, files, p.sh, pipe), false, false
}

// files reads the redirections behind a group.
func (p *parser) files() string {
	start := p.i
	for end := p.i; ; end = p.i {
		p.skip(" \t")
		if p.i+1 < len(p.s) && '0' <= p.s[p.i] && p.s[p.i] <= '9' {
			p.i++
		}
		if p.i >= len(p.s) || p.s[p.i] != '<' && p.s[p.i] != '>' {
			p.i = end
			return p.s[start:end]
		}
		p.redirection()
	}
}

// keyword reads the word name, which cmd knows by its place.
func (p *parser) keyword(name string) bool {
	i, n := p.i, 0
	for ; i < len(p.s) && n < len(name); i++ {
		if c := p.s[i]; c|0x20 == name[n] {
			n++
		} else if c != '^' {
			return false
		}
	}
	if n < len(name) || i < len(p.s) && strings.IndexByte(" \t/,;=(\"", p.s[i]) < 0 {
		return false
	}
	p.i = i
	return true
}

// maxHead is how many words the head of an if or a for may have.
const maxHead = 16

// branch reads if [/i] [not] condition command [else command], behind the
// if, and runs both commands, although none is certain to run: what they set
// is not known afterwards.
func (p *parser) branch(nested, pipe bool) (loop bool) {
	start, mark := p.i, len(p.sh.log)
	head, words := "if", 0
	word := func() string {
		p.skip(" \t")
		w, files := p.scan(nested, " \t")
		head += " " + w + files
		words++
		return strings.ToLower(w)
	}
	w := word()
	for (w == "/i" || w == "not") && words < maxHead {
		w = word()
	}
	switch w {
	case "exist", "defined", "errorlevel", "cmdextversion":
		word()
	default: // a==b, with blanks or without, or a equ b
		if !strings.Contains(w, "==") {
			w = word()
		}
		if strings.HasSuffix(w, "==") || !strings.Contains(w, "==") {
			word()
		}
	}
	p.skip(" \t@,;=")
	if p.depth >= maxNest || p.i >= len(p.s) || strings.IndexByte("&|)", p.s[p.i]) >= 0 {
		p.unread("if", start)
		return false
	}
	p.l.leave(head, "")
	p.depth++
	_, group, loop := p.item(nested, pipe)
	p.sh.forget(mark)
	if p.skip(" \t"); group && p.keyword("else") {
		p.skip(" \t@,;=")
		_, _, loop = p.item(nested, pipe)
		p.sh.forget(mark)
	}
	p.depth--
	return loop
}

// loop reads for [option …] %x in (set) do, behind the for. A variable that
// the commands behind it set is not known from here on: they may have run
// before.
func (p *parser) loop(nested bool) bool {
	start := p.i
	head := []byte("for")
	last := ""
	word := func() {
		p.skip(" \t,;=")
		w, _ := p.scan(nested, " \t(")
		head = append(append(head, ' '), w...)
		last = strings.ToLower(w)
	}
	for n := 0; n < maxHead && last != "in"; n++ {
		word()
	}
	p.skip(" \t")
	if last != "in" || p.i >= len(p.s) || p.s[p.i] != '(' {
		p.unread("for", start)
		return false
	}
	p.i++
	set, _ := p.scan(true, "")
	if p.i >= len(p.s) || p.s[p.i] != ')' {
		p.unread("for", start)
		return false
	}
	p.i++
	head = append(append(append(head, " ("...), set...), ')')
	if word(); last != "do" {
		p.unread("for", start)
		return false
	}
	p.l.leave(string(head), "")
	p.sh.loops++
	if p.l.dry {
		return true
	}
	at, in, piped := p.i, p.sh.in, p.sh.piped
	for grew := true; grew; {
		if p.l.work -= len(p.s) - at; p.l.work < 0 {
			break
		}
		p.l.dry, p.l.grew = true, false
		p.list(nested)
		p.i, p.sh.in, p.sh.piped = at, in, piped
		p.l.dry, grew = false, p.l.grew
	}
	if p.l.work < 0 {
		p.l.lose(p.sh)
	}
	return true
}

// unread leaves the line from the if or for before start as it is.
func (p *parser) unread(name string, start int) {
	p.l.leave(name+p.s[start:], "")
	p.i = len(p.s)
	p.l.lose(p.sh)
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
		return p.s[p.i-2 : p.i] // && and ||: both sides are read
	}
	return string(c)
}

// scan reads one command, or up to one of the characters in stop: carets are
// taken out and variables filled in as cmd does it, and redirections put into
// files.
func (p *parser) scan(nested bool, stop string) (text, files string) {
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
		case c == '&' || c == '|' || c == ')' && nested || strings.IndexByte(stop, c) >= 0:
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

// variable is the text for the %x% or !x! at p.i, if the line has set x. It
// may ask for a part of the value, %x:~1,2%, or for a replacement, %x:a=b%.
func (p *parser) variable(mark byte) (v string, end int, ok bool) {
	n := strings.IndexByte(p.s[p.i+1:], mark)
	if n <= 0 || n > 1024 {
		return "", 0, false
	}
	name := p.s[p.i+1 : p.i+1+n]
	end = p.i + n + 2
	if set := p.sh.lookup(name); set != nil {
		if !p.l.spend(len(set.value)) {
			return "", 0, false
		}
		if !p.l.dry {
			p.l.rest[set.part].shown = true
		}
		return set.value, end, true
	}
	name, how, _ := strings.Cut(name, ":")
	set := p.sh.lookup(name)
	if set == nil || how == "" {
		return "", 0, false
	}
	if of, ok := strings.CutPrefix(how, "~"); ok {
		v, ok = p.l.slice(set.value, of)
		return v, end, ok
	}
	old, by, ok := strings.Cut(how, "=")
	if !ok || old == "" {
		return "", 0, false
	}
	v, ok = p.l.replace(set.value, old, by)
	return v, end, ok
}

// spend takes n bytes of a value from what the line may have.
func (l *line) spend(n int) bool {
	if l.dry {
		l.work -= n
		return l.work >= 0
	}
	if l.expand -= n; l.expand < 0 {
		l.failed = true
		return false
	}
	return true
}

// slice is %x:~of% for the value s: the offset, and the length. One below
// zero counts from the end.
func (l *line) slice(s, of string) (string, bool) {
	from, count, limited := strings.Cut(of, ",")
	a, ok := number(from)
	if !ok {
		return "", false
	}
	b := 0
	if limited {
		if b, ok = number(count); !ok {
			return "", false
		}
	}
	cut := func(n int) (int, int) {
		if a < 0 {
			a += n
		}
		a = min(max(a, 0), n)
		switch {
		case !limited:
			b = n
		case b < 0:
			b += n
		default:
			b += a
		}
		return a, min(max(b, a), n)
	}
	if !l.spend(len(s)) {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 { // cmd counts UTF-16
			u := utf16.Encode([]rune(s))
			i, j := cut(len(u))
			return string(utf16.Decode(u[i:j])), true
		}
	}
	i, j := cut(len(s))
	return s[i:j], true
}

func number(s string) (int, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 0, 32)
	return int(n), err == nil && !strings.Contains(s, "_")
}

// replace is %x:old=by% for the value s: every old, in capitals or not, or
// with *old all up to the first one.
func (l *line) replace(s, old, by string) (string, bool) {
	old, first := strings.CutPrefix(old, "*")
	if old == "" || !l.spend(len(s)) {
		return "", false
	}
	low, old := lowerASCII(s), lowerASCII(old)
	n := strings.Count(low, old)
	if n == 0 {
		return s, true
	}
	if first {
		return by + s[strings.Index(low, old)+len(old):], l.spend(len(by))
	}
	if !l.spend(n * len(by)) {
		return "", false
	}
	var b strings.Builder
	for i := 0; ; {
		at := strings.Index(low[i:], old)
		if at < 0 {
			b.WriteString(s[i:])
			return b.String(), true
		}
		b.WriteString(s[i : i+at])
		b.WriteString(by)
		i += at + len(old)
	}
}

// lowerASCII is s with small letters, byte for byte.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 0x20
		}
	}
	return string(b)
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
	text := strings.TrimSpace(s) + files
	called, started := false, false
	for {
		s = strings.TrimLeft(s, " \t@,;=")
		if rest, ok := builtin(s, "call"); ok {
			s, called = rest, true
		} else if rest, ok := builtin(s, "start"); ok {
			s, started = startArgs(rest), true
		} else {
			break
		}
	}
	if s == "" {
		l.leave(files, "")
		return &none
	}
	piped = piped || started // so does start
	if rest, ok := builtin(s, "echo"); ok {
		value := ""
		if files == "" && rest != "" {
			value = rest[1:]
		}
		l.leave(text, value)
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
		l.leave(text, "")
		if !piped {
			l.setVar(rest, sh)
		}
		return &none
	}
	if _, ok := builtin(s, "rem"); ok {
		l.leave(text, "")
		return &none
	}
	for _, name := range []string{"path", "prompt"} {
		if _, ok := builtin(s, name); ok && !piped {
			l.set(sh, name, nil)
		}
	}
	if !piped && maySet(s, called, sh) {
		l.lose(sh)
	}
	found, rest := len(l.found), len(l.rest)
	l.program(s, sh.child())
	if len(l.found) == found && len(l.rest) == rest {
		l.leave(text, "")
	} else {
		l.leave(files, "")
	}
	return nil
}

// maySet reports a command that can set any variable: a batch file, a call
// of a label or of what may be a batch file, a word that is not known, and
// what cmd has read as something else.
func maySet(s string, called bool, sh *shell) bool {
	if name, _ := cutProgram(s); name != "" {
		return false
	}
	for _, name := range []string{"setlocal", "endlocal", "if", "for"} {
		if _, ok := builtin(s, name); ok {
			return true
		}
	}
	word, _ := firstWord(s)
	word = strings.ToLower(strings.ReplaceAll(word, `"`, ""))
	base := word[strings.LastIndexAny(word, `\/`)+1:]
	switch dot := strings.LastIndexByte(base, '.'); {
	case dot < 0:
		return called || sh.unresolved(word)
	case base[dot:] == ".exe" || base[dot:] == ".com":
		return false
	default:
		return base[dot:] == ".bat" || base[dot:] == ".cmd" || sh.unresolved(word)
	}
}

// setVar is cmd's set: set x=text, or set "x=text". Its command is the last
// part of the rest.
func (l *line) setVar(s string, sh *shell) {
	s = trimBlanks(s)
	how := ""
	if strings.HasPrefix(s, "/") { // set /a x=1+1, set /p x=text
		how = lowerASCII(s[:min(2, len(s))])
		s = trimBlanks(s[len(how):])
	}
	if how == "/a" {
		if sh.unresolved(s) {
			l.lose(sh)
			return
		}
		for _, name := range strings.FieldsFunc(s, func(c rune) bool { return strings.ContainsRune("\" \t=,()!~+-*/%&|^<>", c) }) {
			l.set(sh, name, nil)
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
	case sh.unresolved(name):
		l.lose(sh)
	case how != "" || v == "" || l.dry || sh.unresolved(v):
		l.set(sh, name, nil)
	default:
		last := len(l.rest) - 1
		l.rest[last].value = strings.TrimSpace(v)
		l.set(sh, name, &variable{v, last})
	}
}

// startArgs is the command line that start is given: what follows its options
// and the window's title, which is the first argument in quotes and may stand
// anywhere among the options.
func startArgs(s string) string {
	for title := false; ; {
		s = trimBlanks(s)
		quoted := strings.HasPrefix(s, `"`)
		if quoted && title || !quoted && !strings.HasPrefix(s, "/") {
			return s
		}
		title = title || quoted
		var word string
		word, s = firstWord(s)
		switch strings.ToLower(word) {
		case "/d", "/node", "/affinity", "/machine":
			_, s = firstWord(trimBlanks(s))
		}
	}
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
	// Inside the text \" is a quote; but "\" is how Invoke-Obfuscation writes
	// one that is to be escaped again for PowerShell.
	if !strings.Contains(s, `"\"`) {
		s = strings.ReplaceAll(s, `\"`, `"`)
	}
	if after = trimBlanks(after); after != "" && isLetter(after[0]) {
		return // a sentence goes on behind the quote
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
		if name, args := cutProgram(rest); name == "cmd" {
			text, _ := (&argv{s: args}).rest()
			rest = "cmd " + text
		}
		l.program(rest, sub)
	}
}
