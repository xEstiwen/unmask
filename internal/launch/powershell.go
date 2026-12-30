package launch

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"

	"github.com/xEstiwen/unmask/internal/ps"
)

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
// "is", "and" or the like comes right behind a command; or if a word does
// behind a command and one word in parentheses, IWR(alias) runs. The words of a
// command that prints them do not count.

const (
	cmdletName = `(?:add|clear|compress|convert|convertfrom|convertto|copy|disable|enable|expand|export|find|foreach|format|get|import|install|invoke|join|measure|move|new|out|read|receive|register|remove|rename|resolve|restart|save|select|send|set|sort|split|start|stop|tee|test|trace|unblock|uninstall|unregister|update|wait|where|write)-[a-z]+`
	aliasName  = `(?:iex|iwr|irm|icm|ii|cd|gc|cat|type|gci|ls|dir|gi|gp|gv|gcm|gal|sal|sv|si|sp|set|saps|start|sal|gps|ps|kill|gwmi|sleep|echo|write|curl|wget|copy|del|rm|mkdir|md|cmd|whoami|hostname|ipconfig)`
	functional = `(?:is|are|was|were|has|have|can|will|may|does|and|or|the|that|which|by)`
)

var (
	codeRe = regexp.MustCompile(`(?i)^(?:\$[\w{(]|\[[\w.]+\s*[\]\[(,]|['"]|@['"({]|[a-z]:\\|\.{1,2}[\\/]|[^\s;]+\.(?:ps1|exe|bat|cmd)\b|` +
		`\d+(?:\.\.|\s*[-+*/%|])|(?:` + cmdletName + `|` + aliasName + `)(?:[\s;|)}({'"$]|$)|` +
		`(?:if|foreach|for|while|switch|try|do|function|param|trap)\s*(?:[({]|[\w-]+\s*[({]))`)
	groupRe   = regexp.MustCompile(`^(?:[({\s]|[&.]\s*[({'"$]|[&.]\s+)*`)
	operandRe = regexp.MustCompile(`(?i)^(?:-(?:join|split|not|bnot)\b|[-+!]|\d)`)
	proseRe   = regexp.MustCompile(`(?i)^(?:` + functional + `|an?|with|to|parameter|option|switch|flag|argument)\s+[a-z]|` +
		`^[({]*(?:` + cmdletName + `|` + aliasName + `)[)}]*\s+(?:cmdlets?|` + functional + `)(?:[\s.,;]|$)|^\([\w-]+\)\s+[a-z]|` +
		`^(?:` + cmdletName + `|` + aliasName + `)(?:\(s\)|'s\s|\([\w-]*\)\s+[a-z])`)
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
	for range 8 { // statements are enough to tell
		_, next, ok := strings.Cut(text, ";")
		if !ok {
			break
		}
		if text = strings.TrimSpace(next); beginsCode(text) {
			return true
		}
	}
	return false
}

// plainStart is the start of text, without the backticks and empty strings
// that hide names.
func plainStart(text string) string {
	text = strings.ReplaceAll(text[:min(len(text), 2048)], "`", "")
	return strings.TrimSpace(splitRe.ReplaceAllString(text, "$1"))
}

func beginsCode(text string) bool {
	text = text[:min(len(text), 512)]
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
	if sh.in != nil && l.add(sh.in.text, kindStdin) {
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
	if !l.add(code, kindPS) {
		l.leave(code, "")
	}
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
			if !seen[name] && v != nil && !v.vague {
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
