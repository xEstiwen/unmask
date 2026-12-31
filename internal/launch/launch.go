// Package launch reads the command lines that hand a script to PowerShell:
// powershell itself, and cmd, wmic and rundll32 in front of it. It only
// reads text; nothing is run.
package launch

import (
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
	l := &line{room: len(s), expand: 4*len(s) + 1<<16, work: 4*len(s) + 1<<16, fold: maxFold, budget: b}
	if isBatch(s) {
		p := parser{l: l, s: s, sh: &shell{}}
		p.list(false)
	} else {
		l.program(s, &shell{})
	}
	r.Steps = b.Steps - l.budget.Steps
	if len(l.found) == 0 {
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
	expand int // bytes of %x%, !x! and piped commands that may still be read
	work   int // bytes that may still be read once more for a loop
	fold   int // bytes that may still be folded
	budget ps.Budget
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

// add adds a script, and reports false when there may be no more of it.
func (l *line) add(text, kind string) bool {
	if text = strings.TrimSpace(text); text == "" {
		return true
	}
	size := len(text)
	if len(l.found) > 0 {
		size++ // the line break between the two
	}
	if size > l.room {
		return false
	}
	l.room -= size
	l.found = append(l.found, script{text, kind})
	return true
}

// leave keeps text for Rest.
func (l *line) leave(text, value string) {
	if text = strings.TrimSpace(text); text != "" && !l.dry {
		l.rest = append(l.rest, part{text: text, value: strings.TrimSpace(value)})
	}
}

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
	if sh.depth > maxNest || l.dry {
		return
	}
	name, rest := cutProgram(s)
	first := len(l.found)
	switch name {
	case "powershell", "pwsh":
		l.powershell(name, rest, sh)
	case "cmd":
		l.cmd(rest, sh)
		l.mark(first, kindCmd)
	case "wmic":
		l.wmic(rest, sh)
		l.mark(first, kindWmic)
	case "rundll32":
		l.rundll32(rest, sh)
		l.mark(first, kindRundll)
	}
}

// mark gives the scripts from first on their kind. That cmd has set a variable
// or filled a pipe says more than that it is there.
func (l *line) mark(first int, kind string) {
	for i := first; i < len(l.found); i++ {
		if k := l.found[i].kind; kind != kindCmd || k != kindVar && k != kindStdin {
			l.found[i].kind = kind
		}
	}
}
