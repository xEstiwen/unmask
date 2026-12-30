package launch

import "strings"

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
