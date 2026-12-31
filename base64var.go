package unmask

import (
	"regexp"
	"slices"
	"strings"

	"github.com/xEstiwen/unmask/internal/ps"
)

var (
	// nameRe is a variable, with its scope if it has one.
	nameRe   = regexp.MustCompile(`\$(?:\w+(?::\w+)?|\{\w+(?::\w+)?\})`)
	scopeRe  = regexp.MustCompile(`^(?:global|script|local|private|using):`)
	stringRe = regexp.MustCompile(`(?i)^(?:system\.)?string$`)
	// autoRe is a variable that PowerShell writes itself.
	autoRe = regexp.MustCompile(`^(?:_|args|error|event|foreach|input|lastexitcode|matches|psitem|sender|switch|this)$`)
	// setsRe is what may write a variable whose name does not show.
	setsRe = regexp.MustCompile(`(?i)(?:^|[\s;{(|&\\])(?:(?:set|new|clear|remove)-variable|sv|nv|clv|rv)(?:$|\s)|psvariable|(?:variable|function|alias):|^class$`)
	// encVarRe is an -EncodedCommand that may get a variable, and encEndRe one
	// at the end of a piece of a string.
	encVarRe = regexp.MustCompile(encParam + `\s+\\?["']?\$`)
	encEndRe = regexp.MustCompile(encParam + `\s+["']?$`)
	// readsRe is what only reads the variable in brackets behind it.
	readsRe = regexp.MustCompile(`(?i)^(?:if|elseif|while|switch|FromBase64String)$`)
)

// base64Variable decodes the first variable handed to FromBase64String in the
// script text whose value is known without following the script: see constants.
// If the script calculates or turns something round, that may be done to the
// bytes, and they have to read like a script as they are.
func base64Variable(text string) (string, string, bool) {
	if !strings.Contains(strings.ToLower(text), "frombase64string") {
		return "", "", false
	}
	literals := constants(text, tokens.decoded)
	if literals == nil {
		return "", "", false
	}
	mixed := mixes(text, literals)
	return firstText(text, literals, func(s string) bool { return !mixed || likeScript(s) })
}

// encodedVariable is base64Variable for one handed to -EncodedCommand.
func encodedVariable(text string) (string, string, bool) {
	if !encVarRe.MatchString(text) {
		return "", "", false
	}
	literals := constants(text, tokens.encoded)
	mixed := mixes(text, literals)
	for _, value := range literals {
		if s, detail, ok := commandText(value, false); ok && (!mixed || likeScript(s)) {
			return s, detail, true
		}
	}
	return "", "", false
}

// mixes reports that script, but for the base64 in it, calculates or turns
// something round.
func mixes(script string, literals []string) bool {
	code := script
	for _, s := range literals {
		if len(s) > 1<<10 { // takes long to look through, and is no code
			code = strings.ReplaceAll(code, s, "")
		}
	}
	from := elements{}
	from.follow(code)
	return xorRe.MatchString(code) || changes(code, from)
}

// constants returns the values of the variables that script hands to what
// decodes them, in order, if they can have only one. handed is the variable that
// is handed over at a token, or "".
//
// Such a variable is written once: by a statement $name = 'text', or as the only
// parameter of a function that is called once, by f 'text'. Wherever else it is
// named it is only read: see read. Anything more may write it, and so may a
// command that is given its name.
func constants(script string, handed func(toks tokens, i int) string) (values []string) {
	toks := tokens(slices.DeleteFunc(ps.Tokenize(script), func(t ps.Token) bool { return t.Kind == ps.Space || t.Kind == ps.Comment }))
	if toks.hides() {
		return nil
	}
	mentions := toks.mentions()
	done := map[string]bool{"": true}
	for i := range toks {
		if name := handed(toks, i); !done[name] {
			done[name] = true
			if value, ok := toks.value(name, mentions); ok {
				values = append(values, value)
			}
		}
	}
	return values
}

// mention is how a script names something.
type mention struct {
	words    []int  // where a word or a string is the name
	given    bool   // one of them is no member, so a command may be given the name
	written  int    // how often a variable of that name is given a value that shows
	value    int    // where the value is, or
	function string // the function that it is the parameter of
	other    int    // how often the variable is named in a way that may write it
}

// mentions collects everything that is named, in lower case.
func (toks tokens) mentions() map[string]*mention {
	all := map[string]*mention{}
	of := func(name string) *mention {
		if all[name] == nil {
			all[name] = &mention{}
		}
		return all[name]
	}
	inText := func(text string) { // a string may be run
		for _, name := range nameRe.FindAllString(text, -1) {
			of(variableName(name)).other++
		}
	}
	blocks := toks.blocks()
	for i, t := range toks {
		if toks.names(i) {
			m := of(strings.ToLower(strings.TrimPrefix(t.Value, "+"))) // -OutVariable +name
			m.words = append(m.words, i)
			m.given = m.given || !toks.is(i-1, ".") && !toks.is(i-1, "::")
		}
		switch t.Kind {
		case ps.StringLit, ps.Opaque:
			inText(t.Text)
		case ps.ExpandString:
			for _, p := range t.Parts {
				if !p.Expr || !isName(p.Lit) {
					inText(p.Lit)
				}
			}
		case ps.Variable:
			m := of(variableName(t.Text))
			if function := toks.parameter(i); function != "" {
				m.function = function
				m.written++
			} else if blocks[i] && toks.assigned(i) {
				m.value = i + 2
				m.written++
			} else if !toks.read(i) {
				m.other++
			}
		}
	}
	return all
}

// value is the only value that the variable name can have, if that is known.
func (toks tokens) value(name string, mentions map[string]*mention) (string, bool) {
	m := mentions[name]
	if m == nil || m.written != 1 || m.other != 0 || m.given || autoRe.MatchString(name) {
		return "", false
	}
	if m.function == "" {
		return toks.at(m.value).Value, true
	}
	f := mentions[m.function]
	if f == nil || len(f.words) != 2 { // one is the definition
		return "", false
	}
	return toks.argument(f.words[1])
}

// hides reports that a variable may be written whose name does not show.
func (toks tokens) hides() bool {
	return slices.ContainsFunc(toks, func(t ps.Token) bool {
		switch t.Kind {
		case ps.Word, ps.StringLit, ps.ExpandString, ps.Variable, ps.Opaque:
			return setsRe.MatchString(t.Value)
		}
		return false
	})
}

// blocks tells of each token whether it stands right in a block of statements,
// not in other brackets.
func (toks tokens) blocks() []bool {
	in := make([]bool, len(toks))
	open := []bool{true}
	for i, t := range toks {
		in[i] = open[len(open)-1]
		if t.Kind != ps.Punct {
			continue
		}
		switch {
		case strings.HasSuffix(t.Value, "{"), strings.HasSuffix(t.Value, "("), t.Value == "[":
			open = append(open, t.Value == "{" || t.Value == "$(")
		case t.Value == "}", t.Value == ")", t.Value == "]":
			open = open[:max(len(open)-1, 1)]
		}
	}
	return in
}

// isName reports that s is a variable and nothing more.
func isName(s string) bool { return s != "" && nameRe.FindString(s) == s }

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

// is reports that the sign at i is value. A string may hold the same.
func (toks tokens) is(i int, value string) bool {
	t := toks.at(i)
	return (t.Kind == ps.Punct || t.Kind == ps.Operator) && t.Value == value
}

// plain reports that a string without variables is at i.
func (toks tokens) plain(i int) bool {
	t := toks.at(i)
	return t.Kind == ps.StringLit || t.Kind == ps.ExpandString && !slices.ContainsFunc(t.Parts, func(p ps.Part) bool { return p.Expr })
}

// names reports that a word or a string is at i, which may name something.
func (toks tokens) names(i int) bool {
	kind := toks.at(i).Kind
	return kind == ps.Word || kind == ps.Opaque || toks.plain(i)
}

// ends reports that no statement goes on over i.
func (toks tokens) ends(i int) bool {
	t := toks.at(i)
	return t.Kind == ps.Newline && !t.Joined || toks.is(i, ";") || toks.is(i, "{") || toks.is(i, "}")
}

// decoded is the variable that FromBase64String at i is called with, or "".
func (toks tokens) decoded(i int) string {
	if !toks.names(i) || !strings.EqualFold(toks.at(i).Value, "FromBase64String") || !toks.is(i+1, "(") || !toks.is(i+3, ")") {
		return ""
	}
	arg := strings.Trim(toks.at(i+2).Text, `"`)
	if !isName(arg) {
		return ""
	}
	return variableName(arg)
}

// encoded is the variable that is the value of an -EncodedCommand at i, also in
// a string that holds the whole command line, or "".
func (toks tokens) encoded(i int) string {
	t := toks.at(i)
	switch {
	case t.Kind == ps.ExpandString:
		for j := 1; j < len(t.Parts); j++ {
			if p := t.Parts[j]; p.Expr && isName(p.Lit) {
				if m := encEndRe.FindStringSubmatch(t.Parts[j-1].Lit); m != nil && !t.Parts[j-1].Expr && isEncodedParam(m[1]) {
					return variableName(p.Lit)
				}
			}
		}
	case t.Kind == ps.Param || t.Kind == ps.Word:
		if arg := strings.Trim(toks.at(i+1).Text, `"`); isName(arg) && isEncodedParam(strings.TrimLeft(t.Text, "-/\u2013\u2014\u2015")) {
			return variableName(arg)
		}
	}
	return ""
}

// typed is the index of what stands in front of the variable at i and its type,
// which may be [string].
func (toks tokens) typed(i int) int {
	if t := toks.at(i - 1); t.Kind == ps.Type && stringRe.MatchString(t.Value) {
		return i - 2
	}
	return i - 1
}

// parameter is the function that the variable at i is the only parameter of,
// or "".
func (toks tokens) parameter(i int) string {
	if !toks.is(i+1, ")") {
		return ""
	}
	return toks.function(toks.typed(i))
}

// assigned reports that the variable at i is given a string, and that this is
// all the statement does.
func (toks tokens) assigned(i int) bool {
	return toks.ends(toks.typed(i)) && toks.is(i+1, "=") && toks.plain(i+2) && toks.ends(i+3)
}

// read reports that the variable at i is plainly not written there: it is handed
// to FromBase64String, stands in front of a member, or is an argument, a
// condition or all of a value.
func (toks tokens) read(i int) bool {
	word := func(i int) bool { return toks.at(i).Kind == ps.Word || toks.at(i).Kind == ps.Param }
	hasMember := toks.is(i+1, ".") && !toks.is(i-1, ".")
	isArgument := word(i-1) && (word(i+1) || toks.ends(i+1) || toks.is(i+1, ")") || toks.is(i+1, "|"))
	isValue := toks.is(i-1, "=") && toks.ends(i+1)
	isTested := toks.is(i-1, "(") && toks.is(i+1, ")") && readsRe.MatchString(toks.at(i-2).Value)
	return hasMember || isArgument || isValue || isTested
}

// function is the name of the function whose parameters begin at i, as in
// function f( or function f { param(, or "".
func (toks tokens) function(i int) string {
	if !toks.is(i, "(") {
		return ""
	}
	back := func() { // over a line end
		if i--; toks.at(i).Kind == ps.Newline {
			i--
		}
	}
	if back(); strings.EqualFold(toks.at(i).Value, "param") {
		if back(); !toks.is(i, "{") {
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
	if toks.is(arg, "(") && toks.is(arg+2, ")") {
		arg, end = arg+1, end+2
	}
	begins := toks.ends(i-1) || slices.ContainsFunc([]string{"(", "$(", "@(", "=", "&"}, func(sign string) bool { return toks.is(i-1, sign) })
	ends := toks.ends(end) || toks.is(end, ")") || toks.is(end, "|")
	return toks.at(arg).Value, begins && toks.plain(arg) && ends
}
