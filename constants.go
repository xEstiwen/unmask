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
	names, values := constants(text)
	var literals []string
	for _, name := range names {
		if s, ok := values[name]; ok {
			literals = append(literals, s)
			delete(values, name)
		}
	}
	from := elements{}
	from.follow(text)
	mixed := xorRe.MatchString(text) || changes(text, from)
	return firstText(text, literals, func(s string) bool { return !mixed || likeScript(s) })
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
			if toks.plain(i) {
				word := strings.ToLower(strings.TrimPrefix(t.Value, "+"))
				words[word] = append(words[word], i)
			}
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
