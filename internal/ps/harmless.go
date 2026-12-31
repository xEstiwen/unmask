package ps

import (
	"regexp"
	"slices"
	"strings"
)

// Statements that scripts begin with and that change nothing a modelled
// expression reads. The list is closed: a statement has to match in full, with
// literal arguments, and any other kills the Env (Exec).

// maxHarmless is how long such a statement may be, but for a function.
const maxHarmless = 512

// harmless reports that st, a statement of the script itself and not of a block
// in it, is on the list, and notes the little that it does change.
func (e *Env) harmless(st Node) bool {
	pos, end := st.Span()
	if e.dead || pos < 0 || end > len(e.src) || pos > end || !e.charge(1) {
		return false
	}
	src := e.src[pos:end]
	switch n := st.(type) {
	case *Assign:
		return e.setsPreference(n)
	case *Command:
		return len(src) <= maxHarmless && e.charge(callSteps+len(src)/4) && e.setsUp(n)
	case *OpaqueNode:
		if m := functionRe.FindStringSubmatch(src[:min(len(src), maxHarmless)]); m != nil {
			// A function does nothing before it is called, and to call it kills,
			// because its name is not modelled. One that is may stand for a
			// command from here on, though.
			_, modelled := cmdClasses[strings.ToLower(m[1])]
			return !modelled && strings.HasSuffix(src, "}")
		}
		return len(src) <= maxHarmless && e.bytes(16*len(src)) && (e.setsProtocol(src) || e.declares(src, pos))
	}
	return false
}

var functionRe = regexp.MustCompile(`(?i)^(?:function|filter)[ \t]+([a-z][a-z0-9_-]*)\s*[({]`)

// preferences decide which messages are shown, and whether an error ends the
// script: then nothing that comes after it is run. $ConfirmPreference and
// $WhatIfPreference are not here, because they keep Set-Variable from setting.
var preferences = map[string]bool{
	"erroractionpreference": true, "progresspreference": true, "verbosepreference": true,
	"debugpreference": true, "warningpreference": true, "informationpreference": true,
}

func (e *Env) setsPreference(n *Assign) bool {
	r := e.ref(n.Target.Name)
	if n.Op != "=" || n.Type != "" || r.kind != refVar || r.drive || !preferences[r.name] || !isLiteral(n.X) {
		return false
	}
	e.writes++
	e.vars[r.name] = unknown // it is converted, or refused
	return true
}

// setsUp reports a command that changes the session, but no variable and no
// command.
func (e *Env) setsUp(c *Command) bool {
	name, ok := staticName(c.Name)
	spec := setupCmds[name]
	if !ok || spec == nil || c.Invoke != "" {
		return false
	}
	args := c.Args
	if n := len(args); n > 1 && name == "set-executionpolicy" && isSwitchOff(args[n-2], args[n-1]) {
		args = args[:n-2] // -Confirm:$false
	}
	vals := make([]Value, len(args))
	for i, a := range args {
		if o, ok := a.(*OpaqueNode); ok && name == "set-strictmode" && versionRe.MatchString(e.src[o.Pos:o.End]) {
			vals[i] = nullV // 2.0 is no integer
			continue
		}
		if _, ok := a.(*ParamArg); !ok && !isLiteral(a) {
			return false
		}
		vals[i] = literalValue(a)
	}
	bound, st := bind(spec, args, vals)
	if st != bindOK {
		return false
	}
	switch name {
	case "add-type":
		// Of a type the script writes itself, a cast might run the code. An
		// assembly that has a name rather than a path is one of the system's.
		names := items(bound["assemblyname"])
		return len(names) > 0 && !slices.ContainsFunc(names, func(v Value) bool { return v.Kind != VStr || !assemblyRe.MatchString(v.S) })
	case "set-strictmode":
		// It makes an error of some expressions that are $null without it.
		_, version := bound["version"]
		_, off := bound["off"]
		e.strict = version
		return version != off
	}
	// Set-ExecutionPolicy decides which script files may be run. Start-Sleep
	// waits.
	return true
}

var (
	assemblyRe = regexp.MustCompile(`^[\w.,= -]+$`)
	versionRe  = regexp.MustCompile(`^\d\.\d$`)
)

// setupCmds are the commands of setsUp. cmdClasses knows them too, so that a
// function or an alias of their name is no harmless one.
var setupCmds = map[string]*cmdSpec{
	"set-executionpolicy": spec("executionpolicy scope force", "force", "executionpolicy scope", "executionpolicy scope force", true, nil),
	"add-type": spec("typedefinition name memberdefinition namespace usingnamespace path literalpath assemblyname language referencedassemblies "+
		"outputassembly outputtype passthru ignorewarnings codedomprovider compilerparameters compileroptions", "passthru ignorewarnings",
		"typedefinition", "assemblyname", false, map[string]string{"an": "assemblyname"}),
	"set-strictmode": spec("version off", "off", "", "version off", false, map[string]string{"v": "version"}),
	"start-sleep":    sleepSpec, "sleep": sleepSpec,
}

var sleepSpec = spec("seconds milliseconds", "", "seconds", "seconds milliseconds", false, map[string]string{"ms": "milliseconds"})

func init() {
	for n := range setupCmds {
		if _, ok := cmdClasses[n]; !ok {
			cmdClasses[n] = clUnknown
		}
	}
}

// isSwitchOff reports -Confirm:$false.
func isSwitchOff(p, v Node) bool {
	name, ok := p.(*ParamArg)
	val, isVar := v.(*Var)
	return ok && isVar && name.Name == "confirm" && val.Name == "false" && val.Pos == name.End
}

// isLiteral reports a string or a number, or a list of them.
func isLiteral(n Node) bool {
	switch n := n.(type) {
	case *Str:
		return !n.Expand
	case *Num:
		return true
	case *ArrayLit:
		return !slices.ContainsFunc(n.Elems, func(x Node) bool {
			_, list := x.(*ArrayLit)
			return list || !isLiteral(x)
		})
	}
	return false
}

var protocolRe = regexp.MustCompile(`(?i)^\[(?:system\.)?net\.servicepointmanager\]::securityprotocol\s*=`)

// setsProtocol reports [Net.ServicePointManager]::SecurityProtocol = …, which
// is about how web requests are encrypted.
func (e *Env) setsProtocol(src string) bool {
	left := protocolRe.FindString(src)
	if left == "" || !e.charge(len(src)) {
		return false
	}
	s := Parse(src[len(left):])
	return len(s.Stmts) == 1 && isProtocol(s.Stmts[0])
}

// isProtocol reports constants, and those of two enumerations, with -bor.
func isProtocol(n Node) bool {
	isType := func(n Node, names ...string) bool {
		t, ok := n.(*TypeLit)
		return ok && slices.Contains(names, strings.TrimPrefix(strings.ToLower(t.Name), "system."))
	}
	switch n := unparen(n).(type) {
	case *Binary:
		return n.Op == "bor" && isProtocol(n.L) && isProtocol(n.R)
	case *ArrayLit:
		return !slices.ContainsFunc(n.Elems, func(x Node) bool { return !isProtocol(x) })
	case *Cast:
		return strings.TrimPrefix(strings.ToLower(n.Type), "system.") == "net.securityprotocoltype" && isLiteral(unparen(n.X))
	case *Member:
		name, ok := staticName(n.Name)
		if !ok || !n.Static {
			return false
		}
		if n.Call {
			return isType(n.X, "enum") && name == "toobject" && len(n.Args) == 2 && isType(unparen(n.Args[0]), "net.securityprotocoltype") && isLiteral(unparen(n.Args[1]))
		}
		return isType(n.X, "net.securityprotocoltype") || isType(n.X, "net.servicepointmanager") && name == "securityprotocol"
	default:
		return isLiteral(n)
	}
}

var bindingRe = regexp.MustCompile(`(?i)^\[cmdletbinding\(\)\]\s*`)

// declares reports the param( … ) that src, at pos, is, if it begins the script
// its types are modelled and its defaults literals. Who starts the script may give the parameters
// any value.
func (e *Env) declares(src string, pos int) bool {
	if skipTrivia(e.src, 0) != pos {
		return false
	}
	var toks []Token
	for _, t := range Tokenize(src[len(bindingRe.FindString(src)):]) {
		if t.Kind != Space && t.Kind != Comment && t.Kind != Newline {
			toks = append(toks, t)
		}
	}
	n := len(toks)
	if n < 3 || toks[0].Kind != Word || !strings.EqualFold(toks[0].Value, "param") || toks[1].Text != "(" || toks[n-1].Text != ")" {
		return false
	}
	type param struct {
		r varRef
		t string
	}
	var params []param
	for toks = toks[2 : n-1]; len(toks) > 0; {
		t := ""
		if toks[0].Kind == Type && len(toks) > 1 {
			if t = canonType(toks[0].Value); !varTypes[t] && t != "bool" && !strings.EqualFold(t, "switch") {
				return false
			}
			toks = toks[1:]
		}
		r := parseRef(strings.ToLower(toks[0].Value))
		if toks[0].Kind != Variable || r.kind != refVar || !writable(r) {
			return false
		}
		params = append(params, param{r, t})
		if toks = toks[1:]; len(toks) > 1 && toks[0].Text == "=" {
			switch t := toks[1]; {
			case t.Kind == StringLit, t.Kind == Number:
			case t.Kind == Variable && slices.Contains([]string{"$true", "$false", "$null"}, strings.ToLower(t.Text)):
			default:
				return false
			}
			toks = toks[2:]
		}
		if len(toks) > 0 {
			if toks[0].Text != "," || len(toks) == 1 {
				return false
			}
			toks = toks[1:]
		}
	}
	for _, p := range params {
		if p.t != "" && p.r.name != "null" {
			e.types[p.r.name] = p.t // cast has no value for a [bool] or a [switch]
		}
		e.mark(p.r)
	}
	return true
}
