package ps

import "strings"

// ---- commands

type cmdClass uint8

const (
	clUnknown      cmdClass = iota // not modelled: kills
	clCode                         // runs code from strings, files or modules, or redefines commands: kills
	clInert                        // writes no variable
	clBlocks                       // Where-Object: runs only the literal block it is given
	clForEach                      // ForEach-Object
	clSetVar                       // Set-Variable
	clNewVar                       // New-Variable
	clClearVar                     // Clear-Variable
	clRemoveVar                    // Remove-Variable
	clSetItem                      // Set-Item
	clGetVar                       // Get-Variable
	clGetItem                      // Get-Item
	clGetChildItem                 // Get-ChildItem
)

var cmdClasses = map[string]cmdClass{}

func init() {
	add := func(c cmdClass, names string) {
		for _, n := range strings.Fields(names) {
			cmdClasses[n] = c
		}
	}
	// Names and aliases are Windows PowerShell 5.1's; a cmdlet's Get- verb
	// may be omitted ("variable", "item", "childitem").
	add(clSetVar, "set-variable sv set")
	add(clNewVar, "new-variable nv")
	add(clClearVar, "clear-variable clv")
	add(clRemoveVar, "remove-variable rv")
	add(clSetItem, "set-item si")
	add(clGetVar, "get-variable gv variable")
	add(clGetItem, "get-item gi item")
	add(clGetChildItem, "get-childitem gci dir ls childitem")
	add(clForEach, "foreach-object % foreach")
	add(clBlocks, "where-object ? where")
	// Built-in cmdlets that take no script block to run, evaluate no
	// string as code and write no variable, given only the parameters
	// inertParams lists.
	for c, a := range inertAliases {
		add(clInert, c+" "+a)
		for _, n := range strings.Fields(a) {
			inertCmdlet[n] = c
		}
		inertCmdlet[c] = c
	}
	// Listed so that the report can name them; any unlisted name kills too.
	add(clCode, `invoke-expression iex invoke-command icm import-module ipmo new-module nmo
		set-alias sal new-alias nal import-alias ipal add-member update-typedata
		register-objectevent register-engineevent register-wmievent set-psbreakpoint sbp
		new-item ni remove-item ri rm rmdir del erase rd clear-item cli rename-item rni ren
		copy-item cpi copy cp move-item mi move mv set-content sc add-content ac
		clear-content clc new-psdrive ndr mount`)
}

// inertAliases are the inert cmdlets, each with its Windows PowerShell 5.1
// aliases.
var inertAliases = map[string]string{
	"new-object": "", "write-host": "", "write-output": "echo write", "write-verbose": "",
	"write-debug": "", "write-warning": "", "write-information": "", "write-error": "",
	"write-progress": "", "out-null": "", "out-host": "oh", "out-default": "", "out-string": "",
	"out-file": "", "start-sleep": "sleep", "get-date": "", "get-random": "", "test-path": "",
	"invoke-webrequest": "iwr wget curl", "invoke-restmethod": "irm", "start-process": "start saps",
	"get-content": "gc cat type", "get-command": "gcm", "get-alias": "gal",
}

// inertCmdlet maps an inert command name or alias to its cmdlet.
var inertCmdlet = map[string]string{}

// inertParams are the parameters an inert cmdlet may be given, each
// written out in full (a prefix or an alias might bind a parameter that
// stores into a variable: Invoke-WebRequest's -SV is -SessionVariable).
// The common parameters that change no value are allowed on all of them.
var inertParams = map[string]string{
	"new-object":        "typename argumentlist comobject strict",
	"write-host":        "object nonewline separator foregroundcolor backgroundcolor",
	"write-output":      "inputobject noenumerate",
	"write-verbose":     "message",
	"write-debug":       "message",
	"write-warning":     "message",
	"write-information": "messagedata tags",
	"write-error":       "message category errorid targetobject recommendedaction",
	"write-progress":    "activity status id percentcomplete secondsremaining currentoperation parentid completed",
	"out-null":          "inputobject",
	"out-host":          "paging inputobject",
	"out-default":       "inputobject",
	"out-string":        "stream width inputobject",
	"out-file":          "filepath literalpath encoding append force noclobber width nonewline inputobject",
	"start-sleep":       "seconds milliseconds",
	"get-date":          "date format uformat year month day hour minute second millisecond displayhint",
	"get-random":        "minimum maximum count inputobject setseed",
	"test-path":         "path literalpath pathtype isvalid",
	"invoke-webrequest": "uri method body contenttype outfile usebasicparsing useragent timeoutsec maximumredirection",
	"invoke-restmethod": "uri method body contenttype outfile usebasicparsing useragent timeoutsec maximumredirection",
	"start-process":     "filepath argumentlist windowstyle wait nonewwindow verb workingdirectory",
	"get-content":       "path literalpath encoding raw totalcount tail readcount",
	"get-command":       "name commandtype",
	"get-alias":         "name definition",
}

var inertCommon = map[string]bool{"verbose": true, "debug": true, "erroraction": true, "warningaction": true,
	"informationaction": true, "outbuffer": true, "vb": true, "db": true, "ea": true, "wa": true, "infa": true, "ob": true}

// inertOK reports that every parameter of an inert command is one
// inertParams lists for its cmdlet, in full.
func inertOK(name string, args []Node) bool {
	allowed := " " + inertParams[inertCmdlet[name]] + " "
	for _, a := range args {
		p, ok := a.(*ParamArg)
		if ok && !inertCommon[p.Name] && (p.Name == "" || !strings.Contains(allowed, " "+p.Name+" ")) {
			return false
		}
	}
	return true
}

// cmdletModule is the module of each modelled cmdlet, for a qualified
// name such as Microsoft.PowerShell.Utility\Set-Variable.
var cmdletModule = map[string]string{}

func init() {
	for m, names := range map[string]string{
		"microsoft.powershell.utility": `set-variable new-variable clear-variable remove-variable
			get-variable new-object write-host write-output write-verbose write-debug write-warning
			write-information write-error write-progress out-string out-file start-sleep get-date
			get-random invoke-webrequest invoke-restmethod`,
		"microsoft.powershell.management": "set-item get-item get-childitem test-path start-process get-content",
		"microsoft.powershell.core":       "foreach-object where-object out-null out-host out-default",
	} {
		for _, n := range strings.Fields(names) {
			cmdletModule[n] = m
		}
	}
}

// classify names the class of command name (lower case) invoked with
// invoke ("", "&" or "."), and the name without its module. A dead Env
// models no command. A module-qualified name must be the cmdlet's full
// name in its own module: an alias or another module is not modelled.
func (e *Env) classify(name, invoke string) cmdClass {
	c, _ := e.resolveCmd(name)
	return c
}

func (e *Env) resolveCmd(name string) (cmdClass, string) {
	if e.dead {
		return clCode, ""
	}
	if m, rest, ok := strings.Cut(name, `\`); ok && !strings.ContainsAny(rest, `\/`) {
		if cmdletModule[rest] != m {
			return clCode, ""
		}
		name = rest
	}
	if strings.ContainsAny(name, `\/`) || strings.HasSuffix(name, ".ps1") {
		return clCode, "" // a script file
	}
	c, ok := cmdClasses[name]
	if !ok {
		return clUnknown, ""
	}
	return c, name
}

// staticName is a command name written as a literal.
func staticName(n Node) (string, bool) {
	if s, ok := n.(*Str); ok && !s.Expand {
		return strings.ToLower(s.Value), true
	}
	return "", false
}

// captureNames are parameters that store a command's output, errors or
// session in a variable named by their argument.
var captureNames = []string{"outvariable", "errorvariable", "warningvariable", "informationvariable",
	"pipelinevariable", "sessionvariable", "responseheadersvariable", "statuscodevariable"}

// captureParam reports a parameter that may be one of captureNames: an
// alias, or any prefix (prefixes resolve per command, so a short one is
// taken as a capture).
func captureParam(p string) bool {
	switch p {
	case "ov", "ev", "wv", "iv", "pv", "sv", "rhv":
		return true
	}
	for _, n := range captureNames {
		if p != "" && strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// hasCapture reports -OutVariable or one of its kin among args. Any
// command given one kills the Env.
func hasCapture(args []Node) bool {
	for _, a := range args {
		if p, ok := a.(*ParamArg); ok && captureParam(p.Name) {
			return true
		}
	}
	return false
}

func hasBlockArg(args []Node) bool {
	for _, a := range args {
		if _, ok := a.(*Block); ok {
			return true
		}
	}
	return false
}

// cmdEffect judges a command that was not evaluated, from its nodes: the
// arguments it binds are the literal ones. push walks nodes further.
func (e *Env) cmdEffect(c *Command, push func(...Node)) {
	if b, ok := c.Name.(*Block); ok {
		if c.Invoke != "&" && c.Invoke != "." {
			e.die()
			return
		}
		push(b.Stmts...)
		push(c.Args...)
		return
	}
	name, ok := staticName(c.Name)
	if !ok || hasCapture(c.Args) {
		e.die() // a command named at run time
		return
	}
	cls, name := e.resolveCmd(name)
	switch cls {
	case clCode, clUnknown:
		e.die()
		return
	case clForEach, clBlocks:
		b := blockArg(cls, c.Args)
		if b == nil {
			e.die()
			return
		}
		push(b.Stmts...)
		return
	case clInert:
		if !inertOK(name, c.Args) {
			e.die()
			return
		}
		push(c.Args...) // a block among them kills
		return
	}
	vals := make([]Value, len(c.Args))
	for i, a := range c.Args {
		vals[i] = literalValue(a)
	}
	bound, st := bind(specs[cls], c.Args, vals)
	switch cls {
	case clGetVar:
		if _, ok := bound["valueonly"]; !ok {
			e.die() // the PSVariable object
			return
		}
	case clGetItem, clGetChildItem:
		e.die() // the item object
		return
	default:
		ts, ok := e.writerTargets(cls, bound, st)
		if !ok {
			return
		}
		for _, t := range ts {
			e.markType(t.r)
		}
	}
	push(c.Args...)
}

// literalValue is an argument's value when it is written as a constant.
func literalValue(n Node) Value {
	switch n := n.(type) {
	case *Str:
		if !n.Expand {
			return strV(n.Value)
		}
	case *Num:
		return intV(n.Value)
	case *ArrayLit:
		out := make([]Value, 0, len(n.Elems))
		for _, x := range n.Elems {
			v := literalValue(x)
			if isUnknown(v) || v.Kind == VArray {
				return unknown
			}
			out = append(out, v)
		}
		return arrV(out)
	case *Paren:
		return literalValue(n.X)
	}
	return unknown
}

// ---- parameter binding

type cmdSpec struct {
	params   []string // the command's own parameters
	aliases  map[string]string
	switches map[string]bool
	pos      []string        // positional order
	ok       map[string]bool // parameters the model handles
	process  bool            // has -WhatIf and -Confirm
}

var commonParams = []string{"verbose", "debug", "erroraction", "warningaction", "informationaction",
	"errorvariable", "warningvariable", "informationvariable", "outvariable", "outbuffer", "pipelinevariable"}

var commonAliases = map[string]string{"vb": "verbose", "db": "debug", "ea": "erroraction",
	"wa": "warningaction", "infa": "informationaction", "ev": "errorvariable", "wv": "warningvariable",
	"iv": "informationvariable", "ov": "outvariable", "ob": "outbuffer", "pv": "pipelinevariable"}

// commonOK are the common parameters that change no value. The captures
// (-OutVariable …) kill before binding.
var commonOK = []string{"verbose", "debug", "erroraction", "warningaction", "informationaction", "outbuffer"}

func spec(params, switches, pos, ok string, process bool, aliases map[string]string) *cmdSpec {
	s := &cmdSpec{params: strings.Fields(params), pos: strings.Fields(pos), process: process,
		switches: map[string]bool{"verbose": true, "debug": true, "whatif": true, "confirm": true},
		ok:       map[string]bool{}, aliases: map[string]string{}}
	for _, n := range strings.Fields(switches) {
		s.switches[n] = true
	}
	for _, n := range append(strings.Fields(ok), commonOK...) {
		s.ok[n] = true
	}
	for k, v := range commonAliases {
		s.aliases[k] = v
	}
	if process {
		s.aliases["wi"], s.aliases["cf"] = "whatif", "confirm"
	}
	for k, v := range aliases {
		s.aliases[k] = v
	}
	s.params = append(s.params, commonParams...)
	if process {
		s.params = append(s.params, "whatif", "confirm")
	}
	return s
}

// specs are the Windows PowerShell 5.1 parameters of the modelled cmdlets.
// ok lists the ones the model follows; binding any other kills (-PassThru
// among them: the object it returns is the variable).
var specs = map[cmdClass]*cmdSpec{
	clSetVar: spec("name value include exclude description option force visibility passthru scope",
		"force passthru", "name value", "name value description force scope", true, nil),
	clNewVar: spec("name value description option visibility force passthru scope",
		"force passthru", "name value", "name value description force scope", true, nil),
	clClearVar: spec("name include exclude force passthru scope",
		"force passthru", "name", "name force scope", true, nil),
	clRemoveVar: spec("name include exclude force scope", "force", "name", "name force scope", true, nil),
	clSetItem: spec("path literalpath value force passthru filter include exclude credential usetransaction",
		"force passthru usetransaction", "path value", "path literalpath value force", true,
		map[string]string{"pspath": "literalpath", "lp": "literalpath", "usetx": "usetransaction"}),
	clGetVar: spec("name valueonly include exclude scope", "valueonly", "name", "name valueonly", false, nil),
	clGetItem: spec("path literalpath filter include exclude force credential usetransaction stream",
		"force usetransaction", "path", "path literalpath force", false,
		map[string]string{"pspath": "literalpath", "lp": "literalpath", "usetx": "usetransaction"}),
	clGetChildItem: spec("path literalpath filter include exclude recurse depth force name usetransaction "+
		"attributes directory file hidden readonly system",
		"recurse force name usetransaction directory file hidden readonly system", "path filter",
		"path literalpath", false,
		map[string]string{"pspath": "literalpath", "lp": "literalpath", "s": "recurse", "ad": "directory",
			"af": "file", "ah": "hidden", "ar": "readonly", "as": "system", "usetx": "usetransaction"}),
	clForEach: spec("process begin end remainingscripts inputobject membername argumentlist",
		"", "process", "process", true, map[string]string{"args": "argumentlist"}),
}

// resolve finds the parameter p (lower case, no dash) names: an alias or
// a full name, else a unique prefix, as PowerShell's binder does.
func (s *cmdSpec) resolve(p string) (string, bool) {
	if n, ok := s.aliases[p]; ok {
		return n, true
	}
	found := ""
	for _, n := range s.params {
		if n == p {
			return n, true
		}
		if strings.HasPrefix(n, p) && p != "" {
			if found != "" {
				return "", false // ambiguous
			}
			found = n
		}
	}
	return found, found != ""
}

type bindStatus uint8

const (
	bindOK     bindStatus = iota
	bindExtra             // a parameter the model does not handle is bound
	bindFailed            // PowerShell would refuse the call, or the model cannot tell how it binds
)

// bind binds arguments to parameters: named ones first, then the rest by
// position. vals holds each argument's value (ignored for parameters).
func bind(s *cmdSpec, args []Node, vals []Value) (map[string]Value, bindStatus) {
	bound := map[string]Value{}
	var positional []Value
	for i := 0; i < len(args); i++ {
		p, ok := args[i].(*ParamArg)
		if !ok {
			positional = append(positional, vals[i])
			continue
		}
		name, ok := s.resolve(p.Name)
		if _, dup := bound[name]; !ok || dup {
			return nil, bindFailed
		}
		if s.switches[name] {
			// -Switch:$false binds a value to a switch; the argument
			// starts right where the parameter ends.
			if i+1 < len(args) {
				if pos, _ := args[i+1].Span(); pos == p.End {
					return nil, bindFailed
				}
			}
			bound[name] = boolV(true)
			continue
		}
		if i+1 >= len(args) {
			return nil, bindFailed
		}
		if _, isParam := args[i+1].(*ParamArg); isParam {
			return nil, bindFailed
		}
		bound[name] = vals[i+1]
		i++
	}
	k := 0
	for _, n := range s.pos {
		if k == len(positional) {
			break
		}
		if _, ok := bound[n]; !ok {
			bound[n] = positional[k]
			k++
		}
	}
	if k < len(positional) {
		return nil, bindFailed
	}
	for n := range bound {
		if !s.ok[n] {
			return bound, bindExtra
		}
	}
	return bound, bindOK
}

// names is a -Name argument: one name or several, without wildcards.
func (e *Env) names(v Value) ([]string, bool) {
	var out []string
	for _, it := range items(v) {
		s, ok := scalarStr(it)
		if !ok || it.Kind == VNull || s == "" || strings.ContainsAny(s, "*?[]") || !e.bytes(len(s)) {
			return nil, false
		}
		out = append(out, strings.ToLower(s))
	}
	return out, len(out) > 0
}

// itemPath resolves a provider path for Set-Item, Get-Item and
// Get-ChildItem. It reports the variable it names, or how to treat it:
// none (a path on another drive, which names no variable), unknown (no
// drive, a wildcard, a bad name) or code (function: and alias:).
type pathKind uint8

const (
	pathVar pathKind = iota
	pathNone
	pathUnknown
	pathCode
)

func (e *Env) itemPath(v Value, literal bool) (varRef, pathKind) {
	s, ok := scalarStr(v)
	if !ok || v.Kind == VNull || !e.bytes(len(s)) {
		return varRef{}, pathUnknown
	}
	s = strings.ToLower(s)
	drive, rest, ok := strings.Cut(s, ":")
	if !ok || drive == "" || strings.ContainsAny(drive, `\/`) {
		return varRef{}, pathUnknown // relative to a location the model does not follow
	}
	rest = strings.TrimLeft(rest, `\/`)
	kind := refVar
	switch drive {
	case "variable":
	case "env":
		kind = refEnv
	case "function", "alias":
		return varRef{}, pathCode
	default:
		return varRef{}, pathNone
	}
	if rest == "" || strings.ContainsAny(rest, `\/:`) || !literal && strings.ContainsAny(rest, "*?[]") {
		return varRef{}, pathUnknown
	}
	if kind == refVar && rest == "psitem" {
		rest = "_"
	}
	return varRef{kind: kind, name: rest}, pathVar
}

// target is a variable a writer changes. markOnly is set when the command
// names it in a form the model does not follow (Set-Variable 'script:x'),
// so it only becomes Unknown.
type target struct {
	r        varRef
	markOnly bool
}

// writerTargets are the variables a modelled writer changes, judged from
// its bound arguments. ok is false, and the Env dead, when the call is
// not one the model follows: an unhandled parameter (-Option, -WhatIf,
// -PassThru …), a scope other than the current one, a name it cannot
// read, a path off the variable: and env: drives, or a variable that is
// not writable.
func (e *Env) writerTargets(cls cmdClass, bound map[string]Value, st bindStatus) ([]target, bool) {
	if st != bindOK {
		e.die()
		return nil, false
	}
	if scope, ok := bound["scope"]; ok {
		s, _ := scalarStr(scope)
		switch strings.ToLower(s) {
		case "global", "script", "local", "private", "0":
		default:
			e.die()
			return nil, false
		}
	}
	var ts []target
	if cls == clSetItem {
		v, literal := bound["path"], false
		if lp, ok := bound["literalpath"]; ok {
			if _, both := bound["path"]; both {
				e.die()
				return nil, false
			}
			v, literal = lp, true
		}
		for _, p := range items(v) {
			r, k := e.itemPath(p, literal)
			if k != pathVar {
				e.die()
				return nil, false
			}
			ts = append(ts, target{r: r})
		}
	} else {
		ns, ok := e.names(bound["name"])
		if !ok || cls == clNewVar && len(ns) != 1 {
			// New-Variable takes one name: an array becomes one name, "a b".
			e.die()
			return nil, false
		}
		for _, n := range ns {
			r := parseRef(n)
			ts = append(ts, target{r: r, markOnly: r.kind != refVar || r.name != n})
		}
	}
	for _, t := range ts {
		if !writable(t.r) {
			e.die()
			return nil, false
		}
	}
	return ts, true
}

// runCommand evaluates a command. obj is set when the caller reads .Value
// of the result: then a variable reader returns the variable's value and
// isObj. none reports a command that writes nothing to the pipeline.
func (e *Env) runCommand(c *Command, obj bool) (out Value, none, isObj bool) {
	if !e.charge(callSteps) { // binding allocates and scans the arguments
		return unknown, false, false
	}
	if _, ok := c.Name.(*Block); ok {
		return unknown, false, false // the walk follows & { … } and . { … }
	}
	var name string
	if n, ok := staticName(c.Name); ok {
		name = n
	} else if v := e.eval(c.Name); v.Kind == VStr && e.bytes(len(v.S)) {
		name = strings.ToLower(v.S)
	} else {
		e.die() // a command named at run time: Invoke-Expression, perhaps
		return unknown, false, false
	}
	cls, name := e.resolveCmd(name)
	switch cls {
	case clGetVar, clGetItem, clGetChildItem:
	case clSetVar, clNewVar, clClearVar, clRemoveVar, clSetItem, clInert:
		if !e.exec && (name != "new-object" || !e.makes(c.Args)) {
			return unknown, false, false
		}
	default:
		// Unmodelled and code-running commands, and ForEach-Object or
		// Where-Object outside a modelled pipeline: the walk of the
		// enclosing Unknown follows a literal block or kills.
		return unknown, false, false
	}
	if hasCapture(c.Args) || hasBlockArg(c.Args) || cls == clInert && !inertOK(name, c.Args) {
		e.die()
		return unknown, false, false
	}
	// PowerShell evaluates every argument, in order, before binding.
	vals := make([]Value, len(c.Args))
	for i, a := range c.Args {
		if _, ok := a.(*ParamArg); !ok {
			vals[i] = e.eval(a)
		}
	}
	if e.exec {
		defer e.markDone(c)
	}
	if name == "new-object" {
		if v := e.newObject(c.Args, vals); !isUnknown(v) {
			return v, false, false
		}
	}
	if cls == clInert {
		for _, v := range vals {
			e.giveAway(v)
		}
		return unknown, false, false
	}
	bound, st := bind(specs[cls], c.Args, vals)
	switch cls {
	case clGetVar, clGetItem, clGetChildItem:
		return e.readVar(cls, bound, st, obj)
	}
	return e.writeVar(cls, bound, st)
}

// readVar is Get-Variable, Get-Item or Get-ChildItem on one variable.
// Unless the caller reads .Value of it, or Get-Variable has -ValueOnly,
// the result is the PSVariable (or item) object, through which the
// variable can be set: it escapes, and the Env dies.
func (e *Env) readVar(cls cmdClass, bound map[string]Value, st bindStatus, obj bool) (Value, bool, bool) {
	_, valueOnly := bound["valueonly"]
	if !obj && !(cls == clGetVar && valueOnly) {
		e.die()
		return unknown, false, false
	}
	if st != bindOK {
		return unknown, false, false
	}
	if cls == clGetVar {
		if !valueOnly {
			var wild bool
			if e.objName, wild = e.defaultVar(bound["name"]); wild && e.objName != "" {
				return unknown, false, true // only its name is known
			}
		}
		ns, ok := e.names(bound["name"])
		if !ok || len(ns) != 1 {
			return unknown, false, false
		}
		r := parseRef(ns[0])
		if r.kind != refVar || r.name != ns[0] && ns[0] != "psitem" {
			return unknown, false, false
		}
		v := e.get(r)
		e.objRef = r
		if valueOnly {
			if v.Kind == VArray && len(v.A) < 2 || v.Kind == VBytes && len(v.S) < 2 {
				// Whether -ValueOnly enumerates an array value is not
				// modelled; that makes a difference here.
				return unknown, false, false
			}
			return v, false, false
		}
		return v, false, true
	}
	v, literal := bound["path"], false
	if lp, ok := bound["literalpath"]; ok {
		if _, both := bound["path"]; both {
			return unknown, false, false
		}
		v, literal = lp, true
	}
	r, k := e.itemPath(v, literal)
	if k != pathVar {
		return unknown, false, false
	}
	e.objRef = r
	return e.get(r), false, true
}

// defaultVar is the name, as PowerShell spells it, of the one variable a
// Get-Variable argument finds, if that is a default variable whose spelling
// is modelled. wild reports a pattern with *, the only wildcard followed.
func (e *Env) defaultVar(v Value) (name string, wild bool) {
	if v.Kind != VStr || len(v.S) > maxTypeLen || !e.bytes(len(v.S)) || strings.ContainsAny(v.S, "?[]`") {
		return "", false
	}
	pat := strings.ToLower(v.S)
	wild = strings.Contains(pat, "*")
	if !e.charge(len(protectedVars) + len(e.vars)) {
		return "", wild
	}
	for n, spelled := range varSpelling {
		if !matchStars(pat, n) {
			continue
		}
		for other := range protectedVars {
			if other != n && matchStars(pat, other) {
				return "", wild
			}
		}
		for other := range e.vars {
			if other != n && !strings.HasPrefix(other, "env:") && matchStars(pat, other) {
				return "", wild
			}
		}
		return spelled, wild
	}
	return "", wild
}

// matchStars matches s against pat, in which * stands for any text.
func matchStars(pat, s string) bool {
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return pat == s
	}
	last := len(parts) - 1
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1:last] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[last])
}

// writeVar performs Set-Variable, New-Variable, Clear-Variable,
// Remove-Variable or Set-Item.
func (e *Env) writeVar(cls cmdClass, bound map[string]Value, st bindStatus) (Value, bool, bool) {
	ts, ok := e.writerTargets(cls, bound, st)
	if !ok {
		return unknown, false, false
	}
	value, hasValue := bound["value"]
	_, force := bound["force"]
	for _, t := range ts {
		r := t.r
		switch {
		case t.markOnly:
			e.markType(r)
		case cls == clSetVar || cls == clSetItem:
			if !hasValue {
				e.mark(r)
			} else {
				e.set(r, value)
			}
		case cls == clNewVar:
			if !hasValue {
				value = nullV
			}
			if r.kind != refVar {
				e.mark(r)
				break
			}
			if exists, sure := e.exists(r.name); force && e.types[r.name] != "" {
				e.markType(r) // whether it keeps its type is not modelled
			} else if force || sure && !exists {
				e.set(r, value)
			} else if !sure {
				e.mark(r)
			} // else it exists: New-Variable fails and changes nothing
		case cls == clClearVar:
			if r.kind != refVar {
				e.mark(r)
			} else if exists, sure := e.exists(r.name); exists {
				e.set(r, nullV)
			} else if !sure {
				e.mark(r)
			}
		case cls == clRemoveVar:
			e.remove(r)
		}
	}
	return nullV, true, false
}

// command is a command as an expression or statement.
func (e *Env) command(c *Command) Value {
	v, none, _ := e.runCommand(c, false)
	e.noOut = none
	return v
}
