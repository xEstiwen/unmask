package ps

import (
	"slices"
	"strings"
)

// Folding commands and pipelines, and what a script defines of them.

// command folds a command's name and arguments. in is the pipeline it reads
// from, if any, and inClean what clean was before that.
func (w *folder) command(c *Command, in Node, inClean bool) {
	start, sinks := w.clean, len(w.sinks)
	name, named := "", false
	first := w.first
	w.first = nil
	if b, ok := c.Name.(*Block); ok {
		w.nodes(c.Args, inArgs)
		w.block(b)
	} else {
		if name, named = w.literalName(c.Name); !named && first != nil {
			v := w.e.evalAfter(first, c.Name)
			name, named = v.S, v.Kind == VStr
		}
		if !named && c.Invoke != "" {
			name, named = w.found(c.Name)
		}
		if named {
			w.name(c, name)
		} else {
			w.node(c.Name, inExpr)
		}
		start = start && w.clean
		name = strings.ToLower(name)
		for i, a := range c.Args {
			if named && name == "new-object" && isTypeName(c.Args, i) {
				if v := w.eval(a); v.Kind == VTypeName && !plain(a) && typeNameText(v.S) {
					pos, end := a.Span()
					w.replace(pos, end, v.S, inArgs, true)
					continue
				}
			}
			w.node(a, inArgs)
		}
	}
	if named && w.runsIex(name) {
		arg, only, ok := w.iexArg(c.Args)
		piped := arg == nil
		if piped {
			arg, start = in, inClean
		}
		if ok && piped == (in != nil) && arg != nil && w.code(oneString(arg), start, piped) && only {
			w.ran = c
		}
	}
	if b := w.e.forEachBlock(c); b != nil && in != nil && len(w.sinks) == sinks && len(b.Stmts) == 1 {
		// … | %{ iex $_ } runs what … | %{ $_ } gives.
		if arg, only := w.iexOf(b.Stmts[0]); arg != nil {
			each := &Command{Extent: c.Extent, Name: c.Name, Args: []Node{&Block{Extent: b.Extent, Stmts: []Node{arg}}}}
			if w.code(&Pipeline{Extent{spanPos(in), c.End}, []Node{in, each}}, inClean, true) && only {
				w.ran = c
			}
		}
	}
	if c.Invoke != "" && len(c.Args) == 0 && w.script != nil && w.script == unparen(c.Name) {
		w.ran = c // & ([scriptblock]::Create('…'))
	}
	cls, short := w.e.resolveCmd(name)
	quiet := false
	switch cls {
	case clInert:
		quiet = inertOK(short, c.Args)
	case clGetVar, clGetItem, clGetChildItem:
		// No one gets hold of the object it returns.
		quiet = w.valueOf == c || cls == clGetVar && slices.ContainsFunc(c.Args, isValueOnly)
	}
	if !named || !quiet || hasCapture(c.Args) || hasBlockArg(c.Args) {
		w.clean = false
	}
}

// found is the name of the command that n, a Get-Command or Get-Alias, looks
// up by its name. What a name with a wildcard finds depends on the machine.
func (w *folder) found(n Node) (string, bool) {
	c, ok := unparen(n).(*Command)
	if !ok || len(c.Args) == 0 || len(c.Args) > 2 {
		return "", false
	}
	name, ok := w.literalName(c.Name)
	if cmd := inertCmdlet[strings.ToLower(name)]; !ok || cmd != "get-command" && cmd != "get-alias" || w.defines(name) {
		return "", false
	}
	if p, ok := c.Args[0].(*ParamArg); ok != (len(c.Args) == 2) || ok && p.Name != "name" {
		return "", false
	}
	v := w.eval(c.Args[len(c.Args)-1])
	return v.S, v.Kind == VStr && v.S != "" && !strings.ContainsAny(v.S, "*?[]")
}

// isValueOnly reports Get-Variable's -ValueOnly, which gives the value
// without the variable object.
func isValueOnly(arg Node) bool {
	p, ok := arg.(*ParamArg)
	return ok && len(p.Name) >= 2 && strings.HasPrefix("valueonly", p.Name)
}

// name writes out a command's name: bare when the call operator is then not
// needed, else as a string after it.
func (w *folder) name(c *Command, s string) {
	pos, end := c.Name.Span()
	hidden := w.hides(c.Name, strV(s))
	if n, ok := c.Name.(*Str); ok && !n.Expand {
		hidden = strings.Contains(w.src[pos:end], "`")
	}
	switch {
	case !bareName(s):
		if !plain(c.Name) {
			w.replace(pos, end, quoteLit(s), inArgs, hidden)
		}
	case c.Invoke == "":
		if w.src[pos:end] != s {
			w.replace(pos, end, s, inArgs, true) // backticks or quotes inside a word
		}
	case strings.HasSuffix(strings.TrimRight(w.src[:c.Pos], " \t\r\n"), "["):
		// [a][&b] would have a second type in it without the operator.
	default:
		if c.Invoke == "." && w.defines(s) {
			s = ". " + s // it leaves its variables behind, which a plain call does not
		}
		if w.src[c.Pos:end] != s {
			w.replace(c.Pos, end, s, inArgs, hidden)
		}
	}
}

// defines reports whether the script defines a function or an alias named s,
// anywhere in it.
func (w *folder) defines(s string) bool {
	n := w.aliasesOf(s)
	return n > 0 || w.funcs[strings.ToLower(s)]
}

// aliasesOf counts the aliases named s that the script defines. A path such
// as alias:iex counts as one, whatever is done with it, as $function:iex
// does as a function.
func (w *folder) aliasesOf(s string) int {
	if w.funcs == nil {
		w.funcs, w.named = map[string]bool{}, map[string]int{}
		toks := w.p.toks
		for i, t := range toks {
			v := strings.ToLower(t.Value)
			drive, path, _ := strings.Cut(v, ":")
			switch path = strings.TrimLeft(path, `\/`); drive {
			case "function":
				w.funcs[path] = true
			case "alias":
				w.named[path]++
			}
			if t.Kind != Word || i+1 == len(toks) {
				continue
			}
			switch {
			case v == "function" || v == "filter":
				name := strings.ToLower(toks[i+1].Value)
				w.funcs[name[strings.LastIndexByte(name, ':')+1:]] = true
			case aliasCmds[v]:
				w.named[aliasName(toks[i+1:])]++
			}
		}
	}
	return w.named[strings.ToLower(s)]
}

var aliasCmds = map[string]bool{"set-alias": true, "sal": true, "new-alias": true, "nal": true}

var aliasSpec = spec("name value description option passthru scope force", "passthru force", "name value",
	"name value description option passthru scope force", true, nil)

// aliasName is the name that Set-Alias, whose arguments args begins with,
// defines, as far as the tokens tell.
func aliasName(args []Token) string {
	for i := 0; i < len(args) && i < 16; i++ {
		switch t := args[i]; t.Kind {
		case Space:
		case Param:
			name, ok := aliasSpec.resolve(strings.ToLower(strings.Trim(t.Value, "-:")))
			if !ok || name == "name" || aliasSpec.switches[name] {
				continue
			}
			for i++; i < len(args) && args[i].Kind == Space; i++ {
			}
		default:
			return strings.ToLower(t.Value)
		}
	}
	return ""
}

// setAlias notes the alias that the statement n makes. It reports whether n
// does no more than that, and gives no command that Env models a new
// meaning.
func (w *folder) setAlias(n Node) bool {
	c, ok := n.(*Command)
	if !ok {
		return false
	}
	w.clean = !w.ahead
	if name, ok := w.literalName(c.Name); !ok || !aliasCmds[strings.ToLower(name)] {
		return false
	}
	vals := make([]Value, len(c.Args))
	for i, a := range c.Args {
		if _, ok := a.(*ParamArg); !ok {
			vals[i] = w.eval(a)
		}
	}
	bound, st := bind(aliasSpec, c.Args, vals)
	name, to := bound["name"], bound["value"]
	if st != bindOK || name.Kind != VStr || to.Kind != VStr {
		return false
	}
	if w.aliases == nil {
		w.aliases = map[string]string{}
	}
	alias := strings.ToLower(name.S)
	w.aliases[alias] = strings.ToLower(to.S)
	_, modelled := cmdClasses[alias]
	return !modelled && !w.e.dead && len(bound) == 2
}

// runsIex reports whether the command name runs Invoke-Expression, which it
// does not where the script gives the name another meaning. An alias made in
// a top-level statement is followed if the script makes no other of its name.
// PowerShell looks for an alias first, so a function named iex is never run
// by that name, but one named Invoke-Expression is run by both.
func (w *folder) runsIex(name string) bool {
	for range 8 {
		to, ok := w.aliases[name]
		if !ok {
			break
		}
		if w.aliasesOf(name) > 1 {
			return false
		}
		if name = to; w.aliases[name] == name {
			return false
		}
	}
	if strings.Contains(name, `\`) {
		return isIex(name)
	}
	_, seen := w.aliases[name]
	return isIex(name) && !seen && w.aliasesOf(name) == 0 && !w.defines("invoke-expression")
}

// isTypeName reports that args[i] is the type New-Object makes: the value of
// -TypeName, or else the first argument.
func isTypeName(args []Node, i int) bool {
	if i == 0 {
		return true
	}
	p, ok := args[i-1].(*ParamArg)
	return ok && p.Name != "" && strings.HasPrefix("typename", p.Name)
}

func (w *folder) pipeline(p *Pipeline) {
	start := w.clean
	for i, st := range p.Stages {
		c, ok := st.(*Command)
		if !ok || i == 0 {
			w.stmt(st)
			continue
		}
		in := p.Stages[0]
		if i > 1 {
			in = &Pipeline{Extent{p.Pos, spanEnd(p.Stages[i-1])}, p.Stages[:i]}
		}
		if _, cmd := in.(*Command); i == 1 && !cmd && start && !w.clean && !w.ahead {
			w.first = in
		}
		w.command(c, in, start)
	}
	if n := len(p.Stages); w.ran != nil && w.ran == p.Stages[n-1] && (n == 2 || n == 3 && isOutString(p.Stages[1])) {
		w.ran = p // 'code' | iex
	}
}
