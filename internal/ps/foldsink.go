package ps

import "strings"

// A sink is a place that runs a string as code: Invoke-Expression, by any
// name and with its argument given or piped in, [scriptblock]::Create,
// InvokeScript and NewScriptBlock of $ExecutionContext.InvokeCommand, and
// AddScript.

func isIex(name string) bool {
	return name == "iex" || name == "invoke-expression" || name == `microsoft.powershell.utility\invoke-expression`
}

// iexArg is the code Invoke-Expression is given as an argument, nil when it
// is left to come from the pipeline. only is false when there are other
// parameters. ok is false for a call PowerShell would refuse.
// A redirection is no argument; one to $null hides nothing.
func (w *folder) iexArg(args []Node) (arg Node, only, ok bool) {
	only = true
	for i := 0; i < len(args); i++ {
		if n, ok := args[i].(*OpaqueNode); ok {
			if to := strings.TrimLeft(w.src[n.Pos:n.End], "*123456"); strings.HasPrefix(to, ">") {
				only = only && strings.EqualFold(strings.TrimLeft(to, "> \t"), "$null")
				continue
			}
		}
		p, isParam := args[i].(*ParamArg)
		switch {
		case !isParam && arg != nil:
			return nil, false, false
		case !isParam:
			arg = args[i]
		case p.Name != "" && strings.HasPrefix("command", p.Name):
		case p.Name == "verbose" || p.Name == "vb" || p.Name == "debug" || p.Name == "db":
			only = false
		default:
			only = false
			i++ // its value
		}
	}
	return arg, only, true
}

// iexOf is the code that n runs if n is a call of Invoke-Expression and
// nothing else: iex X or X | iex.
func (w *folder) iexOf(n Node) (arg Node, only bool) {
	var in Node
	if p, ok := n.(*Pipeline); ok && len(p.Stages) == 2 {
		in, n = p.Stages[0], p.Stages[1]
	}
	c, ok := n.(*Command)
	if !ok {
		return nil, false
	}
	if name, ok := w.literalName(c.Name); !ok || !w.runsIex(strings.ToLower(name)) {
		return nil, false
	}
	arg, only, ok = w.iexArg(c.Args)
	switch {
	case !ok || (arg == nil) != (in != nil):
		return nil, false
	case arg == nil:
		arg = in
	}
	return arg, only
}

// oneString is arg without the Out-String that ends it. That makes one
// string of the lines it is given; their line ends are all it adds.
func oneString(arg Node) Node {
	p, ok := unparen(arg).(*Pipeline)
	if !ok || !isOutString(p.Stages[len(p.Stages)-1]) {
		return arg
	}
	in := p.Stages[0]
	if n := len(p.Stages) - 1; n > 1 {
		in = &Pipeline{p.Extent, p.Stages[:n]}
	}
	return &Binary{Extent: p.Extent, Op: "join", L: in, R: &Str{Extent: p.Extent, Value: "\n"}}
}

func isOutString(n Node) bool {
	c, ok := n.(*Command)
	if !ok || len(c.Args) > 0 {
		return false
	}
	name, ok := c.Name.(*Str)
	return ok && !name.Expand && strings.EqualFold(name.Value, "out-string")
}

// codeArg is the argument of a method that runs it as code: X.M(code) or
// X.M.Invoke(code). It is nil for any other call. runs is false when the
// method only makes something to run.
func (w *folder) codeArg(m *Member) (arg Node, runs bool) {
	if len(m.Args) == 0 {
		return nil, false
	}
	name, ok := w.literalName(m.Name)
	if in, isMember := m.X.(*Member); isMember && ok && strings.EqualFold(name, "invoke") && !in.Call && !m.Static {
		m = &Member{Extent: m.Extent, X: in.X, Name: in.Name, Static: in.Static, Args: m.Args, Call: true}
		name, ok = w.literalName(m.Name)
	}
	if !ok {
		return nil, false
	}
	switch name = strings.ToLower(name); name {
	case "create":
		if v := w.eval(m.X); m.Static && v.Kind == VTypeName && v.S == "scriptblock" {
			return m.Args[0], false
		}
	case "invokescript", "newscriptblock":
		if x, ok := unparen(m.X).(*Member); ok && !x.Call {
			if of, ok := w.literalName(x.Name); ok && strings.EqualFold(of, "invokecommand") {
				return m.Args[0], name == "invokescript"
			}
		}
	case "addscript":
		return m.Args[0], false
	}
	return nil, false
}

// code records the strings that arg gives a sink. When arg has side effects
// of its own (it sets $OFS, say) only running it gives the value. That is
// done if clean says the Env still was what arg reads; the statement goes on
// to run code, after which no variable is known. A list is taken only from a
// pipeline, which hands the strings over one by one.
func (w *folder) code(arg Node, clean, list bool) bool {
	now := w.clean
	w.clean = clean && !w.ahead
	v := w.eval(arg)
	if isUnknown(v) && w.clean {
		v = w.e.ExecValue(arg)
		w.ahead = true
	}
	w.clean = now
	if v.Kind == VArray && !list {
		return false
	}
	var code []string
	for _, it := range items(v) {
		if it.Kind != VStr && it.Kind != VChar || !w.e.bytes(len(it.S)) {
			return false
		}
		if strings.TrimSpace(it.S) != "" {
			code = append(code, it.S)
		}
	}
	w.sinks = append(w.sinks, code...)
	if pos, end := arg.Span(); len(code) > 0 {
		w.sunk = append(w.sunk, edit{pos, end, "''"})
	}
	return len(code) > 0
}
