package launch

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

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
	// vague reports that value holds a variable the line does not set. cmd
	// puts such a value in as a whole; what is where in it is not known.
	vague bool
	part  int      // the index in line.rest of the command that sets it
	ascii bool     // value is ASCII only
	wide  []uint16 // value as cmd counts it, once needed and if not ascii
}

// output is what a command prints.
type output struct {
	text  string
	vague bool // cmd would have filled in more of it
}

// input is what the commands line.rest[from:to] print.
type input struct {
	output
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

// find looks for a variable. known reports that the line says something about
// it: v is nil when it is not certain what.
func (sh *shell) find(name string) (v *variable, known bool) {
	name = strings.ToLower(name)
	for ; sh != nil; sh = sh.parent {
		if v, ok := sh.vars[name]; ok {
			return v, true
		}
		if sh.lost {
			break
		}
	}
	return nil, false
}

func (sh *shell) lookup(name string) *variable {
	v, _ := sh.find(name)
	return v
}

// take sets what the commands of from, a shell for one line of sh, have set.
func (sh *shell) take(from *shell) {
	if from.lost || sh.vars == nil {
		sh.vars, sh.lost = from.vars, sh.lost || from.lost
		return
	}
	for name, v := range from.vars {
		sh.vars[name] = v
	}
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

// refs is where the first and the last reference in a text are that scan has
// left as they stand: cmd would have put something else there, the value of a
// variable that the line does not set.
type refs struct{ first, last int }

var noRefs = refs{-1, -1}

func (r *refs) add(at int) {
	if r.first < 0 {
		r.first = at
	}
	r.last = at
}

// before and after report a reference that starts on that side of at.
func (r refs) before(at int) bool { return 0 <= r.first && r.first < at }
func (r refs) after(at int) bool  { return r.last >= at }

var argumentRe = regexp.MustCompile(`^%~[A-Za-z]*\d`)

// isRef reports that s begins with what cmd may read as a reference. A % may
// be PowerShell's as well, as in 1..3|%{$_}|%{$_}: no such name is taken for
// one of a variable.
func (sh *shell) isRef(s string) bool {
	if s[0] == '!' || sh.loops > 0 || argumentRe.MatchString(s[:min(len(s), 32)]) {
		return true
	}
	name, _, ok := strings.Cut(s[1:min(len(s), maxName)], "%")
	name, _, _ = strings.Cut(name, ":")
	return ok && name != "" && !strings.ContainsAny(name, " \t{}|<>&\"';,")
}

// maxName is how long a reference to a variable may be.
const maxName = 1024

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
			// Without a command cmd runs what is piped in. As with a variable,
			// many may read the same text.
			if s == "" && sh.in != nil && l.spend(len(sh.in.text)) {
				sub.in, sub.piped = nil, false
				for text := range strings.Lines(sh.in.text) {
					one := sub.child()
					one.delayed, one.depth = sub.delayed, sub.depth
					p := parser{l: l, s: strings.TrimSuffix(text, "\n"), sh: one}
					p.list(false)
					sub.take(one)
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
	// harmless reports that the last item was one of the commands that
	// isHarmless knows.
	harmless bool
	left     refs // in the text that scan returned last
	// again reports that cmd reads the command once more: %x% is filled in
	// with what the line itself has set, as behind call.
	again bool
}

// list reads commands up to the end of the line, or of the group when
// nested, and runs each. It returns what they print, nil when not known.
func (p *parser) list(nested bool) *output {
	var out strings.Builder
	known, vague := true, false
	in, piped := p.sh.in, p.sh.piped // what the list itself reads
	loops := p.sh.loops
	branch := -1  // the length of sh.log at the first if or for
	pipe := false // the last operator was |
	chain := -1   // the length of sh.log at the first && or || behind a command that may fail
	for {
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
				p.sh.in = &input{*printed, from, len(p.l.rest)}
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
		case chain < 0 && (op == "||" || printed == nil && !p.harmless):
			chain = len(p.sh.log)
		}
		if printed == nil {
			known = false
		} else if known {
			out.WriteString(printed.text)
			vague = vague || printed.vague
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
	return &output{out.String(), vague}
}

// item reads a group, an if or one simple command, and runs it. Of a for it
// reads the head only and reports loop: what the loop runs is the rest of
// the list.
func (p *parser) item(nested, pipe bool) (printed *output, group, loop bool) {
	p.branched, p.harmless = false, false
	switch {
	case p.i < len(p.s) && p.s[p.i] == '(':
		if p.depth >= maxNest {
			p.unread("", p.i)
			return nil, true, false
		}
		p.i++
		p.depth++
		printed = p.list(true)
		p.depth--
		p.branched, p.harmless = false, false
		p.l.leave(p.files(), "")
		return printed, true, false
	case p.keyword("if"):
		loop = p.branch(nested, pipe)
		p.branched, p.harmless = true, false
		return nil, false, loop
	case p.keyword("for"):
		return nil, false, p.loop(nested)
	}
	start, expand := p.i, p.l.expand
	text, files := p.scan(nested, "")
	if _, ok := builtin(text, "echo"); ok && p.left.first >= 0 && (pipe || p.i < len(p.s) && p.s[p.i] == '|' && !strings.HasPrefix(p.s[p.i:], "||")) {
		// In a pipe another cmd runs it.
		p.i, p.l.expand, p.again = start, expand, true
		text, files = p.scan(nested, "")
		p.again = false
	}
	if _, ok := builtin(text, "rem"); ok { // the rest of the line belongs to it
		text += files + p.s[p.i:]
		p.i, files = len(p.s), ""
	}
	after := p.s[p.i:]
	pipe = pipe || strings.HasPrefix(after, "|") && !strings.HasPrefix(after, "||")
	name, _, started := prefixes(text)
	p.harmless = !started && isHarmless(name)
	return p.l.command(text, files, p.left, p.sh, pipe), false, false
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

// unread leaves the line from start, and the if or for before it, as it is.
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
// files. p.left is what it could not fill in.
func (p *parser) scan(nested bool, stop string) (text, files string) {
	var b, to []byte
	quoted := false
	called := p.again
	p.left = noRefs
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '%' || c == '!' && p.sh.delayed:
			if !called && c == '%' && len(b) < maxName {
				_, called, _ = prefixes(string(b))
			}
			v, vague, end, ok := p.variable(c, called)
			if vague || !ok && p.sh.isRef(p.s[p.i:]) {
				p.left.add(len(b))
			}
			if ok {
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
			if p.i < len(p.s) && p.s[p.i] != '%' { // which is read before any caret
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
// vague reports that cmd would have filled in more of the text. For %x% only
// counts what was set before cmd read the line or, when the command is called,
// so read twice, before the command.
func (p *parser) variable(mark byte, called bool) (v string, vague bool, end int, ok bool) {
	n := strings.IndexByte(p.s[p.i+1:], mark)
	if n <= 0 || n > maxName {
		return "", false, 0, false
	}
	find := func(name string) *variable {
		if mark == '%' {
			if v, known := p.sh.parent.find(name); known || !called {
				return v
			}
		}
		return p.sh.lookup(name)
	}
	// The value of %x% is there before !y! is looked for.
	delayed := func(v string) bool { return mark == '%' && p.sh.delayed && strings.Contains(v, "!") }
	name := p.s[p.i+1 : p.i+1+n]
	end = p.i + n + 2
	if set := find(name); set != nil {
		if !p.l.spend(len(set.value)) {
			return "", false, 0, false
		}
		if !p.l.dry {
			p.l.rest[set.part].shown = true
		}
		return set.value, set.vague || delayed(set.value), end, true
	}
	name, how, _ := strings.Cut(name, ":")
	set := find(name)
	if set == nil || set.vague || how == "" {
		return "", false, 0, false
	}
	if of, ok := strings.CutPrefix(how, "~"); ok {
		v, ok = p.l.slice(set, of)
		return v, delayed(v), end, ok
	}
	old, by, ok := strings.Cut(how, "=")
	if !ok || old == "" {
		return "", false, 0, false
	}
	v, ok = p.l.replace(set.value, old, by)
	return v, delayed(v), end, ok
}

// spend takes n bytes of a value from what the line may have. When there are
// not as many, the reference stays in the text, as one to a variable that is
// not known.
func (l *line) spend(n int) bool {
	if l.dry {
		l.work -= n
		return l.work >= 0
	}
	if l.expand < n {
		return false
	}
	l.expand -= n
	return true
}

// slice is %x:~of% for the variable x: the offset, and the length. One below
// zero counts from the end. It costs what it returns and not the whole value:
// a script may be put together from an alphabet, a character at a time.
func (l *line) slice(x *variable, of string) (string, bool) {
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
	if x.ascii {
		i, j := cut(len(x.value))
		return x.value[i:j], l.spend(j - i)
	}
	if x.wide == nil {
		x.wide = utf16.Encode([]rune(x.value))
	}
	i, j := cut(len(x.wide))
	if !l.spend(j - i) {
		return "", false
	}
	return string(utf16.Decode(x.wide[i:j])), true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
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

// prefixes takes call and start off a command.
func prefixes(s string) (command string, called, started bool) {
	for {
		s = strings.TrimLeft(s, " \t@,;=")
		if rest, ok := builtin(s, "call"); ok {
			s, called = rest, true
		} else if rest, ok := builtin(s, "start"); ok {
			s, started = startArgs(rest), true
		} else {
			return s, called, started
		}
	}
}

// isHarmless reports a command that sets no variable and that a line only
// has in front of the others: they are taken to run behind its &&.
func isHarmless(s string) bool {
	for _, name := range []string{"cd", "chdir", "pushd", "echo", "title", "mode", "mode.com", "color", "cls", "rem", "chcp", "chcp.com"} {
		if rest, ok := builtin(s, name); ok && (!strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "..")) {
			return true // and not cls.bat
		}
	}
	return false
}

// command runs one command of a cmd line, whose redirections are files and
// which has the references left that cmd would have filled in. It returns what
// the command prints, nil when that is not known. In a pipe, set changes
// another process.
func (l *line) command(s, files string, left refs, sh *shell, piped bool) *output {
	none := output{}
	whole := len(s) // what is read of s is always its end
	text := strings.TrimSpace(s) + files
	s, called, started := prefixes(s)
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
		return &output{strings.TrimRight(rest[1:], " \t") + "\n", left.first >= 0}
	}
	if rest, ok := builtin(s, "set"); ok {
		l.leave(text, "")
		if !piped {
			l.setVar(rest, left, whole, sh)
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
	first, _ := firstWord(s)
	if !piped && maySet(s, called, left.before(whole-len(s)+len(first))) {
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
// what cmd has read as something else. unknown reports that something is left
// to fill in in its first word.
func maySet(s string, called, unknown bool) bool {
	if name, _ := cutProgram(s); name != "" || isHarmless(s) {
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
		return called || unknown
	case base[dot:] == ".exe" || base[dot:] == ".com":
		return false
	default:
		return base[dot:] == ".bat" || base[dot:] == ".cmd" || unknown
	}
}

// setVar is cmd's set: set x=text, or set "x=text". Its command is the last
// part of the rest. s is the end of a text of whole bytes, which has the
// references left that cmd would have filled in.
func (l *line) setVar(s string, left refs, whole int, sh *shell) {
	s = trimBlanks(s)
	how := ""
	if strings.HasPrefix(s, "/") { // set /a x=1+1, set /p x=text
		how = lowerASCII(s[:min(2, len(s))])
		s = trimBlanks(s[len(how):])
	}
	if how == "/a" {
		if left.first >= 0 {
			l.lose(sh)
			return
		}
		for _, name := range strings.FieldsFunc(s, func(c rune) bool { return strings.ContainsRune("\" \t=,()!~+-*/%&|^<>", c) }) {
			l.set(sh, name, nil)
		}
		return
	}
	quoted := strings.HasPrefix(s, `"`)
	s = strings.TrimPrefix(s, `"`)
	at := whole - len(s)
	if i := strings.LastIndexByte(s, '"'); quoted && i >= 0 {
		s = s[:i]
	}
	name, v, ok := strings.Cut(s, "=")
	at += len(name)
	switch {
	case !ok || name == "":
	case left.before(at):
		l.lose(sh)
	case how != "" || v == "" || l.dry:
		l.set(sh, name, nil)
	default:
		last := len(l.rest) - 1
		l.rest[last].value = strings.TrimSpace(v)
		l.set(sh, name, &variable{value: v, vague: left.after(at), part: last, ascii: isASCII(v)})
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
