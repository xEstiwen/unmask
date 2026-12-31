package ps

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// Writing the folded script: names, words and literals, and the edits that put
// them in place.

// unbrace writes ${name} as $name where that names the same variable.
func (w *folder) unbrace(v *Var) {
	text := w.src[v.Pos:v.End]
	if w.quoted || !strings.HasPrefix(text, "${") || !strings.HasSuffix(text, "}") {
		return
	}
	name := strings.ReplaceAll(text[2:len(text)-1], "`", "")
	if v.End < len(w.src) && (wordByte(w.src[v.End]) || strings.IndexByte(":?", w.src[v.End]) >= 0 || w.src[v.End] >= utf8.RuneSelf) {
		return
	}
	scope, rest, ok := strings.Cut(name, ":")
	if !ok {
		scope, rest = "x", name
	}
	if strings.EqualFold(name, v.Name) && identName(scope) && identName(rest) {
		w.replace(v.Pos, v.End, "$"+name, inBase, false)
	}
}

// word writes a bare argument without the backticks and quotes that change
// nothing in it.
func (w *folder) word(s *Str) {
	text := w.src[s.Pos:s.End]
	if text == s.Value || w.quoted || singleQuoteAt(text, 0)+doubleQuoteAt(text, 0) > 0 || strings.HasPrefix(text, "@") {
		return
	}
	for i := 0; i < len(s.Value); i++ {
		if c := s.Value[i]; !wordByte(c) && (i == 0 || strings.IndexByte(`-.\:/`, c) < 0) || i == 0 && isASCIIDigit(c) {
			return
		}
	}
	if s.Value != "" {
		w.replace(s.Pos, s.End, s.Value, inBase, strings.Contains(text, "`"))
	}
}

// quoteLit is s as a single-quoted string. PowerShell takes the typographic
// single quotes for ' as well, so each of them is doubled too.
func quoteLit(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('\'')
	for i := 0; i < len(s); {
		if q := singleQuoteAt(s, i); q > 0 {
			b.WriteString(s[i : i+q])
			b.WriteString(s[i : i+q])
			i += q
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	b.WriteByte('\'')
	return b.String()
}

// bareName reports a command name that can stand without a call operator.
func bareName(s string) bool {
	if s == "" || !isASCIILetter(s[0]) || keywords[strings.ToLower(s)] {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !wordByte(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}

// identName reports a name that can stand after a "." or "::", or after a
// "$": ASCII letters, digits and underscores, the first not a digit. Unlike a
// command's name it may be a keyword.
func identName(s string) bool {
	if s == "" || isASCIIDigit(s[0]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !wordByte(s[i]) {
			return false
		}
	}
	return true
}

// replace writes text over src[pos:end], with a space where it would
// otherwise run into its neighbours. hidden says that it uncovers
// something. It reports false when the text cannot stand there.
func (w *folder) replace(pos, end int, text string, at place, hidden bool) bool {
	if w.quoted && hasDoubleQuote(text) {
		return false // it would end the string around it
	}
	if w.quoted { // the end of the $( ) around it is found by counting
		low, net := parens(text)
		if l, n := parens(w.src[pos:end]); low < l || net != n {
			return false
		}
	}
	if strings.HasSuffix(w.src[:pos], "`u{") {
		return false // it might complete the escape of a character
	}
	if at != inBase {
		if pos > 0 && gluesLeft(w.src[:pos], at) {
			text = " " + text
		}
		if end < len(w.src) && gluesRight(w.src[end], at) && !(strings.HasSuffix(text, ")") && accesses(w.src[end:])) {
			text += " "
		}
	}
	if w.size += len(text); w.size > w.e.b.MaxString || !w.e.bytes(len(text)) {
		w.size -= len(text)
		return false
	}
	w.edits = append(w.edits, edit{pos, end, text})
	w.telling = w.telling || hidden
	return true
}

// accesses reports that a member access or an index of what stands before
// goes on with rest.
func accesses(rest string) bool {
	return rest[0] == '.' || rest[0] == '[' || strings.HasPrefix(rest, "::")
}

// parens counts the parentheses of s wherever they stand, as subexpressionEnd
// does: how deep it goes below where it starts, and where it ends.
func parens(s string) (low, net int) {
	for i := range len(s) {
		switch s[i] {
		case '(':
			net++
		case ')':
			net--
			low = min(low, net)
		}
	}
	return low, net
}

func hasDoubleQuote(s string) bool {
	for i := 0; i < len(s); i++ {
		if doubleQuoteAt(s, i) > 0 {
			return true
		}
	}
	return false
}

// gluesLeft reports that a literal or a word right after before would read
// as one with it.
func gluesLeft(before string, at place) bool {
	c := before[len(before)-1]
	if at == inExpr {
		return wordByte(c) || c == '\'' || c == '"' || c >= utf8.RuneSelf
	}
	if c != '\n' && c != '\r' && escaped(before) {
		return true
	}
	if c == ':' { // -Name:value
		i := len(before) - 1
		for i > 0 && (wordByte(before[i-1]) || before[i-1] == '-') {
			i--
		}
		return before[i] != '-' || !isASCIILetter(before[i+1]) && before[i+1] != '_' || i > 0 && !strings.Contains(" \t\r\n`(", before[i-1:i])
	}
	return !strings.Contains(" \t\r\n(,{;|&", string(c))
}

// escaped reports that a backtick takes the last character of s literally.
func escaped(s string) bool {
	s = s[:len(s)-1]
	return (len(s)-len(strings.TrimRight(s, "`")))%2 == 1
}

func gluesRight(c byte, at place) bool {
	if at == inExpr {
		return wordByte(c) || c == '\'' || c == '"' || c == '$' || c == '@' || c >= utf8.RuneSelf
	}
	return strings.IndexByte(" \t\r\n(),;}|&", c) < 0
}

// rest is the statements folded and without the code of the sinks.
func (w *folder) rest(stmts []Node) []string {
	edits := append(w.sunk, w.edits...) // sunk goes first where both start
	byPos(edits)
	out := make([]string, 0, len(stmts))
	for _, st := range stmts {
		pos, end := st.Span()
		k := 0
		for k < len(edits) && edits[k].pos < end {
			k++
		}
		out = append(out, w.splice(edits[:k], pos, end))
		edits = edits[k:]
	}
	return out
}

func byPos(edits []edit) {
	slices.SortStableFunc(edits, func(a, b edit) int { return a.pos - b.pos })
}

// splice applies edits to src[at:to], which holds them all.
func (w *folder) splice(edits []edit, at, to int) string {
	byPos(edits)
	from := at
	var b strings.Builder
	for _, e := range edits {
		if e.pos < at {
			continue // inside one already made
		}
		b.WriteString(w.src[at:e.pos])
		b.WriteString(e.text)
		at = e.end
	}
	b.WriteString(w.src[at:to])
	if b.Len() > max(len(w.src), w.e.b.MaxString) {
		return w.src[from:to]
	}
	return b.String()
}
