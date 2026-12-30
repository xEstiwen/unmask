package unmask

import (
	"index/suffixarray"
	"regexp"
	"sort"
	"strings"

	"github.com/xEstiwen/unmask/internal/ioc"
)

func extractIOCs(texts []string) []IOC {
	seen := map[IOC]bool{}
	ioc.Find(texts, func(kind, v string) { seen[IOC{kind, v}] = true })
	dropPieces(texts, seen)

	out := make([]IOC, 0, len(seen))
	for i := range seen {
		out = append(out, i)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Kind != out[b].Kind {
			return out[a].Kind < out[b].Kind
		}
		return out[a].Value < out[b].Value
	})
	return out
}

var (
	plusRe   = regexp.MustCompile("[\\\\`'\"]+(?:[\\s()]*\\+[\\s()]*[\\\\`'\"]+)+")
	formatRe = regexp.MustCompile(`(?i)-f[\s(]*(?:'[^']*'|"[^"]*")(?:\s*,\s*(?:'[^']*'|"[^"]*"))*`)
	quotes   = strings.NewReplacer("'", joint, `"`, joint)
)

// joint is what markJoints puts in place of quotes. The underscores make a
// piece beside it part of a name that is no indicator.
const joint = "_ _"

// markJoints marks where text puts a string together from quoted pieces, with
// + or as the operands of -f. Any other list may be one of whole strings.
func markJoints(text string) string {
	text = plusRe.ReplaceAllLiteralString(text, joint)
	return formatRe.ReplaceAllStringFunc(text, quotes.Replace)
}

// dropPieces removes from seen, the indicators of texts, those that only ever
// stand at a joint and are part of a longer name or URL in a text after the
// first that has joints: 'exa'+'mple.com' does not show the domain mple.com.
func dropPieces(texts []string, seen map[IOC]bool) {
	marked := make([]string, len(texts))
	first := len(texts)
	for i, t := range texts {
		marked[i] = markJoints(t)
		if marked[i] != t {
			first = min(first, i)
		}
	}
	if first == len(texts) {
		return
	}
	whole := map[string]bool{} // in lower case
	add := func(s string) {
		if !strings.HasPrefix(s, "_") && !strings.HasSuffix(s, "_") {
			whole[strings.ToLower(s)] = true
		}
	}
	for _, t := range marked[first+1:] {
		for name := range ioc.Names(t) {
			if strings.Contains(name, ".") {
				add(name)
			}
		}
	}
	stands := map[IOC]bool{}
	ioc.Find(marked[:first+1], func(kind, v string) { stands[IOC{kind, v}] = true })
	ioc.Find(marked[first+1:], func(kind, v string) {
		stands[IOC{kind, v}] = true
		if kind == "url" {
			add(v)
		}
	})
	var all strings.Builder
	for s := range whole {
		all.WriteString(s + "\n")
	}
	index := suffixarray.New([]byte(all.String()))
	for i := range seen {
		v := strings.ToLower(i.Value)
		if !stands[i] && !whole[v] && len(index.Lookup([]byte(v), 1)) > 0 {
			delete(seen, i)
		}
	}
}

// Defang makes an indicator safe to paste into chat or tickets.
func Defang(v string) string {
	if strings.HasPrefix(strings.ToLower(v), "http") && strings.Contains(v, "://") {
		v = "hxxp" + v[4:]
	}
	return strings.ReplaceAll(v, ".", "[.]")
}
