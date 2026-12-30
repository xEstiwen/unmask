package unmask

import (
	"sort"
	"strings"

	"github.com/xEstiwen/unmask/internal/ioc"
)

func extractIOCs(texts []string) []IOC {
	seen := map[IOC]bool{}
	ioc.Find(texts, func(kind, v string) { seen[IOC{kind, v}] = true })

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

// Defang makes an indicator safe to paste into chat or tickets.
func Defang(v string) string {
	if strings.HasPrefix(strings.ToLower(v), "http") && strings.Contains(v, "://") {
		v = "hxxp" + v[4:]
	}
	return strings.ReplaceAll(v, ".", "[.]")
}
