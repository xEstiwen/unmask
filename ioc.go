package unmask

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

var (
	urlRe    = regexp.MustCompile(`(?i)\bhttps?://[^\s'"<>)\]]+`)
	ipRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	domainRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})\b`)
	pascalRe = regexp.MustCompile(`^[A-Z][a-z]+\.`)
)

var tlds = toSet("com net org io info biz xyz top site online club dev app co me tv cc ws to su ua ru cn de uk fr nl tk ml ga cf gq sh ly gg ai pw vip cloud link live shop store tech work")

// first labels of common .NET and PowerShell namespaces that would
// otherwise pass as domains (System.Net, Microsoft.Win32, ...)
var namespaces = toSet("system microsoft windows net io collections text diagnostics management security runtime reflection threading linq xml web")

func toSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

func extractIOCs(texts []string) []IOC {
	seen := map[IOC]bool{}
	add := func(kind, v string) { seen[IOC{kind, v}] = true }

	for _, t := range texts {
		rest := t
		for _, u := range urlRe.FindAllString(t, -1) {
			add("url", strings.TrimRight(u, ".,;"))
			rest = strings.ReplaceAll(rest, u, " ")
		}
		for _, ip := range ipRe.FindAllString(rest, -1) {
			if a, err := netip.ParseAddr(ip); err == nil {
				add("ipv4", a.String())
				rest = strings.ReplaceAll(rest, ip, " ")
			}
		}
		for _, d := range domainRe.FindAllString(rest, -1) {
			if isDomain(d) {
				add("domain", strings.ToLower(d))
			}
		}
	}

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

func isDomain(d string) bool {
	if pascalRe.MatchString(d) {
		return false
	}
	labels := strings.Split(strings.ToLower(d), ".")
	if !tlds[labels[len(labels)-1]] || namespaces[labels[0]] {
		return false
	}
	return true
}

// Defang makes an indicator safe to paste into chat or tickets.
func Defang(v string) string {
	if strings.HasPrefix(strings.ToLower(v), "http") && strings.Contains(v, "://") {
		v = "hxxp" + v[4:]
	}
	return strings.ReplaceAll(v, ".", "[.]")
}
