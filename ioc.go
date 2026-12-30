package unmask

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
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
	names := map[string]bool{} // looked at; the layers have most in common
	add := func(kind, v string) { seen[IOC{kind, v}] = true }

	for _, t := range texts {
		if strings.Contains(t, "://") {
			t = urlRe.ReplaceAllStringFunc(t, func(u string) string {
				add("url", strings.TrimRight(u, ".,;"))
				return " "
			})
		}
		// Most of a script is no name with a dot, and a look at the bytes is
		// much cheaper than the regular expressions.
		for name := range strings.FieldsFuncSeq(t, notInName) {
			if !strings.Contains(name, ".") || names[name] {
				continue
			}
			names[name] = true
			name = ipRe.ReplaceAllStringFunc(name, func(ip string) string {
				a, err := netip.ParseAddr(ip)
				if err != nil {
					return ip
				}
				add("ipv4", a.String())
				return " "
			})
			for _, d := range domainRe.FindAllString(name, -1) {
				if isDomain(d) {
					add("domain", strings.ToLower(d))
				}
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

// notInName reports a character that no match of ipRe or domainRe has in it
// or next to a \b that fails.
func notInName(r rune) bool {
	return r < utf8.RuneSelf && r != '.' && r != '-' && r != '_' &&
		(r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z')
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
