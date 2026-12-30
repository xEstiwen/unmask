// Package ioc finds network indicators in text.
package ioc

import (
	"iter"
	"net/netip"
	"regexp"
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

// Find calls found for every indicator in texts: a "url", an "ipv4" or a
// "domain", the last in lower case. A URL's host is not reported apart. The
// same indicator may be reported more than once.
func Find(texts []string, found func(kind, value string)) {
	names := map[string]bool{} // looked at; the layers have most in common
	for _, t := range texts {
		if strings.Contains(t, "://") {
			t = urlRe.ReplaceAllStringFunc(t, func(u string) string {
				found("url", strings.TrimRight(u, ".,;"))
				return " "
			})
		}
		// Most of a script is no name with a dot, and a look at the bytes is
		// much cheaper than the regular expressions.
		for name := range Names(t) {
			if !strings.Contains(name, ".") || names[name] {
				continue
			}
			names[name] = true
			name = ipRe.ReplaceAllStringFunc(name, func(ip string) string {
				a, err := netip.ParseAddr(ip)
				if err != nil {
					return ip
				}
				found("ipv4", a.String())
				return " "
			})
			for _, d := range domainRe.FindAllString(name, -1) {
				if isDomain(d) {
					found("domain", strings.ToLower(d))
				}
			}
		}
	}
}

// Names yields the longest runs of text that a domain or an IPv4 address can
// be in.
func Names(text string) iter.Seq[string] {
	return strings.FieldsFuncSeq(text, notInName)
}

// Shows reports that text has value in it, in whatever case and with nothing
// before or after it that would make it part of a longer name.
func Shows(text, value string) bool {
	text, value = strings.ToLower(text), strings.ToLower(value)
	for from := 0; ; {
		i := strings.Index(text[from:], value)
		if i < 0 {
			return false
		}
		i += from
		before, _ := utf8.DecodeLastRuneInString(text[:i])
		after, _ := utf8.DecodeRuneInString(text[i+len(value):])
		if (i == 0 || notInName(before)) && (i+len(value) == len(text) || notInName(after)) {
			return true
		}
		from = i + 1
	}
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
