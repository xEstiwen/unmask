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
	schemeRe = regexp.MustCompile(`(?i)\bhttps?://`)
	ipRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	domainRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})\b`)
	pascalRe = regexp.MustCompile(`^[A-Z][a-z]+\.`)

	// hostRe is how far a host with its port goes: an IPv6 address, or a name.
	// A name may have a variable in it ($h, %h%, !h!), a place that -f fills
	// ({0}), an escaped character and any letter outside ASCII.
	hostRe = regexp.MustCompile("^(?:\\[.*|" + hostPart + "(?:" + hostPart + "|[-.:])*)")
	portRe = regexp.MustCompile(`:\d+$`)
	// ipv6Re is an address in brackets, which end no URL, behind the scheme.
	ipv6Re  = regexp.MustCompile(`^(?:[^\s'"<>()\[\]/?\\@]*@)?\[[0-9A-Fa-f:.]+(?:%\w+)?\]`)
	startRe = regexp.MustCompile(`^(?i:https?://)`)
	// placeRe is a place for -f to fill, or a variable in braces.
	placeRe = regexp.MustCompile(`^(?:\{\d+(?:[,:][^{}]*)?\}|\$\{[^{}]*\})`)
)

const hostPart = "(?:[\\w%^`]|[^\\x00-\\x7f\\x{fffd}]|\\$\\{[^}]*\\}|\\$[\\w(]|!\\w+!|\\{\\d+\\})"

// afterURL is what no URL has in it here. More of what ends one is in codeAt.
const afterURL = "\t\n\f\r '\"<>)]"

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
			t = cutURLs(t, func(u string) { found("url", u) })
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

// cutURLs calls found for every URL in text. It returns text without them, and
// without what only looks like one because its host cannot be a host: a script
// may hide a letter behind another character, as in http://ex#mple.com.
func cutURLs(text string, found func(url string)) string {
	var rest strings.Builder
	done, end := 0, 0 // where rest goes on, and where no URL goes on
	schemes := schemeRe.FindAllStringIndex(text, -1)
	for i, at := range schemes {
		start, host := at[0], at[1]
		if start < done {
			continue // in the URL before
		}
		ip := len(ipv6Re.FindString(text[host:min(len(text), host+maxHost)]))
		if end <= host+ip {
			if end = strings.IndexAny(text[host+ip:], afterURL); end < 0 {
				end = len(text)
			} else {
				end += host + ip
			}
		}
		if end == host {
			continue
		}
		rest.WriteString(text[done:start] + " ")
		if !isHost(text[host:end]) {
			done = end
			if i+1 < len(schemes) {
				done = min(end, schemes[i+1][0]) // there may be a URL in it
			}
			continue
		}
		done = host + ip + codeAt(text[host+ip:end], start > 0 && (text[start-1] == '\'' || text[start-1] == '"'))
		// Of a character that is escaped, only the escape is left.
		found(strings.TrimRight(text[start:done], ".,;^\\"))
	}
	return rest.String() + text[done:]
}

// maxHost is how far an address in brackets is looked for.
const maxHost = 300

// codeAt is where code goes on behind the URL that s begins with, without its
// scheme. In quotes a URL may have more in it.
func codeAt(s string, quoted bool) int {
	host := true
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '/', '?', '\\':
			host = false
		case '|', '}':
			return i
		case '{', '$':
			if n := len(placeRe.FindString(s[i:min(len(s), i+maxHost)])); n > 0 {
				i += n - 1
			} else if s[i] == '{' {
				return i
			}
		case '&':
			if strings.HasPrefix(s[i:], "&&") {
				return i
			}
		case ',', ';', '*', '@':
			if !quoted && (s[i] == ',' || s[i] == ';') || startRe.MatchString(s[i+1:min(len(s), i+9)]) {
				return i // code, or a list of URLs
			}
		case '`':
			// It may hide a host, as in exa`mple.com. A line break follows one.
			if !host || i+1 == len(s) || strings.IndexByte("nrt0", s[i+1]) >= 0 && isWhole(s[:i]) {
				return i
			}
		}
	}
	return len(s)
}

// isHost reports that s, a URL without its scheme, begins with what can be a
// host. Where it goes on with a character that no host has, as in
// http://example.com|iex, the host has to be complete before that.
func isHost(s string) bool {
	if i := strings.IndexAny(s, `/?\`); i >= 0 {
		s = s[:i]
	}
	s = s[strings.LastIndexByte(s, '@')+1:]
	host := hostRe.FindString(s)
	return host != "" && (len(host) == len(s) || isWhole(host))
}

// isWhole reports that nothing seems to be missing at the end of host.
func isWhole(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil || portRe.MatchString(host) || strings.EqualFold(host, "localhost") {
		return true
	}
	dot := strings.LastIndexByte(host, '.')
	return dot > 0 && tlds[strings.ToLower(host[dot+1:])]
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
