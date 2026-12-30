package ioc

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func find(text string) (all []string) {
	Find([]string{text}, func(kind, v string) { all = append(all, kind+" "+v) })
	return all
}

// TestHosts: the host of a URL may be anything that a server, a variable or a
// name still to be written in its place can be called.
func TestHosts(t *testing.T) {
	for _, u := range []string{
		"http://example.com", "HTTPS://Example.com:8080/a?b=#c", "http://localhost/x", "http://192.0.2.1:80", "http://3232235777/x",
		"http://my_host.example.com/x", "http://_a.example.com", "http://a-b.example.com./x", "http://example.com/#xampl#.com", "http://example.com?a=#",
		"http://user:p$s!@example.com/x", "http://a#b@example.com", "http://[2001:db8::1", "http://%h%/x", "http://a%62c.example.com",
		"http://b\u00fccher.example/x", "http://\u4f8b\u3048\u3002\u30c6\u30b9\u30c8/x", "http://\U0001f4a9.example.com", "http://xn--bcher-kva.example",
		"http://$h/x", "http://${h}/x", "http://$env:h/x", "http://a$n.example.com/x", "http://!h!/x", "http://{0}/x", "http://a{12}.example.com/x",
		"http://exa`mple.com/x", "http://exa^mple.com/x",
		// The host ends before the character.
		"http://example.com#top", "http://192.0.2.1#top", "http://localhost:80#top", "http://example.com|iex", "http://example.com,http://example.net",
		"http://a.example.com}", "http://example.com;iex",
	} {
		if got := find("x " + u + " y"); !slices.Equal(got, []string{"url " + u}) {
			t.Errorf("Find(%q) = %q", u, got)
		}
	}
	for text, want := range map[string]string{
		"http://#xampl#.com/23":                        "",
		"http://a71.#xampl#.org/x.ps1":                 "",
		"http://exampl#.com/install.sh":                "",
		"http://ex~mple.com http://ex*mple.com":        "",
		"http://.example.com http://-/ http://*:80/":   "",
		"http://... http://$ http://$.com http://{h}/": "",
		"http://!h/ http://a\x00b.com http:///x":       "",
		"http://user@#xample.com/x":                    "",
		"http://#.com,http://example.com/x":            "url http://example.com/x",
		"http://#.com/http://#.com/http://a.b/c":       "url http://a.b/c",
		"http://#.com/a.example.net b.example.net":     "domain b.example.net",
		"http://#.com https://192.0.2.1/x 192.0.2.2":   "url https://192.0.2.1/x, ipv4 192.0.2.2",
	} {
		if got := strings.Join(find(text), ", "); got != want {
			t.Errorf("Find(%q)\n got %s\nwant %s", text, got, want)
		}
	}
}

func TestManyHosts(t *testing.T) {
	for _, unit := range []string{"http://#", "http://a", "http://a.", "http://a@", "http://$", "http://!a", "http://{0", "http://a#/", "http://a.com#", "a.", "a@", "!", "{", "$"} {
		start := time.Now()
		find("http://" + strings.Repeat(unit, (1<<20)/len(unit)))
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%q over and over: %v", unit, d)
		}
	}
}

func TestShows(t *testing.T) {
	for _, tt := range []struct {
		text, value string
		want        bool
	}{
		{"get HTTP://a.example.com/x now", "http://a.example.com/x", true},
		{"http://a.example.com/x", "http://a.example.com", true},
		{"http://a.example.com/x", "a.example.com", true},
		{"http://a.example.com.b.example.net", "http://a.example.com", false},
		{"xa.example.com, a.example.com", "a.example.com", true},
		{"xa.example.com", "a.example.com", false},
		{"192.0.2.10", "192.0.2.1", false},
		{"hxxp://a.example.com", "http://a.example.com", false},
		{"", "a.example.com", false},
	} {
		if got := Shows(tt.text, tt.value); got != tt.want {
			t.Errorf("Shows(%q, %q) = %v", tt.text, tt.value, got)
		}
	}
}
