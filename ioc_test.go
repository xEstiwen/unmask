package unmask

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestIOCsBesideEachOther(t *testing.T) {
	for text, want := range map[string]string{
		"http://a.example.com http://a.example.com.b.example.net/x":    "[{url http://a.example.com} {url http://a.example.com.b.example.net/x}]",
		"192.0.2.1 192.0.2.10 192.0.2.1.example.com":                   "[{domain example.com} {ipv4 192.0.2.1} {ipv4 192.0.2.10}]",
		"a_b.example.com é.example.com -c.example.com_ d.example.com.": "[{domain d.example.com} {domain example.com}]",
		"http://localhost/x,":    "[{url http://localhost/x}]",
		"999.0.2.1.example.com":  "[{domain 999.0.2.1.example.com}]",
		"(HTTPS://Example.com/)": "[{url HTTPS://Example.com/}]",
	} {
		if got := fmt.Sprint(extractIOCs([]string{text})); got != want {
			t.Errorf("%q\n got %s\nwant %s", text, got, want)
		}
	}
}

func TestManyIOCs(t *testing.T) {
	const n = 20000
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "http://h%d.example.com/ 10.0.%d.%d h%d.example.net\n", i, i>>8, i&255, i)
	}
	limit := 5 * time.Second
	if underRace() {
		limit *= 10
	}
	start := time.Now()
	if got := len(extractIOCs([]string{b.String()})); got != 3*n {
		t.Errorf("%d indicators, want %d", got, 3*n)
	}
	if d := time.Since(start); d > limit {
		t.Errorf("took %v", d)
	}
}
