package main

import (
	"testing"

	"github.com/xEstiwen/unmask/bench"
)

func TestTable(t *testing.T) {
	// unmask folds the concatenation into a layer; a plain "Get-Date" yields
	// none, so it does not count even though it holds the plaintext.
	const folded = "'Get-'+'Date'"
	data := map[string][]bench.Sample{
		"token-all": {
			{Command: `Token\All\1`, Plaintext: "Get-Date", Obfuscated: folded},
			{Command: `Token\All\1`, Plaintext: "Get-Date", Obfuscated: "Get-Item"},
			{Command: `Token\All\1`, Plaintext: "Get-Date", Obfuscated: "Get-Date"},
		},
		"compress-1": {
			{Command: `Compress\1`, Plaintext: "Get-Date", Obfuscated: folded},
		},
		"string-1": {},
	}
	want := "| Technique | Invoke-Obfuscation | Decoded | Rate |\n" +
		"|---|---|---|---|\n" +
		"| compress-1 | `Compress\\1` | 1/1 | 100% |\n" +
		"| string-1 |  | 0/0 | 0% |\n" +
		"| token-all | `Token\\All\\1` | 1/3 | 33% |\n" +
		"| **Total** | | 2/4 | 50% |\n"
	if got := table(data); got != want {
		t.Errorf("table:\n%s\nwant:\n%s", got, want)
	}
}

func TestPercent(t *testing.T) {
	for _, tc := range []struct {
		passed, total int
		want          string
	}{
		{12, 50, "24%"},
		{0, 50, "0%"},
		{50, 50, "100%"},
		{1, 3, "33%"},
		{2, 3, "67%"},
		{1, 200, "1%"},
		{0, 0, "0%"},
	} {
		if got := percent(tc.passed, tc.total); got != tc.want {
			t.Errorf("percent(%d, %d) = %q, want %q", tc.passed, tc.total, got, tc.want)
		}
	}
}
