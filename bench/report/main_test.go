package main

import (
	"testing"

	"github.com/xEstiwen/unmask/bench"
)

func TestTable(t *testing.T) {
	data := map[string][]bench.Sample{
		"token-all": {
			{Command: `Token\All\1`, Plaintext: "Get-Date", Obfuscated: "get-date"},
			{Command: `Token\All\1`, Plaintext: "Get-Date", Obfuscated: "Get-Item"},
			{Command: `Token\All\1`, Plaintext: "Get-Date", Obfuscated: "Get-Item"},
		},
		"compress-1": {
			{Command: `Compress\1`, Plaintext: "Get-Date", Obfuscated: "Get-Date"},
		},
		"string-1": {},
	}
	want := "| Technique | Decoded | Rate |\n" +
		"|---|---|---|\n" +
		"| compress-1 | `Compress\\1` | 1/1 (100%) |\n" +
		"| string-1 |  | 0/0 (0%) |\n" +
		"| token-all | `Token\\All\\1` | 1/3 (33%) |\n"
	if got := table(data); got != want {
		t.Errorf("table:\n%s\nwant:\n%s", got, want)
	}
}

func TestRate(t *testing.T) {
	for _, tc := range []struct {
		passed, total int
		want          string
	}{
		{12, 50, "12/50 (24%)"},
		{0, 50, "0/50 (0%)"},
		{50, 50, "50/50 (100%)"},
		{1, 3, "1/3 (33%)"},
		{2, 3, "2/3 (67%)"},
		{1, 200, "1/200 (1%)"},
		{0, 0, "0/0 (0%)"},
	} {
		if got := rate(tc.passed, tc.total); got != tc.want {
			t.Errorf("rate(%d, %d) = %q, want %q", tc.passed, tc.total, got, tc.want)
		}
	}
}
