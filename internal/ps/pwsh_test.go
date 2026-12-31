package ps

import (
	"bufio"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// halfPair reports a string with half of a surrogate pair in it, which is
// Opaque because a Go string cannot hold its value.
func halfPair(tok Token) bool {
	quote := strings.TrimPrefix(tok.Text, "@")
	return tok.Kind == Opaque && singleQuoteAt(quote, 0)+doubleQuoteAt(quote, 0) > 0 && strings.Contains(tok.Text, "`u{")
}

// TestAgainstPowerShell compares the tokenizer with PowerShell's own, whose
// reading of each script testdata/pwsh-tokens.jsonl records (see the README
// there): where comments, strings and statement separators are, and that
// hoisted sees every script with a trap or a type definition. There are no
// accepted differences.
func TestAgainstPowerShell(t *testing.T) {
	f, err := os.Open("testdata/pwsh-tokens.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	n, hoists := 0, 0
	for sc := bufio.NewScanner(f); sc.Scan(); n++ {
		var want struct {
			Src                     string
			Comments, Strings, Seps [][2]int
			Hoist                   int
		}
		if err := json.Unmarshal(sc.Bytes(), &want); err != nil {
			t.Fatalf("line %d: %v", n+1, err)
		}
		var comments, strs, seps [][2]int
		for _, tok := range Tokenize(want.Src) {
			at := [2]int{tok.Pos, tok.End}
			switch {
			case tok.Kind == Comment:
				comments = append(comments, at)
			case tok.Kind == StringLit, tok.Kind == ExpandString, halfPair(tok):
				strs = append(strs, at)
			case tok.Kind == Punct && tok.Text == ";":
				seps = append(seps, at)
			case tok.Kind == Newline: // one per line break in PowerShell
				for i := tok.Pos; i < tok.End; {
					end := i + newlineLen(want.Src, i)
					seps = append(seps, [2]int{i, end})
					i = end
				}
			}
		}
		check := func(what string, got, want [][2]int, src string) {
			if !slices.Equal(got, want) {
				t.Errorf("%q: %s at %v, PowerShell has them at %v", src, what, got, want)
			}
		}
		check("comments", comments, want.Comments, want.Src)
		check("strings", strs, want.Strings, want.Src)
		check("separators", seps, want.Seps, want.Src)
		if want.Hoist > 0 {
			hoists++
			if !NewEnv(DefaultBudget()).hoisted(want.Src) {
				t.Errorf("%q: PowerShell sees a trap or type definition, hoisted does not", want.Src)
			}
			// It must not take the tokenizer to see it.
			if found, _ := defined(want.Src, hoistHits(want.Src)); !found {
				t.Errorf("%q: PowerShell sees a trap or type definition, the raw source does not show it", want.Src)
			}
		}
	}
	if n < 1000 || hoists < 50 {
		t.Errorf("%d scripts, %d with a trap or type definition: the file is incomplete", n, hoists)
	}
}
