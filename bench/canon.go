// Package bench scores unmask against Invoke-Obfuscation samples with known
// plaintext. The samples are data in bench/data; nothing in them is executed.
package bench

import (
	"regexp"
	"strings"

	"github.com/xEstiwen/unmask"
)

var (
	// callOp matches a call operator (& or .) that starts a command: at the
	// start of a line or after ; or |, and followed by something a command
	// can follow it with. That keeps .\run.ps1 and .5 untouched.
	callOp = regexp.MustCompile(`(?m)(^|[;|])[ \t\r]*[&.]([ \t\r\n('"${])`)

	// stripped holds the characters that only change how PowerShell reads
	// the text, not what it says: the escape character, both quote styles
	// and grouping parentheses.
	stripped = strings.NewReplacer("`", "", "'", "", `"`, "", "(", "", ")", "")

	// tight matches the separators whose surrounding space is optional.
	tight = regexp.MustCompile(` ?([.,;|=+\[\]{}]) ?`)
)

// Canonical reduces PowerShell text to a form in which two spellings of the
// same command compare equal: case folded, the call operator at the start of
// a command, backticks, quotes and parentheses dropped, whitespace runs
// collapsed, and no space left next to . , ; | = + [ ] { }.
func Canonical(s string) string {
	s = strings.ToLower(s)
	s = callOp.ReplaceAllString(s, "${1}${2}")
	s = stripped.Replace(s)
	s = strings.Join(strings.Fields(s), " ")
	return tight.ReplaceAllString(s, "$1")
}

// Score runs unmask on every sample and counts those it decoded: unmask
// produced at least one layer, and the last layer holds the plaintext,
// compared in canonical form. A sample that already contains its plaintext
// but yields no layers does not count.
func Score(samples []Sample) (passed, total int) {
	for _, s := range samples {
		total++
		res := unmask.Run(s.Obfuscated, unmask.Options{})
		if len(res.Layers) == 0 {
			continue
		}
		want := Canonical(s.Plaintext)
		last := res.Layers[len(res.Layers)-1].Output
		if want != "" && strings.Contains(Canonical(last), want) {
			passed++
		}
	}
	return passed, total
}
