// Command report scores every technique in bench/data and prints the result
// as the Markdown table used in the README. Run it from the repository root:
//
//	go run ./bench/report
package main

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/xEstiwen/unmask/bench"
)

const dataDir = "bench/data"

func main() {
	data, err := bench.Load(dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		os.Exit(1)
	}
	fmt.Print(table(data))
}

// table renders one row per technique, sorted by id: the id, the
// Invoke-Obfuscation menu path it decodes, and how many samples were decoded.
func table(data map[string][]bench.Sample) string {
	ids := make([]string, 0, len(data))
	for id := range data {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var b strings.Builder
	b.WriteString("| Technique | Decoded | Rate |\n|---|---|---|\n")
	for _, id := range ids {
		samples := data[id]
		var menu string
		if len(samples) > 0 {
			menu = "`" + samples[0].Command + "`"
		}
		passed, total := bench.Score(samples)
		fmt.Fprintf(&b, "| %s | %s | %s |\n", id, menu, rate(passed, total))
	}
	return b.String()
}

// rate formats a result as "12/50 (24%)", the percentage rounded to the
// nearest whole number.
func rate(passed, total int) string {
	pct := 0
	if total > 0 {
		pct = (passed*100 + total/2) / total
	}
	return fmt.Sprintf("%d/%d (%d%%)", passed, total, pct)
}
