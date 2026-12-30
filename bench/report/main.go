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
// Invoke-Obfuscation menu path that made the samples, how many samples unmask
// decoded, and that as a percentage. The last row is all of them together.
func table(data map[string][]bench.Sample) string {
	ids := make([]string, 0, len(data))
	for id := range data {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var b strings.Builder
	b.WriteString("| Technique | Invoke-Obfuscation | Decoded | Rate |\n|---|---|---|---|\n")
	allPassed, all := 0, 0
	for _, id := range ids {
		samples := data[id]
		var menu string
		if len(samples) > 0 {
			menu = "`" + samples[0].Command + "`"
		}
		passed, total := bench.Score(samples)
		fmt.Fprintf(&b, "| %s | %s | %d/%d | %s |\n", id, menu, passed, total, percent(passed, total))
		allPassed += passed
		all += total
	}
	fmt.Fprintf(&b, "| **Total** | | %d/%d | %s |\n", allPassed, all, percent(allPassed, all))
	return b.String()
}

// percent formats passed/total as a whole-number percentage, rounded to the
// nearest.
func percent(passed, total int) string {
	if total == 0 {
		return "0%"
	}
	return fmt.Sprintf("%d%%", (passed*100+total/2)/total)
}
