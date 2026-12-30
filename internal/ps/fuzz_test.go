package ps

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// addBenchSamples adds twenty samples of the benchmark to the seeds of f: the
// shortest of every technique, and a second one of the first. Package bench
// can read them too, but it imports this one.
func addBenchSamples(f *testing.F) {
	f.Helper()
	names, err := filepath.Glob("../../bench/data/*.jsonl.gz")
	if err != nil || len(names) == 0 {
		f.Fatalf("no samples: %v", err)
	}
	var first, second []string
	for _, name := range names {
		samples := readSamples(f, name)
		slices.SortStableFunc(samples, func(a, b string) int { return len(a) - len(b) })
		first, second = append(first, samples[0]), append(second, samples[1])
	}
	for _, s := range append(first, second...)[:20] {
		f.Add(s)
	}
}

func readSamples(f *testing.F, name string) []string {
	f.Helper()
	file, err := os.Open(name)
	if err != nil {
		f.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	zr, err := gzip.NewReader(file)
	if err != nil {
		f.Fatal(err)
	}
	var out []string
	for dec := json.NewDecoder(zr); dec.More(); {
		var s struct{ Obfuscated string }
		if err := dec.Decode(&s); err != nil {
			f.Fatal(err)
		}
		out = append(out, s.Obfuscated)
	}
	return out
}
