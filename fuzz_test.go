package unmask_test

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/xEstiwen/unmask"
	"github.com/xEstiwen/unmask/bench"
)

// The fuzzing build is some five times slower than a normal one, and its
// workers share the machine. With the default limits, sixteen bytes that make
// a megabyte of code take seconds there without anything being wrong, so
// FuzzRun has lower ones. TestRunHostile is the test for large scripts.
const (
	fuzzSteps  = 50_000
	fuzzOutput = 1 << 16
	fuzzDepth  = 12
	// slowRun is the time a Run may take within these limits. The fuzzing
	// engine itself ends an input after 10 s, so one without end is found too.
	slowRun = 3 * time.Second
)

// FuzzRun: whatever the input, Run returns soon, and its layers keep to the
// limits and are all different. 0 stands for fuzzDepth and fuzzOutput.
func FuzzRun(f *testing.F) {
	for _, s := range benchSamples(f) {
		f.Add(s, uint8(0), uint16(0))
	}
	for _, s := range []string{
		`iex 'iex ''iex ("a"+"b")'''; foo ('b'+'c')`, `cmd /c "echo ('a'+'b') & powershell -c iex 'c' & powershell -enc YQA="`,
		`$s='$s={1}{0}{1};iex($s-f$s,[char]39)';iex($s-f$s,[char]39)`, `iex ('a'*9999);iex ('b'*9999)`, `$x='a'*4000000;"$x$x"`,
		`[char[]](100,105,114)-join''`, `-join(0x3b,0x36|%{[char]($_ -bxor 0x5a)})`, "\ufeffiex 'a", "\xff`",
		`schtasks /tr "powershell -c iex ('a'+'b')"`, `$b='YQBiAGMAZAA=';foo -enc $b;foo "-e $b"`, `iex ('a'+('b'+`,
		`foo /encod "YQBiAGMAZABl`, `[Convert]::FromBase64String('YWJjZGVmZ2hpams`, `FromBase64String('H4sIAAAAAAAC/0tMSk5JTUvPyMzKBgCi`,
	} {
		f.Add(s, uint8(0), uint16(0))
		f.Add(s, uint8(1), uint16(0))
		f.Add(s, uint8(0), uint16(8))
	}
	f.Fuzz(func(t *testing.T, src string, maxDepth uint8, maxOutput uint16) {
		o := unmask.Options{MaxDepth: int(maxDepth), MaxOutput: int(maxOutput), MaxSteps: fuzzSteps}
		if o.MaxDepth == 0 {
			o.MaxDepth = fuzzDepth
		}
		if o.MaxOutput == 0 {
			o.MaxOutput = fuzzOutput
		}
		start := time.Now()
		r := unmask.Run(src, o)
		if took := time.Since(start); took > slowRun {
			// The machine may have stood still, but not twice in a row.
			start = time.Now()
			unmask.Run(src, o)
			if again := time.Since(start); again > slowRun {
				t.Fatalf("took %v, then %v", took, again)
			}
		}
		if len(r.Layers) > o.MaxDepth {
			t.Errorf("%d layers, want %d at most", len(r.Layers), o.MaxDepth)
		}
		seen := map[string]bool{}
		for i, l := range r.Layers {
			if len(l.Output) > o.MaxOutput {
				t.Errorf("layer %d (%s) has %d bytes, want %d at most", i, l.Technique, len(l.Output), o.MaxOutput)
			}
			if seen[l.Output] {
				t.Errorf("layer %d (%s) was there before: %.80q", i, l.Technique, l.Output)
			}
			seen[l.Output] = true
		}
	})
}

// benchSamples returns twenty samples of the benchmark: the shortest of every
// technique, and a second one of the first.
func benchSamples(f *testing.F) []string {
	f.Helper()
	all, err := bench.Load("bench/data")
	if err != nil {
		f.Fatal(err)
	}
	var first, second []string
	for _, name := range slices.Sorted(maps.Keys(all)) {
		samples := all[name]
		slices.SortStableFunc(samples, func(a, b bench.Sample) int { return len(a.Obfuscated) - len(b.Obfuscated) })
		first, second = append(first, samples[0].Obfuscated), append(second, samples[1].Obfuscated)
	}
	return append(first, second...)[:20]
}
