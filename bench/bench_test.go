package bench

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/xEstiwen/unmask"
)

var update = flag.Bool("update", false, "rewrite baseline.json with today's rates; refuses to write a lower rate than the file holds")

const (
	dataDir      = "data"
	baselineFile = "baseline.json"
)

func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"IEX  (New-Object Net.WebClient)": "iex new-object net.webclient",
		"I`E`X 'a'":                       "iex a",
		`& "Write-Host"   ( 'hi' )`:       "write-host hi",
		"  Get-Item\n\tx  ":               "get-item x",
	} {
		if got := Canonical(in); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonicalCallOperator(t *testing.T) {
	for in, want := range map[string]string{
		// A call operator is dropped wherever a command starts, not only at the top.
		"$a = 1; & 'x' y": "$a=1;x y",
		"'a' | . 'b'":     "a|b",
		"x\n&{ y }":       "x{y}",
		".('iex') $z":     "iex $z",
		"&$run":           "$run",
		// Anything else keeps its dot or ampersand.
		`.\run.ps1`:           `.\run.ps1`,
		"a & b":               "a & b",
		"a.b . c , d":         "a.b.c,d",
		"x = [int] 1 + { 2 }": "x=[int]1+{2}",
		"":                    "",
	} {
		if got := Canonical(in); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", in, got, want)
		}
	}
}

func utf16LEBase64(s string) string {
	var raw []byte
	for _, u := range utf16.Encode([]rune(s)) {
		raw = append(raw, byte(u), byte(u>>8))
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestScore(t *testing.T) {
	samples := []Sample{
		// The last layer holds the plaintext, spelled differently.
		{Plaintext: "Write-Host 'hi'", Obfuscated: "powershell -EncodedCommand " + utf16LEBase64("WRITE-HOST  \"hi\"")},
		// A layer was produced, but it is not the plaintext.
		{Plaintext: "Write-Host 'hi'", Obfuscated: "powershell -EncodedCommand " + utf16LEBase64("Get-Date")},
		// A plaintext that canonicalises to nothing matches nothing.
		{Plaintext: "()", Obfuscated: "powershell -EncodedCommand " + utf16LEBase64("()")},
	}
	passed, total := Score(samples)
	if passed != 1 || total != 3 {
		t.Errorf("Score = %d/%d, want 1/3", passed, total)
	}
	if p, n := Score(nil); p != 0 || n != 0 {
		t.Errorf("Score(nil) = %d/%d, want 0/0", p, n)
	}
}

// A sample whose obfuscated text already holds the plaintext (the launchers
// only wrap it) must not count unless unmask produced a layer.
func TestScoreNeedsALayer(t *testing.T) {
	s := Sample{Plaintext: "Write-Host 'hi'", Obfuscated: "Write-Host 'hi'"}
	if res := unmask.Run(s.Obfuscated, unmask.Options{}); len(res.Layers) != 0 {
		t.Fatalf("premise broken: Run produced layers %+v", res.Layers)
	}
	if !strings.Contains(Canonical(s.Obfuscated), Canonical(s.Plaintext)) {
		t.Fatal("premise broken: the input does not contain the plaintext")
	}
	if passed, total := Score([]Sample{s}); passed != 0 || total != 1 {
		t.Errorf("Score = %d/%d, want 0/1", passed, total)
	}
}

// A layer must be the payload, not the whole wrapper around it: the last
// layer may be at most len(plaintext)*3/2 + 16 long, both in canonical form.
func TestScoreLayerIsThePayload(t *testing.T) {
	// A cosmetic layer: unmask only joins two strings, so the wrapper, a
	// program it does not know, is still in the output around the plaintext.
	wrapped := Sample{
		Plaintext:  "Write-Host 'hi'",
		Obfuscated: "runner /c \"set x=Write-Host 'hi'&& powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command iex %x%\" ('a'+'b')",
	}
	res := unmask.Run(wrapped.Obfuscated, unmask.Options{})
	if len(res.Layers) == 0 {
		t.Fatal("premise broken: Run produced no layer")
	}
	last := Canonical(res.Layers[len(res.Layers)-1].Output)
	if !strings.Contains(last, Canonical(wrapped.Plaintext)) || len(last) <= len(Canonical(wrapped.Plaintext))*3/2+16 {
		t.Fatalf("premise broken: last layer %q should hold the plaintext inside a longer wrapper", last)
	}

	// The payload plus a few characters is fine.
	close := Sample{
		Plaintext:  "Write-Host 'hi'",
		Obfuscated: "powershell -EncodedCommand " + utf16LEBase64("Write-Host 'hi'; # done"),
	}

	// The bound itself: plaintext "ab" (2 chars) allows 2*3/2+16 = 19.
	atBound := Sample{Plaintext: "ab", Obfuscated: "powershell -EncodedCommand " + utf16LEBase64("ab"+strings.Repeat("x", 17))}
	overBound := Sample{Plaintext: "ab", Obfuscated: "powershell -EncodedCommand " + utf16LEBase64("ab"+strings.Repeat("x", 18))}

	for name, tc := range map[string]struct {
		s    Sample
		want int
	}{
		"cosmetic layer around the wrapper": {wrapped, 0},
		"payload plus a few characters":     {close, 1},
		"exactly at the bound":              {atBound, 1},
		"one past the bound":                {overBound, 0},
	} {
		if passed, total := Score([]Sample{tc.s}); passed != tc.want || total != 1 {
			t.Errorf("%s: Score = %d/%d, want %d/1", name, passed, total, tc.want)
		}
	}
}

func writeGz(t *testing.T, path, content string) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	writeGz(t, filepath.Join(dir, "token-all.jsonl.gz"),
		`{"command":"Token\\All\\1","plaintext":"p1","obfuscated":"o1"}`+"\n"+
			`{"command":"Token\\All\\1","plaintext":"p2","obfuscated":"o2"}`+"\n")
	writeGz(t, filepath.Join(dir, "string-1.jsonl.gz"),
		`{"command":"String\\1","plaintext":"p","obfuscated":"o"}`+"\n")
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]Sample{
		"token-all": {{`Token\All\1`, "p1", "o1"}, {`Token\All\1`, "p2", "o2"}},
		"string-1":  {{`String\1`, "p", "o"}},
	}
	if len(got) != len(want) {
		t.Fatalf("Load returned %d techniques, want %d: %+v", len(got), len(want), got)
	}
	for id, w := range want {
		if !slices.Equal(got[id], w) {
			t.Errorf("%s = %+v, want %+v", id, got[id], w)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	good := `{"command":"c","plaintext":"p","obfuscated":"o"}` + "\n"
	for name, setup := range map[string]func(dir string){
		"empty directory": func(string) {},
		"not gzip": func(dir string) {
			if err := os.WriteFile(filepath.Join(dir, "x.jsonl.gz"), []byte("plain"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"bad json": func(dir string) {
			writeGz(t, filepath.Join(dir, "x.jsonl.gz"), good+"{not json\n")
		},
		"missing field": func(dir string) {
			writeGz(t, filepath.Join(dir, "x.jsonl.gz"), `{"command":"c","plaintext":"","obfuscated":"o"}`+"\n")
		},
	} {
		dir := t.TempDir()
		setup(dir)
		if _, err := Load(dir); err == nil {
			t.Errorf("%s: Load returned no error", name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing directory: Load returned no error")
	}
}

// The committed samples must load and keep the shape Task 2 promised.
func TestLoadCommittedData(t *testing.T) {
	data, err := Load(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("no techniques loaded")
	}
	for id, samples := range data {
		if len(samples) < 50 {
			t.Errorf("%s has %d samples, want at least 50", id, len(samples))
		}
	}
}

func TestRateBelow(t *testing.T) {
	for _, tc := range []struct {
		a, b  rate
		below bool
	}{
		{rate{9, 50}, rate{10, 50}, true},
		{rate{10, 50}, rate{10, 50}, false},
		{rate{11, 50}, rate{10, 50}, false},
		{rate{20, 100}, rate{10, 50}, false}, // same rate, more samples
		{rate{19, 100}, rate{10, 50}, true},
		{rate{0, 0}, rate{1, 50}, true}, // no samples is rate 0
		{rate{0, 0}, rate{0, 50}, false},
		{rate{0, 50}, rate{0, 0}, false},
		{rate{5, 50}, rate{}, false}, // not in the baseline: baseline 0
	} {
		if got := tc.a.below(tc.b); got != tc.below {
			t.Errorf("%+v.below(%+v) = %v, want %v", tc.a, tc.b, got, tc.below)
		}
	}
}

func TestUpdateBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	read := func() string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// No file yet: written as is.
	if err := updateBaseline(path, baseline{"a": {10, 50}, "b": {0, 50}}); err != nil {
		t.Fatal(err)
	}
	first := read()
	if !strings.Contains(first, `"a": {`) || !strings.Contains(first, `"passed": 10`) {
		t.Fatalf("unexpected baseline:\n%s", first)
	}

	// A lower rate, or a technique that vanished, fails and leaves the file alone.
	for name, now := range map[string]baseline{
		"lower rate":     {"a": {9, 50}, "b": {0, 50}},
		"missing":        {"b": {0, 50}},
		"fewer decoded":  {"a": {19, 100}, "b": {0, 50}},
		"empty sampling": {"a": {0, 0}, "b": {0, 50}},
	} {
		err := updateBaseline(path, now)
		if err == nil {
			t.Errorf("%s: updateBaseline returned no error", name)
		}
		if read() != first {
			t.Errorf("%s: baseline was rewritten", name)
		}
	}

	// Equal or higher rates, a new technique, and a larger sample are accepted.
	if err := updateBaseline(path, baseline{"a": {20, 100}, "b": {3, 50}, "c": {1, 50}}); err != nil {
		t.Fatal(err)
	}
	got, err := readBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if got["a"] != (rate{20, 100}) || got["b"] != (rate{3, 50}) || got["c"] != (rate{1, 50}) {
		t.Errorf("baseline = %+v", got)
	}
}

func TestRegressions(t *testing.T) {
	base := baseline{"a": {10, 50}, "b": {5, 50}, "gone": {1, 50}}
	now := baseline{"a": {9, 50}, "b": {5, 50}, "new": {0, 50}}
	msgs := regressions(base, now)
	if len(msgs) != 2 || !strings.HasPrefix(msgs[0], "a:") || !strings.HasPrefix(msgs[1], "gone:") {
		t.Errorf("regressions = %q", msgs)
	}
	if got := regressions(base, base); len(got) != 0 {
		t.Errorf("regressions(base, base) = %q", got)
	}
}

func TestReadBaselineRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, []byte(`{"a":{"passed":1,"total":2,"extra":3}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBaseline(path); err == nil {
		t.Error("readBaseline accepted an unknown field")
	}
	if _, err := readBaseline(filepath.Join(t.TempDir(), "none.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: err = %v, want fs.ErrNotExist", err)
	}
}

// TestBenchmark scores every committed technique and fails if any rate is
// lower than the one in baseline.json. `go test ./bench -update` raises the
// baseline; it never lowers it.
func TestBenchmark(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the benchmark runs on Linux only")
	}
	data, err := Load(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	now := make(baseline, len(data))
	for id, samples := range data {
		passed, total := Score(samples)
		now[id] = rate{passed, total}
	}
	ids := make([]string, 0, len(now))
	for id := range now {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		t.Logf("%-12s %3d/%d", id, now[id].Passed, now[id].Total)
	}

	if *update {
		if err := updateBaseline(baselineFile, now); err != nil {
			t.Fatalf("-update: %v", err)
		}
		return
	}
	base, err := readBaseline(baselineFile)
	if err != nil {
		t.Fatalf("%v (create it with: go test ./bench -update)", err)
	}
	for _, msg := range regressions(base, now) {
		t.Error(msg)
	}
}

// rate is how many samples of a technique were decoded.
type rate struct {
	Passed int `json:"passed"`
	Total  int `json:"total"`
}

// below reports whether r is a lower rate than o. No samples counts as rate 0.
func (r rate) below(o rate) bool {
	if r.Total == 0 {
		return o.Total > 0 && o.Passed > 0
	}
	if o.Total == 0 {
		return false
	}
	return r.Passed*o.Total < o.Passed*r.Total
}

func (r rate) String() string { return fmt.Sprintf("%d/%d", r.Passed, r.Total) }

// baseline maps a technique id to the rate recorded for it.
type baseline map[string]rate

func readBaseline(path string) (baseline, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var b baseline
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

// regressions lists every technique in base whose rate in now is lower. A
// technique missing from now has rate 0; one missing from base had baseline 0.
func regressions(base, now baseline) []string {
	ids := make([]string, 0, len(base))
	for id := range base {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var msgs []string
	for _, id := range ids {
		if now[id].below(base[id]) {
			msgs = append(msgs, fmt.Sprintf("%s: %s is below the baseline %s", id, now[id], base[id]))
		}
	}
	return msgs
}

// updateBaseline writes now to path unless that would lower a recorded rate.
// A path that does not exist yet starts from an empty baseline.
func updateBaseline(path string, now baseline) error {
	base, err := readBaseline(path)
	if errors.Is(err, fs.ErrNotExist) {
		base, err = baseline{}, nil
	}
	if err != nil {
		return err
	}
	if msgs := regressions(base, now); len(msgs) > 0 {
		return fmt.Errorf("refusing to lower the baseline:\n%s", strings.Join(msgs, "\n"))
	}
	out, err := json.MarshalIndent(now, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(out, '\n'), 0o644)
}
