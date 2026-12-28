package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xEstiwen/unmask"
)

const sample = "$b = 0x3F,0x22,0x3B,0x37,0x2A,0x36,0x3F,0x74,0x39,0x35,0x37; -join ($b | ForEach-Object { [char]($_ -bxor 0x5A) })"

func exec(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestTextOutputDefangsIndicators(t *testing.T) {
	code, out, _ := exec(t, "", "-c", sample)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"layer 1: byte-array (xor 0x5a)", "  example.com", "indicators", "example[.]com"} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}
}

func TestRawKeepsIndicators(t *testing.T) {
	_, out, _ := exec(t, "", "-raw", "-c", sample)
	if !strings.Contains(out, "domain  example.com") {
		t.Errorf("raw output defanged:\n%s", out)
	}
}

func TestJSONOutput(t *testing.T) {
	code, out, _ := exec(t, sample, "-format", "json")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var res unmask.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(res.Layers) != 1 || res.Layers[0].Output != "example.com" {
		t.Errorf("layers = %+v", res.Layers)
	}
}

func TestJSONEmptyArraysNotNull(t *testing.T) {
	_, out, _ := exec(t, "", "-format", "json", "-c", "Get-Process")
	if !strings.Contains(out, `"layers": []`) || !strings.Contains(out, `"iocs": []`) {
		t.Errorf("empty result should use [] not null:\n%s", out)
	}
}

func TestNothingToDecode(t *testing.T) {
	code, out, _ := exec(t, "", "-c", "Get-Process")
	if code != 0 || !strings.Contains(out, "nothing to decode") {
		t.Errorf("code=%d out=%q", code, out)
	}
}

func TestReadsFileAndStdin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.ps1")
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, out, _ := exec(t, "", "-f", path); !strings.Contains(out, "example[.]com") {
		t.Errorf("file input failed:\n%s", out)
	}
	if _, out, _ := exec(t, sample); !strings.Contains(out, "example[.]com") {
		t.Errorf("stdin input failed:\n%s", out)
	}
}

func TestLongLayerIsTruncatedInText(t *testing.T) {
	var w bytes.Buffer
	writeText(&w, unmask.Result{Layers: []unmask.Layer{{Technique: "x", Output: strings.Repeat("a", textLayerCap+50)}}})
	if !strings.Contains(w.String(), "50 more bytes") {
		t.Errorf("no truncation notice:\n%.200s", w.String())
	}
}

func TestErrors(t *testing.T) {
	cases := map[string][]string{
		"no input":    {},
		"both inputs": {"-c", "a", "-f", "b"},
		"bad format":  {"-format", "xml", "-c", "a"},
		"bad flag":    {"-nope"},
		"missing":     {"-f", filepath.Join(t.TempDir(), "absent")},
	}
	for name, args := range cases {
		if code, _, _ := exec(t, "", args...); code == 0 {
			t.Errorf("%s: want a non-zero exit code", name)
		}
	}
}

func TestOversizedInputRejected(t *testing.T) {
	code, _, errOut := exec(t, strings.Repeat("a", maxInput+1))
	if code == 0 || !strings.Contains(errOut, "larger than") {
		t.Errorf("code=%d err=%q", code, errOut)
	}
}

func TestVersion(t *testing.T) {
	if _, out, _ := exec(t, "", "-version"); strings.TrimSpace(out) != "dev" {
		t.Errorf("version = %q", out)
	}
}
