package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"unicode/utf16"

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

// TestReadsUTF16: > and Out-File of Windows PowerShell 5.1 write UTF-16.
func TestReadsUTF16(t *testing.T) {
	encode := func(order binary.AppendByteOrder, s string) string {
		var b []byte
		for _, u := range utf16.Encode([]rune(s)) {
			b = order.AppendUint16(b, u)
		}
		return string(b)
	}
	const script = "iwr http://example.com/a.ps1 # \u00fc\r\n"
	for name, in := range map[string]string{
		"UTF-8":              script,
		"UTF-8 with a mark":  "\ufeff" + script,
		"little endian":      encode(binary.LittleEndian, "\ufeff"+script),
		"big endian":         encode(binary.BigEndian, "\ufeff"+script),
		"no mark, little":    encode(binary.LittleEndian, script),
		"no mark, big":       encode(binary.BigEndian, script),
		"a byte is missing":  encode(binary.LittleEndian, "\ufeff"+script) + "\n",
		"a letter, no mark":  encode(binary.LittleEndian, "\u4e2d"+script),
		"nothing but a mark": "\xff\xfe",
	} {
		path := filepath.Join(t.TempDir(), "in.ps1")
		if err := os.WriteFile(path, []byte(in), 0o600); err != nil {
			t.Fatal(err)
		}
		_, fromFile, _ := exec(t, "", "-f", path)
		_, fromStdin, _ := exec(t, in)
		if !strings.Contains(fromFile, "hxxp://example[.]com/a[.]ps1") != (name == "nothing but a mark") || fromFile != fromStdin {
			t.Errorf("%s: -f gives %q, stdin %q", name, fromFile, fromStdin)
		}
	}
	for in, want := range map[string]string{
		"\ufeffa": "a", "a\x00": "a", "\x00a": "a", "a\x00b": "a\x00b", "a\x00b\x00": "ab", "abcdefgh\x00c": "abcdefgh\x00c", "\xff\xfe\x00\xd8": "\ufffd",
		"foo \x00": "foo \x00", "": "", "\x00\x00": "\x00\x00",
	} {
		if got := decodeText([]byte(in)); got != want {
			t.Errorf("decodeText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLongLayerIsTruncatedInText(t *testing.T) {
	var w bytes.Buffer
	writeText(&w, unmask.Result{Layers: []unmask.Layer{{Technique: "x", Output: strings.Repeat("a", textLayerCap+50)}}})
	if !strings.Contains(w.String(), "50 more bytes") {
		t.Errorf("no truncation notice:\n%.200s", w.String())
	}
}

// TestControlCharactersShow: a script may hold what clears the screen, moves
// the cursor or turns the direction of the text round.
func TestControlCharactersShow(t *testing.T) {
	for in, want := range map[string]string{
		"a\tb\nc":                         "  a\tb\n  c\n",
		"a\r\nb\r\n":                      "  a\n  b\n",
		"a\rb\r\r\nc\r":                   "  a\\rb\\r\n  c\\r\n",
		"\x1b[2J\x00\a\x7f":               "  \\x1b[2J\\x00\\x07\\x7f\n",
		"\u009b2J \x9b2J":                 "  \\u009b2J \\x9b2J\n",
		"\u202e\u2066\u2069\u200f":        "  \\u202e\\u2066\\u2069\\u200f\n",
		"\u00fc \u4e2d \U0001f600 \ufffd": "  \u00fc \u4e2d \U0001f600 \ufffd\n",
	} {
		var w bytes.Buffer
		writeText(&w, unmask.Result{Layers: []unmask.Layer{{Technique: "x", Output: in}}})
		if got := w.String(); got != "layer 1: x\n"+want+"\n" {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
	var w bytes.Buffer
	writeText(&w, unmask.Result{IOCs: []unmask.IOC{{Kind: "url", Value: "http://example.com/\x1b[2J\u202e"}}})
	if want := "http://example.com/\\x1b[2J\\u202e\n"; !strings.HasSuffix(w.String(), want) {
		t.Errorf("got %q, want %q at the end", w.String(), want)
	}
	// A letter is not cut in two.
	w.Reset()
	writeText(&w, unmask.Result{Layers: []unmask.Layer{{Technique: "x", Output: strings.Repeat("a", textLayerCap-1) + "\u00fcbc"}}})
	if strings.Contains(w.String(), `\x`) || !strings.Contains(w.String(), "... 4 more bytes") {
		t.Errorf("got %q", w.String()[textLayerCap:])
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

func TestArguments(t *testing.T) {
	code, out, errOut := exec(t, "iex 'ls'", "sample.txt")
	if code != 2 || out != "" || !strings.Contains(errOut, "-f sample.txt") {
		t.Errorf("a file without -f: exit %d, %q, %q", code, out, errOut)
	}
	if code, _, errOut := exec(t, "", "-c", "ls", "more"); code != 2 || !strings.Contains(errOut, "more") {
		t.Errorf("an argument too many: exit %d, %q", code, errOut)
	}
	if code, _, errOut := exec(t, "", "-h"); code != 0 || !strings.Contains(errOut, "-max-depth") {
		t.Errorf("-h: exit %d, %q", code, errOut)
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteFails(t *testing.T) {
	for _, args := range [][]string{{"-c", sample}, {"-c", "ls"}, {"-format", "json", "-c", sample}, {"-version"}} {
		var errb bytes.Buffer
		if code := run(args, strings.NewReader(""), fullDisk{}, &errb); code != 1 || !strings.Contains(errb.String(), "disk full") {
			t.Errorf("%q: exit %d, %q", args, code, errb.String())
		}
	}
}

func TestVersionOf(t *testing.T) {
	for _, tt := range []struct{ set, module, want string }{
		{"v1.2.3", "v1.2.4", "v1.2.3"}, {"dev", "v1.2.4", "v1.2.4"}, {"dev", "(devel)", "dev"}, {"dev", "", "dev"},
	} {
		info := &debug.BuildInfo{Main: debug.Module{Version: tt.module}}
		if got := versionOf(tt.set, info); got != tt.want {
			t.Errorf("versionOf(%q, %q) = %q, want %q", tt.set, tt.module, got, tt.want)
		}
	}
	if got := versionOf("dev", nil); got != "dev" {
		t.Errorf("without build info: %q", got)
	}
}

func TestVersion(t *testing.T) {
	if _, out, _ := exec(t, "", "-version"); strings.TrimSpace(out) != "dev" {
		t.Errorf("version = %q", out)
	}
}
