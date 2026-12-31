package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/xEstiwen/unmask"
)

var version = "dev"

const (
	maxInput     = 10 << 20
	textLayerCap = 4096
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("unmask", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cmd := fs.String("c", "", "obfuscated text to analyse")
	file := fs.String("f", "", "read the obfuscated text from a file")
	format := fs.String("format", "text", "text or json")
	depth := fs.Int("max-depth", 12, "maximum number of layers to peel")
	raw := fs.Bool("raw", false, "print indicators as they are instead of defanged")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unmask: unexpected argument %q, use -f %s to read a file\n", fs.Arg(0), fs.Arg(0))
		return 2
	}
	failed := func(err error) int {
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "unmask:", err)
			return 1
		}
		return 0
	}
	if *showVersion {
		info, _ := debug.ReadBuildInfo()
		_, err := fmt.Fprintln(stdout, versionOf(version, info))
		return failed(err)
	}
	if *format != "text" && *format != "json" {
		_, _ = fmt.Fprintf(stderr, "unmask: unknown format %q\n", *format)
		return 2
	}

	input, err := readInput(*cmd, *file, stdin)
	if err != nil {
		return failed(err)
	}

	res := unmask.Run(input, unmask.Options{MaxDepth: *depth})
	if !*raw {
		for i := range res.IOCs {
			res.IOCs[i].Value = unmask.Defang(res.IOCs[i].Value)
		}
	}

	if *format == "json" {
		if res.Layers == nil {
			res.Layers = []unmask.Layer{}
		}
		if res.IOCs == nil {
			res.IOCs = []unmask.IOC{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return failed(enc.Encode(res))
	}
	w := bufio.NewWriter(stdout) // it keeps the first error
	writeText(w, res)
	return failed(w.Flush())
}

// versionOf is the version that the release build has set, or the one of the
// module after "go install".
func versionOf(set string, info *debug.BuildInfo) string {
	if set == "dev" && info != nil && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return set
}

func readInput(cmd, file string, stdin io.Reader) (string, error) {
	switch {
	case cmd != "" && file != "":
		return "", errors.New("use either -c or -f, not both")
	case cmd != "":
		return cmd, nil
	case file != "":
		f, err := os.Open(file) //nolint:gosec // path is the user's own flag
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		return readLimited(f)
	default:
		return readLimited(stdin)
	}
}

func readLimited(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxInput+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxInput {
		return "", fmt.Errorf("input is larger than %d MiB", maxInput>>20)
	}
	text := decodeText(b)
	if text == "" {
		return "", errors.New("no input, use -c, -f or pipe text to stdin")
	}
	return text, nil
}

// decodeText is b as UTF-8 without a byte order mark. > and Out-File write
// UTF-16 in Windows PowerShell 5.1. Without a mark it shows in the NULs beside
// ASCII letters.
func decodeText(b []byte) string {
	if text, ok := bytes.CutPrefix(b, []byte("\ufeff")); ok {
		return string(text)
	}
	var order binary.ByteOrder
	if text, ok := bytes.CutPrefix(b, []byte{0xff, 0xfe}); ok {
		b, order = text, binary.LittleEndian
	} else if text, ok := bytes.CutPrefix(b, []byte{0xfe, 0xff}); ok {
		b, order = text, binary.BigEndian
	} else if len(b)%2 == 0 {
		var zeros [2]int // at even and at odd places
		for i, c := range b {
			if c == 0 {
				zeros[i%2]++
			}
		}
		switch many, few := len(b)/5, len(b)/50; {
		case zeros[1] > many && zeros[0] <= few:
			order = binary.LittleEndian
		case zeros[0] > many && zeros[1] <= few:
			order = binary.BigEndian
		}
	}
	if order == nil {
		return string(b)
	}
	units := make([]uint16, len(b)/2) // a last single byte is no character
	for i := range units {
		units[i] = order.Uint16(b[2*i:])
	}
	return string(utf16.Decode(units))
}

func writeText(w io.Writer, res unmask.Result) {
	if len(res.Layers) == 0 {
		_, _ = fmt.Fprintln(w, "nothing to decode")
	}
	for i, l := range res.Layers {
		_, _ = fmt.Fprintf(w, "layer %d: %s\n", i+1, visible(l.Technique))
		out := l.Output
		more := 0
		if len(out) > textLayerCap {
			end := textLayerCap
			for end > textLayerCap-utf8.UTFMax && !utf8.RuneStart(out[end]) {
				end--
			}
			more = len(out) - end
			out = out[:end]
		}
		for _, line := range strings.Split(strings.TrimRight(visible(out), "\n"), "\n") {
			_, _ = fmt.Fprintf(w, "  %s\n", line)
		}
		if more > 0 {
			_, _ = fmt.Fprintf(w, "  ... %d more bytes, use -format json for the full text\n", more)
		}
		_, _ = fmt.Fprintln(w)
	}
	if len(res.IOCs) > 0 {
		_, _ = fmt.Fprintln(w, "indicators")
		for _, i := range res.IOCs {
			_, _ = fmt.Fprintf(w, "  %-7s %s\n", i.Kind, visible(i.Value))
		}
	}
}

// visible writes out the characters of s that a terminal acts on instead of
// showing them, other than tabs and line ends. Some take a single byte that is
// not UTF-8 for one too.
func visible(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	for i, size := 0, 0; i < len(s); i += size {
		r := rune(0)
		switch r, size = utf8.DecodeRuneInString(s[i:]); {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x80 && unicode.IsControl(r), r == utf8.RuneError && size == 1:
			_, _ = fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r):
			_, _ = fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+size])
		}
	}
	return b.String()
}
