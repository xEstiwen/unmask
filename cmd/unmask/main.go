package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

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
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		_, _ = fmt.Fprintln(stdout, version)
		return 0
	}
	if *format != "text" && *format != "json" {
		_, _ = fmt.Fprintf(stderr, "unmask: unknown format %q\n", *format)
		return 2
	}

	input, err := readInput(*cmd, *file, stdin)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "unmask:", err)
		return 1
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
		if err := enc.Encode(res); err != nil {
			_, _ = fmt.Fprintln(stderr, "unmask:", err)
			return 1
		}
		return 0
	}
	writeText(stdout, res)
	return 0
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
	if len(b) == 0 {
		return "", errors.New("no input, use -c, -f or pipe text to stdin")
	}
	return string(b), nil
}

func writeText(w io.Writer, res unmask.Result) {
	if len(res.Layers) == 0 {
		_, _ = fmt.Fprintln(w, "nothing to decode")
	}
	for i, l := range res.Layers {
		_, _ = fmt.Fprintf(w, "layer %d: %s\n", i+1, l.Technique)
		out := l.Output
		more := 0
		if len(out) > textLayerCap {
			more = len(out) - textLayerCap
			out = out[:textLayerCap]
		}
		for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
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
			_, _ = fmt.Fprintf(w, "  %-7s %s\n", i.Kind, i.Value)
		}
	}
}
