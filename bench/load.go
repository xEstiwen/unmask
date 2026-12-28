package bench

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
)

// fileSuffix ends the name of every technique file; the rest of the name is
// the technique id.
const fileSuffix = ".jsonl.gz"

// Sample is one obfuscated command with the plaintext it was made from.
// Command is the Invoke-Obfuscation menu path that produced it.
type Sample struct {
	Command    string `json:"command"`
	Plaintext  string `json:"plaintext"`
	Obfuscated string `json:"obfuscated"`
}

// Load reads every <technique>.jsonl.gz file in dir and returns the samples
// keyed by technique id. A directory without technique files is an error, so
// a wrong path cannot pass for an empty benchmark.
func Load(dir string) (map[string][]Sample, error) {
	fsys := os.DirFS(dir)
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("bench: %w", err)
	}
	out := make(map[string][]Sample)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, fileSuffix) {
			continue
		}
		samples, err := readFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("bench: %s: %w", name, err)
		}
		out[strings.TrimSuffix(name, fileSuffix)] = samples
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("bench: no *%s files in %s", fileSuffix, dir)
	}
	return out, nil
}

func readFile(fsys fs.FS, name string) ([]Sample, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()

	var samples []Sample
	dec := json.NewDecoder(zr)
	for n := 1; ; n++ {
		var s Sample
		err := dec.Decode(&s)
		if errors.Is(err, io.EOF) {
			return samples, nil
		}
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", n, err)
		}
		if s.Command == "" || s.Plaintext == "" || s.Obfuscated == "" {
			return nil, fmt.Errorf("record %d: command, plaintext and obfuscated must all be set", n)
		}
		samples = append(samples, s)
	}
}
