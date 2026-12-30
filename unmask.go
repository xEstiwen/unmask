package unmask

import (
	"strings"

	"github.com/xEstiwen/unmask/internal/launch"
	"github.com/xEstiwen/unmask/internal/ps"
)

type Layer struct {
	Technique string `json:"technique"`
	Output    string `json:"output"`
}

type IOC struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type Result struct {
	Layers []Layer `json:"layers"`
	IOCs   []IOC   `json:"iocs"`
}

type Options struct {
	MaxDepth int
	// MaxOutput caps the size of a single decoded layer in bytes, and of
	// every string worked out on the way to it.
	MaxOutput int
	// MaxSteps bounds the work of folding one layer; 0 means the default.
	// A layer that needs more is folded in part, and is the last to be.
	MaxSteps int
}

type decoder struct {
	name string
	run  func(text string) (out, detail string, ok bool)
}

var decoders = []decoder{
	{"char-codes", charCodes},
	{"string-concat", concat},
	{"encoded-command", encodedCommand},
	{"base64", base64Literal},
	{"byte-array", byteArray},
}

// Run peels obfuscation layers off input until nothing more decodes. It
// only reads text; nothing is executed or fetched.
//
// A command line that starts PowerShell (powershell -Command …, or cmd, wmic
// or rundll32 in front of it) is replaced by the script it hands over.
//
// Any other step folds the constant expressions of the current text. When the
// script then runs constant strings as code (iex 'code'), those strings are
// the next layer, one per line in the order the script runs them. If they are
// not all the script does, the folded script comes first as a layer of its
// own, unless folding left it as it was, so that no statement disappears
// from the layers. The regular expression decoders take over when folding
// changes nothing.
func Run(input string, o Options) Result {
	if o.MaxDepth <= 0 {
		o.MaxDepth = 12
	}
	if o.MaxOutput <= 0 {
		o.MaxOutput = 4 << 20
	}
	budget := ps.DefaultBudget()
	budget.MaxString = o.MaxOutput
	if o.MaxSteps > 0 {
		budget.Steps = o.MaxSteps
	}

	var res Result
	// A byte order mark is not part of the script.
	current := strings.TrimPrefix(input, "\ufeff")
	spent := false
	for len(res.Layers) < o.MaxDepth {
		var layers []Layer
		if script, kind, ok := launch.Unwrap(current); ok && len(script) <= o.MaxOutput {
			layers = []Layer{{Technique: "launcher (" + kind + ")", Output: script}}
		} else if !spent {
			layers, spent = foldLayers(current, budget)
		}
		if len(layers) == 0 {
			l, ok := decodeLayer(current, o.MaxOutput)
			if !ok {
				break
			}
			layers = []Layer{l}
		}
		layers = layers[:min(len(layers), o.MaxDepth-len(res.Layers))]
		res.Layers = append(res.Layers, layers...)
		current = layers[len(layers)-1].Output
	}

	scanned := []string{input}
	for _, l := range res.Layers {
		scanned = append(scanned, l.Output)
	}
	res.IOCs = extractIOCs(scanned)
	return res
}

// foldLayers folds text once: the layers are the rewritten script, the code
// it runs, both, or none. spent reports that the budget ran out.
func foldLayers(text string, b ps.Budget) (layers []Layer, spent bool) {
	f := ps.FoldScript(text, b)
	var code strings.Builder
	for _, s := range f.Sinks {
		if code.Len()+1+len(s) > b.MaxString {
			break
		}
		if code.Len() > 0 {
			code.WriteByte('\n')
		}
		code.WriteString(s)
	}
	if f.Out != text && len(f.Out) <= b.MaxString && !(f.Whole && code.Len() > 0) {
		// A script that only works out one string from an array of bytes is
		// that array, and its key is worth naming.
		if out, detail, ok := byteArray(text); ok && out == f.Result {
			return []Layer{{Technique: "byte-array (" + detail + ")", Output: out}}, f.Spent
		}
		layers = append(layers, Layer{Technique: "fold", Output: f.Out})
	}
	if code.Len() > 0 && code.String() != text {
		layers = append(layers, Layer{Technique: "iex", Output: code.String()})
	}
	return layers, f.Spent
}

// decodeLayer runs the regular expression decoders and returns what the
// first one that applies makes of text.
func decodeLayer(text string, maxOutput int) (Layer, bool) {
	for _, d := range decoders {
		out, detail, ok := d.run(text)
		if !ok || out == text || len(out) > maxOutput {
			continue
		}
		name := d.name
		if detail != "" {
			name += " (" + detail + ")"
		}
		return Layer{Technique: name, Output: out}, true
	}
	return Layer{}, false
}
