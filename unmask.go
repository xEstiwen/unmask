// Package unmask takes obfuscation off PowerShell scripts and command lines
// without running them.
package unmask

import (
	"slices"
	"strings"

	"github.com/xEstiwen/unmask/internal/ps"
)

// Layer is a text that came out from under the obfuscation in one step.
type Layer struct {
	// Technique is how it was hidden, with a detail in brackets if there is
	// one: "fold", "iex", "launcher (cmd)", "base64 (gzip)". One that ends in
	// "cut off)" shows the beginning of a payload whose end is not in the input.
	Technique string `json:"technique"`
	// Output is the text, which may hold further layers.
	Output string `json:"output"`
}

// IOC is an indicator of compromise.
type IOC struct {
	// Kind is "url", "ipv4" or "domain". The host of a URL is not listed apart.
	Kind string `json:"kind"`
	// Value is the indicator, not defanged. A domain is in lower case.
	Value string `json:"value"`
}

// Result is what Run finds. Neither list is ever nil, so that both are lists in
// JSON too.
type Result struct {
	// Layers are the layers from the outside in. The last is what the input
	// comes down to; see Run for those of payloads beside the code that is run.
	Layers []Layer `json:"layers"`
	// IOCs are the indicators in the input and in all layers, each once, sorted
	// by kind and value.
	IOCs []IOC `json:"iocs"`
}

// Options limits the work of Run. In each field 0 or a negative number means
// the default, so that Options{} is what most callers want.
type Options struct {
	// MaxDepth is the most layers a Result has. The default is 12.
	MaxDepth int
	// MaxOutput is the most bytes a single layer has, and any string that is
	// worked out on the way to it. The default is 4 MB.
	MaxOutput int
	// MaxSteps bounds the work of folding one script. The default is 200,000.
	// Every script that comes up has as much, but all of a Run together have
	// five times that. A script that needs more is folded in part, and what that
	// gives is not folded again. Whatever MaxSteps is, no script is folded once a
	// Run has folded 2 MB of them.
	MaxSteps int
}

// Run peels obfuscation layers off input until nothing more decodes. It
// only reads text; nothing is executed or fetched.
//
// Each step works on the current scripts, which are the input at first. A
// command line that starts PowerShell (powershell -Command …, or cmd, wmic or
// rundll32 in front of it) is replaced by the script it hands over, or by the
// scripts of all the PowerShell processes it starts. Any other step folds the
// constant expressions of the scripts. When a script then runs constant strings
// as code (iex 'code'), those strings are the scripts of the next layer, one
// after the other in source order. They are never folded as one: what stands
// between them, or decides which of them runs, may change what they read. If
// they are not all the script does, the folded script comes first as a layer of
// its own, unless folding left it as it was, so that no statement disappears
// from the layers. When folding changes nothing, payloads in base64 and in lists
// of numbers are looked for in the text.
//
// That is the main line, and its last layer is the last of the Result. What
// a script does besides running constant code, and what a command line holds
// besides its scripts, is searched for payloads afterwards, with the depth and
// the budget that are left. The layers found there stand before the code that
// was run.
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

	// A byte order mark is not part of the script.
	current := strings.TrimPrefix(input, "\ufeff")
	r := &run{budget: budget, steps: 5 * budget.Steps, partial: map[string]bool{}, seen: map[string]bool{current: true}}
	scripts := []string{current}
	var line, side []Layer // the main line, and what was found beside it
	at := -1               // where side goes in line
	for len(line)+len(side) < o.MaxDepth {
		var layers []Layer
		if scripts != nil {
			layers, scripts = r.step(scripts)
		} else if len(r.rest) > 0 {
			if at < 0 {
				at = min(r.at, len(line))
			}
			layers, scripts = r.search()
		} else {
			break
		}
		layers = layers[:min(len(layers), o.MaxDepth-len(line)-len(side))]
		if at < 0 {
			line = append(line, layers...)
		} else {
			side = append(side, layers...)
		}
	}
	res := Result{Layers: append([]Layer{}, line...)}
	if len(side) > 0 {
		res.Layers = slices.Insert(res.Layers, at, side...)
	}

	scanned := append([]string{input}, r.beside...)
	for _, l := range res.Layers {
		scanned = append(scanned, l.Output)
	}
	res.IOCs = extractIOCs(scanned)
	return res
}
