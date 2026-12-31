// Package unmask takes obfuscation off PowerShell scripts and command lines
// without running them.
package unmask

import (
	"regexp"
	"slices"
	"strings"

	"github.com/xEstiwen/unmask/internal/launch"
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

// decoder takes a payload out of the text around it.
type decoder struct {
	name string
	run  func(text string) (out, detail string, ok bool)
}

// decoders take over from folding. Each may need the whole script: the key of a
// list, or what else is done with a variable, can be anywhere in it.
var decoders = slices.Concat(literalDecoders, []decoder{
	{name: "encoded-command", run: encodedVariable},
	{name: "base64", run: base64Variable},
	{name: "byte-array", run: byteArray},
})

// literalDecoders need no more than the statement the payload is in.
var literalDecoders = []decoder{
	{name: "encoded-command", run: encodedCommand},
	{name: "base64", run: base64Literal},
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

// maxRead is how many bytes of script a Run folds: the script that goes over
// it is the last. One that yields itself again and again would otherwise be
// read a dozen times, and reading takes time that no step counts.
const maxRead = 2 << 20

// run is the state of Run.
type run struct {
	budget  ps.Budget       // of one script
	read    int             // bytes of script folded so far
	steps   int             // what is left for all of them
	partial map[string]bool // scripts folded in part
	seen    map[string]bool
	made    int       // layers returned so far
	rest    []remnant // still to be searched
	at      int       // the layers there were before the code that left the first remnant
	used    int       // of maxDecoded
	beside  []string  // what command lines held beside their scripts
}

// remnant is a script without the constant code that it runs, a statement of
// one, a text it decodes, or what a command line holds beside its scripts.
type remnant struct {
	texts []string // one, but for commands
	kind  remnantKind
	name  string // the technique of a text that is worth a layer, if decoded
}

type remnantKind uint8

const (
	script    remnantKind = iota // folded
	statement                    // folded
	commands                     // all the commands of a line, still to be folded
	command                      // one of them, folded
	decoded                      // what a script makes of bytes or numbers
	before                       // what decoders read in a script that is gone: folded, or decoded by another
)

// fresh returns the layers whose text is new, and scripts unless their text
// was there before.
func (r *run) fresh(layers []Layer, scripts []string) ([]Layer, []string) {
	var out []Layer
	for _, l := range layers {
		if r.seen[l.Output] {
			continue
		}
		r.seen[l.Output] = true
		out = append(out, l)
	}
	if len(out) == 0 || out[len(out)-1].Output != layers[len(layers)-1].Output {
		scripts = nil
	}
	for _, s := range scripts {
		r.seen[s] = true
	}
	r.made += len(out)
	return out, scripts
}

// step returns the next layers of scripts, and the scripts to go on with:
// nil when nothing more decodes.
func (r *run) step(scripts []string) ([]Layer, []string) {
	layers, next := r.peel(scripts)
	if len(layers) == 0 {
		return nil, nil
	}
	return r.fresh(layers, next)
}

// peel is step, whether or not the layers are new.
func (r *run) peel(scripts []string) ([]Layer, []string) {
	layers, next := r.launch(scripts)
	if len(layers) == 0 {
		layers, next = r.fold(scripts)
	}
	if len(layers) == 0 {
		if layers, next = r.decode(scripts, decoders); len(layers) == 0 {
			layers, next = r.launchQuoted(scripts)
		}
	}
	return layers, next
}

// search looks for a payload in the next remnant.
func (r *run) search() ([]Layer, []string) {
	texts, kind, name := r.rest[0].texts, r.rest[0].kind, r.rest[0].name
	r.rest = r.rest[1:]
	var layers []Layer
	var next []string
	switch kind {
	case before:
		if r.shown(texts[0]) {
			return nil, nil
		}
		return r.fresh([]Layer{{Technique: name, Output: texts[0]}}, texts)
	case decoded:
		switch {
		case r.seen[texts[0]]:
			return nil, nil
		case name != "" && likeScript(texts[0]):
			return r.fresh([]Layer{{Technique: name, Output: texts[0]}}, texts)
		}
		// Most text is no script. One that hides that it is shows it now.
		r.seen[texts[0]] = true
		layers, next = r.peel(texts)
		if !slices.ContainsFunc(layers, func(l Layer) bool { return likeScript(l.Output) }) {
			return nil, nil
		}
	case script:
		// A cut or broken statement does not fold.
		layers, next = r.decode(texts, decoders)
	case statement:
		if layers, next = r.launch(texts); len(layers) == 0 {
			layers, next = r.decode(texts, literalDecoders)
		}
		if len(layers) == 0 {
			layers, next = r.launchQuoted(texts)
		}
	case command:
		if layers, next = r.decode(texts, decoders); len(layers) == 0 {
			layers, next = r.launchQuoted(texts)
		}
	case commands:
		sinks := false
		if layers, next, sinks = r.foldAll(texts); !sinks {
			// Each may hold a payload of its own.
			found := make([]remnant, len(next))
			for i := range next {
				found[i] = remnant{texts: next[i : i+1], kind: command}
			}
			r.rest = slices.Concat(found, r.rest)
			if len(layers) > 0 {
				layers, _ = r.fresh(layers, nil)
			}
			return layers, nil
		}
	}
	if len(layers) == 0 || len(next) == 1 && r.seen[next[0]] {
		return nil, nil
	}
	return r.fresh(layers, next)
}

// launch replaces each command line that starts PowerShell by the scripts it
// hands over, and keeps what else the line holds to be searched.
func (r *run) launch(scripts []string) ([]Layer, []string) {
	var next []string
	var rest []remnant
	kind := ""
	for _, text := range scripts {
		b := r.budget
		b.Steps = min(b.Steps, r.steps)
		if r.read >= maxRead {
			b.Steps = 0
		}
		l, ok := launch.Open(text, b)
		r.steps -= l.Steps
		if !ok {
			next = append(next, text)
			continue
		}
		next = append(next, l.Scripts...)
		if len(l.Rest) > 0 {
			rest = append(rest, remnant{texts: l.Rest, kind: commands})
		}
		if kind == "" {
			kind = l.Kind
		}
	}
	out, ok := r.join(next)
	if !ok || kind == "" {
		return nil, nil
	}
	if len(r.rest) == 0 {
		r.at = r.made
	}
	r.rest = append(r.rest, rest...)
	for _, c := range rest {
		// cmd has taken carets out and filled variables in, which no layer
		// shows.
		r.beside = append(r.beside, c.texts...)
	}
	return []Layer{{Technique: "launcher (" + kind + ")", Output: out}}, next
}

// quotedRe is a command line that starts PowerShell and is the value of an
// option, as in schtasks /tr "powershell -c …".
var quotedRe = regexp.MustCompile(`(?i)\s[-/]\w+[\s:]+(?:"((?:[^"\s]*\\)?(?:powershell|pwsh)(?:\.exe)?\s[^"]+)"|'((?:[^'\s]*\\)?(?:powershell|pwsh)(?:\.exe)?\s(?:[^']|\x27\x27)+)')`)

// launchQuoted is launch for the command lines that stand in quotes in texts.
func (r *run) launchQuoted(texts []string) ([]Layer, []string) {
	var lines []string
	for _, text := range texts {
		for _, m := range quotedRe.FindAllStringSubmatch(text, -1) {
			lines = append(lines, m[1]+strings.ReplaceAll(m[2], "''", "'"))
		}
	}
	return r.launch(lines)
}

// fold folds each script by itself: the layers are the scripts rewritten,
// the code they run, both, or none.
func (r *run) fold(scripts []string) ([]Layer, []string) {
	layers, next, _ := r.foldAll(scripts)
	return layers, next
}

// foldAll is fold, reporting also whether any of the scripts runs code.
func (r *run) foldAll(scripts []string) (layers []Layer, next []string, runs bool) {
	folded := make([]string, len(scripts))
	var rest []remnant
	changed, whole := false, true
	for i, text := range scripts {
		// Where a line is cut off behind a +, all before it is still known.
		if s := strings.TrimRight(text, " \t\r\n"); strings.HasSuffix(s, "+") && !strings.HasSuffix(s, "++") {
			text = s[:len(s)-1]
		}
		f := ps.Folded{Out: text}
		if b := r.budget; r.steps > 0 && r.read < maxRead && !r.partial[text] {
			r.read += len(text)
			b.Steps = min(b.Steps, r.steps)
			f = ps.FoldScript(text, b)
			r.steps -= f.Steps
			if f.Steps > b.Steps {
				r.partial[f.Out] = true
			}
		}
		if len(f.Sinks) > 0 {
			runs = true
			next = append(next, f.Sinks...)
			for _, s := range f.Rest {
				rest = append(rest, remnant{texts: []string{s}, kind: statement})
			}
			if !f.Whole {
				rest = append(rest, remnant{texts: []string{strings.Join(f.Rest, "\n")}, kind: script})
			}
		} else {
			next = append(next, f.Out)
		}
		folded[i] = f.Out
		if whole = whole && f.Whole; f.Whole || len(f.Out) > r.budget.MaxString {
			folded[i] = text
		}
		changed = changed || folded[i] != text
		var read []Layer
		if f.Out != text || len(f.Decoded)+len(f.Sinks) > 0 {
			read = readPayloads(text, decoders)
			if len(f.Sinks) > 0 && f.Out != text {
				// The layers go on with the code that is run. Comments and
				// broken statements, which do not fold, hold indicators too.
				r.beside = append(r.beside, f.Out)
			}
		}
		// A script that only works out one string from bytes written in it is
		// that string, and its key or encoding is worth naming.
		if i := slices.IndexFunc(read, func(l Layer) bool { return l.Output == f.Result }); i >= 0 && len(scripts) == 1 && !f.Whole {
			// No layer shows what else the script puts together or decodes.
			r.beside = append(r.beside, f.Out)
			if len(r.rest) == 0 {
				r.at = r.made
			}
			r.rest = append(r.rest, r.decoded(f, read)...)
			return read[i : i+1], []string{f.Result}, false
		}
		rest = append(rest, r.decoded(f, read)...)
	}
	if text, ok := r.join(folded); ok && changed && !whole {
		layers = append(layers, Layer{Technique: "fold", Output: text})
	}
	if len(r.rest) == 0 {
		r.at = r.made + len(layers)
	}
	r.rest = append(r.rest, rest...)
	if !runs {
		return layers, next, false
	}
	size := -1
	for i, s := range next {
		if size += 1 + len(s); size > r.budget.MaxString {
			next = next[:i]
			break
		}
	}
	if len(next) == 0 {
		return layers, folded, true
	}
	code, _ := r.join(next)
	return append(layers, Layer{Technique: "iex", Output: code}), next, true
}

// maxDecoded is how many bytes of decoded text a Run goes through, each text
// counting for a kilobyte more.
const maxDecoded = 2 << 20

// affords reports that s is new and small enough to be gone through, and counts
// it.
func (r *run) affords(s string) bool {
	if len(s) > r.budget.MaxString {
		return false
	}
	r.used += len(s) + 1<<10
	return r.used <= maxDecoded && !r.seen[s]
}

// shown reports that text is, or is part of, what has been gone through. A list
// that a script holds in pieces shows only its longest piece before the fold.
func (r *run) shown(text string) bool {
	for s := range r.seen {
		if r.steps -= 1 + len(s)/64; r.steps < 0 || strings.Contains(s, text) {
			return true
		}
	}
	return false
}

// readPayloads is what the decoders ds make of text, each of the first payload
// that it finds.
func readPayloads(text string, ds []decoder) (read []Layer) {
	for _, d := range ds {
		if out, detail, ok := d.run(text); ok {
			read = append(read, Layer{Technique: d.name + " (" + detail + ")", Output: out})
		}
	}
	return read
}

// decoded is the text to go on with that a fold leaves beside the code that is
// run: what the script makes of bytes and numbers, which may hide something in
// turn, whether or not the script is seen to run it, and what the decoders
// read in the script before the fold, which may have taken the bytes away.
//
// UTF-16 that a script reads as UTF-8 has a NUL after each letter; it is read
// the right way as well.
func (r *run) decoded(f ps.Folded, read []Layer) []remnant {
	var out []remnant
	add := func(s, name string, kind remnantKind) {
		for _, l := range read {
			if l.Output == s {
				name = l.Technique
			}
		}
		if r.affords(s) {
			out = append(out, remnant{[]string{s}, kind, name})
		}
	}
	wide := func(s string) bool {
		if !strings.Contains(s, "\x00") || !looksUTF16([]byte(s)) {
			return false
		}
		add(unmarked(utf16LE([]byte(s))), "bytes (utf-16le)", decoded)
		return true
	}
	for _, d := range f.Decoded {
		name := ""
		if d.Bytes {
			name = "bytes"
		}
		if !wide(d.Text) {
			add(d.Text, name, decoded)
		}
	}
	for _, s := range f.Sinks {
		wide(s)
	}
	for _, l := range read {
		if likeScript(l.Output) {
			add(l.Output, l.Technique, before)
		}
	}
	return out
}

// join is the text of a layer. ok is false when it is over the size limit.
func (r *run) join(scripts []string) (text string, ok bool) {
	size := len(scripts) - 1
	for _, s := range scripts {
		size += len(s)
	}
	if size > r.budget.MaxString {
		return "", false
	}
	return strings.Join(scripts, "\n"), true
}

// decode runs the regular expression decoders ds and returns what the first
// one that applies to any of scripts makes of them. What the ones after it read
// in the same scripts is kept to be searched.
func (r *run) decode(scripts []string, ds []decoder) ([]Layer, []string) {
	for n, d := range ds {
		next := make([]string, len(scripts))
		name := ""
		for i, text := range scripts {
			next[i] = text
			out, detail, ok := d.run(text)
			if !ok || out == text {
				continue
			}
			next[i] = out
			if name == "" {
				name = d.name
				if detail != "" {
					name += " (" + detail + ")"
				}
			}
		}
		if out, ok := r.join(next); ok && name != "" {
			for i, text := range scripts {
				if next[i] == text {
					continue // is still there
				}
				for _, l := range readPayloads(text, ds[n+1:]) {
					if len(r.rest) == 0 {
						r.at = r.made
					}
					if r.affords(l.Output) {
						r.rest = append(r.rest, remnant{[]string{l.Output}, before, l.Technique})
					}
				}
			}
			return []Layer{{Technique: name, Output: out}}, next
		}
	}
	return nil, nil
}
