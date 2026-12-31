package unmask

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/xEstiwen/unmask/internal/launch"
	"github.com/xEstiwen/unmask/internal/ps"
)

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
	return r.open(scripts, true)
}

// open is launch. What starts no PowerShell is kept as a script if keep is set.
func (r *run) open(scripts []string, keep bool) ([]Layer, []string) {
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
			if keep {
				next = append(next, text)
			}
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

// quotedRe is a command line that may start PowerShell and is the value of an
// option, as in schtasks /tr "powershell -c …". A name or a sentence that
// begins with PowerShell has no option behind it.
var quotedRe = func() *regexp.Regexp {
	const starts = `(?:%s*\\)?(?:(?:powershell|pwsh)(?:\.exe)?\s+[-/]|cmd(?:\.exe)?\s+/)`
	return regexp.MustCompile(`(?i)\s[-/]\w+[\s:]+(?:` +
		`"(` + fmt.Sprintf(starts, `[^"\s]`) + `(?:\\"|[^"])+)"|` +
		`'(` + fmt.Sprintf(starts, `[^'\s]`) + `(?:''|[^'])+)')`)
}()

// launchQuoted is launch for the command lines that stand in quotes in texts.
func (r *run) launchQuoted(texts []string) ([]Layer, []string) {
	var lines []string
	for _, text := range texts {
		for _, m := range quotedRe.FindAllStringSubmatch(text, -1) {
			lines = append(lines, strings.ReplaceAll(m[1], `\"`, `"`)+strings.ReplaceAll(m[2], "''", "'"))
		}
	}
	return r.open(lines, false)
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
