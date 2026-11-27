package unmask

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
	// MaxOutput caps the size of a single decoded layer in bytes.
	MaxOutput int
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
func Run(input string, o Options) Result {
	if o.MaxDepth <= 0 {
		o.MaxDepth = 12
	}
	if o.MaxOutput <= 0 {
		o.MaxOutput = 4 << 20
	}

	var res Result
	current := input
	for depth := 0; depth < o.MaxDepth; depth++ {
		progressed := false
		for _, d := range decoders {
			out, detail, ok := d.run(current)
			if !ok || out == current || len(out) > o.MaxOutput {
				continue
			}
			name := d.name
			if detail != "" {
				name += " (" + detail + ")"
			}
			res.Layers = append(res.Layers, Layer{Technique: name, Output: out})
			current = out
			progressed = true
			break
		}
		if !progressed {
			break
		}
	}

	scanned := []string{input}
	for _, l := range res.Layers {
		scanned = append(scanned, l.Output)
	}
	res.IOCs = extractIOCs(scanned)
	return res
}
