package ps

import (
	"compress/flate"
	"compress/gzip"
	"io"
	"strings"
)

// Streams, as far as loaders use them to unpack code: a MemoryStream over a
// byte array, a GzipStream or DeflateStream that reads it, and a StreamReader
// whose ReadToEnd gives the text.
//
// All that is made from one MemoryStream shares its number, because reading
// any of it uses up the bytes for the others. Env.used holds the numbers of
// those that have been read, closed, or handed to what may read them: they
// have no known content any more. A stream is not known either once a
// statement does anything to it that is not modelled, which kills the Env.

func streamV(kind VKind, s string, id int64) Value { return Value{Kind: kind, S: s, I: id} }

// streamTypes are the types whose objects open makes.
var streamTypes = map[string]bool{
	"io.memorystream": true, "io.compression.gzipstream": true, "io.compression.deflatestream": true, "io.streamreader": true,
}

// open is an object of one of streamTypes, made with args.
func (e *Env) open(t string, args []Value) Value {
	if len(args) == 0 {
		return unknown
	}
	if t == "io.memorystream" {
		if b, ok := e.toBytes(args[0]); ok && len(args) == 1 {
			e.streams++
			return streamV(VStream, b, e.streams)
		}
		return unknown
	}
	s, enc := args[0], "utf-8"
	if s.Kind != VStream {
		return unknown // a path, perhaps
	}
	args = args[1:]
	if t == "io.streamreader" {
		if len(args) > 0 && args[0].Kind == VEncoding {
			enc, args = args[0].S, args[1:]
		}
		if len(args) > 1 || len(args) == 1 && (args[0].Kind != VBool || args[0].I == 0) {
			return unknown // it does not look for a byte order mark, or reads by a size
		}
		if text, ok := e.streamText(s.S, enc); ok {
			return streamV(VReader, text, s.I)
		}
		return unknown
	}
	switch len(args) {
	case 1:
	case 2: // leaveOpen
		if args[1].Kind != VBool { //nolint:gosec // there are two
			return unknown
		}
	default:
		return unknown
	}
	if !decompresses(args[0]) {
		return unknown
	}
	if out, ok := e.inflate(s.S, t == "io.compression.gzipstream"); ok {
		return streamV(VStream, out, s.I)
	}
	return unknown
}

// decompresses reports the CompressionMode Decompress, or what converts to it.
func decompresses(v Value) bool {
	return (v.Kind == VEnum || v.Kind == VStr) && strings.EqualFold(v.S, "decompress") || v.Kind == VInt && v.I == 0
}

// streamText is the text a StreamReader reads from b: a byte order mark goes
// before the encoding it was given.
func (e *Env) streamText(b, enc string) (string, bool) {
	for _, m := range []struct{ mark, enc string }{
		{"\xef\xbb\xbf", "utf-8"}, {"\xff\xfe\x00\x00", "utf-32"}, {"\xff\xfe", "utf-16"}, {"\xfe\xff", "utf-16be"}, {"\x00\x00\xfe\xff", ""},
	} {
		if rest, ok := strings.CutPrefix(b, m.mark); ok {
			b, enc = rest, m.enc
			break
		}
	}
	if enc == "" {
		return "", false
	}
	return e.decode(enc, b)
}

const (
	inflatePerStep = 32  // bytes that come out of a decompressor for a step
	inflateSteps   = 128 // to set one up
)

// inflated is what the Env has decompressed last. Folding evaluates the same
// expression more than once.
type inflated struct {
	in, out string
	gzip    bool
}

// inflate decompresses b. It makes no more than a string may hold and the
// steps that are left pay for. Data that is damaged, cut off or, for gzip,
// followed by more gives an error or an unlike result in one .NET or another.
func (e *Env) inflate(b string, isGzip bool) (string, bool) {
	if !e.bytes(len(b)) {
		return "", false
	}
	if e.last.in == b && e.last.gzip == isGzip && b != "" {
		return e.last.out, true
	}
	if !e.charge(inflateSteps) {
		return "", false
	}
	src := strings.NewReader(b)
	var r io.Reader
	if isGzip {
		zr, err := gzip.NewReader(src)
		if err != nil {
			return "", false
		}
		zr.Multistream(false)
		r = zr
	} else {
		r = flate.NewReader(src)
	}
	limit := min(e.b.MaxString, (e.b.Steps-e.steps)*inflatePerStep)
	var out strings.Builder
	n, err := io.Copy(&out, io.LimitReader(r, int64(limit)+1))
	if !e.charge(int(n)/inflatePerStep) || err != nil || int(n) > limit || isGzip && src.Len() > 0 {
		return "", false
	}
	e.last = inflated{b, out.String(), isGzip}
	return e.last.out, true
}

// use notes that the stream id is read or closed, and reports whether its
// content was still there.
func (e *Env) use(id int64) bool {
	if e.used[id] {
		return false
	}
	e.used[id] = true
	if !e.exec {
		e.usedLog = append(e.usedLog, id)
	}
	return true
}

// giveAway notes that something which may read them has got the streams in v.
func (e *Env) giveAway(v Value) {
	switch v.Kind {
	case VStream, VReader:
		e.use(v.I)
	case VArray:
		if !e.elems(len(v.A)) {
			e.die()
			return
		}
		for _, x := range v.A {
			e.giveAway(x)
		}
	}
}

// restore undoes what an evaluation has noted since the log had n entries,
// because nothing was run. old reports that it read a stream made before.
func (e *Env) restore(n int, made int64) (old bool) {
	for _, id := range e.usedLog[n:] {
		delete(e.used, id)
		old = old || id <= made
	}
	e.usedLog = e.usedLog[:n]
	return old
}

// streamMember is a method of the stream or reader x, called by m.
func (e *Env) streamMember(m *Member, x Value, name string, args []Value) Value {
	switch {
	case len(args) > 0:
	case name == "readtoend" && x.Kind == VReader:
		if e.use(x.I) {
			e.made = fromBytes
			return strV(x.S)
		}
	case (name == "close" || name == "dispose") && e.exec:
		e.use(x.I)
		e.markDone(m) // it returns nothing, which has no Value
	}
	return unknown
}
