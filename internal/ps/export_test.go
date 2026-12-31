package ps

// Fold is FoldScript for a test of the text and the sinks alone.
func Fold(src string, b Budget) (out string, sinks []string) {
	f := FoldScript(src, b)
	return f.Out, f.Sinks
}
