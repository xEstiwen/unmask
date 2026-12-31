package ps

import "strings"

// ---- -f

// format is the -f operator: .NET composite formatting with {n} and
// {n,align} items. Format strings ({n:X}) are culture- and type-specific
// and not modelled.
func (e *Env) format(l, r Value) Value {
	f, ok := scalarStr(l)
	if !ok {
		return unknown
	}
	if r.Kind == VArray && r.I != 0 {
		return unknown // one argument, whose text is the name of its type
	}
	args := items(r)
	// Scanning the format string and copying its literal text.
	if !e.charge(callSteps) || !e.bytes(len(f)) {
		return unknown
	}
	var b strings.Builder
	for i := 0; i < len(f); {
		switch c := f[i]; c {
		case '{':
			if i+1 < len(f) && f[i+1] == '{' {
				b.WriteByte('{')
				i += 2
				continue
			}
			j := strings.IndexByte(f[i:], '}')
			if j < 0 {
				return unknown
			}
			item := f[i+1 : i+j]
			i += j + 1
			if !e.charge(1) { // each item
				return unknown
			}
			idx, align, _ := strings.Cut(item, ",")
			k, ok1 := smallUint(idx, 6)
			w, ok2 := int64(0), true
			if strings.Contains(item, ",") {
				neg := strings.HasPrefix(align, "-")
				if w, ok2 = smallUint(strings.TrimPrefix(align, "-"), 7); neg {
					w = -w
				}
			}
			if !ok1 || !ok2 || k >= int64(len(args)) {
				return unknown
			}
			s, ok := scalarStr(args[k])
			if !ok || !e.strOK(b.Len()+len(s)) {
				return unknown
			}
			pad := 0
			if aw := int(max(w, -w)); aw > 0 {
				if !e.bytes(len(s)) { // measuring s
					return unknown
				}
				if n := utf16Len(s); aw > n {
					pad = aw - n
				}
			}
			if !e.strOK(b.Len()+len(s)+pad) || !e.bytes(len(s)+pad) {
				return unknown
			}
			if w > 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
			b.WriteString(s)
			if w < 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
		case '}':
			if i+1 < len(f) && f[i+1] == '}' {
				b.WriteByte('}')
				i += 2
				continue
			}
			return unknown
		default:
			b.WriteByte(c)
			i++
		}
	}
	return strV(b.String())
}

// smallUint parses 1 to max decimal digits.
func smallUint(s string, max int) (int64, bool) {
	if s == "" || len(s) > max {
		return 0, false
	}
	var n int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int64(s[i]-'0')
	}
	return n, true
}
