package ps

import (
	"fmt"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

// evalSrc parses src, which must be one statement, and evaluates it in a
// fresh Env with the default budget.
func evalSrc(t *testing.T, src string) Value {
	t.Helper()
	s := Parse(src)
	if len(s.Stmts) != 1 {
		t.Fatalf("Parse(%q): %d statements, want 1", src, len(s.Stmts))
	}
	return NewEnv(DefaultBudget()).Eval(s.Stmts[0])
}

// evalStr evaluates src and asserts the result is a string.
func evalStr(t *testing.T, src string) string {
	t.Helper()
	v := evalSrc(t, src)
	if v.Kind != VStr {
		t.Fatalf("Eval(%q) = %v %q, want Str", src, v.Kind, v.S)
	}
	return v.S
}

type strCase struct{ src, want string }

func checkStrs(t *testing.T, cases []strCase) {
	t.Helper()
	for _, c := range cases {
		if got := evalStr(t, c.src); got != c.want {
			t.Errorf("Eval(%q) = %q, want %q", c.src, got, c.want)
		}
	}
}

// checkUnknown asserts each src evaluates to Unknown, and that the parser
// modelled it fully (no Opaque node), so Unknown is the evaluator's call.
func checkUnknown(t *testing.T, srcs ...string) {
	t.Helper()
	for _, src := range srcs {
		if n := Parse(src).Stmts[0]; hasOpaque(n) {
			t.Errorf("Parse(%q) = %s: has Opaque, so the case does not test Eval", src, dump(src, n))
		}
	}
	checkUnknownOpaque(t, srcs...)
}

// checkUnknownOpaque asserts each src evaluates to Unknown.
func checkUnknownOpaque(t *testing.T, srcs ...string) {
	t.Helper()
	for _, src := range srcs {
		if v := evalSrc(t, src); v.Kind != VUnknown {
			t.Errorf("Eval(%q) = %v %q %d, want Unknown", src, v.Kind, v.S, v.I)
		}
	}
}

func hasOpaque(n Node) bool {
	if _, ok := n.(*OpaqueNode); ok {
		return true
	}
	for _, c := range children(n) {
		if hasOpaque(c) {
			return true
		}
	}
	return false
}

// strElems asserts v is an array of strings or chars and returns their text.
func strElems(t *testing.T, src string, v Value) []string {
	t.Helper()
	if v.Kind != VArray {
		t.Fatalf("Eval(%q) = %v, want Array", src, v.Kind)
	}
	out := make([]string, len(v.A))
	for i, e := range v.A {
		if e.Kind != VStr && e.Kind != VChar {
			t.Fatalf("Eval(%q)[%d] = %v, want Str or Char", src, i, e.Kind)
		}
		out[i] = e.S
	}
	return out
}

func checkArray(t *testing.T, src string, want ...string) {
	t.Helper()
	got := strElems(t, src, evalSrc(t, src))
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") || len(got) != len(want) {
		t.Errorf("Eval(%q) = %q, want %q", src, got, want)
	}
}

func TestConcatAndRepeat(t *testing.T) {
	checkStrs(t, []strCase{
		{`'a'+'b'`, "ab"},
		{`'ab'*3`, "ababab"},
		{`'ab'*0`, ""},
		{`'a'+'b'+'c'+'d'`, "abcd"},
		{`'n'+1`, "n1"},
		{`'x'+('a','b')`, "xa b"},
		{`('Wri'+'te')+'-Host'`, "Write-Host"},
	})
	if v := evalSrc(t, `1+2*3`); v.Kind != VInt || v.I != 7 {
		t.Errorf("1+2*3 = %v %d, want Int 7", v.Kind, v.I)
	}
	checkArray(t, `('a','b')+'c'`, "a", "b", "c")
	checkArray(t, `('a','b')*2`, "a", "b", "a", "b")
	checkArray(t, `@()*2147483647`)
	checkStrs(t, []strCase{{`''*2147483647`, ""}})
	checkUnknown(t, `'ab'*-1`, `'a'*'3'`, `2147483647+1`, `7/2`, `1/0`, `$x+'a'`, `'a'+$x`)
}

func TestFormat(t *testing.T) {
	checkStrs(t, []strCase{
		{`"{1}{0}" -f 'lo','hel'`, "hello"},
		{`"{0}{0}"-F'x'`, "xx"},
		{`"{0,3}" -f 'a'`, "  a"},
		{`"{0,-3}|" -f 'a'`, "a  |"},
		{`"{{{0}}}" -f 7`, "{7}"},
		{`'{0}-{1}' -f 1,'b'`, "1-b"},
		{`"{0}" -f 'abcd'`, "abcd"},
	})
	checkUnknown(t,
		`"{0:X}" -f 10`,
		`"{1}" -f 'a'`,      // index out of range
		`"{0" -f 'a'`,       // unclosed item
		`"a}b" -f 'a'`,      // lone }
		`"{ 0}" -f 'a'`,     // whitespace in the item
		`"{0}" -f (,(1,2))`, // an array argument formats as its type name
		`"{0}" -f $x`,
	)
}

func TestReplace(t *testing.T) {
	checkStrs(t, []strCase{
		{`'aXbXc' -replace 'X','-'`, "a-b-c"},
		{`'aXbxc' -replace 'x','-'`, "a-b-c"},
		{`'aXbxc' -ireplace 'x','-'`, "a-b-c"},
		{`'aXbxc' -creplace 'x','-'`, "aXb-c"},
		{`'aXbxc'.Replace('X','-')`, "a-bxc"},
		{`'ab' -replace '(a)(b)','$2$1'`, "ba"},
		{`'ab' -replace '(?<x>a)(?<y>b)','${y}${x}'`, "ba"},
		{`'ab' -replace 'a','$$'`, "$b"},
		{`'ab' -replace 'a','[$0]'`, "[a]b"},
		{`'ab' -replace 'a','[$&]'`, "[a]b"},
		{`'ab' -replace '(a)','$2'`, "$2b"},     // no group 2: literal
		{`'ab' -replace '(a)','${z}'`, "${z}b"}, // no group z: literal
		// .NET reads the whole digit run; no such group leaves it literal
		// (measured in pwsh 7.7.1).
		{`'abc' -replace '(b)','$12'`, "a$12c"},
		{`'abc' -replace 'b','$01'`, "a$01c"},
		{`'abc' -replace '(b)','$11'`, "a$11c"},
		{`'abc' -replace '(b)','[$1]'`, "a[b]c"},
		{`'abc' -replace 'b'`, "ac"}, // no replacement: remove
		{`'a.b' -replace '\.','-'`, "a-b"},
		{`'a1b22' -replace '\d+','#'`, "a#b#"},
		{`'abab' -replace 'b','x' -replace 'a','y'`, "yxyx"},
		{`'a,b' -replace '[,]','+'`, "a+b"},
		{`'axb' -replace '(?i)X','-'`, "a-b"},
		{`'axb' -creplace '(?i)X','-'`, "a-b"},
		{`'K' -creplace '(?i)k','x'`, "x"},
		{`'éa' -creplace '(?-i)a','x'`, "éx"},      // case-sensitive again
		{`'ab' -replace '(?<x>a)(b)','${x}'`, "a"}, // named refs stay exact with mixed groups
		{`'a-1' -replace '[\d-]','x'`, "axx"},
	})
	checkArray(t, `('ax','bx') -replace 'x','y'`, "ay", "by")
	checkUnknown(t,
		`'ab' -replace 'a','b','c'`,             // three operands
		`'ab' -replace 'a',{ 'x' }`,             // script-block replacement
		"'ab' -replace 'a','$`'",                // $` not modelled
		`'ab' -replace 'a','$'''`,               // $' not modelled
		`'ab' -replace 'a','$+'`,                // $+ not modelled
		`'ab' -replace 'a','$_'`,                // $_ not modelled
		`'ab' -replace '(a)','$99999999999'`,    // group number overflows int32
		`'ab' -replace '(a)','${99999999999}'`,  // likewise
		`'ab' -replace '(a)','${99999999999x}'`, // .NET throws before looking for }
		`'éa' -creplace '(?i)a','x'`,            // inline (?i) over non-ASCII input
		`'éa' -creplace '(?i:a)','x'`,
		`'éa' -creplace '(?mi)a','x'`,
		`'a' -creplace '(?i)[A-é]','x'`,   // inline (?i) with a non-ASCII pattern
		`'ab' -replace '(?<n>a)(b)','$1'`, // .NET numbers named groups last
		`'aXb'.Replace('','-')`,           // .NET throws on an empty old value
		`$x -replace 'a','b'`,
	)
}

func TestReplaceUnsupportedRegex(t *testing.T) {
	checkUnknown(t,
		`'ab' -replace '(?<=a)b','x'`, // lookbehind
		`'ab' -replace '(?<!a)b','x'`,
		`'ab' -replace 'a(?=b)','x'`, // lookahead
		`'ab' -replace 'a(?!c)','x'`,
		`'aa' -replace '(a)\1','x'`,        // backreference
		`'aa' -replace '(?<n>a)\k<n>','x'`, // named backreference
		`'ab' -replace '(?>a)b','x'`,       // atomic group
		`'aab' -replace 'a*+b','x'`,        // possessive
		`'aab' -replace 'a{2}+b','x'`,
		`'ab' -replace '\Ga','x'`,                 // \G
		`'ab' -replace '(?(a)a|b)','x'`,           // conditional
		`'ab' -replace '[a-z-[b]]','x'`,           // class subtraction
		`'ab' -replace '[[:alpha:]]','x'`,         // POSIX class: a set in .NET
		`'ab' -replace '\pL','x'`,                 // \p without braces
		`'ab' -replace '\p{L}','x'`,               // \p: category names differ
		`'ab' -replace '(?P<n>a)','x'`,            // Go-only group syntax
		`'ab' -replace "(?'n'a)",'x'`,             // .NET quote-named group
		`'ab' -replace '\Qa\E','x'`,               // Go-only quoting
		`'ab' -replace '(?x)a','x'`,               // extended mode
		`'ab' -replace '(?U)a+','x'`,              // Go-only ungreedy flag
		`'ab' -replace '(?#c)a','x'`,              // comment group
		`'ab' -replace 'a\Z','x'`,                 // \Z
		`'ab' -replace '\x{61}','x'`,              // Go-only brace hex
		`'y' -replace '(?<a>x)|(?<a>y)','[${a}]'`, // one shared group in .NET, two in Go
		`'a_' -replace '\_','x'`,                  // .NET rejects the escape
		`'a1' -replace '[\d-z]','x'`,              // .NET rejects a shorthand as a range end
		`'ab' -replace '(?<1>a)','x'`,             // numbered name
		`'ab' -replace '(','x'`,                   // does not compile
		`'ab' -replace 'b*','x'`,                  // can match empty: .NET and Go differ
		`'ab' -replace '^','x'`,                   // empty match
		`'ab' -replace '','x'`,
		`'éa' -replace 'A','x'`,      // case-insensitive over non-ASCII
		`'éa' -replace '\w','x'`,     // \w is Unicode in .NET, ASCII in Go
		"\"a`nb\" -replace 'a$','x'", // $ before a final newline in .NET
		"\"a`n\" -replace 'a$','x'",
		`'a😀' -creplace 'a','x'`, // UTF-16 surrogate pairs
	)
	// The same constructs are fine where the two engines agree.
	checkStrs(t, []strCase{
		{`'ab' -replace '\w','x'`, "xx"},
		{`'éa' -creplace 'a','x'`, "éx"},
	})
}

func TestSplitJoin(t *testing.T) {
	checkArray(t, `'a,b' -split ','`, "a", "b")
	checkArray(t, `'a,b'.Split(',')`, "a", "b")
	checkArray(t, `'a,,b' -split ','`, "a", "", "b")
	checkArray(t, `'aXbxc' -split 'x'`, "a", "b", "c")
	checkArray(t, `'aXbxc' -csplit 'x'`, "aXb", "c")
	checkArray(t, `'a1b22c' -split '\d+'`, "a", "b", "c")
	checkArray(t, `'a,b,c' -split ',',2`, "a", "b,c")
	checkArray(t, `'a,b;c'.Split((',',';'))`, "a", "b", "c")
	checkArray(t, `'a b'.Split()`, "a", "b")
	checkArray(t, `-split ' a  b '`, "a", "b")
	checkArray(t, `-split ''`, "")
	checkArray(t, `('a,b','c') -split ','`, "a", "b", "c")
	checkStrs(t, []strCase{
		{`-join ('a','b')`, "ab"},
		{`('a','b') -join '-'`, "a-b"},
		{`[string]::Join('',('a','b'))`, "ab"},
		{`[string]::Join('-','a','b')`, "a-b"},
		{`[String]::Concat('a','b')`, "ab"},
		{`[System.String]::Concat(('a','b'))`, "ab"},
		{`'a' -join ','`, "a"},
		{`(1,2) -join ''`, "12"},
		{`('a,b' -split ',') -join ''`, "ab"},
	})
	checkUnknown(t,
		`'a,b'.Split(',;')`,   // multi-char string: PS5 and PS7 differ
		`'a,b' -split '(,)'`,  // captures go into the result
		`'a,b' -split ',',-1`, // negative count is PS7 only
		`(1,(2,3)) -join ','`, // nested array formats as its type name
		`('a','b') -join ('x','y')`,
		`$x -split ','`,
		`-join $x`,
	)
}

func TestExpandString(t *testing.T) {
	checkStrs(t, []strCase{
		{`"x$('y')z"`, "xyz"},
		{`"x$(1+1)"`, "x2"},
		{`"a$()b"`, "ab"},
		{`"$(1,2)"`, "1 2"},
		{`"$('a'+'b')$("{0}" -f 'c')"`, "abc"},
		{"\"a`tb\"", "a\tb"},
	})
	checkUnknown(t, `"x$y"`, `"$env:USERNAME-"`, `"x$(Get-Date)"`)
}

func TestReverse(t *testing.T) {
	checkStrs(t, []strCase{
		{`-join 'cba'[-1..-3]`, "abc"},
		{`('abc')[2..0] -join ''`, "cba"},
		{`-join ([char[]]'cba')[-1..-3]`, "abc"},
		{`-join ('a','b','c')[2..0]`, "cba"},
	})
}

func TestChars(t *testing.T) {
	checkStrs(t, []strCase{
		{`[char]104+[char]105`, "hi"},
		{`[char]104+'i'`, "hi"},
		{`[string][char[]](104,105)`, "h i"},
		{`-join [char[]](104,105)`, "hi"},
		{`[string][char]0x41`, "A"},
		{`([char]65).ToString()`, "A"},
		{`[char]'a'+[char]98+[char]99`, "abc"},
	})
	if v := evalSrc(t, `[char]0x41`); v.Kind != VChar || v.S != "A" || v.I != 0x41 {
		t.Errorf("[char]0x41 = %+v, want Char A", v)
	}
	if v := evalSrc(t, `[int][char]'a'`); v.Kind != VInt || v.I != 97 {
		t.Errorf("[int][char]'a' = %+v, want Int 97", v)
	}
	if v := evalSrc(t, `104 -bxor 1`); v.Kind != VInt || v.I != 105 {
		t.Errorf("104 -bxor 1 = %+v, want Int 105", v)
	}
	checkUnknown(t,
		`[char]0xD800`, // lone surrogate
		`[char]70000`,  // out of range
		`[char]'ab'`,   // not one char
		`[char]65+1`,   // char arithmetic not modelled
		`[byte]300`,
		`[int]'0x10'`,   // only plain decimal strings are modelled
		`[datetime]'x'`, // unmodelled type
	)
}

func TestMembers(t *testing.T) {
	checkStrs(t, []strCase{
		{`'HeLLo'.ToLower()`, "hello"},
		{`'HeLLo'.ToUpper()`, "HELLO"},
		{`'abcd'.Substring(1,2)`, "bc"},
		{`'abcd'.Substring(1)`, "bcd"},
		{"' a b\t'.Trim()", "a b"},
		{`'xxaxx'.Trim('x')`, "a"},
		{`'xxaxx'.TrimStart('x')`, "axx"},
		{`'xxaxx'.TrimEnd('x')`, "xxa"},
		{`'bc'.Insert(0,'x')`, "xbc"},
		{`'abc'.Remove(0,1)`, "bc"},
		{`'abc'.Remove(1)`, "a"},
		{`'abc'.('To'+'Upper')()`, "ABC"},
		{`'abc'."ToUpper"()`, "ABC"},
		{`'abc'.ToString()`, "abc"},
		{`[string]::Empty+'a'`, "a"},
		{`'a-b-c'.Replace('-','')`, "abc"},
		{`'aaa'.Replace('a','bb')`, "bbbbbb"},
	})
	for _, c := range []struct {
		src  string
		want int64
	}{
		{`'abc'.Length`, 3},
		{`'é😀'.Length`, 3}, // UTF-16 code units
		{`('a','b').Count`, 2},
		{`@().Length`, 0},
	} {
		if v := evalSrc(t, c.src); v.Kind != VInt || v.I != c.want {
			t.Errorf("Eval(%q) = %+v, want Int %d", c.src, v, c.want)
		}
	}
	checkArray(t, `'ab'.ToCharArray()`, "a", "b")
	checkUnknown(t,
		`'abc'.Substring(2,5)`, // out of range throws
		`'abc'.Substring(-1)`,
		`'abc'.Insert(4,'x')`,
		`'abc'.Remove(3)`, // PS5 throws, PS7 returns the string
		`'É'.ToLower()`,   // culture-dependent casing
		`'abc'.Frobnicate()`,
		`'abc'.Normalize`,
		`'abc'.Trim('ab')`, // multi-char string argument
		`[string]::Format('{0}','a')`,
		`[string]::Join(',','abc'[5])`, // .NET throws on a null array
		`[math]::Abs(1)`,
		`'a😀'.Substring(1)`,
		`$x.ToLower()`,
	)
}

func TestIndex(t *testing.T) {
	if v := evalSrc(t, `'abc'[1]`); v.Kind != VChar || v.S != "b" {
		t.Errorf("'abc'[1] = %+v, want Char b", v)
	}
	if v := evalSrc(t, `'abc'[-1]`); v.Kind != VChar || v.S != "c" {
		t.Errorf("'abc'[-1] = %+v, want Char c", v)
	}
	for _, src := range []string{`'abc'[3]`, `'abc'[-4]`, `('a','b')[5]`} {
		if v := evalSrc(t, src); v.Kind != VNull {
			t.Errorf("Eval(%q) = %+v, want Null", src, v)
		}
	}
	checkArray(t, `'abc'[0,5,2]`, "a", "c")
	checkArray(t, `'abcdef'[1..3]`, "b", "c", "d")
	checkArray(t, `('a','b','c')[-1,0]`, "c", "a")
	checkArray(t, `@('a','b')[0..9]`, "a", "b")
	checkArray(t, `@(('a','b'),'c')[0]`, "a", "b")
	checkStrs(t, []strCase{
		{`'abc'[3]+'x'`, "x"}, // $null + 'x'
		{`('abc'[1..2])+'d' -join ''`, "bcd"},
	})
	checkUnknown(t, `$x[0]`, `'abc'[$i]`, `'abc'['1']`, `5[0]`)
}

func TestTypeNames(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{`[string]`, "string"},
		{`[System.String]`, "string"},
		{`[Char[]]`, "char[]"},
		{`[Text.Encoding]`, "text.encoding"},
		{`[System.Text.Encoding]`, "text.encoding"},
		{`[Int32]`, "int"},
		{`[System.Int64]`, "long"},
		{`[Boolean]`, "bool"},
		{`[System.Char[]]`, "char[]"},
		// Not a type: kept as written, and modelled by no operation.
		{`[System.Int]`, "System.Int"},
		{`[Net.WebClient]`, "Net.WebClient"},
	} {
		if v := evalSrc(t, c.src); v.Kind != VTypeName || v.S != c.want {
			t.Errorf("Eval(%q) = %+v, want TypeName %q", c.src, v, c.want)
		}
	}
	for _, c := range []struct {
		src  string
		want int64
	}{
		{`[int]'5'`, 5}, {`[Int32]'5'`, 5}, {`[System.Int32]'5'`, 5},
		{`[long]'5'`, 5}, {`[System.Int64]'5'`, 5}, {`[System.Byte]'5'`, 5},
	} {
		if v := evalSrc(t, c.src); v.Kind != VInt || v.I != c.want {
			t.Errorf("Eval(%q) = %+v, want Int %d", c.src, v, c.want)
		}
	}
	checkStrs(t, []strCase{
		{`[System.String]::Concat('a','b')`, "ab"},
		{`-join [System.Char[]]'ab'`, "ab"},
	})
	// Accelerators do not take the System. prefix: PowerShell throws
	// (measured in pwsh 7.7.1).
	checkUnknown(t,
		`[System.Int]'5'`, `[System.Long]'5'`, `[System.Bool]'5'`,
		`[System.Int[]]'5'`, `[System.Strin]::Concat('a')`, `[System.Int]`+`::MaxValue`,
	)
}

func TestUnknownPropagates(t *testing.T) {
	checkUnknown(t,
		`$x`,
		`($x)`,
		`@($x,'a')`,
		`$(Get-Date)`,
		`'a',$x`,
		`('a' + $x) -replace 'a','b'`,
		`"{0}{1}" -f 'a',$x`,
		`[char[]]$x`,
		`Write-Host 'a'`,
		`'a' | Out-Null`,
		`{ 'a' }`,
		`$a = 'x'`,
	)
	// Constructs the parser keeps opaque.
	checkUnknownOpaque(t, `if ($x) { 'a' }`, `@{a=1}`, `1.5`)
}

func TestBudgetGrowth(t *testing.T) {
	nestedParens := `'a'`
	chained := `'a'`
	for i := 0; i < 40; i++ {
		nestedParens = `(` + nestedParens + ` -replace 'a','aa')`
		chained += ` -replace 'a','aa'`
	}
	for _, src := range []string{
		`'a'*100000000`,
		`('x'*1000)*1000000`,
		`'x'*1000*1000*1000`,
		`,'x'*100000000`,
		`(1..60000)*60000`,
		`1..100000000`,
		nestedParens,
		chained,
		`'a'*4000000 -replace 'a','aa'`,
		`('b'*4000000) -replace 'a','x'`, // a full scan that finds nothing
		// Go folds a (?i) class range character by character while parsing;
		// a non-ASCII upper bound makes that ~65k iterations per class.
		"'a' -creplace ('(?i)[A-\uffee]'*5000),'x'",
		"'a' -csplit ('(?i)[A-\uffee]'*5000)",
		"'a' -creplace ('(?i)[A-\uffee]'*1000),'x'",
		// Work on a big argument that is refused cheaply.
		`'a,b'.Split(('x'*4000000))`,
		`[char]('x'*4000000)`,
		`"{0,1}{0,1}{0,1}" -f ('x'*4000000)`,
		`'a' -replace ('x'*4000000),'y'`,
		`('ab'*60000) -split 'b'`,
		`('a'*1000000).Replace('a','aaaaaaaa')`,
		`"{0,100000000}" -f 'a'`,
		`[char[]]('a'*4000000)`,
		`-join ((,('x'*4000000))*100)`,
	} {
		n := Parse(src).Stmts[0]
		if hasOpaque(n) {
			t.Errorf("Parse(%.60q…) has Opaque, so the case does not test Eval", src)
		}
		start := time.Now()
		v := NewEnv(DefaultBudget()).Eval(n)
		if v.Kind != VUnknown {
			t.Errorf("Eval(%.60q…) = %v (len %d), want Unknown", src, v.Kind, len(v.S))
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("Eval(%.60q…) took %v, want under 1s", src, d)
		}
	}
	// Work of a realistic size still fits the default budget.
	if got := evalStr(t, `('xay'*30000) -replace 'A','b'`); got != strings.Repeat("xby", 30000) {
		t.Errorf("90KB -replace = %d bytes, want 90000", len(got))
	}
	if v := evalSrc(t, `('104,'*5000) -split ','`); v.Kind != VArray || len(v.A) != 5001 {
		t.Errorf("5000-way -split = %v with %d elements, want 5001", v.Kind, len(v.A))
	}
	// A small pattern can compile to a huge program: '[a-z]{1000}'*3000 is
	// 33 KB and 3,000,002 instructions. Its size is estimated and refused
	// before anything is compiled.
	bomb := `'a' -replace ('[a-z]{1000}'*3000),'x'`
	start := time.Now()
	if v := evalSrc(t, bomb); v.Kind != VUnknown {
		t.Errorf("compile bomb = %v, want Unknown", v.Kind)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("compile bomb took %v, want under 1s", d)
	}
	// The same on one Env, with a replacement that is not modelled.
	e := NewEnv(DefaultBudget())
	start = time.Now()
	for i := 0; i < 8; i++ {
		src := `'a' -replace (('[a-z]{1000}'*3000)+'N'),'$_'`
		if v := e.Eval(Parse(src).Stmts[0]); v.Kind != VUnknown {
			t.Errorf("compile bomb %d with $_ = %v, want Unknown", i, v.Kind)
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("8 compile bombs took %v, want under 1s", d)
	}
	// Distinct patterns just under the size cap: each compile is paid for
	// in steps, so the budget bounds the total.
	e = NewEnv(DefaultBudget())
	start = time.Now()
	for i := 0; i < 100; i++ {
		src := fmt.Sprintf(`'a' -replace (('[a-z]{1000}'*7)+'N%d'),'x'`, i)
		e.Eval(Parse(src).Stmts[0])
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("100 large distinct patterns took %v, want under 1s", d)
	}
	if v := e.Eval(Parse(`'a'`).Stmts[0]); v.Kind != VUnknown {
		t.Errorf("after 100 large compiles the budget should be spent, got %v", v.Kind)
	}
	// A program the cache cannot keep is still compiled once per operator,
	// not once per array element, and each parse of the pattern (to
	// analyse it, and again inside regexp.Compile) is paid for. P is ASCII
	// but case-insensitive, so Go folds every \x00-\xff range while
	// parsing: about 55ms a parse at 64 KB.
	pat := func(reps int) string {
		return fmt.Sprintf(`((,'a')*100) -creplace ('(?i)['+('\x00-\xff'*%d)+']'),'x'`, reps)
	}
	fullCache := func() *Env { // the 256-entry pattern cache is full
		e := NewEnv(DefaultBudget())
		for i := 0; i < maxCached; i++ {
			e.Eval(Parse(fmt.Sprintf(`'a' -replace 'b%d','x'`, i)).Stmts[0])
		}
		if len(e.rx) != maxCached {
			t.Fatalf("cache holds %d patterns, want %d", len(e.rx), maxCached)
		}
		return e
	}
	fullInsts := func() *Env { // the compiled programs fill maxCachedInsts
		e := NewEnv(DefaultBudget())
		e.rxInsts = maxCachedInsts
		return e
	}
	for name, env := range map[string]func() *Env{"full cache": fullCache, "full insts": fullInsts} {
		for _, c := range []struct {
			reps int
			want bool // a result is expected, not Unknown
		}{{7200, false}, {800, true}} {
			e := env()
			start := time.Now()
			v := e.Eval(Parse(pat(c.reps)).Stmts[0])
			if d := time.Since(start); d > time.Second {
				t.Errorf("%s, %d ranges: took %v, want under 1s", name, c.reps, d)
			}
			switch {
			case !c.want && v.Kind != VUnknown:
				t.Errorf("%s, %d ranges: %v, want Unknown", name, c.reps, v.Kind)
			case c.want:
				if got := strElems(t, pat(c.reps), v); len(got) != 100 || strings.Join(got, "") != strings.Repeat("x", 100) {
					t.Errorf("%s, %d ranges: %q, want 100 x", name, c.reps, got)
				}
			}
		}
	}
	// A small budget is respected too.
	b := DefaultBudget()
	b.MaxString = 3
	if v := NewEnv(b).Eval(Parse(`'ab'+'cd'`).Stmts[0]); v.Kind != VUnknown {
		t.Errorf("'ab'+'cd' with MaxString 3 = %+v, want Unknown", v)
	}
	b = DefaultBudget()
	b.MaxDepth = 3
	if v := NewEnv(b).Eval(Parse(`((('a')))`).Stmts[0]); v.Kind != VUnknown {
		t.Errorf("((('a'))) (4 levels) with MaxDepth 3 = %+v, want Unknown", v)
	}
	if v := NewEnv(b).Eval(Parse(`(('a'))`).Stmts[0]); v.Kind != VStr {
		t.Errorf("(('a')) (3 levels) with MaxDepth 3 = %+v, want Str", v)
	}
	b = DefaultBudget()
	b.Steps = 5
	if v := NewEnv(b).Eval(Parse(`'a'+'b'+'c'+'d'+'e'+'f'`).Stmts[0]); v.Kind != VUnknown {
		t.Errorf("6-term concat with 5 steps = %+v, want Unknown", v)
	}
}

func TestEvalDeepTree(t *testing.T) {
	old := debug.SetMaxStack(8 << 20)
	defer debug.SetMaxStack(old)
	for _, c := range []struct {
		name string
		src  string
	}{
		{"1,000,000-term concat", "'a'" + strings.Repeat("+'a'", 999_999)},
		{"100,000-deep member chain", "'A'" + strings.Repeat(".ToLower()", 100_000)},
		{"100,000-deep index chain", "'abc'" + strings.Repeat("[0]", 100_000)},
		{"10,000 nested parens", strings.Repeat("(", 10_000) + "'a'" + strings.Repeat(")", 10_000)},
		{"20,000 casts", strings.Repeat("[string]", 20_000) + "'a'"},
	} {
		// Parsing is timed by the parser's own tests (a 1M-term chain takes
		// about 1s to parse, 5s under -race); this times Eval.
		s := Parse(c.src)
		start := time.Now()
		v := NewEnv(DefaultBudget()).Eval(s.Stmts[0])
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: Eval took %v, want under 2s", c.name, d)
		}
		if v.Kind != VUnknown && v.Kind != VStr && v.Kind != VChar {
			t.Errorf("%s: got %v", c.name, v.Kind)
		}
	}
	// Under the budget, a long chain still folds: it is iterated, not
	// recursed, so it does not hit MaxDepth.
	src := "'a'" + strings.Repeat("+'a'", 999)
	if got := evalStr(t, src); got != strings.Repeat("a", 1000) {
		t.Errorf("1000-term concat = %d bytes, want 1000", len(got))
	}
}

// TestStrSplitInvalidUTF8 checks that .Split advances by each character's
// real byte width: an invalid byte decodes as U+FFFD but is one byte.
func TestStrSplitInvalidUTF8(t *testing.T) {
	e := NewEnv(DefaultBudget())
	for _, c := range []struct {
		s    string
		want []string
	}{
		{"a\xff", []string{"a", ""}},
		{"\xffb\xff", []string{"", "b", ""}},
	} {
		v := e.strSplit(c.s, []Value{charV(0xFFFD)})
		got := strElems(t, c.s, v)
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("strSplit(%q, U+FFFD) = %q, want %q", c.s, got, c.want)
		}
	}
}

func TestEvalNeverPanics(t *testing.T) {
	for _, src := range robustInputs {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("Eval panicked on %q: %v", src, r)
				}
			}()
			e := NewEnv(DefaultBudget())
			for _, st := range Parse(src).Stmts {
				e.Eval(st)
			}
		}()
	}
}
