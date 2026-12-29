package ps

import (
	"fmt"
	"regexp/syntax"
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

// raceScale is how much slower the race detector makes this package's
// work; time limits are scaled by it.
func raceScale() time.Duration {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "-race" && s.Value == "true" {
				return 10
			}
		}
	}
	return 1
}

type hostileProbe struct {
	name string
	src  string      // one or more statements, evaluated in order on one Env
	env  func() *Env // nil: a fresh Env with the default budget
}

// hostileProbes are the inputs reviewers built to make one Env do more
// work than its budget pays for, and their siblings.
func hostileProbes() []hostileProbe {
	R := strings.Repeat
	arr := `((,'a')*65536)`
	var ps []hostileProbe
	add := func(name, src string) { ps = append(ps, hostileProbe{name: name, src: src}) }

	// Capture-heavy submatch scans: Go's NFA copies every capture slot
	// per thread per byte.
	for _, c := range [][2]int{{3000, 100}, {3000, 170}, {3000, 200}, {2000, 150}, {1000, 550}, {400, 1500}, {200, 3000}, {32, 20000}} {
		add(fmt.Sprintf("captures %d groups, %d bytes", c[0], c[1]),
			fmt.Sprintf(`('b'*%d) -creplace ('(a)?'*%d+'b'),'x'`, c[1], c[0]))
	}
	add("32 groups and 3000 optional chars", `('b'*2000) -creplace ('(a)?'*32+'a?'*3000+'b'),'$1'`)
	add("8 groups, many matches", `('abcdefgh'*10000) -creplace '(a)(b)(c)(d)(e)(f)(g)(h)','$8$7$6$5$4$3$2$1'`)
	add("29 optional groups", `('a'*20000) -creplace ('`+R("(a?)", 29)+`a'),'$1'`)
	add("200 optional groups", `('a'*5000) -creplace ('`+R("(a?)", 200)+`a'),'$1'`)
	add("500 optional groups", `('a'*1000) -creplace ('`+R("(a?)", 500)+`a'),'$1'`)
	add("groups unused by the replacement", `('b'*20000) -creplace ('(a)?'*30+'b'),'x'`)

	// Per-element regex calls over a 65,536-element array, chained.
	for _, n := range []int{1, 10, 100, 1000} {
		add(fmt.Sprintf("array -replace x%d", n), arr+R(` -replace 'x','y'`, n))
	}
	add("array -split ','", arr+` -split ','`)
	add("array -split x20", arr+R(` -split 'x'`, 20))
	add("array -split x100", arr+R(` -split 'x'`, 100))
	add("array -csplit x20", arr+R(` -csplit 'x'`, 20))
	add("100 nested unary -split", R(`-split `, 100)+arr)
	add("array -join ','", arr+` -join ','`)
	add("array -join '' x20", arr+R(` -join ''`, 20))
	add("array of empty strings -join", `((,'')*65536) -join ''`)
	add("unary -join of empty strings", `-join ((,'')*65536)`)
	add("[string[]] array", `[string[]]`+arr)
	add("[string[]] x20", R(`[string[]]`, 20)+arr)
	add("[char[]] of 65536 ints", `[char[]](1..65536)`)
	add("array + array", arr+`+`+arr)
	add("@( ) x20", R(`@(`, 20)+arr+R(`)`, 20))
	add("array -replace with groups", arr+` -replace '(a)','$1$1'`)
	add("array in a string", `"$(`+arr+`)"`)
	add("[string]::Join over an array", `[string]::Join(',', `+arr+`)`)
	add("[string]::Concat of empty strings", `[string]::Concat(((,'')*65536))`)

	// FindAll restarts each search where the last match ended; a thread
	// that outranks the match can scan to the end of the input each time.
	add("overrun, backtracker", `('a'*20000) -creplace 'a[^z]*z|a','x'`)
	add("overrun, NFA", `('a'*200000) -creplace 'a[^z]*z|a','x'`)
	add("overrun -csplit, backtracker", `('a'*20000) -csplit 'a[^z]*z|a'`)
	add("overrun -csplit, NFA", `('a'*200000) -csplit 'a[^z]*z|a'`)
	add("overrun with .*", `('a'*100000) -creplace 'a.*z|a','x'`)
	add("nested plus", `('a'*20000) -creplace '(?:a+)+b','x'`)
	add("100 stars", `('a'*20000) -creplace ('`+R(`a*`, 100)+`b'),'x'`)
	add("3000 optional, -csplit on 2000", `('a'*2000) -csplit ('`+R(`a?`, 3000)+`c')`)
	add("3000 optional classes, -csplit", `('a'*20000) -csplit ('`+R(`[ab]?`, 3000)+`c')`)
	add("100,000 one-byte matches", `('a'*100000) -creplace 'a','xyz'`)
	add("4,000,000 one-byte matches", `('a'*4000000) -creplace 'a','xyz'`)
	add("100,000-way -csplit", `('a,'*100000) -csplit ','`)
	add("2,000,000-way -csplit", `('a,'*2000000) -csplit ','`)
	add("\\s+ over 4 MB", `('a '*2000000) -split '\s+'`)

	// Replacement strings scanned more than once.
	add("${ with no }", `'a' -replace 'a',('${'*2000000)`)
	add("${ with one } at the end", `'a' -replace '(?<n>a)',(('${'*1000000)+'}')`)
	add("many $& segments", `('a'*1000) -replace 'a',('$&'*1000000)`)

	// Compile and parse bombs.
	add("compile bomb", `'a' -replace ('[a-z]{1000}'*3000),'x'`)
	add("8 compile bombs with $_", R(`'a' -replace (('[a-z]{1000}'*3000)+'N'),'$_'`+"\n", 8))
	var distinct []string
	for i := 0; i < 100; i++ {
		distinct = append(distinct, fmt.Sprintf(`'a' -replace (('[a-z]{1000}'*7)+'N%d'),'x'`, i))
	}
	add("100 distinct large patterns", strings.Join(distinct, "\n"))
	add("fold bomb -creplace", "'a' -creplace ('(?i)[A-￮]'*5000),'x'")
	add("fold bomb -csplit", "'a' -csplit ('(?i)[A-￮]'*5000)")
	add("fold bomb 1000", "'a' -creplace ('(?i)[A-￮]'*1000),'x'")
	fill := ""
	for i := 0; i < maxCached; i++ {
		fill += fmt.Sprintf("'a' -replace 'b%d','x'\n", i)
	}
	for _, reps := range []int{7200, 1400, 1000, 800, 400} {
		p := fmt.Sprintf(`((,'a')*100) -creplace ('(?i)['+('\x00-\xff'*%d)+']'),'x'`, reps)
		ps = append(ps,
			hostileProbe{name: fmt.Sprintf("full cache, %d ranges", reps), src: fill + p},
			hostileProbe{name: fmt.Sprintf("full insts, %d ranges", reps), src: p, env: func() *Env {
				e := NewEnv(DefaultBudget())
				e.rxInsts = maxCachedInsts
				return e
			}})
		add(fmt.Sprintf("-replace, %d ranges", reps), fmt.Sprintf(`((,'a')*100) -replace ('['+('\x00-\xff'*%d)+']'),'x'`, reps))
		add(fmt.Sprintf("full cache -split, %d ranges", reps), fill+fmt.Sprintf(`((,'a')*100) -split ('['+('\x00-\xff'*%d)+']')`, reps))
	}
	// Pattern families: analysing, compiling and scanning each.
	alt := func(n int, f func(int) string) string {
		var p []string
		for i := 0; i < n; i++ {
			p = append(p, f(i))
		}
		return strings.Join(p, "|")
	}
	nestAlt := "a"
	for i := 0; i < 900; i++ {
		nestAlt = "(?:" + nestAlt + "|b)"
	}
	for _, f := range []struct {
		name, pat string
		ci        bool
	}{
		{"fold one class of 1000 ranges", "[" + R(`\x00-\xff`, 1000) + "]", true},
		{"fold 2000 classes", R(`[\x41-\xff]`, 2000), true},
		{"fold negated class", "[^" + R(`\x41-\xff`, 3000) + "]", true},
		{"fold 5000 [a-z]", R(`[a-z]`, 5000), true},
		{"7000 ranges", "[" + R(`\x00-\xff`, 7000) + "]", false},
		{"a{1000} x16", R(`a{1000}`, 16), false},
		{"[a-z]{1000} x16", R(`[a-z]{1000}`, 16), false},
		{"(?:a?){1000}b", `(?:a?){1000}b`, false},
		{"nested repeats", R(`(((a{10}){10}){10})`, 10), false},
		{"900 nested groups", R(`(?:`, 900) + "a" + R(`)`, 900), false},
		{"900 nested stars", R(`(?:`, 900) + "a" + R(`)*`, 900) + "b", false},
		{"alternation a|aa|…", alt(349, func(i int) string { return R("a", i+1) }), false},
		{"alternation of 4000", alt(4000, func(i int) string { return fmt.Sprintf("%c%c", 'a'+i%26, 'a'+(i/26)%26) }), false},
		{"900 nested alternations", nestAlt, false},
		{"class soup", R(`[\w\d\s.-]`, 5000), false},
		{"5000 groups", R("(a)", 5000), false},
		{"5000 lazy stars", R(".*?a", 5000), false},
		{"anchored onepass", "^" + R("(?:a|b)", 3000), false},
		{"onepass classes", "^" + R("(?:[a-c]x|[d-f]y)", 2000), false},
		{"3000 lazy pluses", R("[a-z]+?", 3000) + "b", false},
		{"30000 dots", R(".", 30000), false},
		{"20000 anchors", R("^a", 20000), false},
		{"20000 \\b", R(`\ba`, 20000), false},
	} {
		op := "-creplace"
		if f.ci {
			op = "-replace"
		}
		add("pattern: "+f.name, fmt.Sprintf(`('ab'*20000) %s '%s','x'`, op, f.pat))
	}

	// Work the reviewers measured as fitting, kept so it stays that way.
	add("-f with 65,536 arguments", `('{0}'*65536) -f `+arr)
	add("-f indexing 65,536 arguments", `'{65535}{0}' -f (1..65536)`)
	add("-f of 1,300,000 empty items", `('{0}'*1300000) -f ''`)
	add("-f aligning a 4 MB argument", `('{0,1}'*1000) -f ('x'*4000000)`)
	add(".Replace over 4 MB", `('a'*4000000).Replace('a','b')`)
	add(".Replace removing 2,000,000", `('ab'*2000000).Replace('a','')`)
	add(".Replace halving", `('a'*4000000).Replace('aa','a')`)
	add(".Split with a 65,536-element set", `('a,'*2000000).Split((,',')*65536)`)
	add(".Trim with a 65,536-element set", `('a,'*2000000).Trim((,',')*65536)`)
	add(".Split() over 4 MB", `('a '*2000000).Split()`)
	add("4 MB indexed by 65,536 positions", `('a'*4000000)[0..65535]`)
	add("4 MB indexed by 65,536 copies", `('a'*4000000)[(,-1)*65536]`)
	add("non-ASCII 4 MB indexed", `('é'*2000000)[0..65535]`)
	add("[char[]] of 4 MB", `[char[]]('a'*4000000)`)
	add("[char[]] of 60,000", `[char[]]('a'*60000)`)
	add("unary -split of 4 MB", `-split ('a '*2000000)`)
	add(".Substring of 4 MB", `('é'*2000000).Substring(1)`)
	add(".Insert into 4 MB", `('é'*2000000).Insert(1,'x')`)
	add(".ToCharArray of 4 MB", `('a'*4000000).ToCharArray()`)
	add(".ToUpper of 4 MB", `('a'*4000000).ToUpper()`)
	add(".Trim() of 4 MB", `(' '*4000000).Trim()`)
	add("[int] of 4 MB of signs", `[int]('+'*4000000)`)
	add("a 4 MB member name", `'a'.('x'*4000000)()`)
	return ps
}

// TestHostileProbes evaluates every hostile probe within a second (times
// the race detector's slowdown), and a thousand of them on one Env within
// two. It logs the worst ratio of time to steps.
func TestHostileProbes(t *testing.T) {
	old := debug.SetMaxStack(8 << 20)
	defer debug.SetMaxStack(old)
	scale := raceScale()
	probes := hostileProbes()
	worst, worstName := 0.0, ""
	var total time.Duration
	for _, p := range probes {
		stmts := Parse(p.src).Stmts
		e := NewEnv(DefaultBudget())
		if p.env != nil {
			e = p.env()
		}
		start := time.Now()
		for _, s := range stmts {
			e.Eval(s)
		}
		d := time.Since(start)
		total += d
		if d > scale*time.Second {
			t.Errorf("%s: took %v, want under %v", p.name, d, scale*time.Second)
		}
		// Below a millisecond the ratio is noise, and harmless.
		if r := float64(d.Microseconds()) / float64(max(e.steps, 1)); d > time.Millisecond && r > worst {
			worst, worstName = r, p.name
		}
	}
	t.Logf("%d probes in %v; worst %.3f µs/step (%s)", len(probes), total, worst, worstName)

	// The worst shapes, a thousand statements on one Env.
	var src []string
	for i := 0; len(src) < 1000; i++ {
		for _, line := range strings.Split(probes[i%len(probes)].src, "\n") {
			if line != "" {
				src = append(src, line)
			}
		}
	}
	stmts := Parse(strings.Join(src[:1000], "\n")).Stmts
	e := NewEnv(DefaultBudget())
	start := time.Now()
	for _, s := range stmts {
		e.Eval(s)
	}
	if d := time.Since(start); d > 2*scale*time.Second {
		t.Errorf("%d statements on one Env took %v, want under %v", len(stmts), d, 2*scale*time.Second)
	} else {
		t.Logf("%d statements on one Env in %v", len(stmts), d)
	}
}

// TestCommonShapes checks that the cost model leaves room for the work
// real obfuscation does: operators over arrays of a few hundred elements
// and over strings of tens of kilobytes.
func TestCommonShapes(t *testing.T) {
	R := strings.Repeat
	// each checks that src gives n elements that join to want, 300 times.
	each := func(src string, n int, want string) {
		t.Helper()
		got := strElems(t, src, evalSrc(t, src))
		if len(got) != n || strings.Join(got, "") != R(want, 300) {
			t.Errorf("Eval(%.50q…) = %d elements, want %d joining to 300 %q", src, len(got), n, want)
		}
	}
	each(`((,'axbx')*300) -replace 'x','y'`, 300, "ayby")
	each(`((,'aXbXc')*300) -creplace 'X','-'`, 300, "a-b-c")
	each(`((,'a1b2')*300) -replace '([^a-z])',''`, 300, "ab")
	each(`((,'ab')*300) -replace '(a)(b)','$2$1'`, 300, "ba")
	each(`((,'ab cd,ef')*300) -split '\W+'`, 900, "abcdef")
	checkStrs(t, []strCase{
		{`((,'ab')*300) -join ''`, R("ab", 300)},
		{`-join ((,'ab')*300)`, R("ab", 300)},
		{`-join ('abcdefghij'*30)[-1..-300]`, R("jihgfedcba", 30)},
		{`('{0}{1}{2}'*100) -f 'x','y','z'`, R("xyz", 100)},
		{`'{299}{0}' -f (1..300)`, "3001"},
		{`('a1b2'*5000) -replace '[^a-z]',''`, R("ab", 5000)},
		{`('a  b'*5000) -replace '\s+',' '`, R("a b", 5000)},
	})
	if v := evalSrc(t, `('ab  '*5000) -split '\s+'`); v.Kind != VArray || len(v.A) != 5001 {
		t.Errorf("5000-way -split '\\s+' = %v with %d elements, want 5001", v.Kind, len(v.A))
	}
	if v := evalSrc(t, `('ab,cd;'*2000) -split '[,;]'`); v.Kind != VArray || len(v.A) != 4001 {
		t.Errorf("4000-way -split '[,;]' = %v with %d elements, want 4001", v.Kind, len(v.A))
	}
}

// TestRegexCostBounds checks the two estimates the scan charges rest on:
// progSize is at least the real program size, and stretch is what the
// patterns' structure allows.
func TestRegexCostBounds(t *testing.T) {
	for _, p := range []string{
		"a", "abc", "(a)?", "(?:(?:a?)*)*b", "(?:a*)*b", "(?:a|b)*c", "((a*)*)+b",
		"(?:a?){1000}b", `\s+`, "[a-z]{1000}", "(?:(?:a*b*)*c*)*d", "x*y*z+",
		"(?:(?:(?:(?:a?)*)*)*)*b", "(a{2,}){3,5}", "(?i)abc|d+e", `^\b(a|b)$`,
		"a{0,3}?b", "(?:x?){500}y", "(?:(?:a|)|b)+c",
	} {
		tree, err := syntax.Parse(p, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		prog, err := syntax.Compile(tree.Simplify())
		if err != nil {
			t.Fatal(err)
		}
		if est := progSize(tree) + 2; est < len(prog.Inst) {
			t.Errorf("progSize(%q) = %d, under the real %d", p, est, len(prog.Inst))
		}
	}
	for _, c := range []struct {
		pat  string
		want int
	}{
		{"a", 1}, {"abc", 3}, {`\s+`, 1}, {`[^a-z]+`, 1}, {`(\w+)`, 1}, {`a\s*`, 2},
		{`x{2,5}`, 5}, {"a|bc", 2}, {`\b\w+`, 1}, {`[a-z]+?`, 1}, {`a+|b*`, 1},
		{"a[^z]*z|a", -1}, {"a.*b", -1}, {`\s*,\s*`, -1}, {"x+y", -1}, {"(?:ab)+", -1},
		{`\s+$`, -1}, {"(a+)+", -1},
	} {
		tree, err := syntax.Parse(c.pat, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		if got := stretch(tree); got != c.want {
			t.Errorf("stretch(%q) = %d, want %d", c.pat, got, c.want)
		}
	}
}
