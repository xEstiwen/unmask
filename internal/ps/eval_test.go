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
	checkArray(t, `'a,b;c'.Split(',;')`, "a", "b", "c") // PS 5.1 splits at each character
	checkArray(t, `'a-b}c'.Split('}-x')`, "a", "b", "c")
	checkArray(t, `'a,b' -split '(,)'`, "a", ",", "b") // captures go into the result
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
		`'a,;b'.Split(',;')`,  // PS 7 splits at the whole string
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
		`[int]'1.5'`, `[byte]'0x100'`, `[int]'0xFFFFFFFF'`, `[int]' 1'`,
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
	limit := raceScale() * time.Second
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
		if d := time.Since(start); d > limit {
			t.Errorf("Eval(%.60q…) took %v, want under %v", src, d, limit)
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
	if d := time.Since(start); d > limit {
		t.Errorf("compile bomb took %v, want under %v", d, limit)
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
	if d := time.Since(start); d > limit {
		t.Errorf("8 compile bombs took %v, want under %v", d, limit)
	}
	// Distinct patterns just under the size cap: each compile is paid for
	// in steps, so the budget bounds the total.
	e = NewEnv(DefaultBudget())
	start = time.Now()
	for i := 0; i < 100; i++ {
		src := fmt.Sprintf(`'a' -replace (('[a-z]{1000}'*7)+'N%d'),'x'`, i)
		e.Eval(Parse(src).Stmts[0])
	}
	if d := time.Since(start); d > limit {
		t.Errorf("100 large distinct patterns took %v, want under %v", d, limit)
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
			if d := time.Since(start); d > limit {
				t.Errorf("%s, %d ranges: took %v, want under %v", name, c.reps, d, limit)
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
		// Parsing is timed by the parser's own tests. It passes each part
		// once, on the same machine: Eval, which may give up, takes a tenth
		// of that or less.
		start := time.Now()
		s := Parse(c.src)
		parse := time.Since(start)
		e := NewEnv(DefaultBudget())
		start = time.Now()
		v := e.Eval(s.Stmts[0])
		if d := time.Since(start); d > parse {
			t.Errorf("%s: Eval took %v, and Parse %v", c.name, d, parse)
		}
		if most := DefaultBudget().Steps + 1; e.steps > most {
			t.Errorf("%s: %d steps, want at most %d", c.name, e.steps, most)
		}
		// Too many steps, too deep, or an index into a character.
		if v.Kind != VUnknown {
			t.Errorf("%s: got %v, want Unknown", c.name, v.Kind)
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
	exec bool        // run src with Exec instead of evaluating each statement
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

	// Statements: Exec, ForEach-Object and variable tracking.
	ex := func(name, src string) { ps = append(ps, hostileProbe{name: name, src: src, exec: true}) }
	// hoisted tokenizes the source again; the word trap makes it do so.
	ex("nested $( ) in strings", `$x='a'; trap; `+R(`"$(`, 100000)+"1"+R(`)"`, 100000))
	ex("nested $( ) in a word", `$x='a'; echo `+R(`a$(`, 200000)+"1"+R(`)`, 200000)+`; trap`)
	// Many hits before the same trivia, or the same unclosed "[".
	ex("trap in one long comment", `$x='a'; #`+R(`trap #`, 300000))
	ex("trap before many comments", `$x='a'; #`+R(`trap #`, 1000)+R("\n#", 500000))
	ex("trap [ in one long comment", `$x='a'; #`+R(`trap [`, 300000))
	ex("trap [ with closers", `$x='a'; #`+R(`trap [#]]]`, 200000))
	ex("class names", `$x='a'; #`+R(`class a <#`, 200000))
	ex("doubled quotes in $( )", `$x="$(`+R(`""a""+`, 100000)+`'b')"; trap`)
	ex("long word", `$x='a'; echo `+R("a'b'#", 400000)+`; trap`)
	ex("100,000 statements $a=$a+'x'", "$a=''"+R("; $a=$a+'x'", 100000))
	ex("100,000 statements $a+='x'*64", "$a=''"+R("\n$a+='x'*64", 100000))
	ex("ForEach-Object over 65,536 growing a string", `$s=''; `+arr+` | % { $s += $_ }`)
	ex("ForEach-Object over 65,536 doubling a string", `$s='x'; `+arr+` | % { $s += $s }`)
	ex("ForEach-Object over 65,536 with Set-Variable", arr+` | % { Set-Variable s ((Get-Variable s -ValueOnly)+$_) }`)
	ex("200 nested ForEach-Object", R(`1..2 | % { `, 200)+`$s += 'x'`+R(` }`, 200))
	ex("200 nested ForEach-Object, 65,536 each", R(arr+` | % { `, 200)+`'x'`+R(` }`, 200))
	ex("Set-Variable in a loop of 10,000", `1..10000 | % { Set-Variable x ((Get-Variable x -ValueOnly)+'a') }`)
	ex("10,000 Set-Variable statements", "sv x ''"+R("\nSet-Variable x ($x+'a')", 10000))
	ex("10,000 Set-Item and Get-ChildItem", "si variable:x ''"+R("\nSet-Item variable:x ((gci variable:x).Value+'a')", 10000))
	ex("100,000 unknown-base terms", `$null = $u`+R(`+'a'`, 100000))
	ex("100,000 unknown-base terms, 10 times", R(`$null = $u`+R(`+'a'`, 10000)+"\n", 10))
	ex("10,000 nested parens with an assignment", `$null = `+R("(", 10000)+`$x='b'`+R(")", 10000))
	ex("1 MB if statement", `if ($c) { `+R(`$x = 'a'; `, 100000)+` }`)
	ex("1 MB of Opaque statements", R("$x[0] = 1\n", 100000))
	ex("ForEach-Object over 65,536 with an if", `$s=''; `+arr+` | % { if ($c) { $s += $_ } }`)
	ex("deep string subexpressions in an if", `if ($c) { "`+R(`$("`, 90)+`x`+R(`")`, 90)+`" }`)
	ex("100,000 Write-Host -ov", R("Write-Host a -ov x\n", 100000))
	// Bytes: every operation over and over on the largest input.
	const from, utf8 = `[Convert]::FromBase64String($s)`, `[Text.Encoding]::UTF8`
	b64 := `$s='` + R("YWFh", 1<<18) + "'\n"
	for name, op := range map[string]string{
		"FromBase64String": from, "GetString": utf8 + `.GetString($b)`, "GetString of UTF-16": `[Text.Encoding]::Unicode.GetString($b)`,
		"GetString of UTF-32": `[Text.Encoding]::UTF32.GetString($z)`, "GetString of a part": utf8 + `.GetString($b,1,2)`, "GetBytes of UTF-16": `[Text.Encoding]::Unicode.GetBytes($s)`,
		"Reverse": `[array]::Reverse($b)`, "a byte of many": `$b[1]`, "bytes as numbers": `$n -join ''`, "bytes in a pipeline": `$n | % { $_ -bxor 1 }`,
		"[byte[]] of numbers": `[byte[]](1..200+$n[0..60000])`, "[char[]] of bytes": `[char[]]$n`, "+= byte": `$n += 1`, "latin1": `[Text.Encoding]::GetEncoding(28591).GetString($h)`,
	} {
		ex("bytes, "+name, b64+`$b=`+from+`;$n=[Text.Encoding]::ASCII.GetBytes('a'*65000);$z=[byte[]](0,0,0,0)*9000;$h=[byte[]](,200*60000)`+"\n"+R(op+"\n", 20000))
	}
	h := `$h='` + R("61", 1<<19) + "'\n$s=$h.Substring(0,60000)\n"
	for name, op := range map[string]string{
		"-split (..)": `$s -split '(..)'`, "-split (..) of all": `$h -split '(..)'`, "-split with 32 groups": `$s -split '` + R("(6)?", 31) + `(1)'`,
		"Matches": `[regex]::Matches($s,'..')`, "Matches of all": `[regex]::Matches($h,'..')`, "Matches, overrun": `[regex]::Matches($h,'6[^z]*z|6')`,
		"hex to char": `$s -split '(..)' | ?{$_} | %{[char][convert]::ToInt32($_,16)}`, "0x$& ": `[byte[]]-split($h -replace '..','0x$& ')`,
		"Where-Object": `1..60000 | ?{$_} | ?{$_}`, "-eq": `$h -eq $h`, "-ne of many": `(1..60000) -ne 1`, "-eq of an array": `((,$s)*999) -eq $s`,
	} {
		ex("hex, "+name, h+R(op+"\n", 20000))
	}
	const unzip = `[IO.StreamReader]::new([IO.Compression.DeflateStream]::new([IO.MemoryStream]::new($%s),'Decompress')).ReadToEnd()`
	bombs := ""
	for i, c := range []string{"a", "b"} {
		bombs += fmt.Sprintf("$z%d=[Convert]::FromBase64String('%s')\n", i, deflated(R(c, 8<<20)))
	}
	add("a bomb", strings.ReplaceAll(fmt.Sprintf(unzip, "z"), "$z", "[Convert]::FromBase64String('"+deflated(R("a", 64<<20))+"')"))
	ex("two bombs in turn", bombs+R(fmt.Sprintf(unzip+"\n"+unzip+"\n", "z0", "z1"), 10000))
	small := "$z=[Convert]::FromBase64String('" + deflated("a") + "')\n$y=[Convert]::FromBase64String('" + deflated("b") + "')\n"
	ex("many small streams", small+R(fmt.Sprintf(unzip+"\n"+unzip+"\n", "z", "y"), 20000))
	ex("streams over 1 MB", b64+"$z="+from+"\n"+R("$m=[IO.MemoryStream]::new($z);$r=[IO.StreamReader]::new($m);$t=$r.ReadToEnd();$r.Close()\n", 20000))
	ex("base64 with blanks", `$s='`+R("Y W F h ", 1<<17)+"'\n"+R(from+"\n", 1000))
	// Statements that change next to nothing, and variables with a type.
	proto := "[Net.ServicePointManager]::SecurityProtocol = "
	for name, op := range map[string]string{
		"protocol": proto + "3072", "long protocol": proto + R("1 -bor ", 60) + "1", "nested protocol": proto + R("(", 230) + "1" + R(")", 230), "wrong protocol": proto + R("1,", 220) + "foo",
		"preference": "$ErrorActionPreference='Stop'", "execution policy": "Set-ExecutionPolicy Bypass -Scope Process -Force", "strict mode": "Set-StrictMode -Version 2.0",
		"many assemblies": "Add-Type -AssemblyName a" + R(",a", 200), "function": "function f {}", "other opaque": "if(1){" + R("a;", 240) + "}",
	} {
		ex("harmless, "+name, "$x='a'\n"+R(op+"\n", 1<<20/len(op)))
	}
	ex("harmless, param", "param("+R("$a,", 1<<18)+"$a)\n$x='a'")
	ex("harmless, long function", "$x='a'\nfunction f {"+R("a;", 1<<19)+"}")
	ex("typed bytes", b64+"$b="+from+"\n"+R("[byte[]]$c=$b\n", 50000))
	ex("typed numbers", "$n=1..60000\n[string]$c=''\n"+R("$c=$n\n", 50000))
	ex("typed string", "[string]$c='a'\n"+R("$c+=$c\n", 50000))
	ex("65,536 elements through 10 stages", arr+R(` | % { $_ }`, 10))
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
		if p.exec {
			e.Exec(&Script{Src: p.src, Stmts: stmts})
		} else {
			for _, s := range stmts {
				e.Eval(s)
			}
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

// ---- statements (Exec)

// execSrc parses src, runs every statement but the last with Exec on a
// fresh Env, and evaluates the last one.
func execSrc(t *testing.T, src string) Value {
	t.Helper()
	s := Parse(src)
	if len(s.Stmts) == 0 {
		t.Fatalf("Parse(%q): no statements", src)
	}
	e := NewEnv(DefaultBudget())
	last := len(s.Stmts) - 1
	e.Exec(&Script{Src: s.Src, Stmts: s.Stmts[:last]})
	return e.Eval(s.Stmts[last])
}

func checkExecStrs(t *testing.T, cases []strCase) {
	t.Helper()
	for _, c := range cases {
		if v := execSrc(t, c.src); v.Kind != VStr || v.S != c.want {
			t.Errorf("%q: last statement = %v %q, want Str %q", c.src, v.Kind, v.S, c.want)
		}
	}
}

func checkExecUnknown(t *testing.T, srcs ...string) {
	t.Helper()
	for _, src := range srcs {
		if v := execSrc(t, src); v.Kind != VUnknown {
			t.Errorf("%q: last statement = %v %q %d, want Unknown", src, v.Kind, v.S, v.I)
		}
	}
}

func TestStraightLineVars(t *testing.T) {
	checkExecStrs(t, []strCase{
		{`$a='Wri'; $b=$a+'te'; $b`, "Write"},
		{`${x y}='q'; ${x y}`, "q"},
		{"$a='Wri'\n$b=$a+'te'\n$b", "Write"},
		{`$A='x'; $a`, "x"},
		{`${` + "`" + `Var}='q'; $VAR`, "q"},
		{`$script:a='s'; $a`, "s"},
		{`$a='s'; $global:a`, "s"},
		{`$local:a='l'; $private:a`, "l"},
		{`${script:a}='q'; $a`, "q"},
		{`$a='v'; ${variable:A}`, "v"},
		{`$a='x'; $a+='y'; $a`, "xy"},
		{`$n=5; $n*=3; $n-=1; "$n"`, "14"},
		{`$s='ab'; $s*=2; $s`, "abab"},
		{`$a = $b = 'z'; $a+$b`, "zz"},
		{`$x = 1,2; $x -join '-'`, "1-2"},
		{`$x = @(); $x += 'a'; $x += 'b'; $x -join ''`, "ab"},
		{`"$true$false$null"`, "TrueFalse"},
		{`$null + 'x'`, "x"},
		{`$null = 'a'; $null + 'b'`, "b"},
		{`$true = 'a'; "$true"`, "True"},
		{`$x = 'a'; $y = "$x-$($x+'b')"; $y`, "a-ab"},
		{`$y = $( $x = 'q'; $x + 'r' ); $y + $x`, "qrq"},
		{`$y = @( $x = 'q' ); "$($y.Count)$x"`, "0q"},
		{`$p = ($x = 'q') + 'r'; $p + $x`, "qrq"},
		{`$env:foo = 'bar'; $env:FOO`, "bar"},
		{`$env:comspec = 'x'; $env:ComSpec`, "x"},
		{`$env:foo = 5; $env:foo`, "5"},
		{`$x = 'a'; Write-Host ($x='b'); $x`, "b"},
		{`$x = 'a'; Start-Sleep 1; $x`, "a"},
		{`$x = 'a'; 'abc'.Substring(1) | Out-Null; $x`, "a"},
		{`$x = 'a'; [string]::Concat('b', 'c'); 'd'.ToUpper(); $x`, "a"},
		{`$x = 'a'; $t = [Convert]::FromBase64String('YQ=='); $x`, "a"},
		{`$x = 'a'; $b = 'YQ=='; $t = [Text.Encoding]::UTF8.GetString($b); $x`, "a"},
	})
	if v := execSrc(t, `$env:foo = ''; $env:foo`); v.Kind != VNull {
		t.Errorf("an empty environment value removes it: got %v", v.Kind)
	}
	checkExecUnknown(t, `$y`, `$a = 'x'; $using:a`, `$a = 'x'; ${c:\a}`)

	// Lookup takes the name with or without $, in any case and scope.
	s := Parse(`$a = 'q'; $script:b = 1`)
	e := NewEnv(DefaultBudget())
	e.Exec(s)
	for _, n := range []string{"a", "A", "$a", "script:a", "${a}", "global:A"} {
		if v := e.Lookup(n); v.Kind != VStr || v.S != "q" {
			t.Errorf("Lookup(%q) = %v %q, want q", n, v.Kind, v.S)
		}
	}
	if v := e.Lookup("b"); v.Kind != VInt || v.I != 1 {
		t.Errorf("Lookup(b) = %v %d, want 1", v.Kind, v.I)
	}
	if v := e.Lookup("ShellId"); v.S != "Microsoft.PowerShell" {
		t.Errorf("Lookup(ShellId) = %v %q", v.Kind, v.S)
	}
	// Exec calls share the Env's variables.
	e.Exec(Parse(`$c = $a + 'r'`))
	if v := e.Lookup("c"); v.S != "qr" {
		t.Errorf("a second Exec sees the first: Lookup(c) = %v %q", v.Kind, v.S)
	}
}

func TestSetGetVariable(t *testing.T) {
	setters := []string{
		`Set-Variable x 'a'`, `sv x 'a'`, `set x 'a'`, `SV -Name x -Value 'a'`,
		`Set-Variable -Va 'a' -N x`, `SV ('x') ("a")`, `Set-Variable x a`,
		`Set-Item variable:x 'a'`, `si variable:x 'a'`, `SET-ITEM -Path Variable:\x -Value 'a'`,
		`Set-Item -LiteralPath variable:/x -Value 'a'`,
		`New-Variable x 'a'`, `nv x 'a'`, `New-Variable -Name x -Value 'a'`,
		`Microsoft.PowerShell.Utility\Set-Variable x 'a'`,
		`&('Set-'+'Variable') x 'a'`, `.("sv") x a`, `& 'sv' x a`,
		`Set-Variable x 'a' -Force -ErrorAction SilentlyContinue`,
		`Set-Variable x 'a' -Scope Global`,
		`$x = 'a'`,
	}
	getters := []string{
		`(Get-Variable x).Value`, `(gv x -ValueOnly)`, `(gv x -Va)`, `(GET-VARIABLE -Name x -Value)`,
		`$x`, `(Get-ChildItem variable:x).Value`, `(gci Variable:x).value`, `(dir variable:\x).VALUE`,
		`(ls variable:x).Value`, `(ChildItem variable:x).Value`, `(Get-Item variable:x).Value`,
		`(gi variable:x).Value`, `(Item variable:x).Value`, `(Variable x -ValueOnly)`,
		`(Get-Variable x).'Value'`, `(Get-Variable -Name 'x').Value`, `(gci -Path variable:x).Value`,
		`(Get-Item -LiteralPath variable:x).Value`, `"$((gv x).Value)"`,
	}
	for _, s := range setters {
		for _, g := range getters {
			src := s + "; " + g
			if v := execSrc(t, src); v.Kind != VStr || v.S != "a" {
				t.Errorf("%q = %v %q, want a", src, v.Kind, v.S)
			}
		}
	}
	checkExecStrs(t, []strCase{
		// Invoke-Obfuscation TOKEN\TYPE: a type stored, then used statically.
		{`Set-Item ('VAriABle:9Ft') ([TYpE]('Str'+'ing')); ( GeT-VaRIaBLE ("9Ft") -VaLueOnLy)::Concat('a','b')`, "ab"},
		{`SV 9Ft ([type]'string'); (GEt-ChildItem VARIabLE:9Ft).VALuE::Concat('a','b')`, "ab"},
		{`Set-Variable -Name a,b -Value 'q'; $a + $b`, "qq"},
		{`$x='a'; Clear-Variable x; "[$x]"`, "[]"},
		{`$x='a'; Remove-Variable x; "[$x]"`, "[]"},
		{`$x='a'; rv x; nv x 'n'; $x`, "n"},
		{`$x='a'; nv x 'n'; $x`, "a"},
		{`$x='a'; nv x 'n' -Force; $x`, "n"},
		{`$x='a'; sv y ($x='b'); $y + $x`, "bb"},
		{`(Get-Item env:comspec).Value`, `C:\WINDOWS\system32\cmd.exe`},
		{`$env:q = 'r'; (gci env:q).Value`, "r"},
		{`Set-Item env:q 'r'; $env:Q`, "r"},
		{`[string](Get-Variable ShellId -ValueOnly)[1]`, "i"},
	})
	if v := execSrc(t, `(Get-Variable true -ValueOnly)`); v.Kind != VBool || v.I != 1 {
		t.Errorf("gv true = %v %d", v.Kind, v.I)
	}
	checkExecUnknown(t,
		`sv x 'a'; (gv x -V)`,           // ambiguous: -ValueOnly or -Verbose
		`sv x 'a'; (gv x*).Value`,       // wildcard
		`sv x 'a'; (gv x -Va -Scope 1)`, // a parameter not modelled
		`sv x 'a'; (gv x).Name`,
		`sv x 'a'; (gv x)`,
		`sv x (,1); (gv x -ValueOnly)`,
		`sv x 'a'; (gci variable:x -Name).Value`,
		`sv x 'a'; (gci variable:x*).Value`,
		`sv x 'a' -WhatIf; $x`,
		`sv x 'a' -Option ReadOnly; $x`,
		`sv x 'a' -Option ReadOnly; $x = 'b'; $x`,
		`sv x 'a' -Option ReadOnly; sv x 'b' -Force; $x`,
		`sv x 'a'; sv x; $x`,
		`$x='a'; Write-Host hi -OutVariable x; $x`,
		`$x='a'; Write-Host hi -ov:x; $x`,
		`$x='a'; Write-Host hi -OutV +x; $x`,
		`$x='a'; sv y 'b' -ov x; $x`,
		`$x='a'; iwr http://example.com -SessionVariable x; $x`,
		`$y='k'; Set-Variable ('a'+'*') 1; $y`,
		`$y='k'; Set-Variable $unknownName 1; $y`,
		`$y='k'; Set-Item $unknownPath 1; $y`,
		`$y='k'; Clear-Variable y*; $y`,
		`$y='k'; Remove-Variable *; $y`,
		`$y='k'; Set-Variable -Name y -Value 'a' -Visibility Private; $y`,
		`$y='k'; New-Item variable:y -Value 'a'; $y`,
		`$y='k'; Set-Item function:y {1}; $y`,
		`$y='k'; Set-Item y 'a'; $y`,
		`$y='k'; 'a' | Set-Variable y; $y`,
		`$y='k'; Set-Variable y 'a' 'b'; $y`,
		`$y='k'; Set-Variable -Nme y 'a'; $y`,
		`$y='k'; New-Variable y,z 'a' -Force; $y`,
		`(Get-Item env:username).Value`,
		`Set-Variable 'script:y' 'a'; $y`,
	)
	// Set-Variable is not run by Eval: only Exec has side effects.
	e := NewEnv(DefaultBudget())
	if v := e.Eval(Parse(`Set-Variable x 'a'`).Stmts[0]); v.Kind != VUnknown {
		t.Errorf("Eval(Set-Variable) = %v, want Unknown", v.Kind)
	}
	if v := e.Lookup("x"); v.Kind != VUnknown {
		t.Errorf("Eval ran Set-Variable: $x = %v %q", v.Kind, v.S)
	}
}

// unknownAfterExec are scripts whose last statement must stay Unknown.
// TestNoFabrication runs them too.
var unknownAfterExec = []string{
	`$x=''; foreach($i in 1..3){$x+='a'}; $x+'y'`,
	`foreach($i in 1..3){$x+='a'}; $x+'y'`,
	`$i = 1; foreach($i in 1..3){}; $i`,
	`$env:USERNAME`, `"$env:USERNAME-" + 'x'`, `$HOME`, `$PWD`, `$PID`, `$Host`, `$env:Path`,
	`$_`, `$PSItem`, `$args`, `$Matches`, `$LASTEXITCODE`, `$?`,
	// Side effects in what Eval does not evaluate are never skipped.
	`$x='a'; $null = (Unknown-Thing) + ($x='b'); $x`,
	`$x='a'; $null = $u + ($x='b'); $x`,
	`$x='a'; $null = $u.Foo(($x='b')); $x`,
	`$x='a'; $null = @($u, ($x='b')); $x`,
	`$x='a'; $null = "$u$($x='b')"; $x`,
	`$x='a'; $null = [string]::Format($u, ($x='b')); $x`,
	`$x='a'; $null = $u[($x='b')]; $x`,
	`$x='a'; $null = ($u) -f ($x='b'); $x`,
	`$x='a'; if($c){$x='b'}; $x`,
	`$x='a'; if($c){Set-Variable x 'b'}; $x`,
	`$x='a'; if($c){$x++}; $x`,
	`$x='a'; while($c){ "$($x='b')" }; $x`,
	`$x='a'; $h = @{k = ($x = 'b')}; $x`,
	`$x='a'; { $x = 'b' }; $x`,
	`$x='a'; Write-Host { $x = 'b' }; $x`,
	`$x='a'; $x++; $x`,
	`$x='a'; ++$x; $x`,
	`$x='a'; $x--; $x`,
	`$x='a'; [int]$x = 5; $x = 'q'; $x`,
	`$x='a'; [ValidateSet('a','q')]$x = 'a'; $x = 'q'; $x`,
	`$x='a'; $x[0] = 'b'; $x`,
	`$x='a'; $x.Length = 1; $x`,
	`$x='a'; $q,$x = 1,2; $x`,
	`$x='a'; [void][int]::TryParse('5', [ref]$x); $x`,
	`$x='a'; $x ??= 'b'; $x`,
	`$x='a'; $x += ($x = 'b'); $x`,
	`$x='a'; 'q' -match 'q'; $Matches`,
	// Code the evaluator cannot see.
	`$x='a'; function f { $script:x = 'b' }; f; $x`,
	`function f { $script:x = 'b' }; $x='a'; f; $x`,
	`function Write-Host { $script:x = 'b' }; $x='a'; Write-Host; $x`,
	`function sv { $script:x = 'b' }; sv x 'a'; $x`,
	`$function:sv = { $script:x = 'b' }; sv x 'a'; $x`,
	`function Set-Variable { $script:x = 'b' }; sv x 'a'; $x`,
	`$x='a'; $h = @{k = Get-Thing}; $x`,
	`$x='a'; $h = @{k=Get-Thing}; $x`,
	`$x='a'; iex '$x = 2'; $x`,
	`$x='a'; Invoke-Expression $s; $x`,
	`$x='a'; .($ShellId[1]+$ShellId[13]+'x') '$x = 2'; $x`,
	`iex $s; $x = 'c'; $x`,
	`iex $s; sv x 'c'; $x`,
	`$x='a'; & $sb; $x`,
	`$sb = { $x = 'b' }; $x='a'; & $sb; $x`,
	`$sb = { $x = 'b' }; $x='a'; $sb.Invoke(); $x`,
	`$x='a'; . .\other.ps1; $x`,
	`$x='a'; Get-Thing; $x`,
	`$x='a'; Get-Thing | ForEach-Object { 1 }; $x`,
	`$x='a'; $o.Foo(); $x`,
	`$x='a'; $o.$m(); $x`,
	`$x='a'; $ExecutionContext.InvokeCommand.InvokeScript('$x=1'); $x`,
	`$x='a'; $ExecutionContext.SessionState.PSVariable.Set('x', 1); $x`,
	`$x='a'; Set-Alias sv iex; sv x 'b'; $x`,
	`$x='a'; Import-Module m; $x`,
	`$x='a'; Add-Member -InputObject $o ScriptMethod m { $script:x = 1 }; $x`,
	`$OFS = $u; [string](1,2)`,
	`Get-Thing; [string](1,2)`,
	`Get-Thing; $VerbosePreference.ToString()`,
	`Get-Thing; $env:ComSpec`,
	// Constants and typed preference variables are not overwritten
	// with the script's value.
	`$x='a'; $ShellId = 'zz'; $x`,
	`$x='a'; Set-Variable PSHome 'zz'; $x`,
	// The ruling's kills of what Task 7 first modelled.
	`$variable:a='v'; $a`,
	`$x = 'a'; $t = [Text.Encoding]::UTF8.GetString($b); $x`,
	`$x = 'a'; $h = @{k = 1; j = 'x'}; $x`,
	`$x = 'a'; $h = @{k=1}; $x`,
	`$x='a'; sv x 'b' -ov y; $x`,
	`$x = 'a'; Get-Variable x; $x`,
	`$t = 'q'; 1 | % { $_ = 'z'; $t = $_ }; $t`,
	`$VerbosePreference = 'Continue'; $VerbosePreference.ToString()`,
	`$MaximumDriveCount = '5'; $MaximumDriveCount`,
	`$_ = 'q'; $_`,
	// Keyword statements are not followed.
	`$x='a'; if($c){$y='b'}; $x`,
	`$x='a'; foreach($i in 1..3){ Write-Host $x }; $x`,
}

func TestUnknownStaysSource(t *testing.T) {
	checkExecUnknown(t, unknownAfterExec...)
	checkExecStrs(t, []strCase{
		{`$x = 'a'; $y = (1..3 | % { $x += 'b' }); $x`, "abbb"},
		{`$x = 'a'; 1..3 | % { $x += 'b'; Get-Date }; $x`, "abbb"},
		{`iex $s; $ShellId[1] + $PSHome[4]`, "ii"},
		// Both ends of a range are evaluated, even when one is Unknown.
		{`$x='a'; $null = $u..($x=1); "$x"`, "1"},
	})
	if v := execSrc(t, `iex $s; $true`); v.Kind != VBool || v.I != 1 {
		t.Errorf("constants survive unseen code: $true = %v", v.Kind)
	}
	// Running out of budget leaves nothing trusted.
	b := DefaultBudget()
	b.Steps = 50
	e := NewEnv(b)
	e.Exec(Parse(`$x = 'a'; $y = 'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'+'b'; $x = 'c'`))
	if v := e.Lookup("x"); v.Kind != VUnknown {
		t.Errorf("after the budget ran out, $x = %v %q, want Unknown", v.Kind, v.S)
	}
	// Past MaxDepth (and past the parser's cap) an assignment is still seen.
	for _, n := range []int{300, 3000} {
		src := "$x='a'; $null = " + strings.Repeat("(", n) + "$x='b'" + strings.Repeat(")", n) + "; $x"
		if v := execSrc(t, src); v.Kind == VStr && v.S == "a" {
			t.Errorf("%d nested parens: an assignment inside was skipped", n)
		}
	}
}

func TestAutoVarsSpellIex(t *testing.T) {
	checkStrs(t, []strCase{
		{`$ShellId[1]+$ShellId[13]+'x'`, "iex"},
		{`$PSHome[4]+$PSHome[30]+'x'`, "iex"},
		{`$PSHome[21]+$PSHome[30]+'x'`, "iex"},
		{`($env:ComSpec[4,15,25]-join'')`, "Iex"}, // PowerShell command names ignore case
		{`($env:ComSpec[4,24,25]-join'')`, "Iex"},
		{`$env:Public[13]+$env:Public[5]+'x'`, "iex"},
		{`$VerbosePreference.ToString()[1,3]+'x'-join''`, "iex"},
		{`([string]$VerbosePreference)[1,3]+'x'-join''`, "iex"},
		{`${env:comspec}`, `C:\WINDOWS\system32\cmd.exe`},
		{`$ShellId`, "Microsoft.PowerShell"},
		{`$PSHOME`, `C:\Windows\System32\WindowsPowerShell\v1.0`},
		{`"$MaximumDriveCount"`, "4096"},
	})
	if v := evalSrc(t, `$MaximumDriveCount`); v.Kind != VInt || v.I != 4096 {
		t.Errorf("$MaximumDriveCount = %v %d", v.Kind, v.I)
	}
	// An enum is not a string.
	checkUnknown(t, `$VerbosePreference`, `[int]$VerbosePreference`, `$VerbosePreference[1]`,
		`$VerbosePreference + 'x'`, `$VerbosePreference.Length`, `$VerbosePreference.ToString(1)`,
		`$DebugPreference`, `$env:SystemRoot`)
}

func TestTypeValues(t *testing.T) {
	for _, c := range []strCase{
		{`[Type]('Net.WebClient')`, "Net.WebClient"},
		{`[Type]('Net.'+'WebClient')`, "Net.WebClient"},
		{`[type]'System.String'`, "string"},
		{`[Type]([type]'string')`, "string"},
		{`[TYpE]("{1}{0}" -F 'ent','Net.WebCli')`, "Net.WebClient"},
	} {
		if v := evalSrc(t, c.src); v.Kind != VTypeName || v.S != c.want {
			t.Errorf("Eval(%q) = %v %q, want TypeName %q", c.src, v.Kind, v.S, c.want)
		}
	}
	checkUnknown(t, `[type]'Net. WebClient'`, `[type]''`, `[type]'a,b'`, `[type]1`, `[type]$x`)
	src := `New-Object ([Type]('Net.'+'WebClient'))`
	cmd, ok := Parse(src).Stmts[0].(*Command)
	if !ok || len(cmd.Args) != 1 {
		t.Fatalf("Parse(%q) = %s", src, dump(src, Parse(src).Stmts[0]))
	}
	e := NewEnv(DefaultBudget())
	if v := e.Eval(cmd.Args[0]); v.Kind != VTypeName || v.S != "Net.WebClient" {
		t.Errorf("New-Object's argument = %v %q, want TypeName Net.WebClient", v.Kind, v.S)
	}
	if v := e.Eval(cmd); v.Kind != VUnknown {
		t.Errorf("New-Object itself = %v, want Unknown", v.Kind)
	}
	checkExecStrs(t, []strCase{{`$x = 'a'; $w = New-Object ([Type]('Net.'+'WebClient')); $x`, "a"}})
	checkExecUnknown(t, `$w = New-Object Net.WebClient; $w`)
}

func TestForEachObject(t *testing.T) {
	checkStrs(t, []strCase{
		{`-join ('104,105' -split ',' | % { [char][int]$_ })`, "hi"},
		{`('104,105' -split ',' | ForEach-Object { [char][int]$_ }) -join ''`, "hi"},
		{`-join ('104,105' -split ',' | foreach { [char][int]$_ })`, "hi"},
		{`-join ('104,105' -split ',' | FOREACH-OBJECT -Process { [char][int]$PSItem })`, "hi"},
		{`-join ('104,105' -split ',' | % -Pr { [char][int]$_ })`, "hi"},
		{`-join ((50,51) | %{ [char]($_ -bxor 0x5a) })`, "hi"},
		{`-join ((50,51) | ForEach-Object { [char]($_ -bxor 0x5a) })`, "hi"},
		{`-join ((50,51) | foreach { [char]($_ -bxor 0x5a) })`, "hi"},
		{`-join ('a' | % { $_ + 'b' })`, "ab"},
		{`-join (@() | % { 'x' })`, ""},
		{`-join (((1,2),(3,4)) | % { $_.Count })`, "22"},
		{`-join (1,2 | % { $_; $_ } | % { "$_" })`, "1122"},
		{`[string](1..3 | % { $_ * 2 })`, "2 4 6"},
	})
	checkExecStrs(t, []strCase{
		{`$s=''; 1..3 | % { $s += 'x' }; $s`, "xxx"},
		{`$r = -join ((1,2) | % { $o = $_; (3,4) | % { "$o$_" } }); $r`, "13142324"},
		{`$log=''; 1,2 | % { $log += "a$_"; $_ } | % { $log += "b$_" }; $log`, "a1b1a2b2"},
		{`1,2 | % { Set-Variable last $_ }; "$last"`, "2"},
	})
	checkExecUnknown(t, `1,2 | % { 1 }; $_`)
	checkUnknown(t,
		`$null | % { 'x' }`, // $null runs the block once; $() runs it zero times
		`1,2 | % { $_ } -Begin {}`,
		`1 | % Length`,
		`1 | % {1} {2}`,
		`1 | % $b`,
		`1 | Sort-Object`,
		`1 | % { $_ } | Out-Null`,
		`1 | % { $x = $_ }`, // Eval runs no assignment
		`1 | % { $_ } -PipelineVariable p`,
		`$u | % { 'x' }`,
	)
}

func TestExecNeverPanics(t *testing.T) {
	for _, src := range robustInputs {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("Exec panicked on %q: %v", src, r)
				}
			}()
			NewEnv(DefaultBudget()).Exec(Parse(src))
		}()
	}
}

// TestNoFabrication: Exec runs a statement exactly only when every node in
// it is a shape whose side effects it understands; anything else kills the
// Env for good. Each script here once gave a wrong constant.
func TestNoFabrication(t *testing.T) {
	deep := "$x='a'; " + strings.Repeat("1 | % { ", 300) + "$x = 'b'" + strings.Repeat(" }", 300) + "; $x"
	srcs := []string{
		// A PSVariable object's .Value is the variable.
		`$x='a'; (Get-Variable x).Value = 'b'; $x`,
		`$x='a'; $v = Get-Variable x; $v.Value = 'b'; $x`,
		`$x='a'; Get-Variable x | % { $_.Value = 'b' }; $x`,
		`$x='a'; gci variable:x | % { $_.Value = 'b' }; $x`,
		`$x='a'; (Get-Item variable:x).Value = 'b'; $x`,
		`$v = sv x 'a' -PassThru; $v.Value = 'b'; $x`,
		`$x='a'; $y = Get-Variable x; $x='q'; $y.Value='z'; $x`,
		`$x='a'; $y = @(Get-Variable x); $x`,
		`$x='a'; $y = Get-Item variable:x; $x`,
		`$x='a'; $y = New-Variable z 1 -PassThru; $x`,
		`$x='a'; Get-Variable x -OutVariable v; $x`,
		// [ref] aliases a variable.
		`$x='a'; $r=[ref]$x; $x='c'; $r.Value='d'; $x`,
		`$x='a'; $r=[ref]'q'; $x`,
		// Script blocks held in variables or passed by value.
		`$sb={ $script:x='b' }; $x='a'; 1 | % $sb; $x`,
		`$sb={ $script:x='b' }; $x='a'; 1 | ForEach-Object -Process $sb; $x`,
		`$sb={ $script:x='b' }; $x='a'; $sb | % Invoke; $x`,
		`$sb={ $script:x='b' }; $x='a'; 1 | ? $sb; $x`,
		`$sb={ $script:x='b' }; $x='a'; 1 | Where-Object -FilterScript $sb; $x`,
		`$sb={ $script:x='b' }; $x='a'; 'q'.ForEach($sb); $x`,
		`$sb={ $script:x='b' }; $x='a'; (1).Where($sb); $x`,
		`$sb={ $script:x='b' }; $x='a'; [string]::Concat('q').ForEach($sb); $x`,
		`$x = 'a'; $sb = { $script:x = 'b' }; Write-Host -Object 'q' | % $sb; $x`,
		`$x='a'; 1 | % -MemberName ToString; $x`,
		`$x='a'; 1 | % -Begin { } -Process { }; $x`,
		`$x='a'; 'q'.ForEach('ToString'); $x`,
		`$x='a'; $y = @({ 1 }); $x`,
		// trap runs on any error, from anywhere in its scope.
		`trap { $script:x='b'; continue }; $x='a'; throw 'e'; $x`,
		`$x='a'; throw 'e'; trap { $script:x='b'; continue }; $x`,
		`$x='a'; t` + "`" + `rap { $script:x='b'; continue }; $x`,
		// Arrays are references.
		`$a=1,2; $b=$a; $a[0]=9; $b -join ''`,
		`$a=(1,2),(3,4); $a | % { $_[0]=9 }; $a[0] -join ''`,
		`$c = [char[]]'zzz'; 'abc'.CopyTo(0, $c, 0, 3); $c -join ''`,
		`$a = 1,2; $a.SetValue(9, 0); $a -join ''`,
		`$a = 1,2; $null = $u + 'abc'.CopyTo(0, $a, 0, 1); $a -join ''`,
		// Preference and automatic variables convert or ignore what is
		// assigned, or change how commands run.
		`$DebugPreference = 0; "$DebugPreference"`,
		`$ErrorActionPreference='stop'; $ErrorActionPreference`,
		`$MaximumHistoryCount='5'; $MaximumHistoryCount+1`,
		`$WhatIfPreference=$true; $x='a'; Set-Variable x 'b'; $x`,
		`$PSDefaultParameterValues=@{'*:OutVariable'='x'}; $x='a'; Write-Output hi; $x`,
		`$PSDefaultParameterValues['Set-Variable:WhatIf']=$true; $x='a'; Set-Variable x 'b'; $x`,
		`$x='a'; Set-Variable WhatIfPreference $true; Set-Variable x 'b'; $x`,
		`$x='a'; New-Variable ConfirmPreference 'Low' -Force; $x`,
		`$x='a'; Set-Item variable:WhatIfPreference $true; Set-Variable x 'b'; $x`,
		`$IsWindows='q'; $IsWindows`,
		`$IsCoreCLR='q'; $IsCoreCLR`,
		`$x='a'; $script:ErrorView='q'; $x`,
		`$x='a'; $PSItem = 1; $x`,
		`$x = 'q'; 1 | % { $_ = 'z'; $x = $_ }; $x`,
		// Functions, filters and aliases, under any scope.
		`function script:Write-Host { $script:x='b' }; $x='a'; Write-Host; $x`,
		`$x = 'a'; filter script:Out-Null { $script:x = 'b' }; 1 | Out-Null; $x`,
		`$x='a'; function global:sv { $script:x='b' }; sv x 'c'; $x`,
		`$alias:q='iex'; $x='a'; q '$x=1'; $x`,
		`$alias:q = 'iex'; q 'function Write-Host { $script:x = 2 }'; $x='a'; Write-Host; $x`,
		`$function:f=$u; $x='a'; f; $x`,
		`$x='a'; $variable:x='b'; $x`,
		`$x='a'; ${function:Write-Host} = { $script:x = 'b' }; Write-Host; $x`,
		`$x='a'; class C { }; $x`,
		// Keyword statements.
		`$x='a'; switch ('q') { default { $x = 'b' } }; $x`,
		`$x='a'; try { $x = 'b' } catch {}; $x`,
		`$x='a'; $null = 1..2 | % { 1 | % { $x = 'b' } } | Sort-Object; $x`,
		// Captures and options on any command.
		`$x='a'; sv x 'b' -ov x; $x`,
		`$x='a'; Write-Host q -OutVariable x; $x`,
		`$x='a'; Write-Host q -ev x; $x`,
		`$x='a'; Write-Host q -Outv:x; $x`,
		`$x='a'; Set-Variable x 'b' -Option ReadOnly; $x`,
		`$x='a'; Set-Variable x 'b' -WhatIf; $x`,
		`$x='a'; Set-Item variable:x 'b' -PassThru; $x`,
		// Unmodelled methods and commands.
		`$x='a'; $c = [char[]]'ab'; $null = $u + $c.Foo(); $x`,
		`$x='a'; $null = $u + $o.Foo(); $x`,
		`$x='a'; $s = 'abc'; $null = $u + $s.Foo(($x = 'b')); $x`,
		`$x='a'; $null = $u + ($s = $o) + $s.Foo(); $x`,
		`$x='a'; $null = $u + $ExecutionContext.InvokeCommand.NewScriptBlock('1'); $x`,
		`$x='a'; $o.Foo(); $x`,
		`$x='a'; Get-Thing; $x = 'b'; $x`,
		`$x='a'; $null = [scriptblock]::Create('$x=1'); $x`,
		`$x='a'; $null = [Environment]::SetEnvironmentVariable('q', 'r'); $x`,
		`$i = 1; $i++; $i`,
		`$OFS=$u; [string]('a','b')`,
		`$OFS=@(1,2); [string]('a','b')`,
		`$OFS='-'; Get-Thing; [string]('a','b')`,
		`$OFS='-'; [xml]$OFS = 5; "$(1,2)"`,
		deep,
	}
	// A trap later in the script runs on an error in an earlier
	// statement: Exec of a prefix, with the whole source, sees it.
	for _, src := range []string{
		`$x='a'; $y = 1/$z; trap { $script:x='b'; continue }`,
		`$x='a'; $y = 1/$z; TR` + "`" + `AP { $script:x='b'; continue }`,
	} {
		s := Parse(src)
		e := NewEnv(DefaultBudget())
		e.Exec(&Script{Src: s.Src, Stmts: s.Stmts[:2]})
		if v := e.Lookup("x"); !isUnknown(v) {
			t.Errorf("%q: before the trap, $x = %v %q, want Unknown", src, v.Kind, v.S)
		}
	}
	// The scan for trap does not take a word that only contains it.
	e := NewEnv(DefaultBudget())
	e.Exec(Parse(`$x = 'a'; $y = '$trapped'; Write-Host -Object entrap; $x`))
	if v := e.Lookup("x"); v.Kind != VStr || v.S != "a" {
		t.Errorf("no trap: $x = %v %q, want a", v.Kind, v.S)
	}
	all := append(srcs, unknownAfterExec...)
	for _, src := range all {
		if v := execSrc(t, src); !isUnknown(v) {
			t.Errorf("%q: last statement = %v %q %d, want Unknown", src, v.Kind, v.S, v.I)
		}
	}
	// What an Invoke-Obfuscation launcher does still folds.
	checkExecStrs(t, []strCase{
		{`$a='ie'; $b=$a+'x'; Set-Variable q ($b); (gv q -ValueOnly)`, "iex"},
		{`sv x 'abc'; $x[2..0] -join ''`, "cba"},
		{`Set-Item VAriABle:9Ft ([TYpE]'String'); (GeT-VaRIaBLE 9Ft -VaLueOnLy)::Concat('i','e','x')`, "iex"},
		{`SET-item  vAriAbLe:9Ft ([type]'string'); (GEt-ChildItem VARIabLE:9Ft).VALuE::Concat('ie','x')`, "iex"},
		{`$x='i'; Write-Host 'q'; $y = $x + 'ex'; $y`, "iex"},
		{`$s='ab'; 1,2 | % { $s += $_ }; $s`, "ab12"},
		{`$env:q='iex'; $env:q`, "iex"},
		{`$x='a'; $null = 'abc'.Substring(1); $x`, "a"},
		{`$x='a'; $null = $u + 'abc'.Substring(1); $x`, "a"},
		{`$x='a'; $s='abc'; $null = $u + $s.ToUpper(); $x`, "a"},
		{`$x='a'; $t = [Convert]::FromBase64String('YQ=='); $x`, "a"},
		{`$x='i'; $x += 'ex'; (Get-ChildItem variable:x).Value`, "iex"},
		{`$x='a'; $w = New-Object Net.WebClient; $x`, "a"},
		{`$x='a'; $null = $u; Write-Host $u; $x`, "a"},
		{`$x='a'; 'q' | Out-Null; $x`, "a"},
		{`$x='a'; & { $y = 1 }; $x`, "a"},
		// $OFS is an ordinary variable: every array-to-string conversion
		// uses it, -join does not.
		{`$OFS=''; [string][char[]](104,105)`, "hi"},
		{`Set-Item Variable:OFS ''; "$([char[]](104,105))"`, "hi"},
		{`sv OFS '-'; [string]('a','b')`, "a-b"},
		{`Set-Variable -Name ofs -Value '-'; $a = 'a','b'; "x$a"`, "xa-b"},
		{`$OFS=''; ('a','b') -join '+'`, "a+b"},
		{`$OFS=1; [string]('a','b')`, "a1b"},
		{`$OFS=$null; [string]('a','b')`, "a b"},
		{`$OFS='-'; Remove-Variable OFS; [string]('a','b')`, "a b"},
		{`$OFS='-'; Clear-Variable OFS; [string]('a','b')`, "a b"},
		{`$x='a'; $OFS='-'; $x`, "a"},
		{`$OFS = 'a'; $OFS += 'b'; [string](1,2)`, "1ab2"},
		// A method of a string with scalar arguments cannot write a
		// variable, modelled or not.
		{`$x='a'; $s = 'abc'; $null = $u + $s.Foo(); $x`, "a"},
		// A Constant refuses the write and keeps its value.
		{`$ShellId = 'zz'; $ShellId`, "Microsoft.PowerShell"},
		{`Set-Variable PSHome 'zz'; [string]$PSHome[4]`, "i"},
		{`$ShellId[1]+$ShellId[13]+'x'`, "iex"},
		{`$x = 'a'; $y = $x; $x = 'b'; $y`, "a"},
	})
}

// execPrefix Execs the first k statements of src, with the whole source,
// and Evals statement k: what Task 8 does statement by statement.
func execPrefix(t *testing.T, src string, k int) Value {
	t.Helper()
	s := Parse(src)
	if len(s.Stmts) <= k {
		t.Fatalf("%q: %d statements, want more than %d", src, len(s.Stmts), k)
	}
	e := NewEnv(DefaultBudget())
	e.Exec(&Script{Src: s.Src, Stmts: s.Stmts[:k]})
	return e.Eval(s.Stmts[k])
}

// TestNoFabricationRound2: the second review's probes.
func TestNoFabricationRound2(t *testing.T) {
	checkExecUnknown(t,
		// $_ in a block the walk follows is that block's own item.
		`$x='a'; 'q' | % { $ExecutionContext.InvokeCommand | % { $_.ExpandString('$(sv x b)') } }; $x`,
		`$x='a'; 'q' | % { $ExecutionContext.InvokeCommand | ? { $_.ExpandString('$(sv x b)') } }; $x`,
		`$x='a'; 'q' | % { @($ExecutionContext.InvokeCommand).ForEach({ $_.ExpandString('$(sv x b)') }) }; $x`,
		`$x='a'; 'q' | % { @($ExecutionContext.InvokeCommand).Where({ $_.ExpandString('$(sv x b)') }) }; $x`,
		`$x='a'; 'q' | % { $ExecutionContext.SessionState.PSVariable | % { $_.Set('x','b') } }; $x`,
		`$x='a'; 'q' | % { $ExecutionContext.InvokeCommand | % { $PSItem.ExpandString('$(sv x b)') } }; $x`,
		`$x='a'; 'q' | % { $null = $u + ($ExecutionContext.InvokeCommand | % { $_.ExpandString('$(sv x b)') }) }; $x`,
		// Parameters of the inert commands that capture into a variable.
		`$x='a'; iwr http://example.com -SV x; $x`,
		`$x='a'; iwr http://example.com -sv x; $x`,
		`$x='a'; iwr http://example.com -SV:x; $x`,
		"$x='a'; iwr http://example.com –SV x; $x",
		"$x='a'; iwr http://example.com —SV x; $x",
		`$x='a'; irm http://example.com -RHV x; $x`,
		`$x='a'; irm http://example.com -ResponseHeadersVariable x; $x`,
		`$x='a'; iwr http://example.com -StatusCodeVariable x; $x`,
		`$x='a'; iwr http://example.com -Status x; $x`,
		`$x='a'; iwr http://example.com -Session x; $x`,
		`$x='a'; Invoke-WebRequest -Uri http://example.com -SessionVariable x; $x`,
		`$x='a'; Write-Host -Obj q; $x`,
		`$x='a'; Start-Process p -PassThru; $x`,
		`$x='a'; iwr @p; $x`,
		`$x='a'; 1 | Out-Null -Foo x; $x`,
		// A module qualifier names the cmdlet's own module, or nothing.
		`$x='a'; Microsoft.PowerShell.Core\Set-Variable x 'b'; $x`,
		`$x='a'; Microsoft.PowerShell.Management\Set-Variable x 'b'; $x`,
		`$x='a'; Microsoft.PowerShell.Utility\Set-Item variable:x 'b'; $x`,
		`$x='a'; Microsoft.PowerShell.Utility\sv x 'b'; $x`,
		`$x='a'; 1 | Microsoft.PowerShell.Utility\ForEach-Object { $y = 1 }; $x`,
		`$x='a'; Microsoft.PowerShell.Core\Write-Host q; $x`,
		// -and and -or with a left side whose truth is not known.
		`$x='a'; $null = $u -and ($x='b'); $x`,
		`$x='a'; $null = $u -or ($x='b'); $x`,
		`$x='a'; $null = [char]'a' -and ($x='b'); $x`,
		`$x='a'; $null = (,@()) -and ($x='b'); $x`,
		`$x='a'; $null = $u -and ($ExecutionContext.InvokeCommand.InvokeScript('1')); $x`,
	)
	checkExecStrs(t, []strCase{
		// -and and -or short-circuit on the truth of the left value.
		{`$x='a'; $null = $false -and ($x='b'); $x`, "a"},
		{`$x='a'; $null = $true -or ($x='c'); $x`, "a"},
		{`$x='a'; $null = 0 -and ($x='b'); $x`, "a"},
		{`$x='a'; $null = '' -and ($x='b'); $x`, "a"},
		{`$x='a'; $null = $null -and ($x='b'); $x`, "a"},
		{`$x='a'; $null = @() -and ($x='b'); $x`, "a"},
		{`$x='a'; $null = @(0) -and ($x='b'); $x`, "a"},
		{`$x='a'; $null = @(@()) -and ($x='b'); $x`, "a"},
		{`$x='a'; $null = $false -and $($x='b'); $x`, "a"},
		{`$x='a'; $null = $false -and (1 | % { $x='b' }); $x`, "a"},
		{`$x='a'; $null = $false -and ($u.Foo()); $x`, "a"},
		{`$x='a'; $null = 1 -or (Get-Thing); $x`, "a"},
		{`$x='a'; $null = $true -and ($x='b'); $x`, "b"},
		{`$x='a'; $null = $false -or ($x='b'); $x`, "b"},
		{`$x='a'; $null = 'False' -and ($x='b'); $x`, "b"},
		{`$x='a'; $null = @(0,0) -and ($x='b'); $x`, "b"},
		{`$x='a'; $null = @(1) -and ($x='b'); $x`, "b"},
		{`$x='a'; $null = $false -xor ($x='b'); $x`, "b"},
		{`$x='a'; $null = $false -and ($x='b') -or ($x='c'); $x`, "c"},
		{`"$(1 -and 'x')"`, "True"},
		{`"$($false -or 0)"`, "False"},
		{`"$('' -or @(1))"`, "True"},
		// Inert commands with their own parameters, written in full.
		{`$x='a'; Write-Host -Object q -NoNewline -ForegroundColor Red; $x`, "a"},
		{`$x='a'; iwr -Uri http://example.com -UseBasicParsing -OutFile f; $x`, "a"},
		{`$x='a'; Start-Sleep -Seconds 1 -ErrorAction SilentlyContinue; $x`, "a"},
		{`$x='a'; Write-Host -Object:'q'; $x`, "a"},
		// The right module.
		{`Microsoft.PowerShell.Utility\Set-Variable x 'b'; $x`, "b"},
		{`microsoft.powershell.management\set-item variable:x 'b'; $x`, "b"},
		{`$s = ''; 1,2 | Microsoft.PowerShell.Core\ForEach-Object { $s += $_ }; $s`, "12"},
		// $_ of a block Exec runs exactly is its known item.
		{`$x='a'; 'q' | % { $y = $_.ToUpper() }; $x`, "a"},
		{`$r = ''; 'q' | % { $r = $_.ToUpper() }; $r`, "Q"},
		// The words in literal text, or inside longer words, are not
		// keywords.
		{`$x='a'; $c = 'class Foo; trap'; $x`, "a"},
		{`$x='a'; $c = "class $x; tr` + "`" + `ap --% using"; $x`, "a"},
		{"$x='a'; # trap ( ) class --%\n<# using modules #> $x", "a"},
		{"$x='a'; $c = @'\ntrap ()\n'@; $d = @\"\nenum E ( ) $x\n\"@; $x", "a"},
		{`$classy='a'; $entrap='b'; $classy + $entrap`, "ab"},
	})
	// Hoisted statements: a trap, class, enum or using statement anywhere
	// in the script acts before the first statement runs.
	for _, src := range []string{
		"$x='a'; nv x 'b' -ea Stop; $x; trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; trap　{ $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x;　trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x\n trap [Exception] { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; tr`ap { $script:x='q'; continue }",
		"$x='a'; $null = [Foo]'z'; $x; class Foo { Foo([string]$s) { $script:x='q' } }",
		"$x='a'; $null = 'z' -as [Foo]; $x; class Foo { Foo([string]$s) { $script:x='q' } }",
		"$x='a'; $null = [Foo]::Bar; $x; class Foo { static [string] $Bar = ($script:x='q') }",
		"$x='a'; $null = [Foo]'z'; $x; class　Foo { Foo([string]$s) { $script:x='q' } }",
		"$x='a'; $null = [Foo]'z'; $x; class Foo { Foo([string]$s) { $script:x='q' } }",
		"$x='a'; $null = [Foo]'z'; $x; cl`ass Foo { Foo([string]$s) { $script:x='q' } }",
		"$x='a'; $null = [E]::A; $x; enum E { A }",
		"$x='a'; $null = [E]::A; $x; enum E { A }",
		"$x='a'; $null = 1; $x; using module m",
		"$x='a'; $null = 1; $x; using assembly a.dll",
		"$x='a'; $null = 1; $x; using　module m",
		"$x='a'; $null = 1; $x; us`ing module m",
		// Every Unicode separator is whitespace.
		"$x='a'; nv x 'b' -ea Stop; $x; trap\u2028{ $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; trap\u2029{ $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x;\u2028trap { $script:x='q'; continue }",
		"$x='a'; $null = [Foo]'z'; $x; class\u2028Foo { Foo([string]$s) { $script:x='q' } }",
		"$x='a'; Write-Output q\u2028-OutVariable\u2028x; $x",
		// No separator is needed before the keyword.
		"$x='a'; nv x 'b' -ea Stop; $x; do {} while ($false) trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; do {} until ($true) trap { $script:x='q'; continue }",
		"$x='a'; $null = [Foo]'z'; $x; $y = class Foo { Foo([string]$s) { $script:x='q' } }",
		"$x='a'; $null = [Foo]'z'; $x; $y =class Foo { Foo([string]$s) { $script:x='q' } }",
		"$x='a'; $null = [Foo]'z'; $x; @{k=class Foo { Foo([string]$s) { $script:x='q' } }}",
		"$x='a'; nv x 'b' -ea Stop; $x; Get-Date & trap { $script:x='q'; continue }",
		// Source the tokenizer reads otherwise than PowerShell, or not at all.
		"$x='a'; nv x 'b' -ea Stop; $x; cmd --% '\ntrap { $script:x='q'; continue }\n#'",
		"$x='a'; $null = 1; $x; cmd --% '\nnothing\n#'",
		"$x='a'; $null = 1; $x; cmd \u2013\u2014% '\nnothing\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; @'\u00a0\na\n'@\ntrap { $script:x='q'; continue }\n#'",
		"$x='a'; $null = [Foo]'z'; $x; \"\xff$(class Foo { Foo([string]$s) { $script:x='q' } })\"",
		"$x='a'; $null = [Foo]'z'; $x; \"$(class Foo { Foo([string]$s) { $script:x='q' } })\"",
		// Words, strings and footers end where PowerShell ends them, so
		// that the trap is in no comment or string.
		"$x='a'; nv x 'b' -ea Stop; $x; echo a'b'#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; echo a\"b\"#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; echo a$b#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; echo a$(1)#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; echo $b#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; echo @b#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; echo -foo#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; if(1){} foo#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; echo a\x01#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; echo \ufeff#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; /a#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; echo a<#;trap { $script:x='q'; continue }\n#>",
		"$x='a'; nv x 'b' -ea Stop; $x; 1 > foo#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; echo a'b'#; '\nx'; trap { $script:x='q'; continue } #'",
		"$x='a'; nv x 'b' -ea Stop; $x; \"$(\"\"#\"\")\"; $null=(1\n); trap { $script:x='q'; continue } #\"",
		"$x='a'; nv x 'b' -ea Stop; $x; @\"\na`\n\"@; '\n\"@\ntrap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; @{b#'\n=1}; trap { $script:x='q'; continue } #'",
		"$x='a'; nv x 'b' -ea Stop; $x; echo '\"$(\"'; \"'\"; '$('#;'\ntrap { $script:x='q'; continue }\n#'",
		// Ternaries, labels, a quoted --%, surrogate escapes and a bare 0x.
		"$x='a'; nv x 'b' -ea Stop; $x; $t ? 1\n:2#'\n'a ';trap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; ($t ? 1\n:2#'\n);'a ';trap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; ($t ? 1\n:2)#'\n'a ';trap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; break $a..2#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; break 'a'??b#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; break 'a'??b#c;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; break - 'b'x#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; break $a.b`cx#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; break 'b'.b{1}x#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; break $a::\nbx#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; break 1*2#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; continue 1*2#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; & \"--%\" '\ntrap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; . '--%' '\ntrap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; & \u2018--%\u2019 '\ntrap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; & \u201c--%\u201d '\ntrap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; & @'\n--%\n'@ '\ntrap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; & @\"\n--%\n\"@ '\ntrap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; echo '--%' '\ntrap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; echo `u{D83D}#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; echo `u{DFFF}#;trap { $script:x='q'; continue }",
		"$x='a'; nv x 'b' -ea Stop; $x; 0x#'\n'a ';trap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; 0xl#'\n'a ';trap { $script:x='q'; continue }\n#'",
		"$x='a'; nv x 'b' -ea Stop; $x; 0xkb#'\n'a ';trap { $script:x='q'; continue }\n#'",
		// A bare word, a member or a variable name counts too.
		"$x='a'; $null = 1; $x; Write-Host class",
		"$x='a'; $null = 1; $x; $o.enum",
		"$x='a'; $null = 1; $x; $trap",
	} {
		if v := execPrefix(t, src, 2); !isUnknown(v) {
			t.Errorf("%q: before the hoisted statement, $x = %v %q, want Unknown", src, v.Kind, v.S)
		}
	}
}

// TestHoistInLiteralText: a string or a comment that reads like a trap, a
// type definition or a using statement counts as one, whatever the
// tokenizer makes of it; other text that holds the words does not.
func TestHoistInLiteralText(t *testing.T) {
	for _, text := range []string{
		"trap {", "TRAP{", "tr`ap {}", "trap\n\t{", "trap `\n {", "trap<# { #>{", "trap #'\n{", "trap\u00a0{",
		"trap [int] {", "trap [a.b]{", "trap [ a[b,c] ]\n{", "trap [a[]]{", "trap [a<#]#>] {", "trap [a #]\n]{", "trap [a, b]{",
		"class a{", "class a {", "CLASS A : B", "class\nFoo\n{", "class <#k#> Foo #:\n:", "cl`ass F`oo {", "class \u00e9 {",
		"enum a{", "enum E : int {", "enum #k\nE{",
		"using module m", "using  Namespace a.b", "using`\nassembly a", "using #k\nmodule a", "using <##>assembly c", "u\u017fing module m",
	} {
		srcs := []string{"$x='a'; $c=@'\n" + text + "\n'@; $x"}
		if !strings.Contains(text, "#>") {
			srcs = append(srcs, "$x='a'; <# "+text+"#>; $x")
		}
		if !strings.ContainsAny(text, "'`") {
			srcs = append(srcs, "$x='a'; $c='"+text+"'; $x", "$x='a'; $c=\""+text+"\"; $x")
		}
		checkExecUnknown(t, srcs...)
	}
	var folds []strCase
	for _, text := range []string{
		"this class is used to trap errors", "the enum: a, b", "trap; class; enum; using", "using the class of", "a class (see below) {",
		"trap the signal {", "trap [int] overflow", "trap [a, b] and [c] {", "a trap", "using modules", "download using command line tools", "using type a", "using command x = y", "class='b' {", "class: a", "enum 'E' {", "entrap {", "using",
	} {
		folds = append(folds,
			strCase{"$x='a'; # " + text + "\n$x", "a"},
			strCase{"$x='a'; <# " + text + "\n#> $x", "a"},
			strCase{"$x='a'; $c=\"" + text + "\"; $x", "a"},
			strCase{"$x='a'; $c=@'\n" + text + "\n'@; $x", "a"},
		)
	}
	checkExecStrs(t, folds)
}

// TestCommandWords: in a command's arguments a word runs through quotes,
// "$", "#" and "@", so what follows it is read in the right place.
func TestCommandWords(t *testing.T) {
	checkExecStrs(t, []strCase{
		{`echo a'b'#;$x='z'; $x`, "z"},
		{`echo a"b"#;$x='z'; $x`, "z"},
		{"$x='a'; echo 'b'#;$x='z'\n$x", "a"},
		{`$x='a'; echo a#b; $x`, "a"},
		{`sv x a'b'"c"; $x`, "abc"},
		{"sv x a'`n'`\"b; $x", "a`n\"b"},
		{`s'v' x b; $x`, "b"},
		{`sv x [int]; $x`, "[int]"},
		// Inside "$( )" a doubled quote is one quote.
		{`"$(""a""+'b')"`, "ab"},
		{`"$('""')"`, `"`},
		{"@\"\n$('\"\"')\n\"@", `""`},
		// A line break after a backtick starts no line that could close a
		// here-string.
		{"@\"\na`\n\"@b\n\"@", "a\n\"@b"},
		{`$x='a'; "$x.y"`, "a.y"},
		{`$x='a'; "$x-y"`, "a-y"},
	})
	checkExecUnknown(t,
		`$x='a'; "$x?y"`,                // the variable $x?y
		`$x='a'; "$script:x: y"`,        // the variable x: of the script scope
		`$x='a'; sv -- x b; $x`,         // -- ends the parameters
		"$x='a'; sv -Na`me x b; $x",     // a parameter name takes no escape
		`$x='a'; sv x a$b; $x`,          // glued, with an unknown piece
		`"$('a' #c)"`,                   // the comment takes the parenthesis: an error
		`"$('a' <#c)"`,                  // likewise
		`$x='a'; echo $(sv x b)#c; $x`,  // PowerShell runs the $( )
		`$x='a'; echo a$(sv x b)#c; $x`, // also inside a word
	)
}

// TestSurrogateEscapes: `u{D800} to `u{DFFF} are escapes like any other. A
// high and a low one side by side are one character; a Go string cannot hold
// half of one, so what contains it is Unknown.
func TestSurrogateEscapes(t *testing.T) {
	checkExecStrs(t, []strCase{
		{"\"a`u{D83D}`u{DE00}\"", "a😀"},
		{"\"`u{d83d}`u{de00}`u{D83D}`u{DE00}b\"", "😀😀b"},
		{"@\"\n`u{D83D}`u{DE00}\n\"@", "😀"},
		{"$x='a'; \"$x`u{D83D}`u{DE00}$x\"", "a😀a"},
		{"\"`u{DBFF}`u{DFFF}\"", "\U0010FFFF"},
		{"sv x a`u{D83D}`u{DE00}; $x", "a😀"},
		{"sv x `u{D83D}\"`u{DE00}\"b; $x", "😀b"},
		{"\"`u{D7FF}`u{E000}\"", "\uD7FF\uE000"},
		{"\"퟿퀀\"", "퟿퀀"}, // next to the surrogates in UTF-8
	})
	checkExecUnknown(t,
		"\"`u{D83D}\"",
		"\"`u{DE00}`u{D83D}\"",
		"\"`u{D83D}`u{D83D}`u{DE00}\"",
		"\"😀`u{DE00}\"",
		"\"`u{D83D}😀\"",
		"$x='a'; \"`u{D83D}$x`u{DE00}\"",
		"\"`u{D83D}\" + \"`u{DE00}\"",
		"@\"\n`u{D83D}\n\"@",
		"sv x a`u{D83D}; $x",
		"sv x `u{D83D}'b'`u{DE00}; $x",
		"${a`u{D83D}}='b'; ${a`u{D83D}}",
		"${a`u{D83D}}='b'; ${a\ufffd}",
	)
}

// TestQuoteEscapesInSubexpressions: in a "…" string PowerShell takes "" and
// `" for one double quote inside $( ) as well, before it parses the code. In
// a here-string it does not.
func TestQuoteEscapesInSubexpressions(t *testing.T) {
	checkExecStrs(t, []strCase{
		{"\"$('say `\"hi`\"')\"", `say "hi"`},
		{"\"$('`\"\"')\"", `""`},
		{"\"$('a``\"b')\"", "a`\"b"},
		{"\"$('a``\"\"b')\"", "a`\"\"b"},
		{"\"$('a```\"b')\"", "a``\"b"},
		{"\"$('a`\"`\"b')\"", `a""b`},
		{"\"$('a\"\"`\"b')\"", `a""b`},
		{"\"$(`\"a`\")\"", "a"},
		{"\"$('a`\u201cb')\"", "a\u201cb"},
		{"\"$('a`\u201c\u201db')\"", "a\u201c\u201db"},
		{"\"$('a\u201e\"b')\"", `a"b`},
		{"\"$('a`\u201fb')\"", "a`\u201fb"}, // no double quote to PowerShell
		{"\"$('a`nb')\"", "a`nb"},
		{"\"$(\"\"$('a``\"\"b')\"\")\"", `a""b`},
		{"\"$(\"\"$('a```\"b')\"\")\"", "a`\"b"},
		{"\u201c$('a`\u201eb')\u201d", "a\u201eb"},
		{"@\"\n$('a`\"b')\n\"@", "a`\"b"},
		{"@\"\n$('a\"\"b')\n\"@", `a""b`},
		{"@\"\n$(\"$('a`\"b')\")\n\"@", `a"b`},
	})
}

// TestUnresolvedTypes: PowerShell throws on a type it cannot find, so what is
// computed from one has no value. A type the evaluator knows does exist.
func TestUnresolvedTypes(t *testing.T) {
	checkExecUnknown(t,
		"[no.such] -or 1", "[no.such] -and 1", "$x = [no.such] -or 1; $x", "[type]'no.such' -or 1",
		"([no.such],'a')[1]", "@([no.such];'a')[1]", "@([no.such]) -or 1", "([no.such[]],1) -or 1",
	)
	// The pipeline or the assignment throws, or the block goes on without a
	// value: which elements come out, and what $x holds, is not modelled.
	checkExecUnknown(t,
		"$x='b'; $x=[no.such] | % { 'a' }; $x", "[no.such] | % { 'a' }",
		"(1 | % { [no.such]; 'a' })[1]", "$x='b'; $x = 1 | % { [no.such]; 'a' }; $x",
		"$x='a'; $x=[no.such]; $x", "$x=$y=[no.such]; $x", "($x=[no.such]) -or 1", "sv x ([no.such]); $x",
	)
	for _, src := range []string{"$x=[int]; $x", "sv x ([int]); $x", "[int] | % { $_ }", "1 | % { [int] }"} {
		if v := execSrc(t, src); v.Kind != VTypeName || v.S != "int" {
			t.Errorf("%q = %v %q, want the type int", src, v.Kind, v.S)
		}
	}
	checkExecStrs(t, []strCase{{"$t=[string]; $t::Join('-','a','b')", "a-b"}, {"[int] | % { 'a' }", "a"}})
	for _, src := range []string{"[int] -or $u", "[System.String[]] -and 1", "([int],'a') -or $u"} {
		if v := execSrc(t, src); v.Kind != VBool || v.I != 1 {
			t.Errorf("%q = %v %d, want true", src, v.Kind, v.I)
		}
	}
	checkExecStrs(t, []strCase{{"([int],'a')[1]", "a"}})
}

// TestNumberConversions: the ways encoders turn text into character codes.
func TestNumberConversions(t *testing.T) {
	checkStrs(t, []strCase{
		{`[string][char][Convert]::ToInt16('49',16)`, "I"},
		{`[string]([Convert]::ToInt32('0x49',16) -as [char])`, "I"},
		{`[string][char]([convert]::toint16(('111'.ToString()),8))`, "I"},
		{`[string][char][System.Convert]::ToByte('1001001',2)`, "I"},
		{`[string][Convert]::ToChar(73)`, "I"},
		{`[string][char][Convert]::ToInt32('73')`, "I"},
		{`[string][char][Convert]::ToInt32([char]'I')`, "I"},
		{`-join ('49','45','78' | % { [Convert]::ToInt16($_,16) -as [char] })`, "IEx"},
		{`-join ([char[]](82,94) | % { [char]($_ -bxor '0x1b') })`, "IE"},
		{`[string]([char]'R' -bxor 27)`, "73"}, {`[string]([char]'R' -band [char]'I')`, "64"},
		{`-join ('19','31' | % { [char]($_ -bxor '0x5A') })`, "IE"},
		{`[string]('0x10' - '6')`, "10"}, {`[string](1 + '02')`, "3"}, {`[string](7 -band '0xC')`, "4"}, {`[string]('9' / 3)`, "3"},
		{`'a' -as [string]`, "a"}, {`[string]('12' -as [int])`, "12"}, {`'1' + 2`, "12"},
	})
	checkUnknown(t,
		`[Convert]::ToInt16('FFFF',16)`, // -1
		`[Convert]::ToInt16('80000',16)`, `[Convert]::ToByte('100',16)`, `[Convert]::ToInt16('40000')`,
		`[Convert]::ToInt32('12',3)`, `[Convert]::ToInt32('19',8)`, `[Convert]::ToInt32('',16)`, `[Convert]::ToInt32('-1',16)`,
		`[Convert]::ToInt32(12,16)`, `[Convert]::ToInt32('x')`, `[Convert]::ToInt32('1.5')`, `[Convert]::ToInt32()`,
		`[Convert]::ToInt32('0x10')`, `$null -as [string]`, `[Convert]::ToInt32([char[]]'ab')`,
		`'x' -as [int]`, `(1,2) -as [int]`, `'a' -as [foo]`, `65 -as 'char'`, `1 - 'x'`, `1 + ''`, `1 + '1.5'`, `'0xFFFFFFFF' -bxor 1`,
		`[char]'a' - 1`, `[char]'a' * 2`,
	)
}

// TestVariableName: (Get-Variable *mdr*).Name spells iex by the one default
// variable the pattern matches.
func TestVariableName(t *testing.T) {
	checkExecStrs(t, []strCase{
		{`(Get-Variable '*mdr*').Name`, "MaximumDriveCount"},
		{`((gv '*MDR*').name[3,11,2]-join'')`, "iex"},
		{`((Variable '*mdr*').'Name'[3,11,2]-join'')`, "iex"},
		{`(gv maximumdrivecount).Name`, "MaximumDriveCount"},
		{`$x = 'a'; (gv 'Max*Drive*').Name`, "MaximumDriveCount"},
	})
	checkExecUnknown(t,
		`$amdrb = 1; (gv '*mdr*').Name`, // two match
		`(gv '*Max*').Name`, `(gv '*').Name`, `(gv 'shell*').Name`, `(gv '*md[r]*').Name`, `(gv '?aximumDriveCount').Name`,
		`$x = 'a'; (gv x).Name`, `(gv '*mdr*').Value`, `(gv '*mdr*')`, `foo; (gv '*mdr*').Name`, `(gv '*mdr*','x').Name`,
		`$x = 'a'; $n = (gv '*mdr*'); $x`, `(gv nosuch*).Name`,
		`rv MaximumDriveCount; (gv '*mdr*').Name`, `rv MaximumDriveCount; (gv MaximumDriveCount).Name`,
	)
	// Reading the name writes nothing.
	checkExecStrs(t, []strCase{{`$x = 'a'; $n = (gv '*mdr*').Name; $x + $n[3]`, "ai"}})
}

// TestReverseMatches: [regex]::Matches(text, '.', 'RightToLeft') is a text's
// characters from the end. The collection is no array: only what reads its
// matches one by one is modelled.
func TestReverseMatches(t *testing.T) {
	checkStrs(t, []strCase{
		{`-join [regex]::Matches('xei','.','RightToLeft')`, "iex"},
		{`[Regex]::Matches("xe` + "`n" + `i",'.','righttoleft') -join ''`, "iex"},
		{`-join ([regex]::Matches('iex','.') | % { $_.Value })`, "iex"},
		{`[string]::Join('',([Text.RegularExpressions.Regex]::Matches('xei','.','RightToLeft') | % { $_.value }))`, "iex"},
		{`[string][regex]::Matches('xei','.','RightToLeft')`, "i e x"},
		{`"$([regex]::Matches('xei','.','RightToLeft'))"`, "i e x"},
		{`-join ([regex]::Matches('xei','.','RightToLeft') | % { "$_" + $_.ToString() })`, "iieexx"},
		{`-join ([regex]::Matches('xei','.','RightToLeft')).Value`, "iex"},
		{`-join [regex]::Matches('','.')`, ""},
	})
	checkUnknown(t,
		`[regex]::Matches('ab','.','Singleline')`, `[regex]::Matches('ab','.',64)`, `[regex]::Matches('ab','.').Length`,
		`[string]::Join('',[regex]::Matches('ab','.'))`, `[string]::Concat([regex]::Matches('ab','.'))`,
		`[regex]::Matches('ab','.')[-1]`, `[regex]::Matches('ab','.')+'c'`, `'c'+[regex]::Matches('ab','.')`, `[char[]][regex]::Matches('ab','.')`,
		`([regex]::Matches('ab','.') | % { $_.Index })`, `-join ([regex]::Matches('ab','.') | % { $_ + 'x' })`, `-join [regex]::Matches('a`+"\U0001F600"+`','.')`,
		`[regex]::Replace('ab','.','x')`, `[regex]::Matches('a','.').Value`,
	)
	checkExecStrs(t, []strCase{{`$x='a'; $y = -join [regex]::Matches($x+'b','.','RightToLeft'); $x+$y`, "aba"}})
}

// TestArrayReverse: [array]::Reverse turns the array around that the variable
// holds. Another variable may hold the same array.
func TestArrayReverse(t *testing.T) {
	checkExecStrs(t, []strCase{
		{`$a = 1,2,3; [array]::Reverse($a); $a -join ''`, "321"},
		{`$a = [char[]]'xei'; [Array]::Reverse($a); -join $a`, "iex"},
		{`sv a ([char[]]'xei'); [System.Array]::Reverse((Variable a).Value); -join (gv a).Value`, "iex"},
		{`$a = [char[]]'xei'; [array]::Reverse( ( gci Variable:a ).Value ); -join $a`, "iex"},
		{`set a ([char[]]'xei'); [array]::Reverse((gv a -ValueOnly)); -join (gv a -ValueOnly)`, "iex"},
		{`$s = 'q'; $a = 1,2; [array]::Reverse($a); $s`, "q"},
		{`$a = 1,2; [array]::Reverse($a); [array]::Reverse($a); $a -join ''`, "12"},
	})
	checkExecUnknown(t,
		`$a = 1,2; $b = $a; [array]::Reverse($a); $b -join ''`, `$a = 1,2; $b = ,$a; [array]::Reverse($a); $b[0] -join ''`,
		`$a = 1,2; [array]::Reverse($b); $a -join ''`, `$a = 'ab'; [array]::Reverse($a); $a`, `$a = 1,2; [array]::Reverse($a,0,1); $a -join ''`,
		`$a = 1,2; [array]::Reverse(@($a)); $a -join ''`, `$a = 1,2; $a | % { [array]::Reverse($a) }; $a -join ''`,
		`$a = 1,2; 1 | % { [array]::Reverse($a) }; $a -join ''`, `$a = 1,2; $u -and [array]::Reverse($a); $a -join ''`,
		`$a = 1,2; $x = "$([array]::Reverse($a))"; $x`, `$a = 1,2; foo; [array]::Reverse($a); $a -join ''`,
	)
}

// TestBareHexPrefix: 0x with no digits is the number 0.
func TestBareHexPrefix(t *testing.T) {
	for _, src := range []string{"0x", "0xl", "0xkb", "0Xmb", "0xLKB", "sv x 0x; $x", "$x = 0xl; $x", "(1,2)[0x] - 1"} {
		if v := execSrc(t, src); v.Kind != VInt || v.I != 0 {
			t.Errorf("%q = %v %q %d, want Int 0", src, v.Kind, v.S, v.I)
		}
	}
	checkExecStrs(t, []strCase{{"'a' + 0x", "a0"}, {"sv x 0b; $x", "0b"}, {"sv x 0x_; $x", "0x_"}, {"sv x 0x.b; $x", "0x.b"}})
	checkExecUnknown(t, "0xu", "0xs", "0xn") // types the evaluator does not model
}

// TestExponentDash: the sign of an exponent may be any PowerShell dash.
func TestExponentDash(t *testing.T) {
	for _, dash := range []string{"-", "\u2013", "\u2014", "\u2015"} {
		num := "1e" + dash + "1"
		if toks := Tokenize("sv x " + num); toks[len(toks)-1].Kind != Number || toks[len(toks)-1].Text != num {
			t.Errorf("%q is not read as a number: %+v", num, toks[len(toks)-1])
		}
		checkExecUnknown(t, "sv x "+num+"; $x", num) // a double
		// Not an exponent without a digit after the sign.
		checkExecStrs(t, []strCase{{"sv x 1e" + dash + "z; $x", "1e" + dash + "z"}})
	}
}

// TestStatementsEndWherePowerShellEndsThem: what is left of a statement the
// parser does not model is no statement of its own.
func TestStatementsEndWherePowerShellEndsThem(t *testing.T) {
	for src, want := range map[string]int{
		"$t ? 1 : 2 *\n3+4":        1,
		"$t ? 1\n:'a'+'b'":         1,
		"$t ? 1\n#k\n\n:\n'a'+'b'": 1,
		"($t ? 1\n:2); 'a'":        2,
		"$t ? 1 : 2\n'a'+'b'":      2,
		"param 'a'+'b'":            1,
		"else a{1}'a'+'b'":         1,
		"function\nf{1}\n'a'":      2,
		"break $a.b*2":             1,
		"$a++\n'a'+'b'":            2,
		"[a]++\n$b":                1,
		"$x=[ a ] --\n$b":          1,
		"[a]$c++\n$b":              2,
		"++\n$a":                   1,
		"a &&\nb":                  1,
		// PowerShell 7 carries a pipeline on with a "|" on the next line.
		"$x='b'\n|foo":           1,
		"$x='b' \n\t<#k#> | foo": 1,
		"'a'\n| % { $_ }\n| foo": 1,
		"$x='b';\n|foo":          2,
	} {
		if s := Parse(src); len(s.Stmts) != want {
			t.Errorf("%q: %d statements, want %d", src, len(s.Stmts), want)
		}
	}
	checkExecUnknown(t,
		"$x='a'; sv x -Value:-Force b; $x", // -Force is the value, and b too many
		"$x='a'; sv y 'c' > -Force; $x",
		"$x='b'\n|foo; $x",
	)
	checkExecStrs(t, []strCase{{"$x='b'\n| % { $_ + 'c' }; $x", "bc"}, {"('b'\n| % { $_ + 'c' })", "bc"}})
}

// TestHoistWordsInPayload: the words turn up by chance in base64. A large
// payload in a string must not cost the script its folds.
func TestHoistWordsInPayload(t *testing.T) {
	for _, w := range []string{"eNum", "tRAp", "/eNum+", "+tRAp/", "=cLass="} {
		b64 := strings.Repeat("QUJDREVGR0hJSktMTU5P+/abcd", 4000) + w + strings.Repeat("ZXhhbXBsZSBwYXlsb2Fk+/eNumtRAp", 3400)
		src := "$p = '" + b64 + "'; $x = 'a'+'b'; $x"
		if len(src) < 200<<10 {
			t.Fatalf("payload of %d bytes, want 200 KB", len(src))
		}
		if v := execSrc(t, src); v.Kind != VStr || v.S != "ab" {
			t.Errorf("payload with %s: $x = %v %q, want ab", w, v.Kind, v.S)
		}
	}
}

// x.Name.Invoke(…) calls the method through its object.
func TestMethodInvoke(t *testing.T) {
	checkExecStrs(t, []strCase{
		{`[string]::Join.Invoke('-','a','b')`, "a-b"},
		{`'abc'.Replace.Invoke('b','x')`, "axc"},
		{`'abc'.("Sub"+"string").Invoke(1).ToUpper.Invoke()`, "BC"},
		{`-join $VerbosePreference.ToString.Invoke()[1,3]`, "ie"},
		{`-join $VerbosePreference.("To"+"String").Invoke()[1,3]`, "ie"},
	})
	checkExecUnknown(t,
		`$a='-','a'; [string]::Concat.Invoke($a)`, // an array is the list of arguments
		`'abc'.Length.Invoke()`,
		`'abc'.ToUpper.Invoke`,
		`$x='a'; $o.Replace.Invoke('b','x'); $x`)
}

// [Environment]::GetEnvironmentVariable reads what $env: reads.
func TestGetEnvironmentVariable(t *testing.T) {
	checkExecStrs(t, []strCase{
		{`$env:x='a'; [Environment]::GetEnvironmentVariable('X')`, "a"},
		{`$env:x='a'; [System.Environment]::GetEnvironmentVariable('x','Process')`, "a"},
		{`$t=[type]('Environ'+'ment'); $env:x='a'; $t::("GetEnvironment"+"Variable").Invoke('x','proCESS')`, "a"},
	})
	checkExecUnknown(t,
		`[Environment]::GetEnvironmentVariable('x')`,
		`$env:x='a'; [Environment]::GetEnvironmentVariable('x','User')`, // the registry's, not the process's
		`$env:x='a'; [Environment]::GetEnvironmentVariable('x','Machine')`,
		`$env:x='a'; [Environment]::GetEnvironmentVariable('x','no')`,
		`$env:x='a'; [Environment]::GetEnvironmentVariable('x','Process',1)`,
		`$env:x='a'; [Environment]::GetEnvironmentVariables('x')`,
		`$env:x='a'; [Environment]::SetEnvironmentVariable('x','b'); $env:x`)
}
