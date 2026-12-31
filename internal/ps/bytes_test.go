package ps

import (
	"strings"
	"testing"
)

const utf8Of = `[Text.Encoding]::UTF8.GetString(`

func TestFromBase64String(t *testing.T) {
	checkStrs(t, []strCase{
		{utf8Of + `[Convert]::FromBase64String('YWI='))`, "ab"},
		{utf8Of + `[System.Convert]::FromBase64String('Y W` + "\t\r\n" + `I = ` + "\n" + `'))`, "ab"},
		{utf8Of + `[convert]::"FromBase64String"('YWJj'))`, "abc"},
		{utf8Of + `[Convert]::FromBase64String(''))`, ""},
		{`[string][Convert]::FromBase64String('YWJj').Length`, "3"},
	})
	checkUnknown(t,
		`[Convert]::FromBase64String('YWI')`, `[Convert]::FromBase64String('YWI==')`, `[Convert]::FromBase64String('YW=I')`, `[Convert]::FromBase64String('Y===')`,
		`[Convert]::FromBase64String('=')`, `[Convert]::FromBase64String('YWI=YWI=')`, `[Convert]::FromBase64String('YW-_')`, `[Convert]::FromBase64String("YWI=`+"\v"+`")`,
		`[Convert]::FromBase64String("YWI=`+"\u00a0"+`")`, `[Convert]::FromBase64String($null)`, `[Convert]::FromBase64String('YWI=',1)`, `[Convert]::FromBase64String(1234)`,
	)
}

func TestEncodings(t *testing.T) {
	b64 := func(enc, s string) string { return enc + `.GetString([Convert]::FromBase64String('` + s + `'))` }
	checkStrs(t, []strCase{
		{b64(`[Text.Encoding]::Unicode`, "YQDpAA=="), "aé"},
		{b64(`[System.Text.Encoding]::BigEndianUnicode`, "AGEA6Q=="), "aé"},
		{b64(`[Text.Encoding]::UTF32`, "YQAAAADzAQA="), "a\U0001F300"},
		{b64(`[Text.Encoding]::UTF8`, "w6k="), "é"},
		{b64(`[Text.Encoding]::Unicode`, "PNgA3w=="), "\U0001F300"},
		{b64(`[Text.Encoding]::ASCII`, "YWI="), "ab"},
		{b64(`[Text.Encoding]::Default`, "YWI="), "ab"},
		{b64(`[Text.Encoding]::GetEncoding('utf-8')`, "w6k="), "é"},
		{b64(`[Text.Encoding]::GetEncoding('US-ASCII')`, "YWI="), "ab"},
		{b64(`[Text.Encoding]::GetEncoding('utf-16')`, "YQDpAA=="), "aé"},
		{b64(`[Text.Encoding]::GetEncoding(1200)`, "YQDpAA=="), "aé"},
		{b64(`[Text.Encoding]::GetEncoding(65001)`, "w6k="), "é"},
		{b64(`[Text.Encoding]::GetEncoding(20127)`, "YWI="), "ab"},
		{b64(`[Text.Encoding]::GetEncoding(1252)`, "YWI="), "ab"},
		{b64(`[Text.Encoding]::GetEncoding(28591)`, "6WE="), "éa"},
		{b64(`(New-Object Text.UTF8Encoding)`, "w6k="), "é"},
		{b64(`(New-Object System.Text.UTF8Encoding($false))`, "w6k="), "é"},
		{b64(`(New-Object -TypeName Text.UnicodeEncoding)`, "YQDpAA=="), "aé"},
		{b64(`(New-Object ('Text.ASCII'+'Encoding'))`, "YWI="), "ab"},
		{b64(`[Text.UTF8Encoding]::new()`, "w6k="), "é"},
		{b64(`[Text.UTF8Encoding]::new($true)`, "w6k="), "é"},
		{utf8Of + `[Text.Encoding]::UTF8.GetBytes('é')) + 'x'`, "éx"},
		{`[Text.Encoding]::Unicode.GetBytes('aé') -join ','`, "97,0,233,0"},
		{`[Text.Encoding]::BigEndianUnicode.GetBytes("a` + "\U0001F300" + `") -join ','`, "0,97,216,60,223,0"},
		{`[Text.Encoding]::ASCII.GetBytes('ab') -join ','`, "97,98"},
		{`[Text.Encoding]::ASCII.GetString((97,98,'0x63',[char]'d'))`, "abcd"},
		{`[Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('YWJjZA=='),1,2)`, "bc"},
		{`[Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('YWJjZA=='),4,0)`, ""},
	})
	checkUnknown(t,
		b64(`[Text.Encoding]::UTF8`, "/2E="), b64(`[Text.Encoding]::ASCII`, "w6k="), b64(`[Text.Encoding]::Default`, "w6k="),
		b64(`[Text.Encoding]::GetEncoding(1252)`, "w6k="), b64(`[Text.Encoding]::Unicode`, "YQBi"), b64(`[Text.Encoding]::Unicode`, "PNhhAA=="),
		b64(`[Text.Encoding]::UTF32`, "AADYAA=="), b64(`[Text.Encoding]::UTF32`, "YQAA"), b64(`[Text.Encoding]::UTF7`, "YWI="), b64(`[Text.Encoding]::GetEncoding(37)`, "YWI="),
		b64(`[Text.Encoding]::GetEncoding('nope')`, "YWI="), b64(`[Text.Encoding]`, "YWI="), b64(`(New-Object Text.UTF8Encoding('x'))`, "YWI="),
		`[Text.Encoding]::ASCII.GetBytes('é')`, `[Text.Encoding]::UTF8.GetBytes((1,2))`, `[Text.Encoding]::UTF8.GetString('ab')`, `[Text.Encoding]::UTF8.GetString((1,300))`,
		`[Text.Encoding]::UTF8.GetString((97,98),1,2)`, `[Text.Encoding]::UTF8.GetString((97,98),-1,1)`, `[Text.Encoding]::UTF8.GetString((97,98),1)`,
		`[string][Text.Encoding]::UTF8`, `[Text.Encoding]::UTF8.BodyName`, `'a' + [Text.Encoding]::UTF8`,
	)
}

// A byte array is an array of numbers.
func TestByteArrayIsAnArray(t *testing.T) {
	const abc = `[Convert]::FromBase64String('YWJj')`
	checkStrs(t, []strCase{
		{`[string](` + abc + `)[1]`, "98"},
		{`[string](` + abc + `)[-1]`, "99"},
		{`(` + abc + `)[2..0] -join ' '`, "99 98 97"},
		{`[string]` + abc + `.Count`, "3"},
		{abc + ` -join ','`, "97,98,99"},
		{`-join ` + abc, "979899"},
		{`"$(` + abc + `)"`, "97 98 99"},
		{`-join (` + abc + ` | % { [char]$_ })`, "abc"},
		{`-join (` + abc + ` | % { [char]($_ -bxor 1) })`, "`cb"},
		{`-join [char[]]` + abc, "abc"},
		{`(` + abc + ` + 100) -join ','`, "97,98,99,100"},
		{`(` + abc + ` * 2) -join ','`, "97,98,99,97,98,99"},
		{`-join (@(` + abc + `) -replace '9','x')`, "x7x8xx"},
		{`'{2}{0}' -f @(` + abc + `)`, "9997"},
		{`[string]((` + abc + `)[0] - 300)`, "-203"},
		{`[string]((` + abc + `)[0] + (` + abc + `)[2] + 100)`, "296"},
		{`[byte[]](1,'2',[char]'a') -join ','`, "1,2,97"},
		{`[byte[]](97,98) + [byte[]](99) -join ','`, "97,98,99"},
		{`[Text.Encoding]::ASCII.GetString([byte[]](97,98))`, "ab"},
		{`[Text.Encoding]::ASCII.GetString((` + abc + ` | % { $_ -bxor 1 }))`, "`cb"},
		{`[string](,` + abc + `).Length`, "1"},
	})
	checkUnknown(t, `[byte[]](1,300)`, `[byte[]]'x'`, `(`+abc+`).Foo`, abc+` -as [string]`, `[string]::Concat(`+abc+`)`, abc+`.ToString()`)
	checkExecStrs(t, []strCase{
		{`$b = ` + abc + `; [array]::Reverse($b); [Text.Encoding]::ASCII.GetString($b)`, "cba"},
		{`$b = ` + abc + `; $c = $b[0]; [array]::Reverse($b); "$c$($b[0])"`, "9799"},
		{`$b = 'YWJj'; $e = [Text.Encoding]::UTF8; $b = [Convert]::FromBase64String($b); $b += 100; $e.GetString($b)`, "abcd"},
		{`$x = 'a'; $t = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('YWJj')); $x + $t`, "aabc"},
		{`$x = 'a'; $t = New-Object Text.UTF8Encoding; $x`, "a"},
	})
	checkExecUnknown(t,
		`$b = `+abc+`; $c = $b; [array]::Reverse($b); $c -join ','`, `$b = `+abc+`; $c = ,$b; [array]::Reverse($b); $c[0] -join ','`,
		`$b = `+abc+`; $b[0] = 1; $b -join ','`, `$b = `+abc+`; foo $b; $b -join ','`,
	)
}

func TestFoldBytes(t *testing.T) {
	checkSinks(t, map[string][]string{
		`$b='YWI=';iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)))`:                      {"ab"},
		`$e=[Text.Encoding]::UTF8;$b=[Convert]::FromBase64String('YWI=');iex $e.GetString($b)`:                  {"ab"},
		`$b='YWI=';& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b))))`: {"ab"},
		`$b=[Convert]::FromBase64String('YWI=');iex $b`:                                                         nil,
		`foreach($x in 1){$b='YWI='};iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)))`:    nil,
	})
	checkFold(t, []foldCase{
		// Text out of bytes is hidden, however plain the code is.
		{`$e=[Text.Encoding]::UTF8;$b=[Convert]::FromBase64String('YWI=');Write-Host $e.GetString($b)`,
			`$e=[Text.Encoding]::UTF8;$b=[Convert]::FromBase64String('YWI=');Write-Host 'ab'`},
	})
	checkUnfolded(t, `$b=[Convert]::FromBase64String('YWI=');Write-Host $b.Length`, `$b=[Text.Encoding]::UTF8.GetBytes($x)`)
}

// Work is paid for by the size of what is read and made.
func TestBytesBudget(t *testing.T) {
	big := strings.Repeat("YWFh", 1<<18)
	b := DefaultBudget()
	b.MaxString = 1000
	for _, src := range []string{
		`[Convert]::FromBase64String('` + strings.Repeat("YWFh", 400) + `')`, `[Text.Encoding]::Unicode.GetBytes('` + strings.Repeat("a", 900) + `')`,
		`[Text.Encoding]::GetEncoding(28591).GetString([byte[]]((,200)*900))`,
	} {
		if v := NewEnv(b).Eval(Parse(src).Stmts[0]); !isUnknown(v) {
			t.Errorf("%.40q: %v of %d bytes over the limit", src, v.Kind, len(v.S))
		}
	}
	e := NewEnv(DefaultBudget())
	if v := e.Eval(Parse(`[Convert]::FromBase64String('` + big + `')`).Stmts[0]); v.Kind != VBytes || len(v.S) != 3<<18 || e.steps < len(big)/64 {
		t.Errorf("%v of %d bytes for %d steps", v.Kind, len(v.S), e.steps)
	}
	if v := evalSrc(t, `-join [Convert]::FromBase64String('`+big+`')`); !isUnknown(v) {
		t.Errorf("an array of %d elements", 3<<18)
	}
}

func TestHexStrings(t *testing.T) {
	checkStrs(t, []strCase{
		{`-join ('6162' -split '(..)' | ?{$_} | %{[char][convert]::ToInt32($_,16)})`, "ab"},
		{`-join ('6162' -split '(..)' | Where-Object {$_ -ne ''} | ForEach-Object {[char][Convert]::ToByte($_,16)})`, "ab"},
		{`-join ('6162' -split '(..)' | where -FilterScript {$_.Length} | %{[char][convert]::ToInt16($_,16)})`, "ab"},
		{`-join ([regex]::Matches('6162','..') | %{[char][convert]::ToInt32($_.Value,16)})`, "ab"},
		{`-join ([regex]::Matches('0x61,0X62','0x[0-9a-f]+') | %{$_.Value})`, "0x61"}, // case counts
		{`[Text.Encoding]::ASCII.GetString([byte[]]('61-62' -split '-' | %{[byte]('0x'+$_)}))`, "ab"},
		{`[Text.Encoding]::ASCII.GetString([byte[]]-split('6162' -replace '..','0x$& '))`, "ab"},
		{`-join ('141,142'.Split(',') | %{[char][convert]::ToInt32($_,8)})`, "ab"},
		{`-join ('1100001 1100010' -split ' ' | %{[char][convert]::ToInt32($_,2)})`, "ab"},
		{`-join (1,0,2,$null,3 | ?{$_})`, "123"}, {`-join (1,2,3 | ?{$_ -ne 2})`, "13"}, {`-join ('a','B' | ? {$_ -eq 'b'})`, "B"},
		{`-join (1,2 | ?{0,0})`, "12"}, {`-join (1,2 | ?{})`, ""}, {`-join (1,2 | ?{$_ -eq 1} | %{$_ + 1})`, "2"},
	})
	checkArray(t, `'a1b2c' -split '(\d)'`, "a", "1", "b", "2", "c")
	checkArray(t, `'a1b2c' -split '(\d)',2`, "a", "1", "b2c")
	checkArray(t, `'abc' -split '(b)|(x)'`, "a", "b", "c")   // a group that took no part is left out
	checkArray(t, `'abcd' -split '(..)' -ne ''`, "ab", "cd") // with an array on the left it filters
	checkArray(t, `'a','B','c' -eq 'b'`, "B")
	checkArray(t, `'a','B','c' -ceq 'b'`)
	checkArray(t, `'abcd' -split '(..)'`, "", "ab", "", "cd", "")
	checkUnknown(t,
		`'a1b' -split '(?<x>1)|(b)'`, `1,2 | ?{$_ -eq 'é'}`, `1,2 | ?{$_ -gt 1}`, `1 | ?{$u}`, `1 | ?{[char]'a'}`, `1,2 | ? Length`,
		`[regex]::Matches('ab','a','IgnoreCase')`, `[regex]::Matches('ab','a*')`, `'a' -eq "a`+"\u00ad"+`"`, `(1,'a') -eq 1`, `(1,$null) -ne 1`, `$null -eq 1`,
	)
	checkExecStrs(t, []strCase{{`$n = 'q'; $x = 1,2 | ?{ $n = "$_"; $_ -eq 2 }; "$x$n"`, "22"}})
	checkExecUnknown(t, `$n = 'q'; $x = 1,2 | ?{ $n = "$_"; $u }; $n`, `$n = 'q'; $x = 1,2 | ?{ foo }; $n`)
}

// What the evaluator does not work out is left to the decoders that look for
// a literal: a known variable is written out for them.
func TestFoldDecoderArgument(t *testing.T) {
	checkFold(t, []foldCase{
		{`$b='YWI=';$x=foo ([Convert]::FromBase64String($b))`, `$b='YWI=';$x=foo ([Convert]::FromBase64String('YWI='))`},
		{`$b='YWI=';$x=[Convert]::FromBase64String("$b")`, `$b='YWI=';$x=[Convert]::FromBase64String('YWI=')`},
		{`$b='YW';$x=[System.Convert]::FromBase64String( $b+'I=' ).Length`, `$b='YW';$x=[System.Convert]::FromBase64String( 'YWI=' ).Length`},
		{`$b='it''s';$x=[Convert]::FromBase64String($b)`, `$b='it''s';$x=[Convert]::FromBase64String('it''s')`},
	})
	checkUnfolded(t, `$x=[Convert]::FromBase64String($b)`, `$x=[Convert]::FromBase64String('YWI=')`, `foo;$x=[Convert]::FromBase64String($b)`,
		`$b='YWI=';foo;$x=[Convert]::FromBase64String($b)`, `$b='YWI=';if(1){$x=[Convert]::FromBase64String($b)}`, `$b='YWI=';$x=[Foo]::FromBase64String($b)`,
		`$b='YWI=';$x=$c.FromBase64String($b)`, `$b='YWI=';$x=[Convert]::FromBase64String($b,1)`, `$b=1;$x=[Convert]::FromBase64String($b)`)
}

// A type in front of an assignment converts what the variable is given, then
// and later.
func TestTypedAssign(t *testing.T) {
	checkExecStrs(t, []strCase{
		{`[string]$b='a';$b+'c'`, "ac"}, {`[string]$b=5;$b+'c'`, "5c"}, {`[string]$b=5;$b=6;$b+1`, "61"}, {`[string]$b='a','b';$b`, "a b"}, {`[string]$b=$null;$b+'c'`, "c"},
		{`[char[]]$c='abc';$c -join '-'`, "a-b-c"}, {`[byte[]]$c=97,'0x62';[Text.Encoding]::ASCII.GetString($c)`, "ab"},
		{`[byte[]]$c=[Convert]::FromBase64String('YWI=');[array]::Reverse($c);[Text.Encoding]::ASCII.GetString($c)`, "ba"},
		{`[int]$i='5';$i+=1;"$i"`, "6"}, {`[int]$i=5;$i='7';"$($i+1)"`, "8"}, {`[array]$a='x';$a+='y';$a -join ''`, "xy"}, {`[object]$o='x';$o`, "x"},
		{`[System.String] $b = 'a';$b`, "a"}, {`[string]$script:b=1;$b+'c'`, "1c"}, {`[string]$b=1;[int]$b=2;"$($b+1)"`, "3"}, {`[string]$b=1;Set-Variable b 2;$b+1`, "21"},
		{`[string]$b=1;Remove-Variable b;$b=2;"$($b+1)"`, "3"}, {`$OFS='-';[int]$OFS='5';"$(1,2)"`, "152"}, {`[string]$b='a';$d=$b+'c';$d`, "ac"}, {`$x='a';[string]$null='b';$x`, "a"},
		{`$x='a';1|%{[string]$y=$_;$y=1};$x`, "a"},
		{"param([string]$x, [int] $n = 3, [switch]$s, [byte[]]$b)\n$x=5\n$x+'a'", "5a"},
	})
	checkExecUnknown(t,
		`[xml]$b='a';$b`, `$x='a';[Foo]$b='a';$x`, `[int]$i='a';"$i"`, `[int]$i=5;$i='a';"$i"`, `[byte]$i=5;$i=300;"$i"`, `[string]$b=foo;$b`, `$x='a';[ref]$b='a';$x`,
		`$x='a';[string]$env:b='a';$x`, `$x='a';[string]$ErrorActionPreference='Stop';$x`, `[string]$b=1;New-Variable b 2 -Force;"$($b+1)"`, `$y=[string]$b=5;"$y"`,
		`$x='a';[string][int]$b=5;$x`, "param([switch]$s)\n$s='a'\n\"$s\"", "param([xml]$s)\n$x='a'\n$x",
	)
	checkSinks(t, map[string][]string{
		`[string]$b='YWI=';[byte[]]$c=[Convert]::FromBase64String($b);[string]$t=[Text.Encoding]::UTF8.GetString($c);iex $t`: {"ab"},
	})
	checkFold(t, []foldCase{{`[string]${b}='a'+'b';foo $b`, `[string]$b='ab';foo $b`}, {`[Foo]$b='a'+'b';foo $b`, `[Foo]$b='ab';foo $b`}})
}

// TestTypeMayNotHold: a type given in another scope, on a condition or by a
// conversion that fails may not be there when the variable is set again.
func TestTypeMayNotHold(t *testing.T) {
	for _, first := range []string{
		`&{[int]$x=1}`, `.{[int]$x=1}`, `$env:u|%{[int]$x=1}`, `$z=$env:u -and $([int]$x=1)`, `$u|%{[int]$x=1}`, `$z=$u -and $([int]$x=1)`, `$z=$([int]$x=1;'a')`, `[int]$x='q'`, `[int]$x=$env:u`,
		`[string]$x='a';[int]$x='q'`, `[int]$x=1;&{[string]$x='a'}`, `[int]$x=1;&{Remove-Variable x}`, `[int]$x=1;$z=$env:u -and $(rv x)`,
		`[int]$x=1;New-Variable x 1 -Force`,
	} {
		checkExecUnknown(t, first+`;$x='07';$x+'1'`, first+`;Set-Variable x '07';$x+'1'`)
		checkExecStrs(t, []strCase{{first + `;[string]$x='07';$x+'1'`, "071"}, {first + `;[string]$x='07';$x=1;$x+'1'`, "11"}})
	}
	checkExecUnknown(t, `&{[string]$s='ab'};$s=[char]72,[char]105;-join $s`)
	checkSinks(t, map[string][]string{`&{[string]$s='ab'};$s=[char]72,[char]105;iex (-join $s)`: nil})
	// What it holds until then is known where it was.
	checkExecStrs(t, []strCase{{`1|%{[string]$x=5};$x+'1'`, "51"}, {`[int]$x=1;$x='07';"$x"`, "7"}, {`[int]$x=1;Remove-Variable x;$x='07';$x+'1'`, "071"}})
}

func TestUnsignedAndStringOfChars(t *testing.T) {
	checkStrs(t, []strCase{
		{`-join('61-62' -split '-'|%{[char][convert]::ToUInt32($_,16)})`, "ab"}, {`"$([convert]::ToUInt16('ffff',16))"`, "65535"}, {`"$([convert]::ToUInt32('5'))"`, "5"},
		{`[string]::new([char[]](97,98))`, "ab"}, {`[string]::new('ab'.ToCharArray())`, "ab"}, {`[String]::new([char[]]'ab').Length.ToString()`, "2"},
	})
	checkUnknown(t, `"$([convert]::ToUInt32('-5'))"`, `"$([convert]::ToUInt16('10000',16))"`, `[string]::new([int[]](97,98))`, `[string]::new([byte[]](97,98))`, `[string]::new('a')`,
		`[string]::new('a',3)`, `[string]::new((97,98))`, `[string]::new([char[]]'ab',0,1)`)
}

// -f takes only an array of objects for the list of its arguments.
func TestFormatOneArray(t *testing.T) {
	checkUnknown(t, `'{0}{1}' -f [byte[]](1,2)`, `'{0}' -f [byte[]](1,2)`, `'{0}{1}' -f [char[]]'ab'`, `'{0}{1}' -f [int[]](1,2)`, `'{0}{1}' -f [long[]](1,2)`,
		`'{0}{1}' -f 'ab'.ToCharArray()`, `'{0}{1}' -f [array][char[]]'ab'`, `'{0}{1}' -f ([char[]]'ab'*2)`, `'{0}{1}' -f ([Convert]::FromBase64String('YWI='))`)
	checkStrs(t, []strCase{
		{`'{0}{1}' -f [string[]]('a','b')`, "ab"}, {`'{0}{1}' -f 'a,b'.Split(',')`, "ab"}, {`'{0}{1}' -f @([char[]]'ab')`, "ab"}, {`'{0}{1}' -f [object[]][char[]]'ab'`, "ab"},
		{`'{0}{1}' -f ([char[]]'ab'|%{$_})`, "ab"}, {`'{1}{0}' -f ([char[]]'xab')[1,2]`, "ba"}, {`'{0}{1}' -f ([char[]]'a'+[char[]]'b')`, "ab"}, {`'{0}{1}' -f (1,2)`, "12"},
		{`'{0}{1}' -f [char]97,[char]98`, "ab"},
	})
	checkExecUnknown(t, `$c=[char[]]'ab';[array]::Reverse($c);'{0}{1}' -f $c`)
}
