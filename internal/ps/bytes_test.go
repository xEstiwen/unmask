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
		{`'{2}{0}' -f ` + abc, "9997"},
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
