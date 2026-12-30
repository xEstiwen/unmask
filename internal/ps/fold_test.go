package ps

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

type foldCase struct{ src, want string }

func checkFold(t *testing.T, cases []foldCase) {
	t.Helper()
	for _, c := range cases {
		got := checkEdits(t, c.src, DefaultBudget())
		if got != c.want {
			t.Errorf("Fold(%q)\n got %q\nwant %q", c.src, got, c.want)
		}
		if again, _ := Fold(got, DefaultBudget()); again != got {
			t.Errorf("Fold(%q) is not stable: %q", got, again)
		}
	}
}

func checkUnfolded(t *testing.T, srcs ...string) {
	t.Helper()
	for _, src := range srcs {
		if got, _ := Fold(src, DefaultBudget()); got != src {
			t.Errorf("Fold(%q) = %q, want it unchanged", src, got)
		}
	}
}

func TestFoldRewrite(t *testing.T) {
	checkFold(t, []foldCase{
		{`&('Wri'+'te-Host') ("{1}{0}" -f 'lo','hel')`, `Write-Host 'hello'`},
		{`.("{0}{1}" -f 'Get-','Item') x`, `Get-Item x`},
		{`(New-Object Net.WebClient).("Down"+"loadString")('u')`, `(New-Object Net.WebClient).DownloadString('u')`},
		{`New-Object ([Type]('Net.'+'WebClient'))`, `New-Object Net.WebClient`},
		{`New-Object -TypeName ([Type]('Net.'+'WebClient'))`, `New-Object -TypeName Net.WebClient`},
		{`([Type]('Net.'+'Dns'))::GetHostName()`, `[Net.Dns]::GetHostName()`},
		{`$x = "it"+"'s"`, `$x = 'it''s'`},
		{"$x = 'a'+\"\u2019\u2018\u201a\u201b'\"", "$x = 'a\u2019\u2019\u2018\u2018\u201a\u201a\u201b\u201b'''"},
		{`$x = 'a'+"$" + 'b' + "` + "`n" + `"`, "$x = 'a$b\n'"},
		// The largest constant part folds, not only whole expressions.
		{`Write-Host ('a'+'b'+$env:USERNAME+('c'+'d'))`, `Write-Host ('ab'+$env:USERNAME+'cd')`},
		{`Write-Host ('a'+'b','c')`, `Write-Host 'ab c'`},
		{`Write-Host (('a'+'b'),'c')`, `Write-Host ('ab','c')`},
		{`foo ('a'+'b,c').Split(',')`, `foo ('ab,c').Split(',')`},
		{`('a'+'b,c').Split(',') | foo`, `'ab,c'.Split(',') | foo`},
		{`"$env:USERNAME: $('a'+'b')"`, `"$env:USERNAME: $('ab')"`},
		{`"$u$('('+$u.a(')'+'b'))"`, `"$u$('('+$u.a(')b'))"`},
		{`"$u$((')'+'(')+$u)"`, `"$u$((')(')+$u)"`}, // ")(" alone would end the $(
		// Spelling: braces, backticks and quotes that change nothing.
		{"${C} = &('gc'+'i') ${env:Temp}", "$C = gci $env:Temp"},
		{"I`E`X $y", "IEX $y"},
		{"$x.\"re`plAce\"('a')", "$x.replAce('a')"},
		{"${a b} = 'a'+'b'", "${a b} = 'ab'"},
	})
}

// TestFoldVariables: a statement is folded with the variables as they are
// before it runs.
func TestFoldVariables(t *testing.T) {
	checkFold(t, []foldCase{
		{`$a = 'Net'+'.'; $b = $a + 'Web' + 'Client'`, `$a = 'Net.'; $b = 'Net.WebClient'`},
		{`$a='x'+'y'; $a = $a+'z'+'w'; foo ($a+'1'+'2')`, `$a='xy'; $a = 'xyzw'; foo 'xyzw12'`},
		{`$c = 'Write-'+'Host'; & $c 'x'`, `$c = 'Write-Host'; Write-Host 'x'`},
		{`$m = 'Down'+'load'; $w.$m('u')`, `$m = 'Download'; $w.Download('u')`},
		// A variable on its own already shows where its value comes from.
		{`$u = 'ht'+'tp'; foo $u ($u)`, `$u = 'http'; foo $u ($u)`},
		{`sv o ('a'+'b'); foo ((gv o).Value+'c')`, `sv o 'ab'; foo 'abc'`},
	})
	checkFold(t, []foldCase{
		// The write comes first, so what the second operand reads is not
		// the value from before the statement.
		{`$x='a'; $q = ($x='b'+'c')+$env:q+($x+'d'+'e')`, `$x='a'; $q = ($x='bc')+$env:q+($x+'d'+'e')`},
		{`$x='a'; foo ($x='b'+'c') ($x+'d'+'e')`, `$x='a'; foo ($x='bc') ($x+'d'+'e')`},
		{`$x='a'; bar | foo ($x+'d'+'e') ('1'+'2')`, `$x='a'; bar | foo ($x+'d'+'e') '12'`},
		{`$x='a'; foo { $x+'d'+'e' } ('1'+'2')`, `$x='a'; foo { $x+'d'+'e' } '12'`},
		// The sink never runs, so neither did what its argument sets.
		{`$x='a'; $false -and (iex ("$(sv x 'b')"+'c')); foo ($x+'d'+'e') ('1'+'2')`, `$x='a'; $false -and (iex ("$(sv x 'b')"+'c')); foo ($x+'d'+'e') '12'`},
		{`$x='a'; bar; foo ($x+'d'+'e') ('1'+'2')`, `$x='a'; bar; foo ($x+'d'+'e') '12'`},
		{`$x='a'; foo ($x+'d'+'e'); trap {}; 'a'+'b'`, `$x='a'; foo ($x+'d'+'e'); trap {}; 'ab'`},
	})
}

// TestFoldInsideStatements: loops, conditions, functions and blocks fold what
// is constant on its own; a variable there has no known value.
func TestFoldInsideStatements(t *testing.T) {
	checkFold(t, []foldCase{
		{`$x='q'; if ($a) { foo ('a'+'b') ($x+'b') } else { $z = "{1}{0}" -f 'd','c' }`, `$x='q'; if ($a) { foo 'ab' ($x+'b') } else { $z = 'cd' }`},
		{`function f($p='a'+'b', $q) { return 'c'+'d' }`, `function f($p='ab', $q) { return 'cd' }`},
		{`foreach ($i in ('a'+'b')) { while (1) { try { &('fo'+'o') ('a'+'b') } catch {} } }`, `foreach ($i in ('ab')) { while (1) { try { foo 'ab' } catch {} } }`},
		{`$o.P = 'a'+'b'; [string]$s = ('a'+'b')`, `$o.P = 'ab'; [string]$s = 'ab'`},
		{`foo @{ ('a'+'b') = 'c'+'d'; k = ('e'+'f') }`, `foo @{ ('a'+'b') = 'cd'; k = 'ef' }`},
		{`param([string]$p = ('a'+'b'), $q)`, `param([string]$p = 'ab', $q)`},
		{`& { foo ('a'+'b') }`, `& { foo 'ab' }`},
		{`foo ('a'+'b'`, `foo 'ab'`},
	})
	// In a call's arguments a comma separates them; read as a statement it
	// would bind tighter than the +.
	checkUnfolded(t, `$o.M('a'+'b','c').P = 1`)
}

func TestFoldLeavesUnknown(t *testing.T) {
	checkUnfolded(t,
		`Write-Host ($env:USERNAME + 'x')`,
		`foo ([char]39) (1+2) $true`, // not strings
		`$x = [int][char]'a'`,        // a string there would not cast
		`foreach ($i in 1..3) { $x = $x + 'y' }; foo ($x + 'y')`,
		`$i++; ($x = 'a'); [ref]$x`,
		"foo `$x `\"hi`\" C:\\a\\b -Name:$y",
		`&('if') 1`,          // bare it would be the keyword
		`@o.('a'+'b')`,       // bare it would be a command after @o
		`$x=[a][.('b'+'c')]`, // bare it would be a type
		`$x=@o.('a'+'b').c`,
		"a]`u{d0`d}", // without the backtick it would be a character
		// PowerShell counts parentheses in strings too to find the end of a $(.
		`"$u$(foo ('a'+[char]41))"`,
		`$h = @{ a = 1 }; foo $h.a`,
		"'abc", `"abc $(`, `$(`, `@{`, `foo (`, `[`, ``,
	)
}

// TestFoldPipedName: the name after a pipe is read once the input has been
// worked out, so it may use what the input wrote.
func TestFoldPipedName(t *testing.T) {
	checkFold(t, []foldCase{
		{`"$(sv ofs '')"+'x' | &((gv '*mdr*').Name[3,11,2]-join'')`, `"$(sv ofs '')"+'x' | iex`},
		{`$a='foo'; "$(sv a 'iex')x" | &($a[0,1,2]-join'')`, `$a='foo'; "$(sv a 'iex')x" | iex`},
		{`$a='iex'; "$(sv a (foo))x" | &($a[0,1,2]-join'')`, `$a='iex'; "$(sv a (foo))x" | &($a[0,1,2]-join'')`},
		{`$a='iex'; "$(bar)x" | &($a[0,1,2]-join'')`, `$a='iex'; "$(bar)x" | &($a[0,1,2]-join'')`},
		{`$a='iex'; bar | &($a[0,1,2]-join'')`, `$a='iex'; bar | &($a[0,1,2]-join'')`},
		{`$a='x'; "$(sv a 'foo')x" | &($a[0,1,2]-join'') | &($a[0,1]-join'')`, `$a='x'; "$(sv a 'foo')x" | foo | &($a[0,1]-join'')`},
	})
}

// TestFoldMethodInvoke: a WebClient's method called through its Invoke is
// written as the call it is. The name may as well be a property that holds
// something to invoke, so other types are left alone.
func TestFoldMethodInvoke(t *testing.T) {
	checkFold(t, []foldCase{
		{`(New-Object ('Net.Web'+'Client')).("Down"+"loadString").Invoke('u')`, `(New-Object 'Net.WebClient').DownloadString('u')`},
		{`(&('New-Ob'+'ject') System.Net.WebClient)."Download` + "`" + `File"."Invoke"('u','f')`, `(New-Object System.Net.WebClient).DownloadFile('u','f')`},
		{`$u = 'x'+'y'; (New-Object Net.WebClient).DownloadString.Invoke($u)`, `$u = 'xy'; (New-Object Net.WebClient).DownloadString($u)`},
		// Invoke takes the arguments as a list, so one array is all of them.
		{`(New-Object ('Net.Web'+'Client')).DownloadFile.Invoke($a)`, `(New-Object 'Net.WebClient').DownloadFile.Invoke($a)`},
		{`(New-Object ('Foo.B'+'ar')).DownloadFile.Invoke('u')`, `(New-Object 'Foo.Bar').DownloadFile.Invoke('u')`},
		{`(New-Object ('Net.Web'+'Client')).Foo.Invoke('u')`, `(New-Object 'Net.WebClient').Foo.Invoke('u')`},
		{`function New-Object { 'x'+'y' }; (New-Object Net.WebClient).DownloadString.Invoke('u')`, `function New-Object { 'xy' }; (New-Object Net.WebClient).DownloadString.Invoke('u')`},
		{`$w = 'a'+'b'; $w.DownloadString.Invoke('u')`, `$w = 'ab'; $w.DownloadString.Invoke('u')`},
	})
}

// TestFoldBacktickE: in Windows PowerShell `e is the letter e; the escape
// character is PowerShell 7's.
func TestFoldBacktickE(t *testing.T) {
	checkFold(t, []foldCase{
		{"$c = \"pow`ersh`ell\" + ' -nop'", "$c = 'powershell -nop'"},
		{"$t.\"g`etf`iElD\"('a'+'b')", "$t.getfiElD('ab')"},
	})
	_, sinks := Fold(". (\"i`e\"+'x') ('Write-'+'Host hi')", DefaultBudget())
	if !slices.Equal(sinks, []string{"Write-Host hi"}) {
		t.Errorf("sinks %q", sinks)
	}
}

// TestFoldSubexpressionBase: in an argument $(…).Name is one word, but
// 'text'.Name is two.
func TestFoldSubexpressionBase(t *testing.T) {
	checkFold(t, []foldCase{
		{`foo $('a'+'b').Length`, `foo ('ab').Length`},
		{`foo $('a'+'b').c()`, `foo ('ab').c()`},
		{`foo $('a'+'b')[0]`, `foo ('ab')[0]`},
		{`foo $('a'+'b')::d`, `foo ('ab')::d`},
		{`foo $('a'+'b').c('d'+'e').f 'g'`, `foo ('ab').c('de').f 'g'`},
		{`foo $('a'+'b')`, `foo 'ab'`},
		{`foo $('a'+'b'; 'c').Length`, `foo $('ab'; 'c').Length`},
		{`$x = $('a'+'b').foo`, `$x = 'ab'.foo`},
	})
}

// TestFoldGlue: a replacement reads as the value whatever stands next to it.
func TestFoldGlue(t *testing.T) {
	checkFold(t, []foldCase{
		{`foo('a'+'b')`, `foo 'ab'`},
		{`foo a('a'+'b')`, `foo a 'ab'`},
		{`foo ('a'+'b')('c'+'d')`, `foo 'ab' 'cd'`},
		{`foo ('a'+'b')$x`, `foo ('ab')$x`},
		{`&('fo'+'o')('x')`, `foo('x')`},
		{`&('fo'+'o') -x`, `foo -x`},
		{`1|&('fo'+'o');&('ba'+'r')`, `1|foo;bar`},
		{`foo -p:('a'+'b') -q`, `foo -p:'ab' -q`},
		{`foo -1:('a'+'b') -:('a'+'b')`, `foo -1: 'ab' -: 'ab'`}, // not parameters
		{`if (1) { return('a'+'b') }`, `if (1) { return 'ab' }`},
		{`& ('C:\a b'+'.exe') 1`, `& 'C:\a b.exe' 1`},
		{`$x.('a '+'b')`, `$x.'a b'`},
		{`$x.('a'+'b').c`, `$x.ab.c`},
		{`function foo {}; .('fo'+'o') 1; .('ba'+'r') 1`, `function foo {}; . foo 1; bar 1`},
		// Inside a string that the outer quotes read first.
		{`"$u$('a'+'""'+'b')$('c'+'d')"`, `"$u$('a'+'""'+'b')$('cd')"`},
	})
}

// everydayScripts hide nothing: what is constant in them is written the way
// people write it.
var everydayScripts = []string{
	`$d = 'C:\Logs'; $f = "$d\app.log"; Get-Content $f`,
	`$d = 'C:\Logs'; Get-Content ($d + '\app.log')`,
	`$n = 'x'; Write-Host ('=' * 60); Write-Host ("{0}: {1}" -f $n, $n)`,
	`$p = 'a','b'; $s = $p -join ', '; Write-Host $s.ToUpper()`,
	`$exe = 'git'; & $exe status; & 'git' status; & "$exe" status`,
	`$n = ' a '; $n.Trim(); $n -replace 'a','b'; [string]$n`,
	`$t = 60 * 5; Start-Sleep ($t + 1); $a = 1..10`,
}

func TestFoldEveryday(t *testing.T) {
	checkUnfolded(t, everydayScripts...)
	// Next to an obfuscated expression the same ones do fold: the value is
	// what a reader wants then.
	checkFold(t, []foldCase{
		{`$h = 'exam'+'ple.com'; iwr "http://$h/a"`, `$h = 'example.com'; iwr 'http://example.com/a'`},
	})
}

// TestFoldReadable: one operation on values that can be read hides nothing
// as long as its result has no word that is not in one of them.
func TestFoldReadable(t *testing.T) {
	for _, src := range []string{
		`if ($x -eq [string]::Empty) { foo }`, `$b = "$a"`, `$a = 'x y'; $b = "$a"`, `$a = 'x y.'; foo ($a+$a)`,
		`$base='C:\x'; $ext='.txt'; Get-Content "$base$ext"`, `$base='C:\x'; $ext='.txt'; Get-Content ($base+$ext)`,
		`foo ('a','b' -join ',')`, `$l = 'a','b' -join ', '`, `$p = 'C:\a'.Replace('\','/')`, `$p = 'C:\a' -replace '\\','/'`,
		`foo ' ab '.Trim() 'Ab'.ToLower()`, `$n = 3; foo "$n"`,
	} {
		if out, _ := Fold(src, DefaultBudget()); out != src {
			t.Errorf("Fold(%q) = %q", src, out)
		}
	}
	checkFold(t, []foldCase{
		{`$a='Wri'; $b='te-Host'; & "$a$b"`, `$a='Wri'; $b='te-Host'; Write-Host`},
		{`$a='Wri'; $b='te-Host'; foo ($a+$b)`, `$a='Wri'; $b='te-Host'; foo 'Write-Host'`},
		{`foo ('i','ex' -join '')`, `foo 'iex'`},
		{`foo ('http://','a.example.com' -join '')`, `foo 'http://a.example.com'`},
		{`foo 'Wr^ite'.Replace('^','')`, `foo 'Wr^ite'.Replace('^','')`}, // two arguments
		{`foo ('Wr^ite'.Replace('^',''))`, `foo 'Write'`},
		{`foo ('Wrixe' -replace 'x','t')`, `foo 'Write'`},
		{`foo ('http:'+'//a.example.com')`, `foo 'http://a.example.com'`},
		{`foo ("{1}{0}" -f 'a.example.com','http://')`, `foo 'http://a.example.com'`},
		{`$p = 'C:\a'.Replace('\','/'); foo ('a'+'b')`, `$p = 'C:/a'; foo 'ab'`}, // all of it, once something is hidden
	})
}

func checkSinks(t *testing.T, cases map[string][]string) {
	t.Helper()
	for src, want := range cases {
		if _, sinks := Fold(src, DefaultBudget()); !slices.Equal(sinks, want) {
			t.Errorf("Fold(%q): sinks %q, want %q", src, sinks, want)
		}
	}
}

func TestFoldSinks(t *testing.T) {
	for _, src := range []string{
		`iex ('Write-'+'Host x')`,
		`&($ShellId[1]+$ShellId[13]+'x') 'Write-Host x'`,
		`.($PSHome[4]+$PSHome[30]+'x') 'Write-Host x'`,
		`.($env:ComSpec[4,24,25]-join'') 'Write-Host x'`,
		`'Write-Host x' | &($VerbosePreference.ToString()[1,3]+'x'-join'')`,
		`Invoke-Expression -Command 'Write-Host x'`,
		`Invoke-Expression -c:'Write-Host x'`,
		`Microsoft.PowerShell.Utility\Invoke-Expression 'Write-Host x'`,
		`$x = 'Write-'+'Host x'; iex $x`,
		`$x = 'Write-Host x'; $x | iex`,
		`$n = 'i'+'ex'; . $n 'Write-Host x'`,
		`foo; iex ('Write-'+'Host x'); bar`,
		`if ($a) { iex ('Write-'+'Host x') }`,
		`$r = iex 'Write-Host x'`,
		`[scriptblock]::Create('Write-'+'Host x')`,
		`& ([scriptblock]::Create('Write-Host x'))`,
		`[ScriptBlock]::Create('Write-Host x').Invoke()`,
		`[scriptblock]::("Cre"+"ate").Invoke('Write-Host x')`,
		`([Type]'ScriptBlock')::Create('Write-Host x')`,
		`$ExecutionContext.InvokeCommand.InvokeScript('Write-Host x')`,
		`$ExecutionContext."InvokeCommand".("Invoke"+"Script").Invoke('Write-Host x')`,
		`$ExecutionContext.InvokeCommand.NewScriptBlock('Write-Host x')`,
		`[PowerShell]::Create().AddScript('Write-Host x').Invoke()`,
		// The argument is evaluated with its own side effects.
		`iex ("$(sv ofs '')"+[string]('Write-','Host x')+"$(sv ofs ' ')")`,
		`("$(sv ofs '')"+[string]('Write-','Host x')) | iex`,
	} {
		checkSinks(t, map[string][]string{src: {"Write-Host x"}})
	}
	checkSinks(t, map[string][]string{
		`iex 'a 1'; iex 'b 2'`:                 {"a 1", "b 2"},
		`'a 1','b 2' | iex`:                    {"a 1", "b 2"},
		`iex $y`:                               nil,
		`$x='a'; foo; iex $x`:                  nil, // foo may have changed it
		`$x='a'; foreach ($i in 1) { iex $x }`: nil,
		`iex 'a' 'b'`:                          nil, // refused by PowerShell
		`& 'Write-Host x'`:                     nil, // a command of that name
		`foo 'x'; [string]::Join('','a')`:      nil,
		`$o.Create('x'); [foo]::Create('x')`:   nil,
		`$x='a'; iex ($x='b')`:                 {"b"},
	})
}

// TestFoldSinkRedefined: a name the script gives to something else is no
// sink, wherever it does so.
func TestFoldSinkRedefined(t *testing.T) {
	checkSinks(t, map[string][]string{
		`function iex($a) { foo $a }; iex 'a'`:                                 {"a"}, // the alias comes first
		`iex 'a'; function script:iex { }`:                                     {"a"},
		`function iex { }; Remove-Item alias:iex; iex 'a'`:                     nil,
		`function iex { }; nal iex foo; iex 'a'`:                               nil,
		`function foo { }; sal foo iex; foo 'a'`:                               {"a"},
		`$function:foo = { }; sal foo iex; 'a' | foo`:                          {"a"},
		`sal invoke-expression foo; iex 'a'`:                                   nil,
		`function iex { }; Invoke-Expression 'a'`:                              {"a"},
		`function Invoke-Expression { }; iex 'a'`:                              nil,
		`filter invoke-expression { }; 'a' | Invoke-Expression`:                nil,
		`Set-Alias iex foo; iex 'a'`:                                           nil,
		`sal -Value foo -Name iex; iex 'a'`:                                    nil,
		`if ($q) { nal 'iex' foo }; iex 'a'`:                                   nil,
		`&('s'+'al') iex foo; iex 'a'`:                                         nil,
		`$function:iex = { foo }; iex 'a'`:                                     {"a"},
		`${function:Invoke-Expression} = { foo }; iex 'a'`:                     nil,
		`Set-Item alias:\iex foo; iex 'a'`:                                     nil,
		`Set-Alias iex Invoke-Expression; iex 'a'`:                             {"a"},
		`function iex { }; Microsoft.PowerShell.Utility\Invoke-Expression 'a'`: {"a"},
	})
}

// & runs the command that Get-Command or Get-Alias finds.
func TestFoldFoundSink(t *testing.T) {
	checkSinks(t, map[string][]string{
		`&(gal iex) 'a'`: {"a"}, `$x='a';& (Get-Alias 'iex')($x)`: {"a"}, `.(gcm Invoke-Expression) 'a'`: {"a"}, `'a'|&(Get-Command -Name iex)`: {"a"},
		`&(gcm i*x) 'a'`: nil, `&(gal iex,ls) 'a'`: nil, `(gal iex) 'a'`: nil, `&(gcm iex -All) 'a'`: nil, `&(foo iex) 'a'`: nil,
		`function gcm{};&(gcm iex) 'a'`: nil, `sal iex foo;&(gal iex) 'a'`: nil, `&(gal $u) 'a'`: nil,
	})
	checkFold(t, []foldCase{{`$x='b';&(gcm foo) ('a'+$x)`, `$x='b';foo 'ab'`}, {`$x='b';&(gcm f*) ('a'+'c'+$x)`, `$x='b';&(gcm f*) 'acb'`}})
}

func TestFoldAliasedSink(t *testing.T) {
	checkSinks(t, map[string][]string{
		`sal foo iex; foo ('a'+'b')`:                            {"ab"},
		`Set-Alias foo Invoke-Expression; 'a' | foo`:            {"a"},
		`New-Alias -Name foo -Value ('i'+'ex') -Force; FOO 'a'`: {"a"},
		`nal b iex; sal foo b; foo 'a'`:                         {"a"},
		`foo 'a'; sal foo iex`:                                  nil, // not yet
		`if ($q) { sal foo iex }; foo 'a'`:                      nil,
		`sal foo iex; if ($q) { sal foo bar }; foo 'a'`:         nil,
		`sal foo iex; function f { foo 'a' }`:                   {"a"},
		`sal foo foo; foo 'a'`:                                  nil,
	})
}

// TestFoldVariablesPastAlias: an alias changes no variable, unless it takes
// the name of a command that is followed.
func TestFoldVariablesPastAlias(t *testing.T) {
	checkSinks(t, map[string][]string{
		`$x='a'; sal foo iex; foo $x`:                     {"a"},
		`sal foo iex; $x='a'+'b'; foo $x`:                 {"ab"},
		`$x='a'; sal foo Set-Variable; foo x 'b'; iex $x`: nil,
		`$x='a'; sal sv foo; sv x 'b'; iex $x`:            nil,
		`$x='a'; sal foo $(bar); iex $x`:                  nil,
		`$x='a'; sal foo ($x='b'); iex $x`:                nil,
		`$x='a'; sal Out-Null foo; 1 | Out-Null; iex $x`:  nil,
	})
}

func TestFoldSinkShapes(t *testing.T) {
	checkSinks(t, map[string][]string{
		`iex 'a' 2>$null`: {"a"}, `'a' | iex 2>$null`: {"a"}, `iex 'a' *>&1`: {"a"}, `iex 'a' > out.txt`: {"a"}, `iex 2>$null 'a'`: {"a"},
		`'a' | %{iex $_}`: {"a"}, `'a','b' | ForEach-Object { iex ($_+'c') }`: {"ac", "bc"}, `'a' | %{$_ | iex}`: {"a"},
		`'a' | %{iex 'b'}`: {"b"}, `$u | %{iex $_}`: nil, `'a' | %{foo; iex $_}`: nil, `'a' | %{foo $_}`: nil,
		`'a' | Out-String | iex`: {"a"}, `'a','b' | Out-String | iex`: {"a\nb"}, `iex ('a' | Out-String)`: {"a"},
		`"$(sv ofs '')"+[string]('a','b') | Out-String | iex`: {"ab"}, `'a' | Out-String | foo`: nil, `foo | Out-String | iex`: nil,
	})
	for src, want := range map[string]bool{
		`iex 'a' 2>$null`: true, `iex 'a' > out.txt`: false, `'a' | %{iex $_}`: true, `'a' | Out-String | iex`: true, `'a' | foo | iex`: false,
	} {
		if got := FoldScript(src, DefaultBudget()); got.Whole != want {
			t.Errorf("FoldScript(%q): Whole %v", src, got.Whole)
		}
	}
}

func TestFoldScriptWhole(t *testing.T) {
	for src, want := range map[string]bool{
		`iex 'x'`: true, `('x' | iex)`: true, `& ([scriptblock]::Create('x'))`: true,
		`[scriptblock]::Create('x').Invoke()`: true, `$ExecutionContext.InvokeCommand.InvokeScript('x')`: true,
		`iex 'x';`: true, "iex 'x' # done": true,
		`$a = 1; iex 'x'`: false, `iex 'x'; foo`: false, `$r = iex 'x'`: false, `iex 'x' | foo`: false,
		`iex 'x' -Verbose`: false, `foo (iex 'x')`: false, `[scriptblock]::Create('x')`: false,
		`if (1) { iex 'x' }`: false, `& ([scriptblock]::Create('x')) 1`: false,
	} {
		if got := FoldScript(src, DefaultBudget()); got.Whole != want || len(got.Sinks) != 1 {
			t.Errorf("FoldScript(%q): Whole %v, sinks %q, want %v", src, got.Whole, got.Sinks, want)
		}
	}
}

// foldedValues re-reads what Fold wrote: every replacement has to evaluate to
// the value it stands for.
func TestFoldReadsBack(t *testing.T) {
	values := []string{"a", "it's", "\u2018\u2019\u201a\u201b'", "$x $(1)", "`n\"\"", "a\r\nb\n", "'@\n", "a;b|c", "#x", "<#", "-f", " ", "{0}", "\u00e9\u201c\u201d\u201e", "--%", "\x00", ""}
	contexts := []string{"$r = %", "$r = %+$u", "$r = $u+%", "foo %", "foo x%", "foo %;$r", "foo %,$u", "foo -a:% b", "$r = (%).Foo", "foo (%).Foo", "$r = $u -f%", "@{a=%}", "if (%) { % }", "foo\n%", "\"$u$(foo %)\"", "& { % }"}
	for _, v := range values {
		expr := "('q'+" + quoteLit(v) + ")"
		for _, c := range contexts {
			src := strings.ReplaceAll(c, "%", expr)
			if strings.Contains(c, `"$u`) && hasDoubleQuote(v) {
				continue // a double quote would end the string around it
			}
			out, _ := Fold(src, DefaultBudget())
			if out == src {
				t.Errorf("%q does not fold", src)
				continue
			}
			got, want := literals(Tokenize(out)), "q"+v
			if len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return s != want }) {
				t.Errorf("Fold(%q) = %q, which holds %q, want only %q", src, out, got, want)
			}
		}
	}
}

// checkEdits folds src and checks that every edit reads, where it now stands,
// as the token it was written as: nothing next to it runs into it.
func checkEdits(t *testing.T, src string, b Budget) string {
	t.Helper()
	w, f := foldScript(src, nil, b)
	if f.Out == src {
		return src
	}
	at := map[int]Token{}
	for _, tok := range Tokenize(f.Out) {
		at[tok.Pos] = tok
	}
	var strs [][2]int // expandable strings of src, whose code is no token
	for _, tok := range Tokenize(src) {
		if tok.Kind == ExpandString {
			strs = append(strs, [2]int{tok.Pos, tok.End})
		}
	}
	shift, done := 0, 0
	for _, e := range w.edits { // sorted by splice
		if e.pos < done {
			t.Errorf("Fold(%q): the edit %q overlaps another", src, e.text)
			continue
		}
		done = e.end
		text := strings.TrimLeft(e.text, " ")
		pos := e.pos + shift + len(e.text) - len(text)
		shift += len(e.text) - (e.end - e.pos)
		text = strings.Trim(text, " ()")
		if text == "" || slices.ContainsFunc(strs, func(s [2]int) bool { return s[0] < e.pos && e.pos < s[1] }) {
			continue
		}
		if f.Out[pos] == '(' {
			pos++
		}
		if text[0] == '.' { // ". name"
			pos, text = pos+2, text[2:]
		}
		if tok := at[pos]; tok.Text != text {
			t.Errorf("Fold(%q) = %q: %q reads as %v %q", src, f.Out, text, tok.Kind, tok.Text)
		}
	}
	return f.Out
}

// literals are the values of the string literals in toks, also inside the
// $( … ) of expandable strings.
func literals(toks []Token) []string {
	var out []string
	for _, t := range toks {
		if t.Kind == StringLit {
			out = append(out, t.Value)
		}
		for _, p := range t.Parts {
			if p.Expr && strings.HasPrefix(p.Lit, "$(") {
				out = append(out, literals(Tokenize(p.Lit[2:len(p.Lit)-1]))...)
			}
		}
	}
	return out
}

func TestFoldBudget(t *testing.T) {
	b := DefaultBudget()
	b.MaxString = 20
	if out, sinks := Fold(`iex ('aaaaaaaaaaaa'+'bbbbbbbbbbbbbbbbb')`, b); len(sinks) != 0 || strings.Contains(out, "ab") {
		t.Errorf("a string over MaxString: %q, %q", out, sinks)
	}
	// Many small folds of one long variable must not add up past the cap.
	b.MaxString = 1000
	src := "$x='" + strings.Repeat("a", 400) + "';" + strings.Repeat("foo ('b'+'c'+$x);", 50)
	if out, _ := Fold(src, b); len(out) > max(len(src), b.MaxString) {
		t.Errorf("output of %d bytes from %d with MaxString %d", len(out), len(src), b.MaxString)
	}
	b = DefaultBudget()
	b.Steps = 0
	if out, _ := Fold(`foo ('a'+'b')`, b); out != `foo ('a'+'b')` {
		t.Errorf("no steps: %q", out)
	}
}

func TestFoldHostile(t *testing.T) {
	for name, unit := range map[string]string{
		"parens": "(", "blocks": "{", "subs": "$(", "hash": "@{a=", "ifs": "if(1){", "bad groups": "(a b) c (", "strings": `"$(`,
		"concat": "'a'+", "unknown concat": "$u+'a'+", "mixed": "'a'+$u+", "index": "x[0]", "commas": "1,", "strs": "('a'+'b'),",
		"stmts": "foo ('a'+'b');", "vars": "$x='a';", "assign": "$x=", "calls": ".a('b')", "sinks": "iex 'a';", "pipes": "'a'|iex|",
		"opaque": "$x.y=('a'+'b');", "calls2": "$x.y(('a'+'b'),", "elses": "if(1){'a'+'b'}else{", "fn": "function f($a='b'+'c'){", "tail": "$x.y=",
		"adds": "1+", "indexes": "[0]", "bt": "a`b ", "quotes": "'", "dq": "\"",
	} {
		for _, prefix := range []string{"", "$x", "$b+", "'a"} {
			size := 1 << 18
			if prefix != "" {
				size = 1 << 14
			}
			src := prefix + strings.Repeat(unit, size/len(unit))
			start := time.Now()
			out, _ := Fold(src, DefaultBudget())
			if d := time.Since(start); d > 3*time.Second*raceScale() {
				t.Errorf("%s after %q: %v", name, prefix, d)
			}
			if len(out) > max(len(src), DefaultBudget().MaxString) {
				t.Errorf("%s: %d bytes out", name, len(out))
			}
		}
	}
	// Every stage reads the whole pipeline before it.
	for _, stage := range []string{"|iex", "|%{$_}", "|&('i'+'ex')", "|%{iex $_}", "|Out-String"} {
		src := "'a'" + strings.Repeat(stage, (1<<18)/len(stage))
		start := time.Now()
		Fold(src, DefaultBudget())
		if d := time.Since(start); d > time.Second*raceScale() {
			t.Errorf("%s over and over: %v", stage, d)
		}
	}
}

func FuzzFold(f *testing.F) {
	addBenchSamples(f)
	for _, s := range everydayScripts {
		f.Add(s)
	}
	for _, s := range []string{
		`&('Wri'+'te-Host') ("{1}{0}" -f 'lo','hel')`, `$x='a'+'b'; iex $x | foo`, `"$u$('a'+'b')"`, `$o.P=('a'+'b'); if(1){.('a'+'b')'c'}`,
		"I`E`X ${a}.\"b`c\"", `'a' | &($ShellId[1]+$ShellId[13]+'x')`, `@{a='b'+'c'}`, `function f($a='b'+'c',$d){return('e'+'f')}`,
		`$b='YWI=';iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)))`, `$b=[byte[]](97,98);[array]::Reverse($b);-join($b|?{$_ -ne 1}|%{[char]($_ -bxor 1)})`,
		`$m=New-Object IO.MemoryStream(,[byte[]](97,98));$r=New-Object IO.StreamReader($m);$t=$r.ReadToEnd();iex $t;$r.Close()`, `-join('6162' -split '(..)'|?{$_}|%{[char][convert]::ToInt32($_,16)})`,
		`iex (New-Object IO.StreamReader([IO.Compression.DeflateStream]::new([IO.MemoryStream][Convert]::FromBase64String('` + deflated("ls") + `'),'Decompress'))).ReadToEnd()`,
	} {
		f.Add(s)
	}
	b := DefaultBudget()
	b.Steps, b.MaxString = 50_000, 1<<16
	f.Fuzz(func(t *testing.T, src string) {
		_, sinks := Fold(src, b)
		out := checkEdits(t, src, b)
		if len(out) > max(len(src), b.MaxString) {
			t.Fatalf("%d bytes out of %d", len(out), len(src))
		}
		for _, s := range sinks {
			if len(s) > b.MaxString {
				t.Fatalf("a sink of %d bytes", len(s))
			}
		}
		// Folding again may find more once, never without end.
		for i := 0; ; i++ {
			next, _ := Fold(out, b)
			if next == out {
				return
			}
			if i == 8 {
				t.Fatalf("Fold(%q) does not settle: %q, then %q", src, out, next)
			}
			out = next
		}
	})
}

// An escaped character is part of the word it ends, so a string after it needs
// a space to stay an argument of its own.
func TestFoldAfterEscape(t *testing.T) {
	checkFold(t, []foldCase{
		{"foo a`,('b'+'c')", "foo a`, 'bc'"},
		{"foo a` ('b'+'c')", "foo a`  'bc'"},
		{"foo a``,('b'+'c')", "foo a``,'bc'"},
		{"foo a `\n('b'+'c')", "foo a `\n'bc'"},
		{"\x10('Wrq'+'te-Host')r`,(\"i{0}\" -f\r'lo','hl')", "\x10('Wrqte-Host')r`, 'ilo'"},
	})
}

// TestFoldManyIndicators: looking for indicators costs in proportion to the
// text, and the same every time.
func TestFoldManyIndicators(t *testing.T) {
	var list strings.Builder
	for i := range 4000 {
		fmt.Fprintf(&list, "http://h%d.example.com/a ", i)
	}
	src := "$l = '" + list.String() + "'; $n = 'x'; foo \"$l $n\""
	f := FoldScript(src, DefaultBudget())
	if f.Out != src || f.Steps > 16*len(src)/64 {
		t.Errorf("%d steps for %d bytes, unchanged: %v", f.Steps, len(src), f.Out == src)
	}
	for range 10 {
		src := "$a = 'http://a.example.com http://b.example.com'; $b = '/x http://c.example.com/'; foo \"$a$b\".TrimEnd('/')"
		if g, h := FoldScript(src, DefaultBudget()).Steps, FoldScript(src, DefaultBudget()).Steps; g != h {
			t.Fatalf("%d steps, then %d", g, h)
		}
	}
}

// Reading a variable object for its .Value alone changes nothing.
func TestFoldAfterReadingVariable(t *testing.T) {
	checkSinks(t, map[string][]string{
		`$x='a'; (gv ExecutionContext).Value.InvokeCommand.InvokeScript($x)`:                {"a"},
		`$x='a'; (dir 'variable:ex*xt').Value.InvokeCommand.InvokeScript($x)`:               {"a"},
		`$x='a'; (Get-Item variable:ExecutionContext).Value.InvokeCommand.InvokeScript($x)`: {"a"},
		`$x='a'; (gv ExecutionContext -ValueOnly).InvokeCommand.InvokeScript($x)`:           {"a"},
		`$x='a'; (gv 'ex*xt' -Val).InvokeCommand.InvokeScript($x)`:                          {"a"},
		`$x='a'; (gv ExecutionContext -Verbose).InvokeCommand.InvokeScript($x)`:             nil,
		// The object itself could be used to set the variable, and the
		// arguments may have effects of their own.
		`$x='a'; (gv x).Set('b').InvokeCommand.InvokeScript($x)`:              nil,
		`$x='a'; (gv x -OutVariable x).Value.InvokeCommand.InvokeScript($x)`:  nil,
		`$x='a'; (gv (foo)).Value.InvokeCommand.InvokeScript($x)`:             nil,
		`$x='a'; (foo).Value.InvokeCommand.InvokeScript($x)`:                  nil,
		`$x='a'; (gv y).Value.Change([ref]$x).InvokeCommand.InvokeScript($x)`: nil,
	})
}

func TestFoldGiven(t *testing.T) {
	given := map[string]string{"input": "a 1", "env:P": "b 2"}
	for src, want := range map[string]string{
		`iex $input`:     "a 1",
		`${INPUT} | iex`: "a 1",
		`$ExecutionContext.InvokeCommand.InvokeScript($input)`: "a 1",
		`iex "$input"`:           "a 1",
		`iex ([string]$input)`:   "a 1",
		`iex $env:p`:             "b 2",
		`iex (gi env:p).Value`:   "b 2",
		`$env:p='c'; iex $env:p`: "c",
		// $input is an enumerator, not a string, and is another one inside
		// a script block.
		`iex $input[0]`:                   "",
		`iex ($input)[0]`:                 "",
		`iex $input.Length`:               "",
		`iex $input.Substring(1)`:         "",
		`$x = $input; iex $x[0]`:          "",
		`iex ($input+'x')`:                "",
		`iex ('x'+$input)`:                "xa 1",
		`iex ($input -replace 'a','b')`:   "b 1",
		`& { iex $input }`:                "",
		`1 | % { iex $input }`:            "",
		`$x = 1 | % { "$input" }; iex $x`: "",
		`function f { iex $input }; f`:    "",
		`foo; iex $input`:                 "",
		`foo; iex $env:p`:                 "",
		`iex $q`:                          "",
	} {
		f := FoldGiven(src, given, DefaultBudget())
		if got := strings.Join(f.Sinks, "|"); got != want {
			t.Errorf("FoldGiven(%q) sinks %q, want %q", src, got, want)
		}
	}
	if f := FoldScript(`iex $input`, DefaultBudget()); f.Sinks != nil {
		t.Errorf("$input is known without being given: %q", f.Sinks)
	}
}
