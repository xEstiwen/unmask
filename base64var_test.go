package unmask

import (
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// inTry is a script in which the evaluator knows no variable. LIT is listed in
// base64, in quotes.
const inTry = `try{$b=LIT; MORE; iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)))}catch{}`

func withLiteral(src string) string {
	return strings.ReplaceAll(src, "LIT", "'"+base64.StdEncoding.EncodeToString([]byte(listed))+"'")
}

func TestBase64Variable(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	for src, technique := range map[string]string{
		strings.Replace(inTry, "MORE", `if($b.Length){foo "it is $b"}; if($b){foo -x $b -y; foo $b | bar}; foreach($c in $b){}; $c = $b; return $b`, 1): "base64 (utf-8)",
		strings.Replace(inTry, "MORE", "foo -b $x.b; $bb = 'x'; $env:b = 'x' <# $b = 1 #>", 1):                                                          "base64 (utf-8)",
		`$B = LIT; if($x){foo ([Convert]::FromBase64String( "${b}" ))}`:                                                                                 "base64 (utf-8)",
		"if($x){\n [string]$script:b = LIT # comment\n foo ([Convert]::FromBase64String($b))\n}":                                                        "base64 (utf-8)",
		"if($x){foo ([Convert]::FromBase64String(\"$global:b\"))}\n$b = @'\n" + b64([]byte(listed)) + "\n'@":                                            "base64 (utf-8)",
		`$k="AAEC"; $b=LIT; try{foo ([Convert]::FromBase64String($k)) ([Convert]::FromBase64String($b))}catch{}`:                                        "base64 (utf-8)",
		`iex 'cls'; $b=LIT; try{foo ([Convert]::FromBase64String($b))}catch{}`:                                                                          "base64 (utf-8)",
		`try{$b="` + utf16Base64(listed) + `"; foo ([Convert]::FromBase64String($b))}catch{}`:                                                           "base64 (utf-16le)",
		`try{$b='` + b64(deflated(t, []byte(listed))) + `'; foo ([Convert]::FromBase64String($b)) Compression}catch{}`:                                  "base64 (deflate)",
		`function d([string]$s){[Convert]::FromBase64String($s)}; foo (d LIT)`:                                                                          "base64 (utf-8)",
		"function Get-It\n{\n param([string] $s)\n [Convert]::FromBase64String($s)\n}\nGet-It(LIT)":                                                     "base64 (utf-8)",
	} {
		src = withLiteral(src)
		if !slices.Contains(Run(src, Options{}).Layers, Layer{Technique: technique, Output: listed}) {
			t.Errorf("Run(%q)\n%s\nwant %s", src, layersOf(Run(src, Options{})), technique)
		}
	}
}

// TestBase64VariableDeclines: what may give the variable another value.
func TestBase64VariableDeclines(t *testing.T) {
	const function = `function d($s){[Convert]::FromBase64String($s)}; `
	scripts := []string{
		`try{$b=LIT.Replace('a','b'); foo ([Convert]::FromBase64String($b))}catch{}`,
		`try{$b=LIT -replace 'a','b'; foo ([Convert]::FromBase64String($b))}catch{}`,
		`try{$b=LIT,'x'; foo ([Convert]::FromBase64String($b))}catch{}`,
		`try{$b=foo LIT; foo ([Convert]::FromBase64String($b))}catch{}`,
		`try{[char[]]$b=LIT; foo ([Convert]::FromBase64String($b))}catch{}`,
		`try{$b="$x` + strings.Trim(withLiteral("LIT"), "'") + `"; foo ([Convert]::FromBase64String($b))}catch{}`,
		`try{$_=LIT; foo ([Convert]::FromBase64String($_))}catch{}`,
		`try{@{$b=LIT}; foo ([Convert]::FromBase64String($b))}catch{}`,
		`try{$x.$b=LIT; foo ([Convert]::FromBase64String($b))}catch{}`,
		`try{$b=LIT; foo ([Convert]::FromBase64String($b+$c)) ([Convert]::FromBase64String($b.Trim('='))) ([Convert]::FromBase64String($c))}catch{}`,
		`try{$b=LIT; foo '[Convert]::FromBase64String($c)' # FromBase64String($b)` + "\n}catch{}",
		`param($b=LIT); foo ([Convert]::FromBase64String($b))`,
		`&{param($b) foo ([Convert]::FromBase64String($b))} LIT`,
		`iex 'cls'; $b='AAEC'; try{$b=LIT; foo ([Convert]::FromBase64String($b))}catch{}`,
		function + `foo (d LIT); foo (d 'AAEC')`,
		function + `foo (d LIT 'x')`,
		function + `foo (d $x); foo LIT`,
		function + `foo (d (LIT+$x))`,
		function + `foo (d LIT); $s = 'AAEC'`,
		function + `foo (d LIT); sal e d; foo (e 'AAEC')`,
		function + `foo (d LIT); function d($t){}`,
		function + `foo (d LIT); function e($s){}`,
		function + `foo (d LIT); . d 'AAEC'`,
		function + `foo (d LIT); & "d" 'AAEC'`,
		function + `foo (d LIT); $function:d = {}`,
		function + `foo d LIT`,
		`function d {{param($s) [Convert]::FromBase64String($s)}}; foo (d LIT)`,
		`try{foo $b=LIT; foo ([Convert]::FromBase64String($b))}catch{}`,
		"&{param(\n$b=LIT\n) foo ([Convert]::FromBase64String($b))} $x",
		function + `foo (d $x); &{param($s) foo}`,
		`function d($s){foo {param($t) [Convert]::FromBase64String($t)}}; foo (d LIT)`,
		`function d($a,$s){[Convert]::FromBase64String($s)}; foo (d LIT)`,
		`function d($s='AAEC'){[Convert]::FromBase64String($s)}; foo (d LIT)`,
		`function d([byte[]]$s){[Convert]::FromBase64String($s)}; foo (d LIT)`,
		`function d($s){[Convert]::FromBase64String($s)}; &{param($t) foo} (d $x) LIT`,
	}
	for _, more := range []string{
		"$b = LIT", "$B = 'x'", "$script:b = 'x'", "${b} = 'x'", "$b = $c", "$b += 'x'", "$b ??= 'x'", "$b++", "--$b", "return $b++", "return ++$b", "$c = $b = 'x'", "$c = $b++", "$b = $b -replace 'a','b'",
		"$a, $b = 'x', 'y'", "$b, $a = 'x', 'y'", "($b) = 'x'", "Set-Variable b x", "sv ('b') x", "nv -Name $n -Value x", "'x' | Set-Variable $n",
		"& 'Set-Variable' b x", "Utility\\Set-Variable $n x", "Clear-Variable *", "rv $n", "si variable:$n x", "$variable:b = 'x'",
		"$ExecutionContext.SessionState.PSVariable.Set($n, 'x')", "foo ([ref]$b)", "foo ([ref] ($b))", "foreach($b in $c){}", "foreach ($b\nin $c){}",
		"function e($b){}", "filter e($b){}", "[Convert]::FromBase64String($b){}; $b += 'x'", "function e{param([int]$b) 1}", "foo {param($a, $b)}", "foo -OutVariable b", "foo '.' b", "foo '::' b", `foo -OutVariable "b"`, `tee -Variable "b"`, `foo -ov:"b"`, `foo -ov "+b"`, `(gv "b").Value = 'x'`, "foo -ov:b", "foo -ov +b", "tee -Variable 'b'",
		"(gv b).Value = 'x'", `foo '$b = "x"; bar $q'`, "foo \"`$b = 1\"", `foo "$($b = 'x')"`, "foo 'sv q 1'", "class a { $b }", "data b { 'x' }",
	} {
		scripts = append(scripts, strings.Replace(inTry, "MORE", more, 1))
	}
	for _, src := range scripts {
		src = withLiteral(src)
		if got := all(src); strings.Contains("\n"+got+"\n", "\n"+listed+"\n") {
			t.Errorf("Run(%q)\n%s", src, got)
		}
	}
}

// TestBase64VariableMixed: what is worked out from the bytes first is shown
// only if they are a script already.
func TestBase64VariableMixed(t *testing.T) {
	mix := func(f func(i int) byte) string {
		b := make([]byte, len(listed))
		for i := range b {
			b[i] = f(i)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	for by, lit := range map[string]string{
		"$c=$c|%{$_ -bxor 3}":                                 mix(func(i int) byte { return listed[i] ^ 3 }),
		"$c=$c|%{$_ -bxor $k}":                                mix(func(i int) byte { return listed[i] ^ 1 }),
		"$c=$c|%{$_ - 1}":                                     mix(func(i int) byte { return listed[i] + 1 }),
		"[array]::Reverse($c)":                                mix(func(i int) byte { return listed[len(listed)-1-i] }),
		"$c=$c[-1..-($c.Length)]":                             mix(func(i int) byte { return listed[len(listed)-1-i] }),
		"$c=$a.CreateDecryptor().TransformFinalBlock($c,0,9)": mix(func(i int) byte { return listed[i] ^ byte(i%8) }),
	} {
		src := "try{$b='" + lit + "'; $c=[Convert]::FromBase64String($b); " + by + "; iex ([Text.Encoding]::UTF8.GetString($c))}catch{}"
		if out, detail, ok := base64Variable(src); ok {
			t.Errorf("%q made up %q (%s)", src, out, detail)
		}
		src = strings.Replace(src, lit, base64.StdEncoding.EncodeToString([]byte(listed)), 1)
		if out, _, _ := base64Variable(src); out != listed {
			t.Errorf("base64Variable(%q) = %q", src, out)
		}
	}
}

// TestBase64VariableChanged: a variable is held to the same as a list.
func TestBase64VariableChanged(t *testing.T) {
	lit := func(list string) string {
		var b []byte
		for _, n := range strings.Split(strings.Trim(list, "()"), ",") {
			c, err := strconv.Atoi(n)
			if err != nil {
				t.Fatal(err)
			}
			b = append(b, byte(c))
		}
		return "'" + base64.StdEncoding.EncodeToString(b) + "'"
	}
	for src, list := range changed() {
		src = "$z=" + lit(list) + "; " + strings.Replace(src, "LIST", "([Convert]::FromBase64String($z))", 1)
		if out, detail, ok := base64Variable(src); ok {
			t.Errorf("%q made up %q (%s)", src, out, detail)
		}
	}
}

func TestManyVariables(t *testing.T) {
	size := 1 << 20
	if underRace() {
		size /= 16
	}
	ref := "[Convert]::FromBase64String($b);"
	number := func(unit string) string {
		var b strings.Builder
		for i := 0; b.Len() < size; i++ {
			b.WriteString(strings.ReplaceAll(unit, "N", strconv.Itoa(i)))
		}
		return b.String()
	}
	for _, src := range []string{
		number("$bN='AAEC';[Convert]::FromBase64String($bN);"), number("$bN='AAEC';") + strings.Repeat(ref, size/len(ref)),
		"$b='AAEC';" + strings.Repeat(ref, size/len(ref)), number("function dN($sN){[Convert]::FromBase64String($sN)};dN 'AAEC';"),
		number("$aN,") + ref, ref + strings.Repeat("(", size), ref + strings.Repeat("$b=", size/3), ref + strings.Repeat("function d(", size/11),
		ref + strings.Repeat("[ref](", size/6) + "$b", ref + strings.Repeat("\"$b\" ", size/5), ref + strings.Repeat("\n$b", size/3),
		"$b='" + strings.Repeat("AAEC", size/4) + "';" + strings.Repeat(ref, size/len(ref)),
	} {
		took := time.Hour
		for range 3 { // the machine may be busy
			start := time.Now()
			base64Variable(src)
			if took = min(took, time.Since(start)); took < 3*time.Second {
				break
			}
		}
		if took > 3*time.Second {
			t.Errorf("%.60q took %v", src, took)
		}
	}
}
