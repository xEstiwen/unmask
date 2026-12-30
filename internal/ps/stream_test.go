package ps

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"io"
	"strings"
	"testing"
	"time"
)

func deflated(s string) string {
	var b bytes.Buffer
	w, _ := flate.NewWriter(&b, flate.BestCompression)
	_, _ = io.WriteString(w, s)
	_ = w.Close()
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

func gzipped(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = io.WriteString(w, s)
	_ = w.Close()
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

const unzip = `[IO.Compression.CompressionMode]::Decompress`

func TestDecompress(t *testing.T) {
	gz, df := `[Convert]::FromBase64String('`+gzipped("Get-Date é")+`')`, `[Convert]::FromBase64String('`+deflated("Get-Date")+`')`
	checkStrs(t, []strCase{
		{`(New-Object IO.StreamReader(New-Object IO.Compression.GzipStream((New-Object IO.MemoryStream(,` + gz + `)),` + unzip + `))).ReadToEnd()`, "Get-Date é"},
		{`(New-Object System.IO.StreamReader((New-Object System.IO.Compression.DeflateStream([System.IO.MemoryStream]` + df + `,[System.IO.Compression.CompressionMode]::Decompress)),[Text.Encoding]::ASCII)).ReadToEnd()`, "Get-Date"},
		{`(New-Object IO.StreamReader (New-Object IO.Compression.DeflateStream ([IO.MemoryStream]` + df + `),(` + unzip + `))).ReadToEnd()`, "Get-Date"},
		{`[IO.StreamReader]::new([IO.Compression.DeflateStream]::new([IO.MemoryStream]::new(` + df + `),` + unzip + `)).ReadToEnd()`, "Get-Date"},
		{`(New-Object IO.StreamReader(New-Object IO.Compression.DeflateStream([IO.MemoryStream]` + df + `,'Decompress'))).ReadToEnd()`, "Get-Date"},
		{`New-Object IO.Compression.DeflateStream([IO.MemoryStream]` + df + `,` + unzip + `)|%{New-Object IO.StreamReader($_,[Text.Encoding]::ASCII)}|%{$_.ReadToEnd()}`, "Get-Date"},
		{`(New-Object -TypeName IO.StreamReader -ArgumentList (New-Object IO.MemoryStream(,[byte[]](0xEF,0xBB,0xBF,97)))).ReadToEnd()`, "a"},
		{`(New-Object IO.StreamReader((New-Object IO.MemoryStream(,[byte[]](0xFF,0xFE,97,0))),[Text.Encoding]::ASCII)).ReadToEnd()`, "a"},
		{`(New-Object IO.StreamReader((New-Object IO.MemoryStream(,[byte[]](97,0))),[Text.Encoding]::Unicode)).ReadToEnd()`, "a"},
	})
	reader := func(of string) string { return `(New-Object IO.StreamReader(` + of + `)).ReadToEnd()` }
	short := base64.StdEncoding.EncodeToString([]byte{0x1f, 0x8b, 8, 0})
	checkUnknown(t,
		reader(`New-Object IO.Compression.GzipStream([IO.MemoryStream]`+df+`,`+unzip+`)`), reader(`New-Object IO.Compression.DeflateStream([IO.MemoryStream]`+df+`,[IO.Compression.CompressionMode]::Compress)`),
		reader(`New-Object IO.Compression.GzipStream([IO.MemoryStream][Convert]::FromBase64String('`+short+`'),`+unzip+`)`), reader(`'C:\a.txt'`), reader(gz),
		reader(`New-Object IO.MemoryStream`), reader(`(New-Object IO.MemoryStream(,[byte[]](200,201)))`), `(New-Object IO.StreamReader([IO.MemoryStream]`+df+`)).ReadLine()`,
		`[string](New-Object IO.MemoryStream(,`+df+`))`, `[string]`+unzip, `[string][IO.MemoryStream]`+df, `(New-Object IO.StreamReader([IO.MemoryStream]`+df+`,'x',1,2)).ReadToEnd()`,
	)
}

// A stream can be read once: whatever may read it a second time is unknown.
func TestStreamIsReadOnce(t *testing.T) {
	open := `$s = New-Object IO.MemoryStream(,[byte[]](97,98)); $r = New-Object IO.StreamReader($s); `
	checkExecStrs(t, []strCase{
		{open + `$r.ReadToEnd()`, "ab"}, {open + `$t = $r.ReadToEnd(); $t`, "ab"}, {open + `$t = $r.ReadToEnd(); $r.Close(); $s.Dispose(); $t`, "ab"},
		{open + `$q = $r; $q.ReadToEnd()`, "ab"}, {open + `$t = 'x'; $r.Close(); $t`, "x"}, {open + `$l = 'x'; Write-Host $r; $l`, "x"},
	})
	checkExecUnknown(t,
		open+`$t = $r.ReadToEnd(); $r.ReadToEnd()`, open+`$t = $r.ReadToEnd(); $u = $r.ReadToEnd(); $u`, open+`$r.ReadToEnd() + $r.ReadToEnd()`,
		open+`$q = $r; $t = $q.ReadToEnd(); $r.ReadToEnd()`, open+`$t = $r.ReadToEnd(); (New-Object IO.StreamReader($s)).ReadToEnd()`,
		open+`$l = ,$r; $t = $r.ReadToEnd(); $l[0].ReadToEnd()`, open+`$t = 1,2 | % { $r.ReadToEnd() }; $t`, open+`$r.Close(); $r.ReadToEnd()`,
		open+`$t = $r.EndOfStream; $r.ReadToEnd()`, open+`$s.Length; $r.ReadToEnd()`, open+`$t = $u -and $r.EndOfStream; $r.ReadToEnd()`, open+`if($r.EndOfStream){}; $r.ReadToEnd()`,
		`$r='x'; 1,2 | % { $t = $u -and $r.EndOfStream; $t = $r.ReadToEnd(); $r = New-Object IO.StreamReader([IO.MemoryStream][byte[]](97,98)) }; $t`,
		open+`$t = $r.BaseStream; $r.ReadToEnd()`, open+`$t = $r.ReadLine(); $r.ReadToEnd()`, open+`$s.Position = 1; $r.ReadToEnd()`, open+`$t = $s.ReadByte(); $r.ReadToEnd()`,
		open+`foo $r; $r.ReadToEnd()`, open+`$o = New-Object Foo.Bar($s); $r.ReadToEnd()`, open+`iwr http://example.com -Method post -Body $s; $r.ReadToEnd()`,
		open+`$u + $r.ReadToEnd(); $r.ReadToEnd()`, `$b = [byte[]](97,98); $r = New-Object IO.StreamReader(New-Object IO.MemoryStream(,$b)); [array]::Reverse($b); $r.ReadToEnd()`,
	)
	// The text in its place would hide from the next reader that it is gone.
	checkUnfolded(t, open+`foo $r.ReadToEnd() $r.ReadToEnd()`, open+`$t = $r.ReadToEnd(); foo $t $r.ReadToEnd()`, open+`$t = $r.ReadToEnd().Replace('a','c'); foo $t`)
	checkFold(t, []foldCase{{open + `foo $r.ReadToEnd() ('c'+'d')`, open + `foo $r.ReadToEnd() 'cd'`}})
	checkSinks(t, map[string][]string{
		open + `iex $r.ReadToEnd()`: {"ab"}, open + `$t = $r.ReadToEnd(); iex $t`: {"ab"}, open + `$r.ReadToEnd() | iex`: {"ab"},
		open + `$t = $r.ReadToEnd(); iex $r.ReadToEnd()`: nil,
	})
}

// What is inflated is bounded by the string limit and by the steps.
func TestInflateBudget(t *testing.T) {
	bomb := `$b='` + deflated(strings.Repeat("a", 64<<20)) + `';`
	read := `(New-Object IO.StreamReader(New-Object IO.Compression.DeflateStream([IO.MemoryStream][Convert]::FromBase64String($b),` + unzip + `))).ReadToEnd()`
	start := time.Now()
	f := FoldScript(bomb+strings.Repeat("$x="+read+";", 200)+"iex $x", DefaultBudget())
	if d := time.Since(start); d > 2*time.Second*raceScale() || len(f.Sinks) > 0 {
		t.Errorf("%v, %d sinks", d, len(f.Sinks))
	}
	b := DefaultBudget()
	b.MaxString = 1000
	src := `$b='` + deflated(strings.Repeat("a", 1001)) + `';iex ` + read
	if f := FoldScript(src, b); len(f.Sinks) > 0 {
		t.Errorf("%d bytes over the limit", len(f.Sinks[0]))
	}
	b.MaxString = 1001
	if f := FoldScript(src, b); len(f.Sinks) != 1 {
		t.Errorf("%d sinks at the limit", len(f.Sinks))
	}
	// Half a megabyte of script fits.
	if f := FoldScript(`$b='`+deflated(strings.Repeat("Get-Date;", 1<<16))+`';iex `+read, DefaultBudget()); len(f.Sinks) != 1 {
		t.Errorf("%d sinks of 0.5 MB", len(f.Sinks))
	}
}
