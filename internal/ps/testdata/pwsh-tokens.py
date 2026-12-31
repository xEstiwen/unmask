#!/usr/bin/env python3
"""Generate pwsh-tokens.jsonl: small scripts and how PowerShell tokenizes them.

    python3 pwsh-tokens.py PWSH [PARSER.ps1] > pwsh-tokens.jsonl

PowerShell only parses the scripts, through pwsh-tokens.ps1. Nothing runs.
"""
import base64
import json
import os
import random
import re
import subprocess
import sys

R = random.Random(20261230)
WANT = 5000  # scripts in the file
MAX_LEN = 160

TRAP = "trap { $script:x='q'; continue }"
FOLD = "$x='a'; nv x 'b' -ea Stop; $x; "

# Scripts that once hid a trap from unmask in what it took for a comment or
# a string, and one per rule that is easy to get wrong.
PROBES = [FOLD + s for s in [
    "echo a'b'#;" + TRAP, 'echo a"b"#;' + TRAP, "echo a$b#;" + TRAP, "echo a$(1)#;" + TRAP,
    "echo $b#;" + TRAP, "echo @b#;" + TRAP, "echo -foo#;" + TRAP, "if(1){} foo#;" + TRAP,
    "echo a\x01#;" + TRAP, "echo \ufeff#;" + TRAP, "/a#;" + TRAP, "echo a<#;" + TRAP + "\n#>",
    "1 > foo#;" + TRAP, "echo a'b'#; '\nx'; " + TRAP + " #'",
    '"$(""#"")"; $null=(1\n); ' + TRAP + ' #"',
    '@"\na`\n"@; \'\n"@\n' + TRAP + "\n#'", "@{b#'\n=1}; " + TRAP + " #'",
    "$t ? 1\n:2#'\n'a ';" + TRAP + "\n#'", "($t ? 1\n:2)#'\n'a ';" + TRAP + "\n#'",
    "break $a..2#;" + TRAP, "break 'a'??b#;" + TRAP, "break - 'b'x#;" + TRAP, "break $a.b`cx#;" + TRAP,
    "break 'b'.b{1}x#;" + TRAP, "break $a::\nbx#;" + TRAP, "break 1*2#;" + TRAP,
    "& \"--%\" '\n" + TRAP + "\n#'", ". '--%' '\n" + TRAP + "\n#'", "& \u2018--%\u2019 '\n" + TRAP + "\n#'",
    "& @'\n--%\n'@ '\n" + TRAP + "\n#'", "echo '--%' '\n" + TRAP + "\n#'",
    "echo '--%' -b '\n" + TRAP + "\n#'",
    "echo `u{D83D}#;" + TRAP, "echo `u{DFFF}#;" + TRAP,
    "0x#'\n'a ';" + TRAP + "\n#'", "0xl#'\n'a ';" + TRAP + "\n#'", "0xkb#'\n'a ';" + TRAP + "\n#'",
]] + [
    "break 'a'??b#c", "break $a.b.c*2#d", "break ! (1)b#c", "break + 'a'.b(1)*2#c", "break - \n'b'c#d",
    "break ++\n$a b#c", "break [ a ]'b'c#d", "break [ a ].b c#d", "break [a ]1#c", "break -1#c", "break ,1,2#c",
    "break $a+=1#c", "break $a=1#c", "break 1.5.b#c", "break $a.- 'b'x#c", "break 'a'<#k#>.b c#d",
    "$t ? 1:\n2#c", "$t ? 1 ? 2\n:3\n:4#c", "$t ? 1\n#k\n:2#c", "$t ? 1:2\nb#c", "$t ? $a++\n:3#c",
    "$a[1,1?2:3]#c", "$a[$t ? 1\n:2]#c", "$a.b(1+1?2:3)#c", "@{a=$t ? 1\n:2\nb=3}#c",
    "& '--%'[0] 'a b", "& '--%'.b #d;e", "& '--%'<#k#> 'a;b", "& '--%' 'a|b#c", "a '--%'.b -x y;e", "a '--%', -x y#e",
    "a -b:'--%' -x y#e", "&'--%'.- '' #c", "a $b.- 'c'x#d", "a $b.- \n'c' d#e",
    "'a`u{D800}'#b", "\"a`u{D83D}`u{DE00}\"#b", "\"`u{DC00}\"#b", "a`u{D83D}`u{DE00}#b", "a \"$('`\"\"')\"#b",
    "break [ a ]?[0]#c", "break [ a ]'x'?[0]#c", "break [ a ]?.b#c", "break - [ a [ b ] ]?[0]]#c;d",
    "[a]++\n$b#c", "[ a ] --\n$b#c", "[a]$c++\n$b#c", "break [ a ] ++ \n$(1)['b'].c#d",
    "-foo:--% 'b;c", "-foo: --% 'b;c", "$a=-foo:--%\"\";;c", "a|-foo:--% 'b;c", "& -foo:--% 'b;c", "-foo:'--%' -b 'c'",
    "&<--% 'b;c", ". <--% <#k#> 'b", "& 2>--% 'b;c", "& $x >--% 'b;c'", "& 2>&1 --% 'b;c", "& 2> 'b' c#d",
    "-0x#c", "!0x#c", "0x..1#c", "0x.b#c", "a 0x#c", "0b#c", "0x_#c", "$t ? 0x:0xl#c",
    "echo a'b'#;$x='z'; $x", "$::#c", "a $::#c", '"$env:a:b"#c', "$a?b#c", "a $b=x#c", "a ${b}=x#c",
    "a $a.b=1#c", "a $a.b\"c\"#c", "a $?[0]#c", "a (1)?.b#c", "a (1)?[0]#c", "a 'b'.#c\nd#c",
    "a :b`'c''#d'", "a -b`'c'#d", "a -b.c#d", "a -b:c#d", "a -b:'c'#d", "a 'b'c#d", "a b c;`-`-% d",
    "a --% b #c;d\n#e", "a --% \"|\" b | c #d", "a -\"-%\" b #c", "a \u2013-% b #c", "a 1,--% b #c",
    ">--% b #c;d", "a >--% b #c;d", "a 2>&1b#c", "a 2>&1#c", "a 7>b#c", "a *>&1 b#c",
    "break 'a'b#c", "break a b#c", "break -a#c", "break ,1?.b#c", "data a {1}#c", ":a while(1){}#c", ":a b#c",
    "for(;;){}else b#c", "if(1){}\ncatch b#c", "!\u0660#c", "+\u0660a#c",
    "[a,#b]1#c", "[a[b#c]]1#d", "[a[b,\n c]]1#d", "[int][b#c]1#d", "(1) ? 1:2#c", "1?2:3#c", "1+1?2:3#c",
    "!0x1#c", "!1#c", "-join1#c", "-joina#c", "1.::b#c", "].b#c", "$a[$(]b#c)]#d", "a `\n#c",
    "if(1){}else{}b#c", "if(1){}.b#c", "a;param(b#c\n)", "param($a=1#c\n)", "if(1){param(b#c\n)}",
    "trap{begin{}$a='b'#c\n}", "function a#b {}#c", "switch(1){a#b{1}}#c", "switch -file a#b {1{}}#c",
    "do{}while(1)a#b", "$a=if(1){}#c", "$a=b#c", "return b#c", "class A{[int]$a=1#c\n}", "enum E{A#c\n}",
    "@'\na'@\n'@#b", '@"\n$(1\n)"@\n"@#b', '@"\na``\n"@#b', "@'\r\na\r\n'@#b", '"$(\'""\')"#c', '"${"}"#c',
    "\u201ca\u201d#b", "\u2018a\u2019#b", "a\u00a0#b", "a\u0085#b", "a\u200b#b", "a\u2028#b",
]

# Every context meets every character that may start or continue a token.
CONTEXTS = [
    "", "a ", "$x=", "(", "a (", "@{b=", "@{", "$a[", "& ", ". ", "1|", "1 + ", "1,", "a 1,", "return ",
    "if(1){", "if(1){}", "[x(", "$a.b(", "switch(1){", "function ", "a>", "1 >", "a -b:", "-join ",
    "break ", "data ", 'a "b"', "a $b", "$b", "a $b.", "(1)", "a (1)", "$b.c", "a $b.c", "a $b.c(1)",
    "a $b[0]", "$b::", "a $b::", "a ${b}", "{}", "a {}", "[int]", "a -5", "a -", "-", "1", "1.", "a .",
    ":a", "a :", "break 'a'", "break $a.b", "break - ", "break [ a ]", "$t ? 1\n", "$t ? 1:", "& '--%'", "a '--%' ",
    "a `u{D83D}", "0x", "0xl", "a 0x", "for(", "foreach($i in ", "param($a=", "class A{", "do{}while(1)", "a @b", "$?", "a $?",
    "a --% ", "a 2>&1", "!", "$b?.", "a`", "a b`", "'b'", "process ", "${b}?", "1..", "$b ? ", "[a,",
]
PIECES = [
    "!", "#", "%", "*", "+", "-", ".", "/", ":", "<", "=", ">", "?", "@", "[a]", "\\", "]", "^", "_", "`",
    "~", "a", "1", "\u2013", "'q'", '"q"', "$v", " ", "\n", "`\n", "<#k#>", "(1)", "{1}", "$(1)", "${v}",
    "::", "..", "--", "--%", "-f", "2>", "&", ",", "|", "&&", ";", "@(1)", "@{}", "\ufeff", "\x01", "if",
    "0x1", "0x", "`u{D83D}", "`u{DE00}", "'--%'", ":2", "? 1", "- 'q'", "1kb", ".5", "\u2018q\u2019", "$?", "??", "?.", "?[0]", "+=", "++", ".b", "$", "{", "in ",
]
SOUP = PIECES + [
    '"', "'", "<#", "#>", "$(", "(", ")", "${", "}", "@'\n", "\n'@", '@"\n', '\n"@', "\u201c", "\u2019",
    "\r\n", "\t", '""', "''", '`"', "trap {}", "-a ", "echo ", "echo ", "b ", "foo", "\n#'", '\n#"', TRAP,
]

STATEMENTS = [
    "$a='b'", "$a.b", "$a.b('c')", "$a[1]", "echo a 'b'", "echo $a.b -c", "echo a>b", "if(1){a}", "if(1){}else{a}",
    "foreach($i in 1,2){a}", "while(1){break a}", "do{a}until(1)", "switch(1){a{b}}", "try{a}catch{b}", "a|b", "& 'a' b",
    ". \"a\" 'b'", "function f{a}", "function f($a){a}", "@{a='b';c=1}", "@(1,'b')", "$(a;b)", "[int]'1'", "[a]::b('c')",
    "'a'+\"b$c\"", "@'\na\n'@", "@\"\n$a\n\"@", "return 'a'", "a 0x", "0x1+2", "class A{[int]$b='c'}", "enum E{a}",
    "$t ? 'a' : 1", "$t ? $a.b\n: 'c'", "($t ? 1\n:2)", "break 'a'", "break $a.b", "continue - 'a'", "break a b",
    "& '--%' a", "& \"--%\".b 'c", "a '--%' -b 'c", "a --% 'b", "\"`u{D83D}`u{DE00}\"", "a `u{DE00}b", "\"$('a`\"b')\"",
]
TAILS = [
    "#;" + TRAP, "x#;" + TRAP, " #;" + TRAP, "#'\n'a ';" + TRAP + "\n#'", " '\n" + TRAP + "\n#'", "'\n" + TRAP + "\n#'",
    "<#;" + TRAP + "\n#>", "\"\n" + TRAP + "\n#\"", "\n:2#'\n'a ';" + TRAP + "\n#'", "\n" + TRAP, "\n'@\n" + TRAP + "\n'@",
]

# Parsing these can load modules, so they never reach PowerShell.
UNSAFE = re.compile("u`?s`?i`?n`?g|c`?o`?n`?f`?i`?g`?u`?r`?a`?t`?i`?o`?n|import-dsc", re.I)


def closers(s):
    pairs, out = {"(": ")", "[": "]", "{": "}"}, []
    for c in s:
        if c in pairs:
            out.append(pairs[c])
        elif out and c == out[-1]:
            out.pop()
    return "".join(reversed(out))


def candidates():
    for c in CONTEXTS:
        for p in PIECES:
            for tail in ("#z", "x#z"):
                yield c + p + tail
                yield c + p + tail + "\n" + closers(c)
    for _ in range(40000):
        s = R.choice(["", "", "echo ", "$x='a'; "]) + "".join(R.choice(SOUP) for _ in range(R.randint(2, 9)))
        yield s
        yield s + ";" + TRAP
    for _ in range(60000):
        s = R.choice(STATEMENTS)
        if R.random() < 0.3:
            s += R.choice([" ", ";", "\n", ",", "|", "+", ""]) + R.choice(STATEMENTS)
        if R.random() < 0.6:
            s = s[:R.randint(1, len(s))]
        yield s + "".join(R.choice(SOUP) for _ in range(R.randint(0, 2))) + R.choice(TAILS)


def parse(pwsh, ps1, scripts):
    """Parse scripts; None stands for one PowerShell's parser throws or hangs on."""
    out = []
    while len(out) < len(scripts):
        batch = scripts[len(out):len(out) + 10000]
        lines = "".join(base64.b64encode(s.encode()).decode() + "\n" for s in batch)
        cmd = [pwsh, "-NoProfile", "-NonInteractive", "-File", ps1]
        try:
            got = subprocess.run(cmd, input=lines.encode(), capture_output=True, timeout=120).stdout
        except subprocess.TimeoutExpired as e:
            got = e.stdout or b""
        res = [json.loads(l) for l in got.decode().split("\n")[:-1] if l.startswith("{")]
        out += res
        if len(res) < len(batch):
            out.append(None)
    return out


def record(src, r):
    """Convert PowerShell's UTF-16 offsets to UTF-8 ones."""
    at, n = [], 0
    for c in src:
        at += [n] * (len(c.encode("utf-16-le")) // 2)
        n += len(c.encode())
    at.append(n)
    kinds = {"Comment": "comments", "NewLine": "seps", "Semi": "seps"}
    for k in ("StringLiteral", "StringExpandable", "HereStringLiteral", "HereStringExpandable"):
        kinds[k] = "strings"
    rec = {"src": src, "comments": [], "strings": [], "seps": [], "hoist": r["hoist"]}
    for kind, a, b in r["tok"]:
        if kind in kinds:
            rec[kinds[kind]].append([at[a], at[b]])
    return rec


def shapes(r):
    """What a script covers: each run of three tokens, and which of them touch."""
    t = r["tok"]
    for i in range(len(t) - 1):
        run = t[max(0, i - 1):i + 2]
        yield tuple((k, i > 0 and a == run[i - 1][2]) for i, (k, a, b) in enumerate(run))


def main():
    pwsh = os.path.expanduser(sys.argv[1])
    ps1 = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "pwsh-tokens.ps1")
    scripts = [s for s in dict.fromkeys(candidates()) if len(s) <= MAX_LEN and s not in PROBES]
    scripts = [s for s in PROBES + scripts if s and not UNSAFE.search(s)]
    parsed = [(s, r) for s, r in zip(scripts, parse(pwsh, ps1, scripts)) if r and not r["err"]]
    for s in set(PROBES) - {s for s, _ in parsed}:
        print("probe with a parse error:", repr(s), file=sys.stderr)
    seen, kept = set(), []
    for s, r in parsed:
        new = set(shapes(r)) - seen
        if s in PROBES or new and len(kept) < WANT:
            seen |= new
            kept.append(record(s, r))
    for rec in kept:
        print(json.dumps(rec, separators=(",", ":")))
    print(f"{len(scripts)} candidates, {len(parsed)} parsed, {len(kept)} kept", file=sys.stderr)


if __name__ == "__main__":
    main()
