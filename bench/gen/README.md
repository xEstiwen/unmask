# Benchmark sample generation

`bench/data/<technique>.jsonl.gz` holds obfuscated PowerShell with known
plaintext, produced once with Invoke-Obfuscation. One JSON object per line:

    {"command":"Token\\All\\1","plaintext":"...","obfuscated":"..."}

Each file has 50 records: 10 plaintexts (`plaintext.txt`) x 5 runs. The output
is random per run. Nothing was dropped (no output equal to its plaintext, no
errors). `generate.ps1` only rewrites text; no obfuscated output is ever
executed, and the samples must not be executed either.

The plaintexts are benign one-liners shaped like real download cradles. They
point only at `example.com` and the documentation addresses `192.0.2.10`,
`198.51.100.7` and `203.0.113.25`.

## Tools used

| Tool | Version |
| --- | --- |
| PowerShell | 7.7.1, `powershell-7.7.1-linux-x64.tar.gz`, SHA256 `a65a8c81e51dbc4d4f492c737b0a0c635444107748bfb470b04819932dde79eb` (matches the v7.7.1 release notes) |
| Invoke-Obfuscation | commit `f20e7f843edd`, https://github.com/danielbohannon/Invoke-Obfuscation |

Both live under `~/.cache/unmask-bench/` (`pwsh/` and `Invoke-Obfuscation/`),
never in this repository. ICU was present, so
`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT` was not needed.

## Regenerate

    pwsh=~/.cache/unmask-bench/pwsh/pwsh
    out=$(mktemp -d)
    $pwsh -NoProfile -File bench/gen/generate.ps1 \
        -InvokeObfuscation ~/.cache/unmask-bench/Invoke-Obfuscation -Out "$out" -Runs 5
    for f in "$out"/*.jsonl; do gzip -9n -c "$f" > "bench/data/$(basename "$f").gz"; done

`-Seed` (default 20260101) seeds `Get-Random`, so a rerun reproduces the same
files byte for byte, except `encoding-5`, whose AES IV comes from .NET.

## Techniques

| id | `command` | note |
| --- | --- | --- |
| token-all | `Token\All\1` | |
| string-1, string-2, string-3 | `String\1`, `String\2`, `String\3` | |
| encoding-1 ... encoding-8 | `Encoding\1` ... `Encoding\8` | ASCII, Hex, Octal, Binary, SecureString (AES), BXOR, special characters, whitespace |
| compress-1 | `Compress\1` | |
| launcher-ps | `Launcher\PS\4567` | |
| launcher-cmd | `Launcher\CMD\4567` | |
| launcher-wmic | `Launcher\WMIC\4567` | |
| launcher-rundll | `Launcher\RUNDLL\4567` | |
| launcher-var | `Launcher\VAR+\4567` | |
| launcher-stdin | `Launcher\STDIN+\4567` | |

That is 19 technique files.

## Launcher flag sets

The six launcher sub-menus were listed once in a throwaway session
(`-Command 'LAUNCHER,<name>'` without `-Quiet`). All six offer the same flags:

    0 NO EXECUTION FLAGS    5 -Command
    1 -NoExit               6 -WindowStyle Hidden
    2 -NonInteractive       7 -ExecutionPolicy Bypass
    3 -NoLogo               8 -Wow64 (to path 32-bit powershell.exe)
    4 -NoProfile

Every launcher uses the same fixed set, `4567`: `-NoProfile -Command
-WindowStyle Hidden -ExecutionPolicy Bypass`, the command line seen most often
in real payloads. `-NoExit` would leave the session open, `-Wow64` only changes
the executable path, and `-NonInteractive`/`-NoLogo` add nothing a decoder has
to handle. Invoke-Obfuscation shuffles and abbreviates the flags per run.

## Behaviour under pwsh 7 on Linux

Invoke-Obfuscation was written for Windows PowerShell 5.1. It is unpatched
here; two differences were worked around in `generate.ps1`.

- **Backslash menu paths fail.** `-Command 'Token\All\1'` returns the input
  unchanged. Invoke-Obfuscation splits it with `.Split('/\')`, which Windows
  PowerShell treats as a set of two separator characters and .NET Core treats
  as one two-character string. The same menu path given as comma-separated
  steps (`TOKEN,ALL,1`) works, so every technique was generated that way. The
  `command` field still holds the backslash form. No technique was skipped.
- **Turkish locale breaks case handling.** On a `tr_TR` host
  `"I".ToLower()` is a dotless i, so menu names stop matching and random casing
  can emit non-ASCII letters. `generate.ps1` pins the invariant culture; no
  sample contains a non-ASCII character.

## Things a consumer should know

- `token-all` and the `string-*` techniques rewrite the command text, not just
  its string literals (random case, ticks, `&(...)` calls, reordering).
  Folding a sample yields equivalent code, not necessarily the exact bytes of
  `plaintext`; compare after normalising case and whitespace.
- The `launcher-*` techniques only wrap the payload. The payload text stays
  plain inside the command line; the wrapper (`cmd /c`, `wmic process call
  create`, `rundll32 SHELL32.DLL,ShellExec_RunDLL`, `set` + `iex`, `echo |`
  stdin) is what gets obfuscated.
- One plaintext uses double quotes (`Write-Host "Hello from example.com" ...`).
  Invoke-Obfuscation's own quoting for it in the `launcher-*` files is not
  always valid `cmd.exe` syntax; 5 of the 50 records per launcher file are
  affected. In `launcher-wmic` it is 15, because the payload is also split at
  its commas.
- Static checks at generation time (data only, nothing executed): in every
  record of `encoding-1`, `-2`, `-3`, `-4`, `-6` and `compress-1` the plaintext
  can be recovered from the obfuscated text. `encoding-5` (AES) was not
  independently decoded.
