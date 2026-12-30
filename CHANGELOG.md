# Changelog

## 0.2.0 - unreleased

Decoding no longer rests on regular expressions: scripts are tokenized, parsed and their constant expressions worked out, still without running anything.

Added

- constant folding: `-f`, `-join`, `-split`, `-replace`, `-bxor`, indexing, string methods, byte arrays, text encodings, base64, gzip and deflate streams, and variables with a known value
- strings that are run as code (`iex`, `&`, `| iex`) become the next layer, and the rest of the script is still decoded
- launchers: scripts behind `powershell`, `cmd`, `wmic` and `rundll32` command lines, also when passed through a variable or standard input
- a benchmark of 950 Invoke-Obfuscation samples; 800 decode, and a test fails if a technique gets worse
- a test of 91 command lines after the shapes of public reports; 86 decode, the rest are listed with the reason
- a base64 string in a variable is found inside `try`, `if` and functions too, when the variable has only one value
- fuzz tests, in CI and weekly
- the package can be imported: `github.com/xEstiwen/unmask`
- `Options.MaxSteps` bounds the work on hostile input

Changed

- the module path is `github.com/xEstiwen/unmask`
- a list of numbers is only read as text when the script turns it into characters and the XOR key is known
- the pieces of a split string, and URLs whose host cannot be one, are no longer listed as indicators
- finding indicators takes linear time; 1 MB of URLs used to take half a minute

Removed

- macOS from the CI matrix, because hosted macOS jobs were cancelled before a runner picked them up; the release still has darwin binaries

## 0.1.0 - 2026-11-27

First release.

- layered static decoding: -EncodedCommand, FromBase64String (also gzip and deflate), XOR byte arrays, character codes, string concatenation, backtick escapes
- indicators (URL, IPv4, domain) from every layer, defanged by default
- text and JSON output, nothing is executed or fetched
