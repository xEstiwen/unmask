# unmask

Peel the obfuscation off a PowerShell command line and see what it really does, without running it.

When Defender, an EDR or an event log hands you a command like this:

```
$b = 0x3F,0x22,0x3B,0x37,0x2A,0x36,0x3F,0x74,0x39,0x35,0x37; -join ($b | ForEach-Object { [char]($_ -bxor 0x5A) })
```

`unmask` decodes it layer by layer and lists the indicators it found:

```
$ unmask -f sample.txt
layer 1: byte-array (xor 0x5a)
  example.com

indicators
  domain  example[.]com
```

Everything is static string processing. Nothing is executed, evaluated or downloaded, and indicators are defanged by default so they are safe to paste into a ticket or chat.

## Useful if you

- triage Defender or EDR alerts that contain encoded command lines
- want to read a suspicious command without pasting it into an online tool
- need a decoder you can script and run on a machine without internet access

## Intent

`unmask` reads text. It is not a sandbox: it does not run, evaluate or fetch anything, and it does not tell you whether a command is malicious.

## What it decodes

| Technique | Example |
|---|---|
| `-EncodedCommand` / `-enc` / `-e` | UTF-16LE base64 command lines |
| `FromBase64String("...")` | UTF-16LE or UTF-8 text, also when wrapped in gzip or deflate |
| Byte arrays | `0x3F,0x22,...` with `-bxor <key>` or plain character codes |
| Character codes | `[char]104+[char]116+...`, decimal or hex |
| String concatenation | `'ht'+'tp://'+'host'`, single and double quoted |
| Backtick escapes | ``I`nvoke-`Expression`` |

Layers are decoded repeatedly, so a base64 command that contains a XOR array that contains a URL comes out in three steps. Indicators (URLs, IPv4 addresses, domains) are collected from every layer.

## Build

```bash
git clone https://github.com/xEstiwen/unmask.git
cd unmask
go build -o unmask ./cmd/unmask
```

## Usage

```bash
unmask -f suspicious.txt
unmask -c '<text>'
type suspicious.txt | unmask
unmask -format json -f suspicious.txt
```

| Flag | Default | |
|---|---|---|
| `-f` | | read the text from a file |
| `-c` | | analyse the given text |
| (stdin) | | used when neither `-f` nor `-c` is given |
| `-format` | `text` | `text` or `json` |
| `-max-depth` | `12` | most layers to peel |
| `-raw` | off | print indicators as they are, not defanged |

On Windows, prefer `-f` or stdin over `-c` for real samples: shells and endpoint protection tend to react to obfuscated PowerShell sitting in a command line.

## Antivirus and the release binaries

The tool exists to read obfuscated PowerShell, so its own source and test data contain the very patterns that endpoint products look for. A downloaded binary can be flagged by heuristic engines. Verify it against `SHA256SUMS.txt`, or build it from source with the command above, which takes a few seconds. Do not turn protection off for it.

## Limits

- It only handles the techniques above. Anything that needs evaluation (`-replace` chains, the `-f` format operator, string reversal, SecureString payloads, encryption, XOR with a string key) is left as it is.
- Domain detection is a heuristic: a known list of top-level domains, minus common .NET namespaces such as `System.Net`. Expect an occasional miss or false hit and read the decoded layer yourself.
- A layer is only accepted if it looks like text. Binary payloads are not shown.
- Treat a result as a lead, not a verdict.

## Related tools

CyberChef, PSDecode and similar projects cover more ground or offer more control. `unmask` aims to be a single dependency-free binary that is easy to script and safe to run on a sample, and it stays small on purpose.

## Development

```bash
go test ./...
golangci-lint run
```

## Contributing

Bug reports and pull requests are welcome. For anything bigger than a fix, open an issue first so we can agree on the direction. Run `go test ./...` and `golangci-lint run` before sending a change, and add a test for the behaviour you touched.

## License

MIT
