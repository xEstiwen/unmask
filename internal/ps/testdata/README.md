# PowerShell tokens

`pwsh-tokens.jsonl` records how PowerShell 7.7.1 tokenizes 1,900 small
scripts. `TestAgainstPowerShell` holds the tokenizer to it. One JSON object
per line:

    {"src":"a 'b'#c","comments":[[5,7]],"strings":[[2,5]],"seps":[],"hoist":0}

`comments`, `strings` and `seps` (line breaks and `;`) are `[start, end]` byte
offsets in the UTF-8 text of `src`. `hoist` is the number of `trap` statements
and type definitions. Every script parses without errors.

`pwsh-tokens.py` makes the scripts: a list of known problem cases, every
context crossed with every kind of token, and random mixtures, of which it
keeps those that show a new sequence of tokens. `pwsh-tokens.ps1` hands each
one to `Parser.ParseInput`. That parses text and executes nothing; the scripts
must not be executed either. Scripts whose parsing could load a module
(`using`, `configuration`) are left out.

The tests only read the file and never start PowerShell. To regenerate it,
with the PowerShell build that `bench/gen/README.md` names:

    python3 pwsh-tokens.py ~/.cache/unmask-bench/pwsh/pwsh > pwsh-tokens.jsonl
