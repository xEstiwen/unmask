# PowerShell tokens

`pwsh-tokens.jsonl` records how PowerShell 7.7.1 tokenizes 5,000 small
scripts. `TestAgainstPowerShell` holds the tokenizer to it. One JSON object
per line:

    {"src":"a 'b'#c","comments":[[5,7]],"strings":[[2,5]],"seps":[],"hoist":0}

`comments`, `strings` and `seps` (line breaks and `;`) are `[start, end]` byte
offsets in the UTF-8 text of `src`. `hoist` is the number of `trap` statements
and type definitions. Every script parses without errors.

`pwsh-tokens.py` makes the scripts: a list of known problem cases, every
context crossed with every kind of token, random mixtures, and statements,
some cut short, with a trap after them. Of these it keeps the ones that show a
new sequence of tokens. `pwsh-tokens.ps1` hands each
one to `Parser.ParseInput`. That parses text and executes nothing; the scripts
must not be executed either. Scripts whose parsing could load a module
(`using`, `configuration`) are left out.

A string with half of a surrogate pair in it (`` "`u{D83D}" ``) is a string to
PowerShell and Opaque to the tokenizer, because a Go string cannot hold it.
The test takes the two for the same. PowerShell's parser never returns on some
scripts; the generator gives up on a batch after two minutes and leaves such a
script out.

The tests only read the file and never start PowerShell. To regenerate it,
with the PowerShell build that `bench/gen/README.md` names:

    python3 pwsh-tokens.py ~/.cache/unmask-bench/pwsh/pwsh > pwsh-tokens.jsonl
