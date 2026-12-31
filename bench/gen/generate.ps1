<#
.SYNOPSIS
Generates the unmask benchmark samples: benign plaintexts run through
Invoke-Obfuscation, one JSON-lines file per technique.

.DESCRIPTION
This script only transforms text. It hands each plaintext to Invoke-Obfuscation
as a [ScriptBlock] object (which parses it, nothing more), collects the string
that comes back, and writes it to disk. It never invokes, evaluates or pipes
any obfuscated output into anything.

Record format, one JSON object per line:
  {"command":"Token\\All\\1","plaintext":"...","obfuscated":"..."}

.PARAMETER InvokeObfuscation
Directory holding Invoke-Obfuscation.psd1 (a checkout of
https://github.com/danielbohannon/Invoke-Obfuscation at f20e7f843edd).

.PARAMETER Out
Directory that receives <technique>.jsonl (created if missing).

.PARAMETER Runs
Obfuscation runs per plaintext. Output is random per run, so 10 plaintexts
and 5 runs give 50 samples per technique.

.PARAMETER Seed
Seed for Get-Random, so a rerun reproduces the same samples (Encoding\5 is
the one exception: its AES IV comes from .NET, not Get-Random).

.PARAMETER Plaintext
File with one plaintext per line. Defaults to plaintext.txt next to this script.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InvokeObfuscation,
    [Parameter(Mandatory)][string]$Out,
    [int]$Runs = 5,
    [int]$Seed = 20260101,
    [string]$Plaintext = (Join-Path $PSScriptRoot 'plaintext.txt')
)

$ErrorActionPreference = 'Stop'

# Invoke-Obfuscation calls .ToLower()/.ToUpper() on menu input and for random
# casing. Under a Turkish locale "I".ToLower() is a dotless i, so menu matching
# fails and random casing emits non-ASCII letters. Pin the invariant culture.
[System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::InvariantCulture
[System.Threading.Thread]::CurrentThread.CurrentUICulture = [System.Globalization.CultureInfo]::InvariantCulture

# Technique id -> Invoke-Obfuscation menu path. The launcher flag sets are fixed
# (see README.md): 4 = -NoProfile, 5 = -Command, 6 = -WindowStyle Hidden,
# 7 = -ExecutionPolicy Bypass.
$LauncherFlags = '4567'
$techniques = [ordered]@{
    'token-all'       = 'Token\All\1'
    'string-1'        = 'String\1'
    'string-2'        = 'String\2'
    'string-3'        = 'String\3'
    'encoding-1'      = 'Encoding\1'
    'encoding-2'      = 'Encoding\2'
    'encoding-3'      = 'Encoding\3'
    'encoding-4'      = 'Encoding\4'
    'encoding-5'      = 'Encoding\5'
    'encoding-6'      = 'Encoding\6'
    'encoding-7'      = 'Encoding\7'
    'encoding-8'      = 'Encoding\8'
    'compress-1'      = 'Compress\1'
    'launcher-ps'     = "Launcher\PS\$LauncherFlags"
    'launcher-cmd'    = "Launcher\CMD\$LauncherFlags"
    'launcher-wmic'   = "Launcher\WMIC\$LauncherFlags"
    'launcher-rundll' = "Launcher\RUNDLL\$LauncherFlags"
    'launcher-var'    = "Launcher\VAR+\$LauncherFlags"
    'launcher-stdin'  = "Launcher\STDIN+\$LauncherFlags"
}

Import-Module (Join-Path $InvokeObfuscation 'Invoke-Obfuscation.psd1') -ErrorAction Stop

$plaintexts = @(Get-Content -LiteralPath $Plaintext | Where-Object { $_.Trim() -ne '' })
if ($plaintexts.Count -eq 0) { throw "no plaintexts in $Plaintext" }

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding($false)
Get-Random -SetSeed $Seed | Out-Null

foreach ($id in $techniques.Keys) {
    $command = $techniques[$id]
    # pwsh 7 (.NET Core) binds String.Split('/\') to Split(string), a literal
    # two-character separator, where Windows PowerShell 5.1 treated it as a char
    # set. Invoke-Obfuscation's own parsing of a backslash-delimited path
    # (Token\All\1) therefore fails under pwsh 7. The CLI also accepts the same
    # menu path as comma-separated steps, which splits correctly.
    $menuPath = $command.Replace('\', ',')

    $lines = New-Object System.Collections.Generic.List[string]
    $failed = 0
    $unchanged = 0
    foreach ($p in $plaintexts) {
        for ($run = 0; $run -lt $Runs; $run++) {
            try {
                $result = Invoke-Obfuscation -ScriptBlock ([ScriptBlock]::Create($p)) -Command $menuPath -Quiet -ErrorAction Stop 6>$null
            }
            catch {
                $failed++
                continue
            }
            $obfuscated = (@($result) | ForEach-Object { [string]$_ }) -join "`n"
            if ($obfuscated -ceq $p -or $obfuscated.Trim() -eq '') {
                $unchanged++
                continue
            }
            $lines.Add(([ordered]@{ command = $command; plaintext = $p; obfuscated = $obfuscated } | ConvertTo-Json -Compress))
        }
    }

    '{0,-16} {1,-26} kept={2} dropped-unchanged-or-empty={3} errors={4}' -f $id, $command, $lines.Count, $unchanged, $failed
    # The scores are out of a fixed number of samples per technique.
    $wanted = $plaintexts.Count * $Runs
    if ($lines.Count -lt $wanted) { throw "${id}: only $($lines.Count) of $wanted samples" }
    [System.IO.File]::WriteAllLines((Join-Path $Out "$id.jsonl"), $lines, $utf8)
}
