package ps

import (
	"strings"
	"testing"
)

// harmlessStatements are statements after which every variable still holds
// what it held.
var harmlessStatements = []string{
	// Preferences decide what is shown and whether an error ends the script.
	`$ErrorActionPreference='SilentlyContinue'`, `$ErrorActionPreference = "Stop"`, `$global:ErrorActionPreference='Stop'`,
	`$ProgressPreference=0`, `$VerbosePreference='Continue'`, `$DebugPreference='SilentlyContinue'`, `$WarningPreference='SilentlyContinue'`,
	`$InformationPreference='Continue'`,
	// What script files may run.
	`Set-ExecutionPolicy Bypass -Scope Process -Force`, `Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope CurrentUser -Confirm:$false`,
	`Set-ExecutionPolicy Bypass -Scope Process -Force -ErrorAction SilentlyContinue`,
	// The protocols of web requests.
	`[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12`, `[System.Net.ServicePointManager]::SecurityProtocol='Tls12'`,
	`[Net.ServicePointManager]::SecurityProtocol=3072`, `[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]'Tls11,Tls12'`,
	`[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12`,
	`[Net.ServicePointManager]::SecurityProtocol = [Enum]::ToObject([Net.SecurityProtocolType], 3072)`,
	// More types, by the name of their assembly.
	`Add-Type -AssemblyName System.Windows.Forms`, `Add-Type -Assembly 'System.IO.Compression.FileSystem'`, `Add-Type -AssemblyName System.Drawing,PresentationCore`,
	`Add-Type -AssemblyName 'System.Web, Version=4.0.0.0, Culture=neutral'`,
	// Errors where there would be $null.
	`Set-StrictMode -Version Latest`, `Set-StrictMode -Version 2.0`, `Set-StrictMode -Off`,
	`Start-Sleep 5`, `Start-Sleep -s 5`, `Start-Sleep -Milliseconds 100`, `sleep -m 100`,
	// A function does nothing before it is called.
	`function foo($a){iex $a;$x='b'}`, "function Get-Thing\n{\n  $script:x='b'\n}", `filter f2 { $_ }`,
}

func TestHarmlessStatements(t *testing.T) {
	for _, s := range harmlessStatements {
		checkExecStrs(t, []strCase{{`$x='a';` + s + ";$x+'c'", "ac"}, {`$x='a'` + "\n" + s + "\n$x+'c'", "ac"}})
	}
	checkExecStrs(t, []strCase{
		{"param($a, $b = 'c')\n$x='a';$x", "a"}, {"# note\nparam()\n$x='a';$x", "a"}, {`[CmdletBinding()]param($a);$x='a';$x`, "a"},
	})
	checkExecUnknown(t, "param($x = 'c')\n$x", "param($x)\n\"$x\"")
	checkSinks(t, map[string][]string{
		"$ErrorActionPreference='SilentlyContinue'\nSet-StrictMode -Version 2\n[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12\n" +
			"function foo { 1 }\n$x='a'\niex $x": {"a"},
	})
}

func TestStatementsThatAreNotHarmless(t *testing.T) {
	for _, s := range []string{
		// What a command is, or whether it does anything, depends on these.
		`$WhatIfPreference='x'`, `$ConfirmPreference='Low'`, `$PSDefaultParameterValues='x'`, `$PSModuleAutoLoadingPreference='None'`, `$MaximumHistoryCount=5`,
		// No literal, or no plain assignment.
		`$ErrorActionPreference=$u`, `$ErrorActionPreference="$u"`, `$ErrorActionPreference=foo`, `$ErrorActionPreference=($x='b')`, `$ErrorActionPreference+='b'`,
		`${variable:ErrorActionPreference}='Stop'`, `$env:ErrorActionPreference=foo`,
		`Set-ExecutionPolicy $u`, `Set-ExecutionPolicy (foo)`, `Set-ExecutionPolicy Bypass -OutVariable x`, `Set-ExecutionPolicy Bypass -Foo`, `Set-ExecutionPolicy Bypass > $u`,
		`Set-ExecutionPolicy Bypass | foo`, `foo | Set-ExecutionPolicy`, `Set-ExecutionPolicy "$(foo)"`,
		`[Net.ServicePointManager]::SecurityProtocol = foo`, `[Net.ServicePointManager]::SecurityProtocol = $u`, `[Net.ServicePointManager]::SecurityProtocol = 'a';foo`,
		`[Net.ServicePointManager]::SecurityProtocol = [Foo]::Tls12`, `[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType](foo)`,
		`[Net.ServicePointManager]::ServerCertificateValidationCallback = {foo}`, `[Foo.ServicePointManager]::SecurityProtocol = 3`,
		`[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::$(foo)`, `[Net.ServicePointManager]::SecurityProtocol.Foo = 3`,
		`Add-Type 'public class A {}'`, `Add-Type -TypeDefinition 'x'`, `Add-Type -Path a.dll`, `Add-Type -AssemblyName .\a.dll`, `Add-Type -AssemblyName 'c:\a'`,
		`Add-Type -AssemblyName a -PassThru`, `Add-Type -AssemblyName a -TypeDefinition b`, `Add-Type -AssemblyName $u`, `Add-Type -AssemblyName`, `Add-Type -MemberDefinition 'x' -Name a -AssemblyName b`, `Add-Type`,
		`Set-StrictMode -Version $u`, `Set-StrictMode foo`, `Start-Sleep (foo)`, `Start-Sleep -x 5`,
		// Functions that stand in front of a command that is modelled, or are kept elsewhere.
		`function Set-Variable {}`, `function iex {}`, `function % {}`, `function New-Object {}`, `function Set-StrictMode {}`, `function global:foo {}`, `function Out-Default {}`,
		`function sleep {}`, `function gcm {}`, `workflow foo {}`, `function foo {};foo`, `function foo {};. foo`, `function foo {}foo`, `function foo {};$y=foo`, `function foo`,
		// A param() anywhere else is a command.
		`param($a)`, `param`,
	} {
		checkExecUnknown(t, `$x='a';`+s+";$x")
	}
	checkExecUnknown(t, `param($a=(foo));$x='a';$x`, `param($a=$(foo));$x='a';$x`, `param([Foo]$a);$x='a';$x`, `param([ValidateScript({foo})]$a);$x='a';$x`,
		`param($ErrorView);$x='a';$x`, `param($a="$(foo)");$x='a';$x`, `[Foo()]param($a);$x='a';$x`, `param($a='b'+'c');$x='a';$x`)
	// What a preference holds is not what it held.
	checkExecUnknown(t, `$VerbosePreference='Stop';$VerbosePreference.ToString()`, `$VerbosePreference='Stop';"$VerbosePreference"`,
		`$VerbosePreference='Stop';[string]$VerbosePreference`, `$ErrorActionPreference='Stop';$ErrorActionPreference`)
	// Strict mode leaves a variable as it was where there would be $null.
	checkExecUnknown(t, `Set-StrictMode -Version 3;$x='a';$x='ab'[5];"b$x"`, `Set-StrictMode -Version 3;$x='a';$y=1,2;$x=$y[0,5];"b$x"`,
		`$y='a';Set-StrictMode -Version 3;Remove-Variable y;"b$y"`)
	checkExecStrs(t, []strCase{{`Set-StrictMode -Version 3;Set-StrictMode -Off;$x='ab'[5];"b$x"`, "b"}})
	// Inside another statement nothing changes.
	checkExecUnknown(t, `$x='a';if(1){$ErrorActionPreference='Stop'};$x`, `$x='a';1|%{$ErrorActionPreference='Stop'};$x`)
	// A long one is not looked at.
	checkExecUnknown(t, `$x='a';[Net.ServicePointManager]::SecurityProtocol = `+strings.Repeat("1 -bor ", 1000)+`1;$x`)
}
