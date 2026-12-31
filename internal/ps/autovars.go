package ps

import "strings"

// The variables PowerShell defines before a script runs. Only values that
// are the documented defaults of Windows PowerShell 5.1 are here: that is
// the shell Invoke-Obfuscation targets, and the one whose $PSHome and
// $ShellId obfuscators slice. A value that varies by machine, user or
// session ($env:USERNAME, $HOME, $PWD, $PID, $Host …) is not here and
// stays Unknown.

// autoVar is a predefined variable.
type autoVar struct {
	v Value
	// enum is set for an enum value, such as an ActionPreference. It is
	// not a string: only .ToString() and [string] give its name (see
	// Env.enumName),
	// and any other use is Unknown.
	enum string
	// fixed marks a Constant variable: no script can change it, so it
	// keeps its value even after code the evaluator cannot see has run.
	fixed bool
}

var autoVars = map[string]autoVar{
	// about_Automatic_Variables (5.1): "$null is an automatic variable
	// that contains a null or empty value"; "$true Contains True";
	// "$false Contains False". All three are constants.
	// https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_automatic_variables?view=powershell-5.1
	"null":  {v: nullV, fixed: true},
	"true":  {v: boolV(true), fixed: true},
	"false": {v: boolV(false), fixed: true},

	// $ShellId: about_Automatic_Variables documents it as "the identifier
	// of the current shell". For powershell.exe that identifier is
	// Microsoft.PowerShell: it names the console host's profile
	// (about_Profiles, 5.1: "$PSHOME\Microsoft.PowerShell_profile.ps1",
	// https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles?view=powershell-5.1)
	// and its execution-policy registry key
	// HKLM\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell
	// (about_Execution_Policies, 5.1). Invoke-Obfuscation relies on it:
	// $ShellId[1]+$ShellId[13]+'x' spells iex. PS 5.1 value (PowerShell 7
	// is the same). Constant.
	"shellid": {v: strV("Microsoft.PowerShell"), fixed: true},

	// $PSHOME: about_Automatic_Variables (5.1): "the full path of the
	// installation directory for PowerShell". Windows PowerShell 5.1 is
	// installed in C:\Windows\System32\WindowsPowerShell\v1.0 (the 5.1
	// page writes it "$Env:windir\System32\PowerShell\v1.0", which drops
	// "Windows" from the folder name; the real folder, and the one
	// Invoke-Obfuscation's $PSHome[4]+$PSHome[30]+'x' depends on, is
	// WindowsPowerShell). This models PS 5.1: PowerShell 7's $PSHOME is
	// C:\Program Files\PowerShell\7. Constant.
	"pshome": {v: strV(`C:\Windows\System32\WindowsPowerShell\v1.0`), fixed: true},

	// about_Preference_Variables (5.1), table of defaults:
	// "$VerbosePreference | SilentlyContinue" (an ActionPreference enum),
	// and "$MAXIMUMDRIVECOUNT ... Valid values: 1024 - 32768 (Int32)
	// Default: 4096".
	// https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_preference_variables?view=powershell-5.1
	"verbosepreference": {enum: "SilentlyContinue"},
	"maximumdrivecount": {v: intV(4096)},
}

// varSpelling is how PowerShell spells a default variable's name, which
// (Get-Variable x).Name returns, by lower-case name. Obfuscators slice
// MaximumDriveCount: (Get-Variable '*mdr*').Name[3,11,2] spells iex. No other
// default variable in about_Automatic_Variables or about_Preference_Variables
// (5.1) holds "mdr". PowerShell 7 no longer has the variable.
var varSpelling = map[string]string{"maximumdrivecount": "MaximumDriveCount"}

// autoEnv are environment variables with a fixed default on Windows, by
// lower-case name (environment names are case-insensitive on Windows).
var autoEnv = map[string]string{
	// COMSPEC is the system default %SystemRoot%\system32\cmd.exe, with
	// SystemRoot as Windows setup writes it, C:\WINDOWS (SYSTEMROOT "Same
	// as WINDIR", "A typical path is C:\Windows":
	// https://learn.microsoft.com/en-us/windows/deployment/usmt/usmt-recognized-environment-variables).
	// The exact text is the unmask v0.2 plan's value; Microsoft Learn has
	// no page that spells out COMSPEC itself. Invoke-Obfuscation slices
	// it: $env:ComSpec[4,15,25]-Join'' (and [4,24,25], [4,26,25]) spells
	// iex, whatever the letter case of the folders.
	"comspec": `C:\WINDOWS\system32\cmd.exe`,
	// PUBLIC is the FOLDERID_Public known folder, default
	// %SystemDrive%\Users\Public.
	// https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid
	// Invoke-Obfuscation: $env:Public[13]+$env:Public[5]+'x' spells iex.
	"public": `C:\Users\Public`,
}

// engineVars are the other automatic variables of about_Automatic_Variables
// (5.1): the engine sets them ($?, $Matches, $LASTEXITCODE, $Error …) or
// they vary by machine, user or session ($HOME, $PID, $PWD, $Host …), or
// they are read-only. They are always Unknown; assigning to one kills the
// Env (protectedVars). $_ is handled apart: ForEach-Object binds it.
var engineVars = map[string]bool{
	"$": true, "?": true, "^": true, "args": true, "consolefilename": true,
	"error": true, "event": true, "eventargs": true, "eventsubscriber": true,
	"executioncontext": true, "foreach": true, "home": true, "host": true,
	"input": true, "lastexitcode": true, "matches": true, "myinvocation": true,
	"nestedpromptlevel": true, "pid": true, "profile": true,
	"psboundparameters": true, "pscmdlet": true, "pscommandpath": true,
	"psculture": true, "psdebugcontext": true, "psedition": true,
	"psscriptroot": true, "pssenderinfo": true, "psuiculture": true,
	"psversiontable": true, "pwd": true, "sender": true, "stacktrace": true,
	"switch": true, "this": true,
}

// protectedVars are every automatic and preference variable of Windows
// PowerShell 5.1 and PowerShell 7, lower case: the lists of
// about_Automatic_Variables and about_Preference_Variables for both
// versions (5.1 and 7.5 pages,
// https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_automatic_variables
// and …/about_preference_variables), which include $IsWindows, $IsLinux,
// $IsMacOS, $IsCoreCLR, $PSDefaultParameterValues, $WhatIfPreference and
// $ConfirmPreference. PowerShell refuses to change some (Constants and
// read-only ones), converts what is assigned to others (the typed
// preferences: $DebugPreference = 0 holds SilentlyContinue), overwrites
// the engine's own, and the rest change what commands do. A script that
// writes one kills the Env (vars.go). $null is not here: $null = …
// discards a value. Neither is $OFS, although about_Preference_Variables
// lists it: it is an ordinary untyped variable, unset by default, that
// only array-to-string conversion reads (Env.ofs).
var protectedVars = map[string]bool{}

func init() {
	automatic := `$ ? ^ _ args consolefilename enabledexperimentalfeatures error event
		eventargs eventsubscriber executioncontext false foreach home host input
		iscoreclr islinux ismacos iswindows lastexitcode matches myinvocation
		nestedpromptlevel pid profile psboundparameters pscmdlet pscommandpath
		psculture psdebugcontext psedition pshome psitem psscriptroot pssenderinfo
		psuiculture psversiontable pwd sender shellid stacktrace switch this true`
	preference := `confirmpreference debugpreference erroractionpreference errorview
		formatenumerationlimit informationpreference logcommandhealthevent
		logcommandlifecycleevent logenginehealthevent logenginelifecycleevent
		logproviderhealthevent logproviderlifecycleevent maximumaliascount
		maximumdrivecount maximumerrorcount maximumfunctioncount maximumhistorycount
		maximumvariablecount outputencoding progresspreference
		psdefaultparametervalues psemailserver psmoduleautoloadingpreference
		psnativecommandargumentpassing psnativecommanduseerroractionpreference
		pssessionapplicationname pssessionconfigurationname pssessionoption psstyle
		transcript verbosepreference warningpreference whatifpreference`
	for _, n := range strings.Fields(automatic + " " + preference) {
		protectedVars[n] = true
	}
	for n := range engineVars {
		protectedVars[n] = true
	}
	for n := range autoVars {
		protectedVars[n] = n != "null"
	}
}

func boolV(b bool) Value {
	if b {
		return Value{Kind: VBool, I: 1}
	}
	return Value{Kind: VBool}
}
