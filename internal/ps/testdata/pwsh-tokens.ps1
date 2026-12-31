# Parses only; never executes the input. stdin: one base64(UTF-8) script per line. stdout: one JSON per line.
$ErrorActionPreference='Stop'
$in=[Console]::In
while($null -ne ($l=$in.ReadLine())){
  $s=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($l))
  $t=$null;$e=$null
  $ast=[System.Management.Automation.Language.Parser]::ParseInput($s,[ref]$t,[ref]$e)
  $trap=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.TrapStatementAst] -or $n -is [System.Management.Automation.Language.TypeDefinitionAst]},$true)).Count
  $o=[ordered]@{ hoist=$trap; err=@($e|%{$_.ErrorId}); tok=@($t|%{ ,@("$($_.Kind)",$_.Extent.StartOffset,$_.Extent.EndOffset) }) }
  [Console]::Out.WriteLine(($o|ConvertTo-Json -Compress -Depth 5))
}
