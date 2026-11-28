$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
$out = Join-Path $root 'CHESUN-WdacRecovery.exe'
& $csc /nologo /target:winexe /platform:anycpu /optimize+ /codepage:65001 ('/out:' + $out) `
    /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll (Join-Path $root 'WdacRecovery.cs')
if ($LASTEXITCODE -ne 0) { throw ('编译失败，退出码 ' + $LASTEXITCODE) }
Write-Host ('完成：' + $out)
