# CHESUN WDAC Recovery - 离线/WinPE 清理脚本
# 在 WinPE 或正常系统中以管理员运行；先备份，再删除全部 WDAC 策略。
$ErrorActionPreference='Continue'
$active=Join-Path $env:windir 'System32\CodeIntegrity\CiPolicies\Active'
$legacy=Join-Path $env:windir 'System32\CodeIntegrity\SiPolicy.p7b'
$backup=Join-Path $PSScriptRoot ('wdac-backup-'+ (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force -Path $backup | Out-Null
if(Test-Path $active){
    Get-ChildItem $active -Filter *.cip | ForEach-Object {
        Copy-Item $_.FullName (Join-Path $backup $_.Name) -Force
        Remove-Item $_.FullName -Force -ErrorAction Continue
        Write-Host ('removed '+$_.Name)
    }
}
if(Test-Path $legacy){
    Copy-Item $legacy (Join-Path $backup 'SiPolicy.p7b') -Force
    Remove-Item $legacy -Force -ErrorAction Continue
    Write-Host 'removed SiPolicy.p7b'
}
Write-Host ('backup: '+$backup)
Write-Host 'Reboot required.'
