@echo off
chcp 65001 >nul
net session >nul 2>&1 || (echo 需要管理员权限。请右键“以管理员身份运行”。 & pause & exit /b 1)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0CHESUN-WdacRecovery.ps1"
pause
