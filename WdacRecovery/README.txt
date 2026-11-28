CHESUN WDAC Recovery · 独立策略救援程序
========================================

用途
----
当主程序 CHESUNUninstaller.exe 被恶意 WDAC 策略拦截、无法启动时，用本目录的独立程序
先备份并清除本机 WDAC 策略，再重启使用主程序。

文件
----
- CHESUN-WdacRecovery.exe   独立 WinForms 救援程序（扫描 / 备份清除 / 恢复 / 生成离线脚本）
- CHESUN-WdacRecovery.ps1   离线脚本，适合 WinPE/WinRE 或正常系统
- CHESUN-WdacRecovery.cmd   右键“以管理员身份运行”的入口
- build.ps1                 源码编译脚本（csc，.NET Framework 4.x）

使用步骤（正常系统，能进桌面）
------------------------------
1. 右键 CHESUN-WdacRecovery.exe → 以管理员身份运行。
2. 点“扫描策略”，确认列出了 Active .cip / SiPolicy.p7b。
3. 点“备份并清除全部”；备份目录在 exe 同目录的 wdac-backup-*。
4. 重启，WDAC 限制解除；再运行主程序。
5. 误删/误判：点“恢复最近备份”，重启。

使用步骤（主程序被拦、进不了桌面）
--------------------------------
1. 把整个 WdacRecovery 目录复制到 U 盘。
2. 进入 WinRE/WinPE（Shift+重启 → 疑难解答 → 高级选项 → 命令提示符）。
3. 在 WinPE 里运行：
   CHESUN-WdacRecovery.cmd
   或在 PowerShell 里：
   powershell -ExecutionPolicy Bypass -File X:\CHESUN-WdacRecovery.ps1
4. 脚本会把原策略备份到脚本同目录，再删除：
   %windir%\System32\CodeIntegrity\CiPolicies\Active\*.cip
   %windir%\System32\CodeIntegrity\SiPolicy.p7b
5. 重启。

边界
----
- 只清除 WDAC 策略，不改 AppLocker、组策略、注册表其他安全设置。
- 清除 WDAC 会降低应用控制强度；企业/学校管理设备可能违反组织策略。
- 请只在自己确认是恶意策略、且已备份重要数据时使用。
- 离线脚本需要管理员/WinPE 权限；普通用户运行会失败并打印提示。
