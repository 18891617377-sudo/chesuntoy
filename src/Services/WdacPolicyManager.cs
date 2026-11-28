using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace MetroUninstaller
{
    public class WdacPolicyInfo
    {
        public string Path = "";
        public string Name = "";
        public long Size;
        public string Kind = "WDAC"; // Active CIP / Legacy SiPolicy
    }

    /// <summary>
    /// WDAC 策略救援：备份并清除 Active 目录下的 .cip 和旧式 SiPolicy.p7b。
    /// 这是独立救援能力，主程序被恶意 WDAC 拉黑时也能用离线脚本在 WinRE/WinPE 里执行。
    /// </summary>
    public static class WdacPolicyManager
    {
        public static string ActiveDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\CodeIntegrity\CiPolicies\Active"); }
        }

        public static string LegacyPolicy
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\CodeIntegrity\SiPolicy.p7b"); }
        }

        public static List<WdacPolicyInfo> Scan()
        {
            List<WdacPolicyInfo> result = new List<WdacPolicyInfo>();
            try
            {
                if (Directory.Exists(ActiveDir))
                {
                    foreach (string f in Directory.GetFiles(ActiveDir, "*.cip"))
                    {
                        WdacPolicyInfo p = new WdacPolicyInfo();
                        p.Path = f;
                        p.Name = Path.GetFileNameWithoutExtension(f);
                        p.Size = new FileInfo(f).Length;
                        result.Add(p);
                    }
                }
            }
            catch (Exception ex) { Log.Warn("读取 WDAC Active 目录失败：" + ex.Message); }

            try
            {
                if (File.Exists(LegacyPolicy))
                {
                    WdacPolicyInfo p = new WdacPolicyInfo();
                    p.Path = LegacyPolicy;
                    p.Name = "SiPolicy.p7b（旧式 WDAC）";
                    p.Size = new FileInfo(LegacyPolicy).Length;
                    p.Kind = "Legacy";
                    result.Add(p);
                }
            }
            catch { }
            return result;
        }

        /// <summary>备份后清除全部 Active .cip 与 SiPolicy.p7b；返回备份目录。</summary>
        public static string BackupAndClearAll(Action<string> log)
        {
            string backup = Path.Combine(AppPaths.Backups, "Wdac-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
            Directory.CreateDirectory(backup);
            int ok = 0;
            try
            {
                if (Directory.Exists(ActiveDir))
                {
                    foreach (string f in Directory.GetFiles(ActiveDir, "*.cip"))
                    {
                        try
                        {
                            File.Copy(f, Path.Combine(backup, Path.GetFileName(f)), true);
                            File.SetAttributes(f, FileAttributes.Normal);
                            File.Delete(f);
                            if (File.Exists(f)) SystemRunner.ForceDelete(f, false);
                            ok++;
                            if (log != null) log("已备份并清除 WDAC：" + Path.GetFileName(f));
                        }
                        catch (Exception ex)
                        {
                            Log.Warn("清除 WDAC 失败：" + f + " — " + ex.Message);
                            if (log != null) log("清除失败：" + f + " — " + ex.Message);
                        }
                    }
                }
                if (File.Exists(LegacyPolicy))
                {
                    try
                    {
                        string dest = Path.Combine(backup, "SiPolicy.p7b");
                        File.Copy(LegacyPolicy, dest, true);
                        File.SetAttributes(LegacyPolicy, FileAttributes.Normal);
                        File.Delete(LegacyPolicy);
                        if (File.Exists(LegacyPolicy)) SystemRunner.ForceDelete(LegacyPolicy, false);
                        ok++;
                        if (log != null) log("已备份并清除旧式 WDAC：SiPolicy.p7b");
                    }
                    catch (Exception ex)
                    {
                        Log.Warn("清除 SiPolicy.p7b 失败：" + ex.Message);
                        if (log != null) log("清除 SiPolicy.p7b 失败：" + ex.Message);
                    }
                }
            }
            catch (Exception ex)
            {
                Log.Warn("WDAC 备份/清除异常：" + ex.Message);
                if (log != null) log("WDAC 备份/清除异常：" + ex.Message);
            }
            try { File.WriteAllText(Path.Combine(backup, "README.txt"),
                "CHESUN WDAC 备份\r\n清除时间：" + DateTime.Now + "\r\n清除项：" + ok + "\r\n重启后生效。\r\n恢复：把本目录 .cip 复制回 %windir%\\System32\\CodeIntegrity\\CiPolicies\\Active，重启。\r\n",
                new UTF8Encoding(false)); } catch { }
            return backup;
        }

        public static string LatestBackup()
        {
            try
            {
                if (!Directory.Exists(AppPaths.Backups)) return "";
                string[] dirs = Directory.GetDirectories(AppPaths.Backups, "Wdac-*");
                if (dirs.Length == 0) return "";
                Array.Sort(dirs);
                return dirs[dirs.Length - 1];
            }
            catch { return ""; }
        }

        public static bool RestoreLatest(Action<string> log)
        {
            string dir = LatestBackup();
            if (dir.Length == 0) return false;
            bool ok = true;
            try
            {
                Directory.CreateDirectory(ActiveDir);
                foreach (string f in Directory.GetFiles(dir, "*.cip"))
                {
                    try { File.Copy(f, Path.Combine(ActiveDir, Path.GetFileName(f)), true); }
                    catch (Exception ex) { ok = false; Log.Warn("恢复 WDAC 失败：" + ex.Message); }
                }
                string si = Path.Combine(dir, "SiPolicy.p7b");
                if (File.Exists(si))
                {
                    try { File.Copy(si, LegacyPolicy, true); }
                    catch { ok = false; }
                }
                if (log != null) log("已从 " + dir + " 恢复 WDAC；重启后生效。");
            }
            catch (Exception ex) { Log.Warn("恢复 WDAC 异常：" + ex.Message); ok = false; }
            return ok;
        }

        /// <summary>生成可放进 WinPE/U 盘的离线清理脚本，主程序被 WDAC 挡住时使用。</summary>
        public static string BuildOfflineScript(string dir)
        {
            Directory.CreateDirectory(dir);
            string ps1 = Path.Combine(dir, "CHESUN-WdacRecovery.ps1");
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("# CHESUN WDAC Recovery - 离线/WinPE 清理脚本");
            sb.AppendLine("# 在 WinPE 或正常系统中以管理员运行；会先备份再删除全部 WDAC 策略。");
            sb.AppendLine("$ErrorActionPreference='Continue'");
            sb.AppendLine("$active=Join-Path $env:windir 'System32\\CodeIntegrity\\CiPolicies\\Active'");
            sb.AppendLine("$legacy=Join-Path $env:windir 'System32\\CodeIntegrity\\SiPolicy.p7b'");
            sb.AppendLine("$backup=Join-Path $PSScriptRoot ('wdac-backup-'+ (Get-Date -Format 'yyyyMMdd-HHmmss'))");
            sb.AppendLine("New-Item -ItemType Directory -Force -Path $backup | Out-Null");
            sb.AppendLine("if(Test-Path $active){ Get-ChildItem $active -Filter *.cip | ForEach-Object { Copy-Item $_.FullName (Join-Path $backup $_.Name) -Force; Remove-Item $_.FullName -Force -ErrorAction Continue; Write-Host ('removed '+$_.Name) } }");
            sb.AppendLine("if(Test-Path $legacy){ Copy-Item $legacy (Join-Path $backup 'SiPolicy.p7b') -Force; Remove-Item $legacy -Force -ErrorAction Continue; Write-Host 'removed SiPolicy.p7b' }");
            sb.AppendLine("Write-Host ('backup: '+$backup)");
            sb.AppendLine("Write-Host 'Reboot required.'");
            File.WriteAllText(ps1, sb.ToString(), new UTF8Encoding(false));

            string cmd = Path.Combine(dir, "CHESUN-WdacRecovery.cmd");
            File.WriteAllText(cmd,
                "@echo off\r\nnet session >nul 2>&1 || (echo 需要管理员权限 & pause & exit /b 1)\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%~dp0CHESUN-WdacRecovery.ps1\"\r\npause\r\n",
                new UTF8Encoding(false));
            return ps1;
        }
    }
}
