using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace MetroUninstaller
{
    /// <summary>
    /// 永久 WDAC 拉黑：在卸载前用应用主程序哈希生成 Deny 规则，用户确认后部署到 Active。
    /// 策略只针对该哈希，不会把系统类应用一起拒绝；离线恢复由独立 CHESUN-WdacRecovery 处理。
    /// </summary>
    public static class WdacBlocker
    {
        public static string ResolveExe(InstalledApp app)
        {
            if (app == null) return "";
            string icon = (app.DisplayIcon ?? "").Trim().Trim('"');
            if (icon.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(icon)) return icon;
            string un = app.QuietUninstallString.Length > 0 ? app.QuietUninstallString : app.UninstallString;
            string exe = FirstToken(un);
            if (exe.Length > 0 && exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(exe)) return exe;
            if (app.InstallLocation.Length > 0 && Directory.Exists(app.InstallLocation))
            {
                try
                {
                    string[] files = Directory.GetFiles(app.InstallLocation, "*.exe", SearchOption.TopDirectoryOnly);
                    if (files.Length > 0) return files[0];
                    files = Directory.GetFiles(app.InstallLocation, "*.exe", SearchOption.AllDirectories);
                    if (files.Length > 0) return files[0];
                }
                catch { }
            }
            return "";
        }

        private static string FirstToken(string cmd)
        {
            string t = (cmd ?? "").Trim();
            if (t.Length == 0) return "";
            if (t[0] == '"')
            {
                int e = t.IndexOf('"', 1);
                if (e > 1) t = t.Substring(1, e - 1);
            }
            else
            {
                int sp = t.IndexOf(' ');
                if (sp > 0) t = t.Substring(0, sp);
            }
            return Environment.ExpandEnvironmentVariables(t.Trim());
        }

        /// <summary>卸载前预生成策略，不部署；返回策略目录。</summary>
        public static string Prepare(InstalledApp app, out string error)
        {
            error = "";
            string exe = ResolveExe(app);
            if (exe.Length == 0 || !File.Exists(exe))
            {
                error = "找不到主程序 exe，无法按哈希生成 WDAC 规则。";
                return "";
            }
            string dir = Path.Combine(AppPaths.Root, "WdacPolicies",
                AppPaths.Sanitize(app.Name) + "_" + DateTime.Now.ToString("yyyyMMdd_HHmmss"));
            Directory.CreateDirectory(dir);
            string ps1 = Path.Combine(dir, "build-deny.ps1");
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("$ErrorActionPreference='Stop'");
            sb.AppendLine("$exe='" + exe.Replace("'", "''") + "'");
            sb.AppendLine("$dir='" + dir.Replace("'", "''") + "'");
            sb.AppendLine("$Deny = New-CIPolicyRule -Level Hash -FilePath $exe -Deny");
            sb.AppendLine("$AllowAll = Join-Path $env:windir 'schemas\\CodeIntegrity\\ExamplePolicies\\AllowAll.xml'");
            sb.AppendLine("if (!(Test-Path $AllowAll)) { throw '缺少 AllowAll.xml：' + $AllowAll }");
            sb.AppendLine("$xml = Join-Path $dir 'policy.xml'");
            sb.AppendLine("Merge-CIPolicy -PolicyPaths $AllowAll -OutputFilePath $xml -Rules $Deny");
            sb.AppendLine("Set-CiPolicyIdInfo -FilePath $xml -PolicyName 'CHESUN Deny " + app.Name.Replace("'", "''") + "' -ResetPolicyID");
            sb.AppendLine("ConvertFrom-CIPolicy $xml (Join-Path $dir 'policy.cip')");
            sb.AppendLine("Write-Output 'OK'");
            File.WriteAllText(ps1, sb.ToString(), new UTF8Encoding(false));

            ExecResult r = Executor.Run("powershell.exe", "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + ps1 + "\"", 30000, null);
            string cip = Path.Combine(dir, "policy.cip");
            if (r.TimedOut)
            {
                error = "WDAC 策略生成超时（30 秒），已终止 PowerShell；请检查 ConfigCI 模块或稍后重试。";
                return "";
            }
            if (!File.Exists(cip))
            {
                error = "WDAC 策略生成失败：" + ((r.Output ?? "").Trim());
                return "";
            }
            File.WriteAllText(Path.Combine(dir, "target.txt"),
                "app=" + app.Name + "\r\nexe=" + exe + "\r\nhash-generated=" + DateTime.Now + "\r\npolicy.cip=" + cip + "\r\n",
                new UTF8Encoding(false));
            return dir;
        }

        public static string PolicyId(string dir)
        {
            try
            {
                string xml = File.ReadAllText(Path.Combine(dir, "policy.xml"));
                Match m = Regex.Match(xml, "<PolicyID>\\{([0-9A-Fa-f-]+)\\}</PolicyID>");
                if (m.Success) return m.Groups[1].Value;
            }
            catch { }
            return "";
        }

        /// <summary>把预生成的 .cip 复制到 Active；需要管理员，重启后生效。</summary>
        public static bool Deploy(string dir, Action<string> log)
        {
            if (string.IsNullOrEmpty(dir) || !Admin.IsAdmin) return false;
            string cip = Path.Combine(dir, "policy.cip");
            if (!File.Exists(cip)) return false;
            string guid = PolicyId(dir);
            if (guid.Length == 0)
            {
                if (log != null) log("WDAC 策略缺少可读 PolicyID，已拒绝部署（避免生成无效文件名）。");
                return false;
            }
            string dest = Path.Combine(WdacPolicyManager.ActiveDir, guid + ".cip");
            try
            {
                Directory.CreateDirectory(WdacPolicyManager.ActiveDir);
                if (File.Exists(dest)) File.Copy(dest, dest + ".bak-" + DateTime.Now.ToString("yyyyMMddHHmmss"), true);
                File.Copy(cip, dest, true);
                if (log != null) log("WDAC 策略已部署：" + dest + "（重启后生效）");
                return true;
            }
            catch (Exception ex)
            {
                Log.Warn("部署 WDAC 失败：" + ex.Message);
                if (log != null) log("部署 WDAC 失败：" + ex.Message);
                return false;
            }
        }
    }
}
