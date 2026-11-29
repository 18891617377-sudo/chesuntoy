using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using Microsoft.Win32;

namespace MetroUninstaller
{
    /// <summary>
    /// 流氓软件持久化项清理器。按扫描结果逐项处理：
    /// 启动项删注册表值 / 服务与驱动 sc stop+delete / 计划任务 schtasks /delete /
    /// Shell、文件关联、输入法、浏览器扩展删注册表项 / 文件与目录走 TI → SYSTEM → 重启删除。
    /// </summary>
    public static class JunkCleaner
    {
        public static int Clean(List<JunkItem> items, Action<string> log)
        {
            if (items == null || items.Count == 0) return 0;
            if (log != null) log("主动防御已启用：仅本次清理期间生效，结束即停止。");
            SelfDefense.BeginSession("清理流氓项");
            try
            {
                return CleanCore(items, log);
            }
            finally
            {
                SelfDefense.EndSession();
            }
        }

        private static int CleanCore(List<JunkItem> items, Action<string> log)
        {
            int ok = 0;
            foreach (JunkItem it in items)
            {
                if (it == null || it.Protected || it.Cleaned) continue;
                string msg = "";
                bool done = false;
                try
                {
                    switch (it.CleanupKind)
                    {
                        case "regvalue": done = DeleteValue(it.Target, it.ValueName, log); break;
                        case "regkey": done = DeleteKey(it.Target, log); break;
                        case "file": done = DeletePath(it.Target, Directory.Exists(it.Target), log); break;
                        case "service": done = DeleteService(it.Target, log); break;
                        case "task": done = DeleteTask(it.Target, log); break;
                        case "process": done = KillProcess(it.Target, log); break;
                        case "uninstall": done = RunUninstall(it.App, log); break;
                        default: msg = "没有可执行的清理动作"; break;
                    }
                }
                catch (Exception ex) { msg = ex.Message; }

                it.Cleaned = done;
                it.CleanMessage = done ? "已清理" : ("失败：" + msg);
                if (done)
                {
                    ok++;
                    Log.Info("流氓项已清理：" + it.Category + " / " + it.Name);
                    if (log != null) log("已清理 [" + it.Category + "] " + it.Name);
                }
                else
                {
                    Log.Warn("流氓项清理失败：" + it.Category + " / " + it.Name + " — " + msg);
                    if (log != null) log("失败 [" + it.Category + "] " + it.Name + " — " + msg);
                }
            }
            return ok;
        }

        public static bool DeleteValueForStartup(string key, string value, Action<string> log)
        {
            return DeleteValue(key, value, log);
        }

        private static bool DeleteValue(string key, string value, Action<string> log)
        {            if (string.IsNullOrEmpty(key)) return false;
            if (Reg.DeleteValue(key, value, log)) return true;
            if (key.StartsWith("HKEY_LOCAL_MACHINE\\", StringComparison.OrdinalIgnoreCase))
            {
                string cmd = "reg delete \"" + key + "\" /v \"" + value + "\" /f";
                string outp;
                if (SystemRunner.Run(cmd, 60000, out outp)) return true;
            }
            return false;
        }

        private static bool DeleteKey(string key, Action<string> log)
        {
            if (string.IsNullOrEmpty(key)) return false;
            if (Reg.DeleteKey(key, log)) return true;
            if (key.StartsWith("HKEY_LOCAL_MACHINE\\", StringComparison.OrdinalIgnoreCase))
            {
                if (!SafetyGuard.IsProtectedRegistry(key) && SystemRunner.DeleteRegistryAsTrustedInstaller(key))
                    return true;
                string outp;
                if (SystemRunner.Run("reg delete \"" + key + "\" /f", 60000, out outp)) return true;
            }
            return false;
        }

        public static bool DeletePath(string path, bool directory, Action<string> log)
        {
            if (string.IsNullOrEmpty(path) || SafetyGuard.IsProtectedPath(path)) return false;
            try
            {
                if (directory)
                {
                    if (!Directory.Exists(path)) return true;
                    Directory.Delete(path, true);
                    if (!Directory.Exists(path)) return true;
                }
                else
                {
                    if (!File.Exists(path)) return true;
                    File.SetAttributes(path, FileAttributes.Normal);
                    File.Delete(path);
                    if (!File.Exists(path)) return true;
                }
            }
            catch { }

            ProcessTools.KillProcessesUsingPath(path, directory, log);
            if (SystemRunner.ForceDeleteAsTrustedInstaller(path, directory)) return true;
            if (SystemRunner.ForceDelete(path, directory)) return true;

            // 仍被占用：改名解绑，旧路径立即失效，阻止 Watchdog 按原路径复活。
            string moved = path.TrimEnd('\\') + ".CHESUN_UNBOUND_" + DateTime.Now.ToString("yyyyMMddHHmmss");
            if (SystemRunner.RenameAsTrustedInstaller(path, moved))
            {
                if (log != null) log("已用 TrustedInstaller 解绑（改名）：" + path + " → " + moved);
                try { PendingDelete.Schedule(moved); } catch { }
                return true;
            }

            try { PendingDelete.Schedule(path); } catch { }
            if (log != null) log("已登记重启删除：" + path);
            return false;
        }

        private static bool DeleteService(string name, Action<string> log)
        {
            if (string.IsNullOrEmpty(name) || SafetyGuard.IsCriticalService(name)) return false;
            Executor.Run("sc.exe", "stop \"" + name + "\"", 30000, null);
            ExecResult del = Executor.Run("sc.exe", "delete \"" + name + "\"", 30000, null);
            if (del.ExitCode == 0) return true;
            string servKey = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\" + name;
            if (!SafetyGuard.IsProtectedRegistry(servKey) &&
                SystemRunner.DeleteRegistryAsTrustedInstaller(servKey)) return true;
            string outp;
            if (SystemRunner.DeleteServiceAsSystem(name, out outp)) return true;
            return false;
        }

        private static bool DeleteTask(string taskPath, Action<string> log)
        {
            if (string.IsNullOrEmpty(taskPath)) return false;
            ExecResult r = Executor.Run("schtasks.exe", "/delete /f /tn \"" + taskPath + "\"", 30000, null);
            if (r.ExitCode == 0) return true;
            string outp;
            return SystemRunner.Run("schtasks /delete /f /tn \"" + taskPath + "\"", 60000, out outp);
        }

        private static bool KillProcess(string pidText, Action<string> log)
        {
            int pid = -1;
            try { pid = int.Parse(pidText); } catch { return false; }
            if (pid <= 0) return false;
            if (SelfDefense.Active) return SelfDefense.ReleaseOccupant(pid, null, null, log);
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    p.Kill();
                    p.WaitForExit(3000);
                    if (!p.HasExited) throw new Exception("进程仍在运行");
                }
                return true;
            }
            catch { }
            ExecResult r = Executor.Run("taskkill.exe", "/f /pid " + pid, 30000, null);
            if (r.ExitCode == 0) return true;
            string outp;
            return SystemRunner.Run("taskkill /f /pid " + pid, 30000, out outp);
        }

        public static bool RunUninstall(InstalledApp app, Action<string> log)
        {
            if (app == null) return false;
            try
            {
                List<ResidueItem> items = ResidueScanner.Scan(app, log);
                bool run = app.UninstallerExists;
                if (!run) log("Geek/IObit 强制模式：卸载程序不存在，跳过卸载器，直接清理残留。");
                CleanReport r = UninstallPipeline.Run(app, items, null, run, log);
                return r != null && r.Success;
            }
            catch (Exception ex)
            {
                Log.Warn("卸载项执行失败：" + app.Name + " — " + ex.Message);
                return false;
            }
        }
    }
}
