using System;
using System.IO;
using System.Windows.Forms;

namespace MetroUninstaller
{
    /// <summary>
    /// 启动项管理动作：禁用优先，删除其次。
    /// 禁用服务/驱动只改 Start=disabled，不禁用用户态服务；禁用计划任务用 /change /disable。
    /// </summary>
    public static class StartupManager
    {
        public static bool Disable(JunkItem it, Action<string> log)
        {
            if (it == null || it.Protected || it.Cleaned) return false;
            switch (it.CleanupKind)
            {
                case "regvalue":
                    return JunkCleaner.DeleteValueForStartup(it.Target, it.ValueName, log);
                case "service":
                    {
                        ExecResult r = Executor.Run("sc.exe", "config \"" + it.Target + "\" start= disabled", 30000, null);
                        bool ok = r.ExitCode == 0;
                        if (log != null) log(ok ? "已禁用服务启动：" + it.Target : "禁用服务失败：" + it.Target);
                        return ok;
                    }
                case "task":
                    {
                        ExecResult r = Executor.Run("schtasks.exe", "/change /tn \"" + it.Target + "\" /disable", 30000, null);
                        bool ok = r.ExitCode == 0;
                        if (log != null) log(ok ? "已禁用计划任务：" + it.Target : "禁用计划任务失败：" + it.Target);
                        return ok;
                    }
                case "file":
                    {
                        try
                        {
                            if (!File.Exists(it.Target)) return false;
                            string disabled = it.Target + ".CHESUN_DISABLED";
                            if (File.Exists(disabled)) File.Delete(disabled);
                            File.Move(it.Target, disabled);
                            if (log != null) log("已禁用启动快捷方式：" + it.Target + " → " + disabled);
                            return true;
                        }
                        catch (Exception ex)
                        {
                            if (log != null) log("禁用启动快捷方式失败：" + ex.Message);
                            return false;
                        }
                    }
            }
            return false;
        }

        public static bool Delete(JunkItem it, Action<string> log)
        {
            if (it == null || it.Protected) return false;
            return JunkCleaner.Clean(new System.Collections.Generic.List<JunkItem> { it }, log) > 0;
        }
    }
}
