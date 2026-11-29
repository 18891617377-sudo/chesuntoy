using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;

namespace MetroUninstaller
{
    public class ProcessHit
    {
        public int Pid;
        public string Name = "";
        public string Path = "";
        public string CommandLine = "";
        public string Reason = "";
        public override string ToString() { return Name + " (" + Pid + ")"; }
    }

    /// <summary>关联进程发现与强制终止（含子进程树）。</summary>
    public static class ProcessTools
    {
        public static List<ProcessHit> FindRelated(InstalledApp app)
        {
            List<ProcessHit> hits = new List<ProcessHit>();
            if (app == null) return hits;

            List<string> dirs = new List<string>();
            if (!string.IsNullOrEmpty(app.InstallLocation) && Directory.Exists(app.InstallLocation))
                dirs.Add(app.InstallLocation.TrimEnd('\\') + "\\");
            if (!string.IsNullOrEmpty(app.DisplayIcon) && File.Exists(app.DisplayIcon))
            {
                string d = Path.GetDirectoryName(app.DisplayIcon);
                if (!string.IsNullOrEmpty(d)) dirs.Add(d.TrimEnd('\\') + "\\");
            }

            int currentPid;
            using (Process cur = Process.GetCurrentProcess()) currentPid = cur.Id;
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process"))
                using (ManagementObjectCollection rows = searcher.Get())
                {
                    foreach (ManagementObject mo in rows)
                    {
                        try
                        {
                            int pid = Convert.ToInt32(mo["ProcessId"]);
                            string name = Convert.ToString(mo["Name"]);
                            string path = Convert.ToString(mo["ExecutablePath"]);
                            string cmd = Convert.ToString(mo["CommandLine"]);
                            if (pid == currentPid) continue;

                            string reason = MatchReason(path, cmd, dirs, app);
                            if (reason.Length == 0) continue;

                            ProcessHit hit = new ProcessHit();
                            hit.Pid = pid;
                            hit.Name = name;
                            hit.Path = path;
                            hit.CommandLine = cmd;
                            hit.Reason = reason;
                            hits.Add(hit);
                        }
                        catch { }
                        finally { mo.Dispose(); }
                    }
                }
            }
            catch (Exception ex)
            {
                Log.Warn("枚举进程失败：" + ex.Message);
            }
            return hits;
        }

        private static string MatchReason(string path, string cmd, List<string> dirs, InstalledApp app)
        {
            if (!string.IsNullOrEmpty(path))
            {
                foreach (string d in dirs)
                {
                    if (path.StartsWith(d, StringComparison.OrdinalIgnoreCase)) return "安装目录内进程";
                }
                if (!string.IsNullOrEmpty(app.DisplayIcon) &&
                    string.Equals(path, app.DisplayIcon, StringComparison.OrdinalIgnoreCase))
                    return "主程序";
            }
            if (!string.IsNullOrEmpty(cmd) && !string.IsNullOrEmpty(app.InstallLocation))
            {
                if (cmd.IndexOf(app.InstallLocation, StringComparison.OrdinalIgnoreCase) >= 0)
                    return "命令行引用安装目录";
            }
            return "";
        }

        public static int KillAll(List<ProcessHit> hits, Action<string> log)
        {
            int killed = 0;
            List<int> pids = new List<int>();
            foreach (ProcessHit h in hits) pids.Add(h.Pid);

            foreach (ProcessHit h in hits)
            {
                try
                {
                    using (Process p = Process.GetProcessById(h.Pid))
                    {
                        bool closed = false;
                        try { closed = p.CloseMainWindow(); } catch { }
                        if (closed && p.WaitForExit(2500))
                        {
                            killed++;
                            if (log != null) log("已关闭 " + h.Name + " (" + h.Pid + ")");
                            continue;
                        }
                    }
                }
                catch { }
            }

            // 先冻结，避免 2345/360 这类 Watchdog 在被杀前又拉起子进程；再杀进程树。
            foreach (ProcessHit h in hits)
            {
                try
                {
                    if (SelfDefense.SuspendProcess(h.Pid))
                    {
                        if (log != null) log("已冻结占用进程 " + h.Name + " (" + h.Pid + "，" + h.Reason + ")");
                    }
                }
                catch { }
            }

            // 再强杀剩余（含子进程）
            foreach (ProcessHit h in hits)
            {
                try
                {
                    bool exited = false;
                    using (Process p = Process.GetProcessById(h.Pid))
                    {
                        KillTree(p, pids, 0);
                        try { exited = p.HasExited; } catch { exited = false; }
                    }
                    if (exited)
                    {
                        killed++;
                        if (log != null) log("已终止 " + h.Name + " (" + h.Pid + "，" + h.Reason + ")");
                    }
                    else if (log != null)
                    {
                        log("终止命令已发出，但进程仍受保护：" + h.Name + " (" + h.Pid + ")");
                    }
                }
                catch (ArgumentException) { }
                catch (Exception ex)
                {
                    if (log != null) log("终止失败 " + h.Name + " (" + h.Pid + ")：" + ex.Message);
                }
            }
            return killed;
        }

        private static void KillTree(Process p, List<int> guard, int depth)
        {
            if (depth > 6) return;
            try
            {
                foreach (int cpid in FindChildren(p.Id))
                {
                    if (guard.Contains(cpid)) continue;
                    guard.Add(cpid);
                    try
                    {
                        using (Process child = Process.GetProcessById(cpid))
                        {
                            KillTree(child, guard, depth + 1);
                        }
                    }
                    catch { }
                }
            }
            catch { }
            try
            {
                if (!p.HasExited)
                {
                    p.Kill();
                    p.WaitForExit(3000);
                }
            }
            catch { }
        }

        /// <summary>供主动防御复用：终止指定 PID 的整个子进程树；返回根进程是否已退出。</summary>
        public static bool KillProcessTree(int pid, Action<string> log)
        {
            bool exited = false;
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    List<int> guard = new List<int>();
                    guard.Add(pid);
                    KillTree(p, guard, 0);
                    try { exited = p.HasExited; } catch { exited = false; }
                }
            }
            catch (Exception ex)
            {
                if (log != null) log("终止进程树失败 " + pid + "：" + ex.Message);
                return false;
            }
            return exited;
        }

        private static List<int> FindChildren(int pid)
        {
            List<int> children = new List<int>();
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(
                    "SELECT ProcessId FROM Win32_Process WHERE ParentProcessId=" + pid))
                using (ManagementObjectCollection rows = s.Get())
                {
                    foreach (ManagementObject child in rows)
                    {
                        try { children.Add(Convert.ToInt32(child["ProcessId"])); }
                        catch { }
                        finally { child.Dispose(); }
                    }
                }
            }
            catch { }
            return children;
        }

        /// <summary>识别正在运行的进程是否加载了指定驱动文件（用于归属佐证）。</summary>
        public static List<string> ProcessesWithModule(string modulePath)
        {
            List<string> result = new List<string>();
            if (string.IsNullOrEmpty(modulePath) || !File.Exists(modulePath)) return result;
            string fileName = Path.GetFileName(modulePath);
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(
                    "SELECT ProcessId, Name, ExecutablePath FROM Win32_Process"))
                using (ManagementObjectCollection rows = s.Get())
                {
                    foreach (ManagementObject mo in rows)
                    {
                        try
                        {
                            using (Process p = Process.GetProcessById(Convert.ToInt32(mo["ProcessId"])))
                            {
                                foreach (ProcessModule m in p.Modules)
                                {
                                    if (string.Equals(m.FileName, modulePath, StringComparison.OrdinalIgnoreCase))
                                    {
                                        result.Add(p.ProcessName + " (" + p.Id + ")");
                                        break;
                                    }
                                }
                            }
                        }
                        catch { }
                        finally { mo.Dispose(); }
                    }
                }
            }
            catch { }
            return result;
        }

        /// <summary>
        /// 找出正在从指定文件/目录运行的进程。用于卸载前自动解除用户态占用，
        /// 避免 Watchdog 进程一边占着文件一边把刚删掉的目录重建回来。
        /// </summary>
        public static List<KeyValuePair<int, string>> FindProcessesUsingPath(string path, bool directory)
        {
            List<KeyValuePair<int, string>> result = new List<KeyValuePair<int, string>>();
            if (string.IsNullOrEmpty(path)) return result;
            string full;
            try { full = Path.GetFullPath(path).TrimEnd('\\'); }
            catch { full = path.TrimEnd('\\'); }

            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(
                    "SELECT ProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process"))
                using (ManagementObjectCollection rows = s.Get())
                {
                    int currentPid;
                    using (Process cur = Process.GetCurrentProcess()) currentPid = cur.Id;
                    foreach (ManagementObject mo in rows)
                    {
                        try
                        {
                            int pid = Convert.ToInt32(mo["ProcessId"]);
                            if (pid == currentPid) continue;
                            string exe = Convert.ToString(mo["ExecutablePath"]);
                            string cmd = Convert.ToString(mo["CommandLine"]);
                            string name = Convert.ToString(mo["Name"]);
                            bool hit = false;
                            if (exe.Length > 0)
                            {
                                string exeFull;
                                try { exeFull = Path.GetFullPath(exe).TrimEnd('\\'); }
                                catch { exeFull = exe.TrimEnd('\\'); }
                                hit = directory
                                    ? (exeFull.Equals(full, StringComparison.OrdinalIgnoreCase) ||
                                       exeFull.StartsWith(full + "\\", StringComparison.OrdinalIgnoreCase))
                                    : exeFull.Equals(full, StringComparison.OrdinalIgnoreCase);
                            }
                            if (!hit && cmd.Length > 0)
                            {
                                hit = directory
                                    ? cmd.IndexOf(full + "\\", StringComparison.OrdinalIgnoreCase) >= 0
                                    : cmd.IndexOf(full, StringComparison.OrdinalIgnoreCase) >= 0;
                            }
                            if (hit) result.Add(new KeyValuePair<int, string>(pid, name));
                        }
                        catch { }
                        finally { mo.Dispose(); }
                    }
                }
            }
            catch { }
            return result;
        }

        /// <summary>尝试结束占用目标路径的进程；返回实际结束数量。</summary>
        public static int KillProcessesUsingPath(string path, bool directory, Action<string> log)
        {
            List<KeyValuePair<int, string>> found = FindProcessesUsingPath(path, directory);
            if (found.Count == 0) return 0;
            List<ProcessHit> hits = new List<ProcessHit>();
            foreach (KeyValuePair<int, string> f in found)
            {
                ProcessHit h = new ProcessHit();
                h.Pid = f.Key;
                h.Name = f.Value;
                h.Path = GetExecutablePath(f.Key);
                if (string.IsNullOrEmpty(h.Path)) h.Path = path;
                h.Reason = "占用目标路径";
                hits.Add(h);
            }
            int killed = KillAll(hits, log);
            return killed;
        }

        private static string GetExecutablePath(int pid)
        {
            try
            {
                using (Process p = Process.GetProcessById(pid))
                    return p.MainModule != null ? p.MainModule.FileName : "";
            }
            catch { return ""; }
        }
    }
}


