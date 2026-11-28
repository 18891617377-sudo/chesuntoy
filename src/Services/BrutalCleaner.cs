using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using Microsoft.Win32;

namespace MetroUninstaller
{
    public class BrutalTarget
    {
        public string Path = "";
        public bool IsDirectory;
        public string Reason = "";
        public bool Deleted;
        public string Message = "";
    }

    public class BrutalRegTarget
    {
        public string Key = "";
        public string ValueName = "";
        public bool DeleteKey;
        public string Reason = "";
        public bool Deleted;
        public string Message = "";
    }

    public class BrutalPlan
    {
        public List<JunkItem> Findings = new List<JunkItem>();
        public List<BrutalTarget> Files = new List<BrutalTarget>();
        public List<BrutalRegTarget> Registry = new List<BrutalRegTarget>();
        public List<string> Skipped = new List<string>();
        public string Summary = "";
        public int Total { get { return Files.Count + Registry.Count; } }
    }

    /// <summary>
    /// 暴力清除模式：面向“普通卸载无效、已经确认是严重流氓软件”的场景。
    ///
    /// 边界（很重要）：
    /// - 只对扫描命中的持久化项及其安装目录做扩展，不遍历整块磁盘；
    /// - Microsoft / Windows 系统目录 / 系统关键服务 / 用户白名单永不删；
    /// - 有效签名但不在 PUP 黑名单里的正常软件默认跳过；
    /// - 无签名、签名无效、已知 PUP 的 EXE/DLL/SYS 及同名/相似目录才进入计划；
    /// - 执行前创建还原点，并把可复制的小文件备份到数据目录。
    /// </summary>
    public static class BrutalCleaner
    {
        private static readonly Dictionary<string, SignatureInfo> SigCache =
            new Dictionary<string, SignatureInfo>(StringComparer.OrdinalIgnoreCase);

        public static BrutalPlan Build(List<JunkItem> findings, Action<string> log)
        {
            BrutalPlan plan = new BrutalPlan();
            if (findings == null) return plan;
            plan.Findings = findings;
            HashSet<string> seenFile = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seenReg = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (log != null) log("构建暴力清除计划：只扩展扫描命中的根系，不扫描整盘。");

            foreach (JunkItem it in findings)
            {
                if (it == null || it.Protected) continue;
                string path = it.Path ?? "";
                if (it.CleanupKind == "process" && path.Length > 0)
                {
                    AddFile(plan, seenFile, path, "命中流氓进程：" + it.Name, log);
                    continue;
                }
                if (path.Length > 0 && (File.Exists(path) || Directory.Exists(path)))
                {
                    AddFile(plan, seenFile, path, "命中 " + it.Category + "：" + it.Name, log);
                    ExpandAround(plan, seenFile, path, it, log);
                }
                // 卸载项带安装目录时，把目录作为根系
                if (it.App != null && !string.IsNullOrEmpty(it.App.InstallLocation) &&
                    Directory.Exists(it.App.InstallLocation))
                {
                    AddFile(plan, seenFile, it.App.InstallLocation, "疑似流氓软件安装目录：" + it.App.Name, log);
                    ExpandAround(plan, seenFile, it.App.InstallLocation, it, log);
                }
            }

            // 注册表流向：扫描常见持久化/卸载/COM 位置，删除指向计划文件的键值。
            try { FindRegistryReferences(plan, seenReg, log); }
            catch (Exception ex) { Log.Warn("暴力模式注册表流向扫描失败：" + ex.Message); }

            plan.Files.Sort(delegate (BrutalTarget a, BrutalTarget b)
            {
                if (a.IsDirectory != b.IsDirectory) return a.IsDirectory ? 1 : -1;
                return string.Compare(a.Path, b.Path, StringComparison.OrdinalIgnoreCase);
            });
            plan.Summary = "文件/目录 " + plan.Files.Count + " 项 · 注册表 " + plan.Registry.Count +
                " 项 · 跳过 " + plan.Skipped.Count + " 项";
            if (log != null) log("计划就绪：" + plan.Summary);
            return plan;
        }

        private static void AddFile(BrutalPlan plan, HashSet<string> seen, string path, string reason, Action<string> log)
        {
            if (string.IsNullOrEmpty(path) || !seen.Add(path)) return;
            bool dir = Directory.Exists(path);
            if (!dir && !File.Exists(path)) return;
            if (!dir)
            {
                string ext = Path.GetExtension(path).ToLowerInvariant();
                if (ext != ".exe" && ext != ".dll" && ext != ".sys" && ext != ".ocx")
                {
                    plan.Skipped.Add(path + "（非 PE 可执行文件，不进入暴力删除）");
                    return;
                }
            }
            string why;
            string inferredName = Path.GetFileNameWithoutExtension(path);
            string inferredPublisher = FileCompany(path);
            if (Whitelisted(path, inferredName, inferredPublisher, out why))
            {
                plan.Skipped.Add(path + "（" + why + "）");
                return;
            }
            BrutalTarget t = new BrutalTarget();
            t.Path = path;
            t.IsDirectory = dir;
            t.Reason = reason;
            plan.Files.Add(t);
        }

        private static void ExpandAround(BrutalPlan plan, HashSet<string> seen, string root, JunkItem it,
            Action<string> log)
        {
            try
            {
                string parent = Directory.Exists(root) ? root : Path.GetDirectoryName(root);
                if (string.IsNullOrEmpty(parent) || !Directory.Exists(parent)) return;
                if (IsRootLike(parent)) return;

                string baseName = Path.GetFileNameWithoutExtension(root).ToLowerInvariant();
                // 1) 同名/相似目录（例如 2345Explorer.exe 与 2345Explorer 文件夹）
                foreach (string d in Directory.GetDirectories(parent))
                {
                    string leaf = Path.GetFileName(d).ToLowerInvariant();
                    if (leaf.Length < 3 || baseName.Length < 3) continue;
                    if (!(leaf.StartsWith(baseName) || baseName.StartsWith(leaf) ||
                          leaf.IndexOf(baseName, StringComparison.Ordinal) >= 0 ||
                          baseName.IndexOf(leaf, StringComparison.Ordinal) >= 0)) continue;
                    string why;
                    if (Whitelisted(d, it.Name, it.Publisher, out why))
                    {
                        plan.Skipped.Add(d + "（" + why + "）");
                        continue;
                    }
                    AddFile(plan, seen, d, "与 " + Path.GetFileName(root) + " 同名的周边目录", log);
                }

                // 2) 同一目录下的 EXE/DLL/SYS；只对用户可写目录或已知 PUP 根系扩展
                string expandEvidence;
                bool expandFiles = IsUserWritable(parent) || PupDatabase.KnownScore(it.Name, it.Publisher, root, it.Signer, out expandEvidence) > 0;
                if (!expandFiles) return;
                foreach (string f in Directory.GetFiles(parent))
                {
                    string ext = Path.GetExtension(f).ToLowerInvariant();
                    if (ext != ".exe" && ext != ".dll" && ext != ".sys") continue;
                    string why;
                    if (Whitelisted(f, it.Name, it.Publisher, out why))
                    {
                        plan.Skipped.Add(f + "（" + why + "）");
                        continue;
                    }
                    AddFile(plan, seen, f, "同目录未签名/已知 PUP 文件", log);
                }
            }
            catch (Exception ex) { Log.Warn("扩展暴力根系失败：" + root + " — " + ex.Message); }
        }

        private static bool IsRootLike(string path)
        {
            string p = path.TrimEnd('\\');
            if (p.Length <= 3) return true;
            string[] roots = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)
            };
            foreach (string r in roots)
                if (string.Equals(p, r.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static bool Whitelisted(string path, string name, string publisher, out string why)
        {
            why = "";
            if (string.IsNullOrEmpty(path)) { why = "空路径"; return true; }
            if (SafetyGuard.IsProtectedPath(path)) { why = "系统保护路径"; return true; }
            if (SafetyGuard.IsUserWhitelisted(path)) { why = "用户白名单"; return true; }
            if (IsSystemPath(path)) { why = "Windows/系统组件目录"; return true; }

            string ev;
            int known = PupDatabase.KnownScore(name, publisher, path, "", out ev);
            if (known > 0) return false;   // 已知 PUP 即使有签名也要进入计划

            SignatureInfo sig;
            string low = path.ToLowerInvariant();
            if (SigCache.ContainsKey(low)) sig = SigCache[low];
            else
            {
                try { sig = SignatureVerifier.Check(path); }
                catch { sig = new SignatureInfo(); sig.State = "unknown"; }
                SigCache[low] = sig;
            }

            if (sig.MicrosoftSigned) { why = "Microsoft 签名"; return true; }
            if (PupDatabase.IsTrustedSigner(sig.Signer)) { why = "可信厂商签名：" + sig.Signer; return true; }
            if (sig.State == "valid") { why = "有效签名（未入 PUP 名单）"; return true; }
            return false;
        }

        private static string FileCompany(string path)
        {
            try
            {
                FileVersionInfo vi = FileVersionInfo.GetVersionInfo(path);
                return (vi.CompanyName ?? "").Trim();
            }
            catch { return ""; }
        }

        private static bool IsSystemPath(string path)
        {
            string low = path.ToLowerInvariant();
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\').ToLowerInvariant();
            if (low.StartsWith(win + "\\")) return true;
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\').ToLowerInvariant();
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).TrimEnd('\\').ToLowerInvariant();
            if (low.StartsWith(pf + "\\windowsapps")) return true;
            if (low.StartsWith(pf86 + "\\windowsapps")) return true;
            if (low.StartsWith(pf + "\\microsoft\\edge")) return true;
            if (low.StartsWith(pf86 + "\\microsoft\\edge")) return true;
            return false;
        }

        private static bool IsUserWritable(string path)
        {
            string low = path.ToLowerInvariant();
            string[] roots = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Path.GetTempPath()
            };
            foreach (string r in roots)
            {
                if (string.IsNullOrEmpty(r)) continue;
                string rl = r.TrimEnd('\\').ToLowerInvariant();
                if (low.StartsWith(rl + "\\") || low == rl) return true;
            }
            return false;
        }

        // ---------------------------------------------------------------- registry flow

        private static readonly string[] RefRoots = new string[]
        {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            @"SYSTEM\CurrentControlSet\Services",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            @"SOFTWARE\Classes\CLSID",
            @"SOFTWARE\Classes\*\shellex\ContextMenuHandlers",
            @"SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers",
            @"SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers",
            @"SOFTWARE\Classes\*\shell",
            @"SOFTWARE\Classes\Directory\shell"
        };

        private static void FindRegistryReferences(BrutalPlan plan, HashSet<string> seenReg, Action<string> log)
        {
            if (plan.Files.Count == 0) return;
            List<string> needles = new List<string>();
            foreach (BrutalTarget t in plan.Files)
            {
                if (string.IsNullOrEmpty(t.Path)) continue;
                needles.Add(t.Path.ToLowerInvariant().TrimEnd('\\'));
            }

            foreach (string root in RefRoots)
            {
                ScanHiveRoot(Registry.LocalMachine, "HKEY_LOCAL_MACHINE", root, needles, plan, seenReg, 0);
                if (root.StartsWith("SOFTWARE\\Microsoft\\Windows\\CurrentVersion") ||
                    root.StartsWith("SOFTWARE\\Classes"))
                    ScanHiveRoot(Registry.CurrentUser, "HKEY_CURRENT_USER", root, needles, plan, seenReg, 0);
            }
            ScanHiveRoot(Registry.CurrentUser, "HKEY_CURRENT_USER",
                @"Software\Microsoft\Windows\CurrentVersion\Uninstall", needles, plan, seenReg, 0);
            ScanHiveRoot(Registry.CurrentUser, "HKEY_CURRENT_USER",
                @"Software\Classes\CLSID", needles, plan, seenReg, 0);
            ScanHiveRoot(Registry.ClassesRoot, "HKEY_CLASSES_ROOT", @"CLSID", needles, plan, seenReg, 0);
            ScanHiveRoot(Registry.ClassesRoot, "HKEY_CLASSES_ROOT", @"*\shellex\ContextMenuHandlers", needles, plan, seenReg, 0);
        }

        private static void ScanHiveRoot(RegistryKey hive, string hiveName, string sub, List<string> needles,
            BrutalPlan plan, HashSet<string> seenReg, int depth)
        {
            if (depth > 4) return;
            try
            {
                using (RegistryKey k = hive.OpenSubKey(sub))
                {
                    if (k == null) return;
                    string full = hiveName + "\\" + sub;
                    ScanValues(k, full, sub, needles, plan, seenReg);
                    foreach (string child in k.GetSubKeyNames())
                    {
                        // 避免扫描体量过大的 CLSID 全部子键；只下潜两层
                        if (sub.EndsWith("\\CLSID", StringComparison.OrdinalIgnoreCase) && depth >= 1) continue;
                        ScanHiveRoot(hive, hiveName, sub + "\\" + child, needles, plan, seenReg, depth + 1);
                    }
                }
            }
            catch { }
        }

        private static void ScanValues(RegistryKey k, string full, string sub, List<string> needles,
            BrutalPlan plan, HashSet<string> seenReg)
        {
            foreach (string name in k.GetValueNames())
            {
                string v;
                try { v = Convert.ToString(k.GetValue(name, "", RegistryValueOptions.DoNotExpandEnvironmentNames)); }
                catch { continue; }
                if (string.IsNullOrEmpty(v)) continue;
                string low = v.ToLowerInvariant();
                bool hit = false;
                foreach (string n in needles)
                {
                    if (n.Length >= 6 && low.IndexOf(n, StringComparison.Ordinal) >= 0) { hit = true; break; }
                }
                if (!hit) continue;
                // 指向 Windows / Program Files\Microsoft 的值不进入暴力删除
                if (low.IndexOf("\\windows\\", StringComparison.Ordinal) >= 0) continue;
                if (low.IndexOf("\\microsoft\\", StringComparison.Ordinal) >= 0) continue;

                bool isUninstall = sub.IndexOf("\\Uninstall", StringComparison.OrdinalIgnoreCase) >= 0;
                bool isService = sub.IndexOf("CurrentControlSet\\Services", StringComparison.OrdinalIgnoreCase) >= 0;
                string key = full;
                if (isUninstall || (isService && (name.Equals("ImagePath", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("ServiceDll", StringComparison.OrdinalIgnoreCase))))
                {
                    string rk = key + "|KEY";
                    if (!seenReg.Add(rk)) continue;
                    BrutalRegTarget rt = new BrutalRegTarget();
                    rt.Key = key;
                    rt.DeleteKey = true;
                    rt.Reason = "注册表项内容指向待清除路径";
                    plan.Registry.Add(rt);
                }
                else
                {
                    string rk = key + "|" + name;
                    if (!seenReg.Add(rk)) continue;
                    BrutalRegTarget rt = new BrutalRegTarget();
                    rt.Key = key;
                    rt.ValueName = name;
                    rt.Reason = "值指向待清除路径";
                    plan.Registry.Add(rt);
                }
            }
        }

        // ---------------------------------------------------------------- execute

        public static int Execute(BrutalPlan plan, Action<string> log)
        {
            if (plan == null) return 0;
            if (!Admin.IsAdmin)
            {
                if (log != null) log("暴力模式需要管理员权限，已中止。");
                return 0;
            }

            string restore = "";
            try
            {
                restore = RestorePointService.Create("CHESUN 暴力清除模式前备份");
                if (log != null) log(restore.Length == 0 ? "已创建系统还原点。" : "还原点未创建：" + restore);
            }
            catch (Exception ex) { if (log != null) log("还原点创建失败：" + ex.Message); }

            string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
            string backup = Path.Combine(AppPaths.Backups, "brutal-" + stamp);
            try { Directory.CreateDirectory(backup); } catch { }

            int ok = 0;
            foreach (BrutalTarget t in plan.Files)
            {
                try
                {
                    KillProcessesUnder(t.Path);
                    BackupTarget(t, backup);
                    bool done = JunkCleaner.DeletePath(t.Path, t.IsDirectory, log);
                    t.Deleted = done;
                    t.Message = done ? "已删除" : "失败/待重启";
                    if (done) ok++;
                }
                catch (Exception ex)
                {
                    t.Message = ex.Message;
                    if (log != null) log("删除失败：" + t.Path + " — " + ex.Message);
                }
            }

            foreach (BrutalRegTarget r in plan.Registry)
            {
                try
                {
                    bool done = r.DeleteKey
                        ? DeleteKeyHard(r.Key)
                        : DeleteValueHard(r.Key, r.ValueName);
                    r.Deleted = done;
                    r.Message = done ? "已删除" : "失败";
                    if (done) ok++;
                }
                catch (Exception ex)
                {
                    r.Message = ex.Message;
                    if (log != null) log("注册表清理失败：" + r.Key + " — " + ex.Message);
                }
            }

            string report = WriteReport(plan, backup);
            if (log != null) log("暴力清除完成：成功 " + ok + " / " + plan.Total + " 项，报告：" + report);
            return ok;
        }

        private static bool DeleteKeyHard(string key)
        {
            if (string.IsNullOrEmpty(key)) return false;
            if (SafetyGuard.IsProtectedRegistry(key)) return false;
            if (Reg.DeleteKey(key, null)) return true;
            if (SystemRunner.DeleteRegistryAsTrustedInstaller(key)) return true;
            string o;
            return SystemRunner.Run("reg delete \"" + key + "\" /f", 60000, out o);
        }

        private static bool DeleteValueHard(string key, string value)
        {
            if (string.IsNullOrEmpty(key)) return false;
            if (Reg.DeleteValue(key, value, null)) return true;
            if (key.StartsWith("HKEY_LOCAL_MACHINE\\", StringComparison.OrdinalIgnoreCase))
            {
                string o;
                return SystemRunner.Run("reg delete \"" + key + "\" /v \"" + value + "\" /f", 60000, out o);
            }
            return false;
        }

        private static void KillProcessesUnder(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            string low = path.ToLowerInvariant().TrimEnd('\\');
            foreach (Process p in Process.GetProcesses())
            {
                try
                {
                    string exe = p.MainModule.FileName;
                    if (string.IsNullOrEmpty(exe)) continue;
                    string exeLow = exe.ToLowerInvariant();
                    if (exeLow == low || exeLow.StartsWith(low + "\\"))
                    {
                        p.Kill();
                        try { p.WaitForExit(3000); } catch { }
                    }
                }
                catch { }
            }
        }

        private static void BackupTarget(BrutalTarget t, string backup)
        {
            try
            {
                if (t.IsDirectory) return; // 目录可能很大，交给还原点
                if (!File.Exists(t.Path)) return;
                FileInfo fi = new FileInfo(t.Path);
                if (fi.Length > 100L * 1024 * 1024) return;
                string rel = t.Path.Replace(':', '_').TrimStart('\\');
                string dst = Path.Combine(backup, rel);
                string dir = Path.GetDirectoryName(dst);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                File.Copy(t.Path, dst, true);
            }
            catch { }
        }

        private static string WriteReport(BrutalPlan plan, string backup)
        {
            try
            {
                AppPaths.EnsureDirs();
                string path = Path.Combine(AppPaths.Reports,
                    "brutal-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".txt");
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("CHESUN Uninstaller · 暴力清除模式报告");
                sb.AppendLine("时间：" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                sb.AppendLine("备份目录：" + backup);
                sb.AppendLine(plan.Summary);
                sb.AppendLine();
                sb.AppendLine("[文件/目录]");
                foreach (BrutalTarget t in plan.Files)
                    sb.AppendLine((t.Deleted ? "OK  " : "FAIL ") + (t.IsDirectory ? "[D] " : "[F] ") +
                        t.Path + "  — " + t.Message);
                sb.AppendLine();
                sb.AppendLine("[注册表]");
                foreach (BrutalRegTarget r in plan.Registry)
                    sb.AppendLine((r.Deleted ? "OK  " : "FAIL ") + (r.DeleteKey ? "[KEY] " : "[VAL] ") +
                        r.Key + (r.ValueName.Length > 0 ? " → " + r.ValueName : "") + "  — " + r.Message);
                sb.AppendLine();
                sb.AppendLine("[跳过]");
                foreach (string s in plan.Skipped) sb.AppendLine(s);
                File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
                return path;
            }
            catch { return ""; }
        }
    }
}
