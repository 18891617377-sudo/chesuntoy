using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32;

namespace MetroUninstaller
{
    public class ShellMenuItem
    {
        public string Key = "";             // HKEY_CLASSES_ROOT\...
        public string Root = "";            // *\shellex\ContextMenuHandlers / Directory\shell ...
        public string Name = "";
        public string Kind = "";            // Handler / Verb
        public string Clsid = "";
        public string Path = "";            // DLL / exe
        public string Command = "";
        public string SignatureState = "unknown";
        public string Signer = "";
        public bool Protected;
        public int Risk;
        public string RiskText { get { return Risk >= 60 ? "高危 " + Risk : (Risk >= 30 ? "可疑 " + Risk : "普通 " + Risk); } }
    }

    /// <summary>
    /// 右键菜单管理：枚举 ContextMenuHandlers 与 shell verb，不按“可疑”过滤；
    /// 删除前统一 reg export 备份到 Backups\ShellMenu-*，并优先走 TrustedInstaller 回退。
    /// </summary>
    public static class ShellMenuManager
    {
        private static readonly string[] HandlerRoots = new string[]
        {
            @"*\shellex\ContextMenuHandlers",
            @"AllFilesystemObjects\shellex\ContextMenuHandlers",
            @"Directory\shellex\ContextMenuHandlers",
            @"Directory\Background\shellex\ContextMenuHandlers",
            @"Folder\shellex\ContextMenuHandlers",
            @"Drive\shellex\ContextMenuHandlers",
            @"DesktopBackground\shellex\ContextMenuHandlers"
        };

        private static readonly string[] VerbRoots = new string[]
        {
            @"*\shell",
            @"AllFilesystemObjects\shell",
            @"Directory\shell",
            @"Directory\Background\shell",
            @"Folder\shell",
            @"Drive\shell",
            @"DesktopBackground\shell"
        };

        public static List<ShellMenuItem> Scan(Action<string> log)
        {
            List<ShellMenuItem> result = new List<ShellMenuItem>();
            foreach (string root in HandlerRoots) ScanHandlers(root, result, log);
            foreach (string root in VerbRoots) ScanVerbs(root, result, log);
            result.Sort(delegate (ShellMenuItem a, ShellMenuItem b)
            {
                if (a.Protected != b.Protected) return a.Protected ? 1 : -1;
                return b.Risk.CompareTo(a.Risk);
            });
            return result;
        }

        private static void ScanHandlers(string root, List<ShellMenuItem> result, Action<string> log)
        {
            try
            {
                using (RegistryKey k = Registry.ClassesRoot.OpenSubKey(root))
                {
                    if (k == null) return;
                    foreach (string name in k.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey h = k.OpenSubKey(name))
                            {
                                if (h == null) continue;
                                string clsid = Convert.ToString(h.GetValue("", "")).Trim();
                                if (clsid.Length == 0) continue;
                                string dll = ReadComServer(clsid);
                                ShellMenuItem it = new ShellMenuItem();
                                it.Key = @"HKEY_CLASSES_ROOT\" + root + "\\" + name;
                                it.Root = root;
                                it.Name = name;
                                it.Kind = "Handler";
                                it.Clsid = clsid;
                                it.Path = dll;
                                it.Command = clsid;
                                Score(it, dll);
                                result.Add(it);
                            }
                        }
                        catch (Exception ex) { Log.Warn("读取右键菜单失败：" + root + "\\" + name + " — " + ex.Message); }
                    }
                }
            }
            catch (Exception ex) { Log.Warn("扫描右键菜单失败：" + root + " — " + ex.Message); }
        }

        private static void ScanVerbs(string root, List<ShellMenuItem> result, Action<string> log)
        {
            try
            {
                using (RegistryKey k = Registry.ClassesRoot.OpenSubKey(root))
                {
                    if (k == null) return;
                    foreach (string name in k.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey v = k.OpenSubKey(name))
                            {
                                if (v == null) continue;
                                string cmd = "";
                                using (RegistryKey c = v.OpenSubKey("command"))
                                    if (c != null) cmd = Convert.ToString(c.GetValue("", "")).Trim();
                                if (cmd.Length == 0) continue;
                                string exe = ExtractExe(cmd);
                                ShellMenuItem it = new ShellMenuItem();
                                it.Key = @"HKEY_CLASSES_ROOT\" + root + "\\" + name;
                                it.Root = root;
                                it.Name = name;
                                it.Kind = "Verb";
                                it.Path = exe;
                                it.Command = cmd;
                                Score(it, exe);
                                result.Add(it);
                            }
                        }
                        catch (Exception ex) { Log.Warn("读取 Shell 动词失败：" + root + "\\" + name + " — " + ex.Message); }
                    }
                }
            }
            catch (Exception ex) { Log.Warn("扫描 Shell 动词失败：" + root + " — " + ex.Message); }
        }

        private static string ReadComServer(string clsid)
        {
            string[] roots = new string[]
            {
                @"CLSID\" + clsid + @"\InprocServer32",
                @"WOW6432Node\CLSID\" + clsid + @"\InprocServer32"
            };
            foreach (string root in roots)
            {
                try
                {
                    using (RegistryKey k = Registry.ClassesRoot.OpenSubKey(root))
                        if (k != null)
                        {
                            string s = Convert.ToString(k.GetValue("", "")).Trim().Trim('"');
                            s = Environment.ExpandEnvironmentVariables(s);
                            if (s.StartsWith(@"\??\")) s = s.Substring(4);
                            return s;
                        }
                }
                catch { }
            }
            return "";
        }

        private static string ExtractExe(string cmd)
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
            t = Environment.ExpandEnvironmentVariables(t.Trim());
            if (t.StartsWith(@"\??\")) t = t.Substring(4);
            if (t.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase))
                t = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), t);
            return t;
        }

        private static void Score(ShellMenuItem it, string path)
        {
            string low = (path ?? "").ToLowerInvariant();
            string sys = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\").ToLowerInvariant();
            string wow = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"SysWOW64\").ToLowerInvariant();
            it.Protected = low.StartsWith(sys) || low.StartsWith(wow) || low.IndexOf(@"\windows\system32\") >= 0;
            if (!File.Exists(path))
            {
                it.Risk = 45;
                it.SignatureState = "missing";
                return;
            }
            try
            {
                SignatureInfo sig = SignatureVerifier.Check(path);
                it.SignatureState = sig.State;
                it.Signer = sig.Signer;
                it.Risk = sig.MicrosoftSigned ? (it.Protected ? 5 : 10) : (sig.State == "valid" ? 15 : 45);
            }
            catch { it.Risk = 30; }
        }

        public static bool Remove(ShellMenuItem item, Action<string> log)
        {
            if (item == null || string.IsNullOrEmpty(item.Key) || item.Protected) return false;
            try
            {
                BackupSession s = BackupService.Begin("ShellMenu-" + AppPaths.Sanitize(item.Name));
                ResidueItem ri = new ResidueItem();
                ri.Kind = "regkey";
                ri.Target = item.Key;
                BackupService.BackupItem(s, ri, log);
                if (Reg.DeleteKey(item.Key, log)) return true;
                if (SystemRunner.DeleteRegistryAsTrustedInstaller(item.Key)) return true;
                if (log != null) log("删除右键菜单失败：" + item.Key);
                return false;
            }
            catch (Exception ex)
            {
                Log.Warn("删除右键菜单失败：" + item.Key + " — " + ex.Message);
                return false;
            }
        }
    }
}
