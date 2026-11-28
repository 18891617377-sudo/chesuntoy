using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;

namespace MetroUninstaller
{
    public class JunkItem
    {
        public string Category = "其他";       // 启动项 / 服务 / 驱动 / 计划任务 / 右键菜单 / 文件关联 / 输入法 / 浏览器扩展 / 进程 / 卸载项
        public string Name = "";
        public string Path = "";
        public string CommandLine = "";
        public string Publisher = "";
        public string Product = "";
        public string Signer = "";
        public string SignatureState = "unknown";
        public bool MicrosoftSigned;
        public int Risk;
        public string Evidence = "";
        public string Source = "";
        public string CleanupKind = "";       // regvalue / regkey / file / service / task / process / uninstall
        public string Target = "";             // 注册表完整路径 / 服务名 / 任务路径 / 文件路径
        public string ValueName = "";
        public bool Protected;
        public bool Cleaned;
        public string CleanMessage = "";
        public InstalledApp App;

        public string RiskText
        {
            get
            {
                if (Risk >= 70) return "高危 " + Risk;
                if (Risk >= 45) return "可疑 " + Risk;
                return "关注 " + Risk;
            }
        }

        public string SignatureText
        {
            get
            {
                if (MicrosoftSigned) return "Microsoft 签名";
                switch (SignatureState)
                {
                    case "valid": return Signer.Length > 0 ? "已签名 · " + Signer : "已签名";
                    case "unsigned": return "无签名";
                    case "invalid": return "签名无效";
                    case "missing": return "文件缺失";
                    default: return "未校验";
                }
            }
        }
    }

    /// <summary>
    /// 全局持久化扫描：不再只盯着 Uninstall 键，而是按 SoftCNKiller 的思路
    /// 扫启动项、服务、驱动、计划任务、右键菜单、文件关联、输入法和浏览器扩展。
    /// 判定采用“已知 PUP 规则 + 签名状态 + 用户可写路径 + 持久化位置”的组合评分。
    /// </summary>
    public class PersistenceScanner
    {
        private readonly Dictionary<string, SignatureInfo> _sigCache =
            new Dictionary<string, SignatureInfo>(StringComparer.OrdinalIgnoreCase);
        private readonly Action<string> _progress;
        private List<JunkItem> _items;
        private bool _includeAll;

        private PersistenceScanner(Action<string> progress)
        {
            _progress = progress;
        }

        public static List<JunkItem> Scan(List<InstalledApp> apps, Action<string> progress)
        {
            PersistenceScanner scanner = new PersistenceScanner(progress);
            return scanner.Run(apps);
        }

        /// <summary>启动项管理专用：不过滤正常签名/Microsoft 项，把所有开机自启都列出来由用户判断。</summary>
        public static List<JunkItem> ScanStartupAll(List<InstalledApp> apps, Action<string> progress)
        {
            PersistenceScanner scanner = new PersistenceScanner(progress);
            scanner._includeAll = true;
            return scanner.RunStartupAll(apps);
        }

        private List<JunkItem> RunStartupAll(List<InstalledApp> apps)
        {
            _items = new List<JunkItem>();
            Step("启动项：Run / RunOnce / 启动文件夹…");
            try { ScanRunKeys(); } catch (Exception ex) { Warn("启动项扫描失败：" + ex.Message); }
            try { ScanStartupFolders(); } catch (Exception ex) { Warn("启动项扫描失败：" + ex.Message); }
            Step("启动项：服务…");
            try { ScanServices(); } catch (Exception ex) { Warn("服务扫描失败：" + ex.Message); }
            Step("启动项：驱动…");
            try { ScanDriversAll(); } catch (Exception ex) { Warn("驱动扫描失败：" + ex.Message); }
            Step("启动项：计划任务…");
            try { ScanScheduledTasks(); } catch (Exception ex) { Warn("计划任务扫描失败：" + ex.Message); }
            DedupeAndSort();
            Step("启动项扫描完成：共 " + _items.Count + " 项。");
            return _items;
        }

        private List<JunkItem> Run(List<InstalledApp> apps)
        {
            _items = new List<JunkItem>();
            Step("扫描启动项（Run / RunOnce / 启动文件夹）…");
            try { ScanRunKeys(); } catch (Exception ex) { Warn("启动项扫描失败：" + ex.Message); }
            try { ScanStartupFolders(); } catch (Exception ex) { Warn("启动文件夹扫描失败：" + ex.Message); }

            Step("扫描服务与驱动…");
            try { ScanServices(); } catch (Exception ex) { Warn("服务扫描失败：" + ex.Message); }
            try { ScanDrivers(); } catch (Exception ex) { Warn("驱动扫描失败：" + ex.Message); }

            Step("扫描计划任务…");
            try { ScanScheduledTasks(); } catch (Exception ex) { Warn("计划任务扫描失败：" + ex.Message); }

            Step("扫描右键菜单 / Shell 扩展…");
            try { ScanShellExtensions(); } catch (Exception ex) { Warn("Shell 扩展扫描失败：" + ex.Message); }

            Step("扫描文件关联与输入法…");
            try { ScanFileAssociations(); } catch (Exception ex) { Warn("文件关联扫描失败：" + ex.Message); }
            try { ScanInputMethods(); } catch (Exception ex) { Warn("输入法扫描失败：" + ex.Message); }

            Step("扫描浏览器扩展…");
            try { ScanBrowserExtensions(); } catch (Exception ex) { Warn("浏览器扩展扫描失败：" + ex.Message); }

            Step("扫描可疑进程和卸载项…");
            try { ScanProcesses(); } catch (Exception ex) { Warn("进程扫描失败：" + ex.Message); }
            try { ScanUninstallEntries(apps); } catch (Exception ex) { Warn("卸载项扫描失败：" + ex.Message); }

            DedupeAndSort();
            Step("扫描完成：命中 " + _items.Count + " 项，高危 " + CountHigh() + " 项。");
            return _items;
        }

        private int CountHigh()
        {
            int n = 0;
            foreach (JunkItem i in _items) if (i.Risk >= 70) n++;
            return n;
        }

        private void Step(string msg) { if (_progress != null) _progress(msg); }
        private void Warn(string msg) { Log.Warn(msg); if (_progress != null) _progress(msg); }

        private SignatureInfo Sig(string path)
        {
            if (string.IsNullOrEmpty(path)) { SignatureInfo s = new SignatureInfo(); s.State = "missing"; return s; }
            string key = path.ToLowerInvariant();
            if (_sigCache.ContainsKey(key)) return _sigCache[key];
            SignatureInfo info;
            try { info = SignatureVerifier.Check(path); }
            catch { info = new SignatureInfo(); info.State = "unknown"; }
            _sigCache[key] = info;
            return info;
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

        private static string FileProduct(string path)
        {
            try
            {
                FileVersionInfo vi = FileVersionInfo.GetVersionInfo(path);
                return (vi.ProductName ?? "").Trim();
            }
            catch { return ""; }
        }

        private static bool IsUserWritable(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string low = path.ToLowerInvariant().Replace('/', '\\');
            string[] roots = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Path.GetTempPath()
            };
            foreach (string r in roots)
            {
                if (string.IsNullOrEmpty(r)) continue;
                string rl = r.TrimEnd('\\').ToLowerInvariant();
                if (low.StartsWith(rl + "\\") || low == rl) return true;
            }
            if (low.IndexOf("\\downloads\\", StringComparison.Ordinal) >= 0) return true;
            if (low.IndexOf("\\users\\public\\", StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        private static bool IsSystemPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return true;
            string low = path.ToLowerInvariant();
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\').ToLowerInvariant();
            if (low.StartsWith(win + "\\")) return true;
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\').ToLowerInvariant();
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).TrimEnd('\\').ToLowerInvariant();
            if (low.StartsWith(pf + "\\windowsapps")) return true;
            if (low.StartsWith(pf86 + "\\windowsapps")) return true;
            if (low.StartsWith(pf + "\\microsoft\\edge")) return true;
            if (low.StartsWith(pf86 + "\\microsoft\\edge")) return true;
            if (low.StartsWith(pf + "\\microsoft\\edgeupdate")) return true;
            if (low.StartsWith(pf86 + "\\microsoft\\edgeupdate")) return true;
            return false;
        }

        private JunkItem Make(string category, string name, string path, string command, string source,
            string cleanupKind, string target, string valueName)
        {
            JunkItem it = new JunkItem();
            it.Category = category;
            it.Name = string.IsNullOrEmpty(name) ? Path.GetFileName(path) : name;
            if (it.Name == null) it.Name = "";
            it.Path = path ?? "";
            it.CommandLine = command ?? "";
            it.Source = source ?? "";
            it.CleanupKind = cleanupKind ?? "";
            it.Target = target ?? "";
            it.ValueName = valueName ?? "";
            return it;
        }

        /// <summary>统一评分并决定是否加入结果。阈值 30，避免把大量正常签名软件塞进列表。</summary>
        private void Consider(JunkItem it, bool persistence)
        {
            if (it == null) return;
            string path = it.Path ?? "";
            SignatureInfo sig = Sig(path);
            it.SignatureState = sig.State;
            it.Signer = sig.Signer ?? "";
            it.MicrosoftSigned = sig.MicrosoftSigned;
            if (it.Publisher.Length == 0) it.Publisher = FileCompany(path);
            if (it.Product.Length == 0) it.Product = FileProduct(path);

            if (!_includeAll)
            {
                if (it.Protected) return;
                if (sig.MicrosoftSigned) return;
            }

            if (_includeAll)
            {
                // 启动项管理不做“只留可疑项”过滤：系统服务、Microsoft 驱动也全部列出，
                // 风险分只作为排序参考，删不删由用户自己判断。
                int baseRisk = 20;
                if (sig.MicrosoftSigned) baseRisk = 5;
                else if (sig.State == "unsigned") baseRisk = 45;
                else if (sig.State == "invalid") baseRisk = 55;
                else if (sig.State == "missing") baseRisk = 30;
                it.Risk = baseRisk;
                it.Evidence = "全部启动项 · 用户自行判断" + (sig.Signer.Length > 0 ? " · " + sig.Signer : "");
                _items.Add(it);
                return;
            }

            string knownEvidence;
            int known = PupDatabase.KnownScore(it.Name, it.Publisher, path, it.Signer, out knownEvidence);
            int risk = known;
            List<string> evidence = new List<string>();
            if (known > 0) evidence.Add(knownEvidence);

            // 有效签名且不在 PUP 规则里的软件，不因为“自启动/位于用户目录”就被当成流氓。
            // 否则 Slack、Discord、WorkBuddy 这类正常自启动软件会淹没结果。
            if (known == 0 && sig.State == "valid") return;

            if (sig.State == "unsigned") { risk += 15; evidence.Add("无有效签名"); }
            else if (sig.State == "invalid") { risk += 22; evidence.Add("签名校验失败"); }
            else if (sig.State == "missing") { risk += 8; if (!string.IsNullOrEmpty(path)) evidence.Add("文件不存在"); }

            if (IsUserWritable(path)) { risk += 15; evidence.Add("位于用户可写目录"); }
            if (persistence) { risk += 15; evidence.Add("持久化自启动"); }
            if (it.Publisher.Length == 0 && it.Signer.Length == 0) risk += 5;
            if (risk > 100) risk = 100;
            it.Risk = risk;
            it.Evidence = string.Join(" · ", evidence.ToArray());

            if (known > 0 || risk >= 30)
                _items.Add(it);
        }

        // ---------------------------------------------------------------- Run keys

        private static readonly string[] RunKeys = new string[]
        {
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Microsoft\Windows\CurrentVersion\RunServices",
            @"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
            @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
        };

        private void ScanRunKeys()
        {
            foreach (string sub in RunKeys)
            {
                ScanRunHive(Registry.CurrentUser, "HKEY_CURRENT_USER", sub);
                ScanRunHive(Registry.LocalMachine, "HKEY_LOCAL_MACHINE", sub);
            }
        }

        private void ScanRunHive(RegistryKey hive, string hiveName, string sub)
        {
            try
            {
                using (RegistryKey k = hive.OpenSubKey(sub))
                {
                    if (k == null) return;
                    string full = hiveName + "\\" + sub;
                    foreach (string valueName in k.GetValueNames())
                    {
                        if (string.IsNullOrEmpty(valueName)) continue;
                        string cmd = "";
                        try { cmd = Convert.ToString(k.GetValue(valueName, "", RegistryValueOptions.DoNotExpandEnvironmentNames)); }
                        catch { continue; }
                        if (string.IsNullOrWhiteSpace(cmd)) continue;
                        string exe = ExtractExecutable(cmd);
                        JunkItem it = Make("启动项", valueName, exe, cmd, full + " → " + valueName,
                            "regvalue", full, valueName);
                        string ev;
                        if (PupDatabase.KnownScore(it.Name, "", exe, "", out ev) > 0)
                            it.Evidence = ev;
                        Consider(it, true);
                    }
                }
            }
            catch (Exception ex) { Log.Warn("读取启动项失败：" + sub + " — " + ex.Message); }
        }

        private void ScanStartupFolders()
        {
            string[] dirs = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
            };
            foreach (string dir in dirs)
            {
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                foreach (string file in Directory.GetFiles(dir, "*.lnk", SearchOption.TopDirectoryOnly))
                {
                    string target = ResolveShortcut(file);
                    JunkItem it = Make("启动项", Path.GetFileNameWithoutExtension(file), target, file,
                        file, "file", file, "");
                    Consider(it, true);
                }
            }
        }

        private static string ResolveShortcut(string lnk)
        {
            try
            {
                object shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
                object shortcut = shell.GetType().InvokeMember("CreateShortcut", BindingFlags.InvokeMethod,
                    null, shell, new object[] { lnk });
                object target = shortcut.GetType().InvokeMember("TargetPath", BindingFlags.GetProperty, null, shortcut, null);
                string t = Convert.ToString(target);
                return string.IsNullOrEmpty(t) ? lnk : Environment.ExpandEnvironmentVariables(t.Trim());
            }
            catch { return lnk; }
        }

        // ---------------------------------------------------------------- Services

        private void ScanServices()
        {
            try
            {
                using (RegistryKey root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
                {
                    if (root == null) return;
                    foreach (string name in root.GetSubKeyNames())
                    {
                        using (RegistryKey k = root.OpenSubKey(name))
                        {
                            if (k == null) continue;
                            int type = ReadInt(k, "Type", 0);
                            if (type != 16 && type != 32) continue;   // 用户态服务；驱动由 DriverInventory 处理
                            string display = ReadString(k, "DisplayName");
                            string image = ReadString(k, "ImagePath");
                            string path = ResolveImagePath(image);
                            // svchost 服务真正的 DLL 在 Parameters\ServiceDll。
                            if (path.ToLowerInvariant().EndsWith("svchost.exe"))
                            {
                                string dll = ReadString(k, @"Parameters\ServiceDll");
                                if (!string.IsNullOrEmpty(dll)) path = ResolveImagePath(dll);
                            }
                            JunkItem it = Make("服务", string.IsNullOrEmpty(display) ? name : display, path, image,
                                "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\" + name,
                                "service", name, "");
                            it.Protected = SafetyGuard.IsCriticalService(name);
                            Consider(it, true);
                        }
                    }
                }
            }
            catch (Exception ex) { Log.Warn("读取服务失败：" + ex.Message); }
        }

        private static int ReadInt(RegistryKey k, string name, int def)
        {
            try
            {
                object o = k.GetValue(name);
                if (o == null) return def;
                return Convert.ToInt32(o);
            }
            catch { return def; }
        }

        private static string ReadString(RegistryKey k, string name)
        {
            try { return Convert.ToString(k.GetValue(name, "")); } catch { return ""; }
        }

        private static string ReadString(RegistryKey k, string sub, string name)
        {
            try
            {
                using (RegistryKey s = k.OpenSubKey(sub))
                {
                    if (s == null) return "";
                    return Convert.ToString(s.GetValue(name, ""));
                }
            }
            catch { return ""; }
        }

        private static string ResolveImagePath(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            string t = raw.Trim().Trim('"');
            t = Environment.ExpandEnvironmentVariables(t);
            t = t.Replace("/", "\\");
            if (t.StartsWith("\\??\\")) t = t.Substring(4);
            if (t.StartsWith("\\SystemRoot\\")) t = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), t.Substring(12));
            if (t.StartsWith("System32\\", StringComparison.OrdinalIgnoreCase))
                t = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), t);
            if (t.IndexOf(' ') >= 0 && !File.Exists(t))
            {
                string first = ExtractExecutable(t);
                if (first.Length > 0 && File.Exists(first)) return first;
            }
            return t;
        }

        private void ScanDrivers()
        {
            List<DriverInfo> drivers = DriverInventory.LoadAll(null);
            foreach (DriverInfo d in drivers)
            {
                if (string.IsNullOrEmpty(d.ResolvedPath) || d.MicrosoftSigned) continue;
                if (!d.Suspicious) continue;
                JunkItem it = Make("驱动", string.IsNullOrEmpty(d.DisplayName) ? d.ServiceName : d.DisplayName,
                    d.ResolvedPath, d.ImagePathRaw,
                    "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\" + d.ServiceName,
                    string.IsNullOrEmpty(d.ServiceName) ? "file" : "service", d.ServiceName, "");
                it.Signer = d.Signer;
                it.SignatureState = d.SignatureState;
                it.Protected = d.IsProtected || SafetyGuard.IsCriticalService(d.ServiceName);
                Consider(it, true);
            }
        }

        /// <summary>启动项管理专用：连 Microsoft/WHQL/正常签名驱动一起列出，由用户自己判别。</summary>
        private void ScanDriversAll()
        {
            List<DriverInfo> drivers = DriverInventory.LoadAll(null);
            foreach (DriverInfo d in drivers)
            {
                if (string.IsNullOrEmpty(d.ServiceName)) continue;
                JunkItem it = Make("驱动", string.IsNullOrEmpty(d.DisplayName) ? d.ServiceName : d.DisplayName,
                    d.ResolvedPath, d.ImagePathRaw,
                    "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\" + d.ServiceName,
                    string.IsNullOrEmpty(d.ResolvedPath) ? "regkey" :
                        (string.IsNullOrEmpty(d.ServiceName) ? "file" : "service"),
                    string.IsNullOrEmpty(d.ResolvedPath) ?
                        @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\" + d.ServiceName : d.ServiceName,
                    "");
                it.Signer = d.Signer;
                it.SignatureState = d.SignatureState;
                it.MicrosoftSigned = d.MicrosoftSigned;
                it.Protected = d.IsProtected || SafetyGuard.IsCriticalService(d.ServiceName) ||
                    string.Equals(d.ServiceName, "WdFilter", StringComparison.OrdinalIgnoreCase);
                Consider(it, true);
            }
        }

        // ---------------------------------------------------------------- Tasks

        private void ScanScheduledTasks()
        {
            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\Tasks");
            if (!Directory.Exists(dir)) return;
            foreach (string file in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
            {
                try
                {
                    string rel = file.Substring(dir.Length).TrimStart('\\');
                    if (rel.Length == 0) continue;
                    string taskPath = "\\" + rel;
                    string command = "", args = "", work = "";
                    XmlDocument doc = new XmlDocument();
                    doc.Load(file);
                    XmlNodeList execs = doc.GetElementsByTagName("Exec");
                    if (execs.Count == 0) continue;
                    XmlNode exec = execs[0];
                    foreach (XmlNode child in exec.ChildNodes)
                    {
                        if (child.Name.Equals("Command", StringComparison.OrdinalIgnoreCase)) command = (child.InnerText ?? "").Trim();
                        else if (child.Name.Equals("Arguments", StringComparison.OrdinalIgnoreCase)) args = (child.InnerText ?? "").Trim();
                        else if (child.Name.Equals("WorkingDirectory", StringComparison.OrdinalIgnoreCase)) work = (child.InnerText ?? "").Trim();
                    }
                    if (command.Length == 0) continue;
                    string exe = ExtractExecutable(command);
                    if (exe.Length == 0) exe = ExtractExecutable(args);
                    string cmdline = (command + " " + args).Trim();
                    JunkItem it = Make("计划任务", rel, exe, cmdline, "Task Scheduler Library" + taskPath,
                        "task", taskPath, "");
                    string ev;
                    if (PupDatabase.KnownScore(it.Name, "", exe, "", out ev) > 0)
                        it.Evidence = ev;
                    Consider(it, true);
                }
                catch { }
            }
        }

        // ---------------------------------------------------------------- Shell

        private void ScanShellExtensions()
        {
            string[] handlerRoots = new string[]
            {
                @"*\shellex\ContextMenuHandlers",
                @"AllFilesystemObjects\shellex\ContextMenuHandlers",
                @"Directory\shellex\ContextMenuHandlers",
                @"Directory\Background\shellex\ContextMenuHandlers",
                @"Folder\shellex\ContextMenuHandlers",
                @"Drive\shellex\ContextMenuHandlers"
            };
            foreach (string r in handlerRoots) ScanContextHandlers(r);

            string[] shellRoots = new string[]
            {
                @"*\shell", @"AllFilesystemObjects\shell", @"Directory\shell",
                @"Directory\Background\shell", @"Folder\shell", @"Drive\shell", @"DesktopBackground\Shell"
            };
            foreach (string r in shellRoots) ScanShellVerbs(r);
        }

        private void ScanContextHandlers(string path)
        {
            try
            {
                using (RegistryKey k = Registry.ClassesRoot.OpenSubKey(path))
                {
                    if (k == null) return;
                    foreach (string name in k.GetSubKeyNames())
                    {
                        using (RegistryKey h = k.OpenSubKey(name))
                        {
                            if (h == null) continue;
                            string clsid = ReadString(h, "");
                            if (!clsid.StartsWith("{")) continue;
                            string dll = ReadComServer(clsid);
                            if (dll.Length == 0) continue;
                            JunkItem it = Make("右键菜单", name, dll, clsid,
                                "HKEY_CLASSES_ROOT\\" + path + "\\" + name, "regkey",
                                "HKEY_CLASSES_ROOT\\" + path + "\\" + name, "");
                            Consider(it, true);
                        }
                    }
                }
            }
            catch (Exception ex) { Log.Warn("右键菜单扫描失败：" + path + " — " + ex.Message); }
        }

        private static string ReadComServer(string clsid)
        {
            string[] sub = new string[] { @"InprocServer32", @"LocalServer32" };
            foreach (string s in sub)
            {
                try
                {
                    using (RegistryKey k = Registry.ClassesRoot.OpenSubKey(@"CLSID\" + clsid + @"\" + s))
                    {
                        if (k == null) continue;
                        string v = Convert.ToString(k.GetValue("", ""));
                        v = Environment.ExpandEnvironmentVariables(v.Trim().Trim('"'));
                        if (v.Length > 0) return v;
                    }
                }
                catch { }
            }
            return "";
        }

        private void ScanShellVerbs(string path)
        {
            try
            {
                using (RegistryKey k = Registry.ClassesRoot.OpenSubKey(path))
                {
                    if (k == null) return;
                    foreach (string verb in k.GetSubKeyNames())
                    {
                        if (verb.Equals("Open", StringComparison.OrdinalIgnoreCase) ||
                            verb.Equals("OpenNew", StringComparison.OrdinalIgnoreCase)) continue;
                        string cmd = ReadString(k, verb + @"\command", "");
                        if (cmd.Length == 0) continue;
                        string exe = ExtractExecutable(cmd);
                        JunkItem it = Make("右键菜单", verb, exe, cmd,
                            "HKEY_CLASSES_ROOT\\" + path + "\\" + verb + "\\command", "regkey",
                            "HKEY_CLASSES_ROOT\\" + path + "\\" + verb, "");
                        Consider(it, true);
                    }
                }
            }
            catch (Exception ex) { Log.Warn("Shell 菜单扫描失败：" + path + " — " + ex.Message); }
        }

        // ---------------------------------------------------------------- Associations / IME

        private void ScanFileAssociations()
        {
            try
            {
                using (RegistryKey root = Registry.ClassesRoot)
                {
                    string[] exts = root.GetSubKeyNames();
                    foreach (string ext in exts)
                    {
                        if (!ext.StartsWith(".", StringComparison.Ordinal)) continue;
                        string keyPath = ext + @"\OpenWithProgids";
                        using (RegistryKey k = root.OpenSubKey(keyPath))
                        {
                            if (k == null) continue;
                            foreach (string progid in k.GetValueNames())
                            {
                                if (string.IsNullOrEmpty(progid)) continue;
                                string ev;
                                int known = PupDatabase.KnownScore(progid, "", "", "", out ev);
                                if (known <= 0) continue;
                                JunkItem it = Make("文件关联", progid, "", "", keyPath, "regvalue",
                                    "HKEY_CLASSES_ROOT\\" + keyPath, progid);
                                it.Risk = known;
                                it.Evidence = ev;
                                _items.Add(it);
                            }
                        }
                    }
                }
            }
            catch (Exception ex) { Log.Warn("文件关联扫描失败：" + ex.Message); }
        }

        private void ScanInputMethods()
        {
            ScanImeKey(Registry.CurrentUser, "HKEY_CURRENT_USER",
                @"Software\Microsoft\Windows\CurrentVersion\IME", 0);
            ScanImeKey(Registry.LocalMachine, "HKEY_LOCAL_MACHINE",
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\IME", 0);
        }

        private void ScanImeKey(RegistryKey hive, string hiveName, string sub, int depth)
        {
            if (depth > 3) return;
            try
            {
                using (RegistryKey k = hive.OpenSubKey(sub))
                {
                    if (k == null) return;
                    string full = hiveName + "\\" + sub;
                    foreach (string valueName in k.GetValueNames())
                    {
                        if (string.IsNullOrEmpty(valueName)) continue;
                        string v = ReadString(k, valueName);
                        if (v.Length == 0) continue;
                        string exe = ExtractExecutable(v);
                        if (exe.Length == 0) continue;
                        JunkItem it = Make("输入法", valueName, exe, v, full + " → " + valueName,
                            "regvalue", full, valueName);
                        string ev;
                        if (PupDatabase.KnownScore(it.Name, "", exe, "", out ev) > 0) it.Evidence = ev;
                        Consider(it, true);
                    }
                    foreach (string child in k.GetSubKeyNames())
                        ScanImeKey(hive, hiveName, sub + "\\" + child, depth + 1);
                }
            }
            catch { }
        }

        // ---------------------------------------------------------------- Browser

        private void ScanBrowserExtensions()
        {
            string[] keys = new string[]
            {
                @"Software\Google\Chrome\Extensions",
                @"Software\Microsoft\Edge\Extensions",
                @"Software\BraveSoftware\Brave-Browser\Extensions"
            };
            foreach (string path in keys)
            {
                ScanBrowserKey(Registry.CurrentUser, "HKEY_CURRENT_USER", path);
                ScanBrowserKey(Registry.LocalMachine, "HKEY_LOCAL_MACHINE", path);
                ScanBrowserKey(Registry.LocalMachine, "HKEY_LOCAL_MACHINE", "SOFTWARE\\WOW6432Node\\" + path.Substring("Software\\".Length));
            }
        }

        private void ScanBrowserKey(RegistryKey hive, string hiveName, string sub)
        {
            try
            {
                using (RegistryKey k = hive.OpenSubKey(sub))
                {
                    if (k == null) return;
                    foreach (string id in k.GetSubKeyNames())
                    {
                        using (RegistryKey e = k.OpenSubKey(id))
                        {
                            if (e == null) continue;
                            string install = ReadString(e, "path");
                            if (install.Length == 0) continue;
                            string manifest = Path.Combine(install, "manifest.json");
                            string name = id;
                            try
                            {
                                if (File.Exists(manifest))
                                {
                                    string text = File.ReadAllText(manifest, Encoding.UTF8);
                                    Match m = Regex.Match(text, "\"name\"\\s*:\\s*\"([^\"]+)\"");
                                    if (m.Success) name = m.Groups[1].Value;
                                }
                            }
                            catch { }
                            string ev;
                            int known = PupDatabase.KnownScore(name, "", install, "", out ev);
                            if (known <= 0) continue;
                            JunkItem it = Make("浏览器扩展", name, install, "", "HKEY_CLASSES_ROOT\\" + sub + "\\" + id,
                                "regkey", hiveName + "\\" + sub + "\\" + id, "");
                            it.Risk = known;
                            it.Evidence = ev;
                            _items.Add(it);
                        }
                    }
                }
            }
            catch { }
        }

        // ---------------------------------------------------------------- Processes / Uninstall

        private void ScanProcesses()
        {
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId,Name,ExecutablePath,CommandLine FROM Win32_Process"))
                {
                    foreach (ManagementObject mo in searcher.Get())
                    {
                        try
                        {
                            string path = Convert.ToString(mo["ExecutablePath"]);
                            if (string.IsNullOrEmpty(path)) continue;
                            if (path.Equals(ApplicationPath(), StringComparison.OrdinalIgnoreCase)) continue;
                            string name = Convert.ToString(mo["Name"]);
                            string cmd = Convert.ToString(mo["CommandLine"]);
                            int pid = Convert.ToInt32(mo["ProcessId"]);
                            JunkItem it = Make("进程", name, path, cmd, "PID " + pid + " · " + path,
                                "process", pid.ToString(), "");
                            Consider(it, false);
                        }
                        catch { }
                    }
                }
            }
            catch (Exception ex) { Log.Warn("进程扫描失败：" + ex.Message); }
        }

        private static string ApplicationPath()
        {
            try { return System.Windows.Forms.Application.ExecutablePath; } catch { return ""; }
        }

        private void ScanUninstallEntries(List<InstalledApp> apps)
        {
            if (apps == null) return;
            foreach (InstalledApp app in apps)
            {
                if (app == null || app.SystemComponent) continue;
                if (IsMicrosoftMaintained(app)) continue;
                string path = app.InstallLocation;
                if (string.IsNullOrEmpty(path) && !string.IsNullOrEmpty(app.DisplayIcon))
                    path = app.DisplayIcon;
                string ev;
                int known = PupDatabase.KnownScore(app.Name, app.Publisher, path, app.Signer, out ev);
                bool orphan = app.Orphan;
                if (known <= 0 && !orphan) continue;
                JunkItem it = Make("卸载项", app.Name, path, app.UninstallString, app.RegistryPath,
                    "uninstall", app.RegistryPath, "");
                it.App = app;
                it.Risk = known > 0 ? known : 45;
                it.Evidence = known > 0 ? ev :
                    "卸载器不存在或只剩幽灵卸载项（Geek/IObit Force Removal 目标）";
                _items.Add(it);
            }
        }

        private static bool IsMicrosoftMaintained(InstalledApp app)
        {
            string n = (app.Name ?? "").ToLowerInvariant();
            string p = (app.Publisher ?? "").ToLowerInvariant();
            if (p.IndexOf("microsoft", StringComparison.Ordinal) >= 0) return true;
            if (n.StartsWith("microsoft ", StringComparison.Ordinal) ||
                n.StartsWith("windows ", StringComparison.Ordinal)) return true;
            return false;
        }

        // ---------------------------------------------------------------- helpers / dedupe

        private static string ExtractExecutable(string command)
        {
            if (string.IsNullOrEmpty(command)) return "";
            string t = Environment.ExpandEnvironmentVariables(command.Trim());
            // 引号路径
            if (t.StartsWith("\""))
            {
                int close = t.IndexOf('"', 1);
                if (close > 1)
                {
                    string q = t.Substring(1, close - 1).Trim();
                    if (q.Length > 0) return ResolveImagePath(q);
                }
            }
            // 形如 C:\...\xxx.exe 或 C:\...\xxx.dll 的路径（允许空格）
            Match m = Regex.Match(t, @"(?i)([A-Z]:\\[^""\r\n]+?\.(?:exe|dll|sys|bat|cmd|ps1))");
            if (m.Success) return ResolveImagePath(m.Groups[1].Value.Trim());
            // 第一个 token
            int sp = t.IndexOf(' ');
            string first = sp > 0 ? t.Substring(0, sp) : t;
            first = first.Trim('"');
            if (first.IndexOf('\\') >= 0 || first.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                return ResolveImagePath(first);
            return "";
        }

        private void DedupeAndSort()
        {
            Dictionary<string, JunkItem> map = new Dictionary<string, JunkItem>(StringComparer.OrdinalIgnoreCase);
            foreach (JunkItem it in _items)
            {
                string key = it.Category + "|" + it.Target + "|" + it.ValueName + "|" + it.Path;
                if (!map.ContainsKey(key)) map[key] = it;
                else
                {
                    JunkItem old = map[key];
                    if (it.Risk > old.Risk) old.Risk = it.Risk;
                    if ((it.Evidence ?? "").Length > 0 && (old.Evidence ?? "").IndexOf(it.Evidence, StringComparison.Ordinal) < 0)
                        old.Evidence = (old.Evidence + " · " + it.Evidence).Trim(' ', '·');
                }
            }
            _items = new List<JunkItem>(map.Values);
            _items.Sort(delegate (JunkItem a, JunkItem b)
            {
                if (b.Risk != a.Risk) return b.Risk - a.Risk;
                return string.Compare(a.Category, b.Category, StringComparison.Ordinal);
            });
        }
    }
}
