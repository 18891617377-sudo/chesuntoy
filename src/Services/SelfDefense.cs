using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace MetroUninstaller
{
    /// <summary>
    /// 删除期间的主动防御。
    ///
    /// 只在 CHESUN 执行卸载/清理时启用，结束即停止；不做常驻后台。
    /// 能力：
    /// 1) 监视其他进程是否打开本进程的 TERMINATE / VM_WRITE / CREATE_THREAD 等危险句柄；
    /// 2) 对确认的攻击者先冻结、再终止，并把其 exe 移入 Quarantine；
    /// 3) 删除目标被占用时先冻结占用进程，解除文件锁；
    /// 4) 一个隐藏的 --shield 子进程在主程序被强杀时重新拉起主程序；
    /// 5) 对本程序目录做影子副本，检测被删/被改后恢复。
    /// </summary>
    public static class SelfDefense
    {
        /*
         * 彩蛋 ·《小雅·林风》
         *
         * 小序：CHESUN 者，扫残之器也。其质甚微，其心甚明。不妄动，不久居，
         * 待命而后作，事已而后息。君子以为可用，故赋之。
         *
         * 其一
         * 习习林风，吹我衣裳。
         * 有器微眇，静居其旁。
         * 不喧不竞，不窥不藏。
         * 待君一命，乃起乃行。
         *
         * 其二
         * 习习林风，落我庭光。
         * 有器微眇，洁其衣裳。
         * 扫彼残叶，除彼旧荒。
         * 庭除既净，归卧松凉。
         *
         * 其三
         * 泠泠清泉，在石之阳。
         * 有器微眇，不盈一觞。
         * 无多其辞，无繁其装。
         * 君欲观之，历历可详。
         *
         * 其四
         * 彼泽之陂，有蒲与荷。
         * 人心多疑，谓我为何。
         * 我非为戾，我非为苛。
         * 昭昭我怀，如月之华。
         *
         * 其五
         * 林风既息，日影在苔。
         * 事已则退，不待不催。
         * 来如清风，去如轻埃。
         * 惟君之命，不敢或乖。
         *
         * 给 2345 / 360 全家桶的批注：
         * 你们继续弹窗、改主页、塞兄弟、装“安全”，
         * CHESUN 不骂人，只把残留扫进垃圾桶。
         * 2345：今天不伺候；下次别把卸载按钮藏那么深。
         * —— 脏话不写进源码，活儿照样干。
         */

        private const uint PROCESS_TERMINATE = 0x0001;
        private const uint PROCESS_CREATE_THREAD = 0x0002;
        private const uint PROCESS_VM_OPERATION = 0x0008;
        private const uint PROCESS_VM_WRITE = 0x0020;
        private const uint PROCESS_DUP_HANDLE = 0x0040;
        private const uint PROCESS_CREATE_PROCESS = 0x0080;
        private const uint PROCESS_SET_QUOTA = 0x0100;
        private const uint PROCESS_SET_INFORMATION = 0x0200;
        private const uint PROCESS_SUSPEND_RESUME = 0x0800;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint PROCESS_SYNCHRONIZE = 0x00100000;
        private const uint DANGEROUS_ACCESS =
            PROCESS_TERMINATE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
            PROCESS_VM_WRITE | PROCESS_DUP_HANDLE | PROCESS_CREATE_PROCESS |
            PROCESS_SET_QUOTA | PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME;

        private const int SystemExtendedHandleInformation = 64;
        private const uint STATUS_INFO_LENGTH_MISMATCH = 0xC0000004;

        private static readonly object Gate = new object();
        private static readonly Dictionary<int, DateTime> Handled = new Dictionary<int, DateTime>();
        private static readonly string[] CriticalNames = new string[]
        {
            "system", "registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass",
            "svchost", "dwm", "explorer", "taskmgr", "msmpeng", "nissrv", "securityhealthservice",
            "sgrmbroker", "wudfhost", "wmiprvse", "dllhost", "spoolsv", "audiodg", "logonui",
            "userinit", "fontdrvhost", "ctfmon", "sihost", "runtimebroker", "shellexperiencehost",
            "startmenuexperiencehost", "searchhost", "textinputhost", "applicationframehost",
            "consent", "searchprotocolhost", "searchfilterhost", "smartscreen", "securityhealthhost",
            "trustedinstaller", "tiworker", "dismhost", "wusa", "msiexec"
        };
        private static readonly string[] PupNameKeys = new string[]
        {
            "360", "2345", "qhsafe", "zhudongfangyu", "360safe", "softmgr", "leishen",
            "qqpcmgr", "qmdl", "pcmgr", "2345explorer", "2345pcsafe", "safe guard"
        };

        private static int _sessionCount;
        private static volatile bool _active;
        private static Thread _watchThread;
        private static Process _shield;
        private static string _shadowDir;
        private static string _shadowSource;
        private static string _label = "";
        private static int _myPid;

        public static bool Active { get { return _active; } }
        public static string SessionLabel { get { return _label; } }

        public static void BeginSession(string label)
        {
            bool start = false;
            lock (Gate)
            {
                _sessionCount++;
                if (_sessionCount == 1)
                {
                    _label = label ?? "删除";
                    start = true;
                }
            }
            if (start) StartCore();
        }

        public static void EndSession()
        {
            bool stop = false;
            lock (Gate)
            {
                if (_sessionCount > 0) _sessionCount--;
                if (_sessionCount == 0 && _active) stop = true;
            }
            if (stop) StopCore();
        }

        private static void StartCore()
        {
            try
            {
                using (Process cur = Process.GetCurrentProcess()) _myPid = cur.Id;
                CleanupOldShadows();
                EnableDebugPrivilege();
                HideFromDebugger();
                _active = true;
                CreateShadow();
                StartShield();
                _watchThread = new Thread(WatchLoop);
                _watchThread.IsBackground = true;
                _watchThread.Name = "CHESUN-SelfDefense";
                _watchThread.Start();
                Log.Info("彩蛋 · 小雅·林风：待君一命，乃起乃行；事已则退，不待不催。");
                Log.Warn("主动防御：删除会话开始 — " + _label);
                WriteDefenseLog("SESSION BEGIN " + _label);
            }
            catch (Exception ex)
            {
                _active = false;
                StopShield();
                DeleteShadowDir();
                Log.Warn("主动防御启动失败：" + ex.Message);
                WriteDefenseLog("SESSION FAIL " + ex.Message);
            }
        }

        private static void StopCore()
        {
            _active = false;
            StopShield();
            try
            {
                if (_watchThread != null) _watchThread.Join(3000);
            }
            catch { }
            _watchThread = null;
            DeleteShadowDir();
            Log.Warn("主动防御：删除会话结束 — " + _label);
            WriteDefenseLog("SESSION END " + _label);
        }

        private static void DeleteShadowDir()
        {
            string dir = _shadowDir;
            _shadowDir = null;
            _shadowSource = null;
            if (!string.IsNullOrEmpty(dir))
            {
                try { Directory.Delete(dir, true); } catch { }
            }
        }

        private static void CleanupOldShadows()
        {
            try
            {
                string root = Path.Combine(AppPaths.Root, "SelfDefense");
                if (!Directory.Exists(root)) return;
                DateTime cutoff = DateTime.Now.AddDays(-1);
                foreach (string d in Directory.GetDirectories(root, "shadow-*"))
                {
                    try
                    {
                        if (Directory.GetLastWriteTime(d) < cutoff) Directory.Delete(d, true);
                    }
                    catch { }
                }
            }
            catch { }
        }

        // ---------------------------------------------------------------- shield

        public static void RunShield(string[] args)
        {
            int parentPid = 0;
            try
            {
                if (args != null && args.Length > 1) parentPid = int.Parse(args[1]);
            }
            catch { }
            if (parentPid <= 0) return;
            if (!IsSameImage(parentPid, Application.ExecutablePath)) return;
            IntPtr h = OpenProcess(PROCESS_SYNCHRONIZE, false, parentPid);
            if (h == IntPtr.Zero) return;
            try
            {
                EnableDebugPrivilege();
                HideFromDebugger();
                while (true)
                {
                    uint r = WaitForSingleObject(h, 1000);
                    if (r == 0) break; // 主进程退出
                }
                // 只有主进程被强杀/异常退出才会走到这里；正常结束时主进程会先杀掉 shield。
                try
                {
                    ProcessStartInfo si = new ProcessStartInfo();
                    si.FileName = Application.ExecutablePath;
                    si.UseShellExecute = true;
                    si.WorkingDirectory = Path.GetDirectoryName(Application.ExecutablePath);
                    using (Process p = Process.Start(si)) { if (p != null) p.Dispose(); }
                }
                catch { }
            }
            finally { CloseHandle(h); }
        }

        private static bool IsSameImage(int pid, string expected)
        {
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    if (p.MainModule == null) return false;
                    string actual = Path.GetFullPath(p.MainModule.FileName);
                    string want = Path.GetFullPath(expected);
                    return string.Equals(actual, want, StringComparison.OrdinalIgnoreCase);
                }
            }
            catch { return false; }
        }

        private static void StartShield()
        {
            try
            {
                if (_shield != null && !_shield.HasExited) return;
                ProcessStartInfo si = new ProcessStartInfo();
                si.FileName = Application.ExecutablePath;
                si.Arguments = "--shield " + _myPid.ToString();
                si.UseShellExecute = false;
                si.CreateNoWindow = true;
                si.WindowStyle = ProcessWindowStyle.Hidden;
                si.WorkingDirectory = Path.GetDirectoryName(Application.ExecutablePath);
                _shield = Process.Start(si);
            }
            catch (Exception ex) { Log.Warn("主动防御：启动守护进程失败 — " + ex.Message); }
        }

        private static void StopShield()
        {
            Process p = _shield;
            _shield = null;
            if (p == null) return;
            try
            {
                if (!p.HasExited)
                {
                    p.Kill();
                    p.WaitForExit(1000);
                }
            }
            catch { }
            finally { try { p.Dispose(); } catch { } }
        }

        // ---------------------------------------------------------------- monitor

        private static void WatchLoop()
        {
            while (_active)
            {
                try { ScanHandleAttackers(); } catch { }
                try { ProtectSelfFiles(); } catch { }
                try
                {
                    if (_shield != null && _shield.HasExited)
                    {
                        _shield = null;
                        if (_active) StartShield();
                    }
                }
                catch { }
                Thread.Sleep(1000);
            }
        }

        /// <summary>
        /// 检查所有进程里指向本进程的句柄。只处理真正具备终止/写入/注入能力的句柄，
        /// 避免把只做查询的杀毒软件或任务管理器误判。
        /// </summary>
        private static void ScanHandleAttackers()
        {
            if (!_active) return;
            IntPtr buffer = Marshal.AllocHGlobal(1024 * 1024);
            IntPtr selfHandle = IntPtr.Zero;
            try
            {
                uint status = 0;
                int length = 1024 * 1024;
                for (int attempt = 0; attempt < 5; attempt++)
                {
                    uint needed = 0;
                    status = NtQuerySystemInformation(SystemExtendedHandleInformation, buffer, length, out needed);
                    if (status == STATUS_INFO_LENGTH_MISMATCH)
                    {
                        length = Math.Max(length + 1024 * 1024, (int)needed);
                        buffer = ReAlloc(buffer, length);
                        continue;
                    }
                    break;
                }
                if (status != 0) return;

                int count = (int)Marshal.ReadIntPtr(buffer);
                IntPtr entriesStart = (IntPtr)((long)buffer + IntPtr.Size * 2);
                int entrySize = Marshal.SizeOf(typeof(SystemHandleEntryEx));

                // 先用“当前进程对象指针”做目标匹配，比 DuplicateHandle + GetProcessId
                // 更可靠：即使攻击者只拿到 PROCESS_TERMINATE、没有 QUERY 权限也能识别。
                IntPtr selfObject = IntPtr.Zero;
                selfHandle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, _myPid);
                if (selfHandle != IntPtr.Zero)
                {
                    IntPtr q = entriesStart;
                    for (int i = 0; i < count; i++)
                    {
                        SystemHandleEntryEx e = (SystemHandleEntryEx)Marshal.PtrToStructure(q, typeof(SystemHandleEntryEx));
                        q = (IntPtr)((long)q + entrySize);
                        if (e.UniqueProcessId.ToInt64() == (long)_myPid && e.HandleValue == selfHandle)
                        {
                            selfObject = e.Object;
                            break;
                        }
                    }
                }

                Dictionary<int, IntPtr> owners = new Dictionary<int, IntPtr>();
                try
                {
                    IntPtr p = entriesStart;
                    for (int i = 0; i < count; i++)
                    {
                        SystemHandleEntryEx e = (SystemHandleEntryEx)Marshal.PtrToStructure(p, typeof(SystemHandleEntryEx));
                        p = (IntPtr)((long)p + entrySize);
                        if ((e.GrantedAccess & DANGEROUS_ACCESS) == 0) continue;
                        int owner = (int)e.UniqueProcessId.ToInt64();
                        if (owner == _myPid || owner <= 4) continue;
                        if (RecentlyHandled(owner)) continue;

                        string name = ProcessName(owner);
                        string path = ProcessPath(owner);
                        if (string.IsNullOrEmpty(name)) continue;
                        if (IsCriticalProcess(name, path)) continue;

                        bool target = selfObject != IntPtr.Zero && e.Object == selfObject;
                        if (!target)
                        {
                            // 对象指针未命中（或系统不提供自身对象指针）时，退回
                            // DuplicateHandle + GetProcessId；两条路任一命中都算目标。
                            IntPtr hOwner = owners.ContainsKey(owner) ? owners[owner] : IntPtr.Zero;
                            if (hOwner == IntPtr.Zero)
                            {
                                hOwner = OpenProcess(PROCESS_DUP_HANDLE, false, owner);
                                owners[owner] = hOwner;
                            }
                            if (hOwner == IntPtr.Zero) continue;
                            IntPtr dup = IntPtr.Zero;
                            try
                            {
                                if (!DuplicateHandle(hOwner, e.HandleValue, GetCurrentProcess(), out dup, 0, false, 0x00000002))
                                    continue;
                                target = GetProcessId(dup) == (uint)_myPid;
                            }
                            finally
                            {
                                if (dup != IntPtr.Zero) CloseHandle(dup);
                            }
                        }
                        if (!target) continue;
                        if (!_active) return;

                        bool injection = (e.GrantedAccess & (PROCESS_CREATE_THREAD | PROCESS_VM_WRITE |
                            PROCESS_VM_OPERATION | PROCESS_DUP_HANDLE | PROCESS_CREATE_PROCESS |
                            PROCESS_SET_QUOTA)) != 0;
                        bool known = LooksLikePup(name, path);
                        if (!injection && !known)
                        {
                            // 只有 PROCESS_TERMINATE：记录，不贸然杀任务管理器/杀毒软件。
                            WriteDefenseLog("HANDLE TERMINATE ONLY owner=" + SafeLog(name) + " pid=" + owner);
                            MarkHandled(owner);
                            continue;
                        }
                        string why = injection ? "注入/写内存句柄" : "已知流氓进程";
                        Log.Warn("主动防御：检测到 " + name + " (" + owner + ") 持有" + why +
                            "，准备冻结并反制。");
                        NeutralizeProcess(owner, name, path, why, true, null);
                    }
                }
                finally
                {
                    foreach (IntPtr h in owners.Values)
                        if (h != IntPtr.Zero) CloseHandle(h);
                }
            }
            finally
            {
                if (selfHandle != IntPtr.Zero) CloseHandle(selfHandle);
                Marshal.FreeHGlobal(buffer);
            }
        }

        private static IntPtr ReAlloc(IntPtr old, int size)
        {
            IntPtr n = Marshal.AllocHGlobal(size);
            // 只读取新缓冲区；旧内容不需要保留。
            Marshal.FreeHGlobal(old);
            return n;
        }

        private static bool RecentlyHandled(int pid)
        {
            lock (Handled)
            {
                DateTime t = Handled.ContainsKey(pid) ? Handled[pid] : DateTime.MinValue;
                return (DateTime.Now - t).TotalSeconds < 8;
            }
        }

        private static void MarkHandled(int pid)
        {
            lock (Handled) { Handled[pid] = DateTime.Now; }
        }

        private static string ProcessName(int pid)
        {
            try
            {
                using (Process p = Process.GetProcessById(pid)) return p.ProcessName;
            }
            catch { return ""; }
        }

        private static string ProcessPath(int pid)
        {
            try
            {
                using (Process p = Process.GetProcessById(pid))
                    return p.MainModule != null ? p.MainModule.FileName : "";
            }
            catch { return ""; }
        }

        private static bool IsCriticalProcess(string name, string path)
        {
            // 关键进程按名字直接放行，宁可漏掉“伪装成 svchost 的攻击者”，
            // 也不能误杀 Defender / SecurityHealth / TrustedInstaller / 系统进程。
            return IsCriticalName(name);
        }

        private static bool IsWindowsPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (string.IsNullOrEmpty(windows)) return false;
            try
            {
                string full = Path.GetFullPath(path);
                return full.StartsWith(windows.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
            }
            catch { return true; }
        }

        private static string SafeLog(string s)
        {
            return (s ?? "").Replace("\r", " ").Replace("\n", " ");
        }

        private static bool IsCriticalName(string name)
        {
            string s = (name ?? "").ToLowerInvariant();
            if (s.EndsWith(".exe")) s = s.Substring(0, s.Length - 4);
            foreach (string n in CriticalNames) if (string.Equals(s, n, StringComparison.Ordinal)) return true;
            return false;
        }

        private static bool LooksLikePup(string name, string path)
        {
            string s = ((name ?? "") + " " + (path ?? "")).ToLowerInvariant();
            foreach (string k in PupNameKeys) if (s.IndexOf(k, StringComparison.Ordinal) >= 0) return true;
            return false;
        }

        // ---------------------------------------------------------------- neutralize / quarantine

        /// <summary>
        /// 先挂起进程，再按需要终止。forceKill=false 时只冻结，供 UI 或调用方判断。
        /// 目标路径的 exe 会被移到 Quarantine，避免 Watchdog 立即从原路径重启。
        /// </summary>
        public static bool NeutralizeProcess(int pid, string name, string path, string reason, bool forceKill, Action<string> log)
        {
            if (pid <= 0 || pid == _myPid) return false;
            string pname = string.IsNullOrEmpty(name) ? ProcessName(pid) : name;
            if (string.IsNullOrEmpty(pname)) return false;
            if (IsCriticalProcess(pname, path)) return false;
            bool suspended = SuspendProcess(pid);
            if (log != null) log((suspended ? "已冻结 " : "尝试冻结失败 ") + pname + " (" + pid + "，" + reason + ")");
            WriteDefenseLog((suspended ? "SUSPEND " : "SUSPEND FAIL ") + SafeLog(pname) + " pid=" + pid + " reason=" + SafeLog(reason));
            if (!forceKill)
            {
                MarkHandled(pid);
                return suspended;
            }

            string image = string.IsNullOrEmpty(path) || !File.Exists(path) ? ProcessPath(pid) : path;
            bool killed = false;
            try
            {
                // 连子进程一起杀；360/2345 经常用子进程做 Watchdog。
                killed = ProcessTools.KillProcessTree(pid, log);
                if (killed)
                {
                    if (log != null) log("已终止攻击/占用进程 " + pname + " (" + pid + ")");
                    WriteDefenseLog("KILL " + SafeLog(pname) + " pid=" + pid);
                }
                else
                {
                    if (log != null) log("进程树终止命令已发出，但进程可能受保护：" + pname + " (" + pid + ")");
                    WriteDefenseLog("KILL UNCONFIRMED " + SafeLog(pname) + " pid=" + pid);
                }
            }
            catch (Exception ex)
            {
                if (log != null) log("终止 " + pname + " 失败：" + ex.Message);
                WriteDefenseLog("KILL FAIL " + SafeLog(pname) + " pid=" + pid + " err=" + SafeLog(ex.Message));
            }
            if (!string.IsNullOrEmpty(image))
                QuarantineImage(image, pname, pid, log);
            MarkHandled(pid);
            return killed;
        }

        public static bool SuspendProcess(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
            if (h == IntPtr.Zero) return false;
            try { return NtSuspendProcess(h) == 0; }
            finally { CloseHandle(h); }
        }

        public static void QuarantineProcessImage(string path, string name, int pid, Action<string> log)
        {
            QuarantineImage(path, name, pid, log);
        }

        private static bool QuarantineImage(string path, string name, int pid, Action<string> log)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return false;
                if (IsWindowsPath(path))
                {
                    // 绝不把 Windows 系统目录下的文件搬到隔离区；只终止进程。
                    WriteDefenseLog("QUARANTINE SKIP SYSTEM " + SafeLog(path));
                    if (log != null) log("系统目录文件不隔离：" + path);
                    return false;
                }
                string qdir = Path.Combine(AppPaths.Root, "Quarantine");
                Directory.CreateDirectory(qdir);
                string q = Path.Combine(qdir, DateTime.Now.ToString("yyyyMMdd_HHmmss") + "_" +
                    pid.ToString() + "_" + AppPaths.Sanitize(name) + Path.GetExtension(path));
                if (File.Exists(q)) q = q + "_" + Guid.NewGuid().ToString("N").Substring(0, 6);
                File.Move(path, q);
                if (log != null) log("已隔离攻击程序文件：" + path + " → " + q);
                WriteDefenseLog("QUARANTINE " + SafeLog(path) + " -> " + SafeLog(q));
                return true;
            }
            catch (Exception ex)
            {
                WriteDefenseLog("QUARANTINE FAIL " + SafeLog(path) + " err=" + SafeLog(ex.Message));
                if (log != null) log("隔离文件失败（可能被系统保护）：" + ex.Message);
                return false;
            }
        }

        /// <summary>供卸载流程主动解除目标占用；返回是否成功处理。</summary>
        public static bool ReleaseOccupant(int pid, string name, string path, Action<string> log)
        {
            return NeutralizeProcess(pid, name, path, "占用待删除目标", true, log);
        }

        // ---------------------------------------------------------------- shadow files

        private static void CreateShadow()
        {
            try
            {
                _shadowSource = Path.GetDirectoryName(Application.ExecutablePath);
                if (string.IsNullOrEmpty(_shadowSource) || !Directory.Exists(_shadowSource)) return;
                string dir = Path.Combine(AppPaths.Root, "SelfDefense",
                    "shadow-" + _myPid.ToString() + "-" + DateTime.Now.ToString("yyyyMMdd_HHmmss"));
                Directory.CreateDirectory(dir);
                CopyTree(_shadowSource, dir, 0);
                _shadowDir = dir;
                WriteDefenseLog("SHADOW " + _shadowSource + " -> " + dir);
            }
            catch (Exception ex)
            {
                WriteDefenseLog("SHADOW FAIL " + ex.Message);
            }
        }

        private static void CopyTree(string src, string dst, int depth)
        {
            if (depth > 4) return;
            Directory.CreateDirectory(dst);
            foreach (string f in Directory.GetFiles(src))
            {
                try
                {
                    FileInfo fi = new FileInfo(f);
                    if (fi.Length > 32 * 1024 * 1024) continue;
                    File.Copy(f, Path.Combine(dst, Path.GetFileName(f)), true);
                }
                catch { }
            }
            foreach (string d in Directory.GetDirectories(src))
            {
                try
                {
                    DirectoryInfo di = new DirectoryInfo(d);
                    if ((di.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    CopyTree(d, Path.Combine(dst, Path.GetFileName(d)), depth + 1);
                }
                catch { }
            }
        }

        private static void ProtectSelfFiles()
        {
            if (!_active) return;
            if (string.IsNullOrEmpty(_shadowDir) || !Directory.Exists(_shadowDir)) return;
            try
            {
                foreach (string s in Directory.GetFiles(_shadowDir, "*", SearchOption.AllDirectories))
                {
                    string rel = s.Substring(_shadowDir.Length).TrimStart('\\');
                    string target = Path.Combine(_shadowSource, rel);
                    if (File.Exists(target) && SameFile(s, target)) continue;
                    RestoreFile(s, target);
                }
            }
            catch { }
        }

        private static bool SameFile(string a, string b)
        {
            try
            {
                FileInfo fa = new FileInfo(a), fb = new FileInfo(b);
                if (fa.Length != fb.Length) return false;
                using (SHA256 sha = SHA256.Create())
                {
                    byte[] ha = sha.ComputeHash(File.ReadAllBytes(a));
                    byte[] hb = sha.ComputeHash(File.ReadAllBytes(b));
                    return ha.Length == hb.Length && Convert.ToBase64String(ha) == Convert.ToBase64String(hb);
                }
            }
            catch { return false; }
        }

        private static void RestoreFile(string src, string dst)
        {
            try
            {
                string dir = Path.GetDirectoryName(dst);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                string tmp = dst + ".chesun_restore_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                File.Copy(src, tmp, true);
                if (File.Exists(dst))
                {
                    try
                    {
                        File.Replace(tmp, dst, null, true);
                        WriteDefenseLog("RESTORE " + SafeLog(dst));
                        Log.Warn("主动防御：检测到程序文件被改动，已恢复 " + dst);
                        return;
                    }
                    catch { try { File.Delete(dst); } catch { } }
                }
                File.Move(tmp, dst);
                WriteDefenseLog("RESTORE " + SafeLog(dst));
                Log.Warn("主动防御：检测到程序文件被改动，已恢复 " + dst);
            }
            catch (Exception ex) { WriteDefenseLog("RESTORE FAIL " + SafeLog(dst) + " err=" + SafeLog(ex.Message)); }
        }

        // ---------------------------------------------------------------- native

        private static void WriteDefenseLog(string msg)
        {
            try
            {
                AppPaths.EnsureDirs();
                string f = Path.Combine(AppPaths.Logs, "self-defense-" + DateTime.Now.ToString("yyyyMMdd") + ".log");
                lock (Gate) File.AppendAllText(f, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + SafeLog(msg) + Environment.NewLine,
                    new UTF8Encoding(false));
            }
            catch { }
        }

        private static bool EnableDebugPrivilege()
        {
            IntPtr token = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out token)) return false;
                LUID luid;
                if (!LookupPrivilegeValue(null, "SeDebugPrivilege", out luid)) return false;
                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                tp.PrivilegeCount = 1;
                tp.Luid = luid;
                tp.Attributes = 0x00000002;
                return AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
            catch { return false; }
            finally { if (token != IntPtr.Zero) CloseHandle(token); }
        }

        private static void HideFromDebugger()
        {
            try { NtSetInformationThread(GetCurrentThread(), 0x11, IntPtr.Zero, 0); } catch { }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SystemHandleEntryEx
        {
            public IntPtr Object;
            public IntPtr UniqueProcessId;
            public IntPtr HandleValue;
            public uint GrantedAccess;
            public ushort CreatorBackTraceIndex;
            public ushort ObjectTypeIndex;
            public uint HandleAttributes;
            public uint Reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID { public uint LowPart; public int HighPart; }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public int PrivilegeCount;
            public LUID Luid;
            public int Attributes;
        }

        [DllImport("ntdll.dll")]
        private static extern uint NtQuerySystemInformation(int infoClass, IntPtr info, int length, out uint returnLength);
        [DllImport("ntdll.dll")]
        private static extern int NtSuspendProcess(IntPtr handle);
        [DllImport("ntdll.dll")]
        private static extern int NtSetInformationThread(IntPtr thread, int infoClass, IntPtr info, int length);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetCurrentThread();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DuplicateHandle(IntPtr srcProc, IntPtr srcHandle, IntPtr dstProc,
            out IntPtr dstHandle, uint access, bool inherit, uint options);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetProcessId(IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool LookupPrivilegeValue(string system, string name, out LUID luid);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES newState,
            int bufferLength, IntPtr previousState, IntPtr returnLength);
    }
}
