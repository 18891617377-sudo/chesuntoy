using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace MetroUninstaller
{
    internal static class Program
    {
        private static Mutex _mutex;

        [DllImport("user32.dll")]
        private static extern uint GetDpiForSystem();

        [STAThread]
        private static void Main(string[] args)
        {
            // 隐藏守护进程：只有主程序在删除会话里才会启动；主程序被强杀时重新拉起。
            if (args != null && args.Length > 0 && args[0].Equals("--shield", StringComparison.OrdinalIgnoreCase))
            {
                SelfDefense.RunShield(args);
                return;
            }

            // 无界面自检：给沙盒/CI 验证反 Rootkit 扫描用，不弹窗、不改系统
            if (args != null && args.Length > 0 && args[0].Equals("--rootkit-scan", StringComparison.OrdinalIgnoreCase))
            {
                RunRootkitScan(args);
                return;
            }

            // 无界面流氓扫描自检：只读，不删除，供本机/沙盒验证“能不能扫出来”。
            if (args != null && args.Length > 0 && args[0].Equals("--junk-scan", StringComparison.OrdinalIgnoreCase))
            {
                RunJunkScan(args);
                return;
            }

            // 暴力清除计划预览：只构建计划并写报告，不执行任何删除。
            if (args != null && args.Length > 0 && args[0].Equals("--brutal-plan", StringComparison.OrdinalIgnoreCase))
            {
                RunBrutalPlan(args);
                return;
            }

            // 驱动强制删除、SYSTEM 接管都需要管理员；启动时直接申请提权
            if (!Admin.IsAdmin) Admin.RelaunchElevated();

            try
            {
                uint dpi = GetDpiForSystem();
                if (dpi >= 96) Theme.DpiFactor = dpi / 96f;
            }
            catch
            {
                try
                {
                    using (Graphics g = Graphics.FromHwnd(IntPtr.Zero))
                        Theme.DpiFactor = g.DpiX / 96f;
                }
                catch { }
            }

            bool created = false;
            _mutex = new Mutex(true, "CHESUNUninstaller_SingleInstance_v1", out created);
            if (!created)
            {
                MessageBox.Show("CHESUN Uninstaller 已在运行。", "CHESUN Uninstaller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.ThreadException += delegate (object s, ThreadExceptionEventArgs e)
            {
                Log.Error("界面异常：" + e.Exception.Message);
                MessageBox.Show("界面线程异常：\n" + e.Exception.Message, "CHESUN Uninstaller",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            };
            AppDomain.CurrentDomain.UnhandledException += delegate (object s, UnhandledExceptionEventArgs e)
            {
                Exception ex = e.ExceptionObject as Exception;
                Log.Error("未处理异常：" + (ex == null ? "未知" : ex.ToString()));
            };

            try
            {
                AppPaths.EnsureDirs();
                Config.Load();
                BackupService.Purge(Config.BackupDays);
            }
            catch (Exception ex) { Log.Warn("初始化失败：" + ex.Message); }

            Application.Run(new MainForm());
        }

        /// <summary>
        /// 无界面反 Rootkit 自检。输出到指定文件，供沙盒/CI 验证，不修改系统。
        /// 用法：CHESUNUninstaller.exe --rootkit-scan C:\path\report.txt
        /// </summary>
        private static void RunRootkitScan(string[] args)
        {
            string outPath = args.Length > 1 && args[1].Trim().Length > 0
                ? args[1].Trim()
                : Path.Combine(AppPaths.Root, "rootkit-scan.txt");
            StringBuilder sb = new StringBuilder();
            try
            {
                AppPaths.EnsureDirs();
                Config.Load();
                sb.AppendLine("CHESUN Uninstaller · 反 Rootkit / Bootkit 自检");
                sb.AppendLine("时间：" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                sb.AppendLine("管理员：" + (Admin.IsAdmin ? "是" : "否"));
                sb.AppendLine("程序：" + Application.ExecutablePath);
                sb.AppendLine();

                List<DriverInfo> drivers = DriverInventory.LoadAll(null);
                sb.AppendLine("驱动服务数：" + drivers.Count);

                List<Finding> root = AntiRootkit.ScanRootkit(drivers);
                List<Finding> modules = AntiRootkit.ScanLoadedModules(drivers);
                List<Finding> boot = AntiRootkit.ScanBootkit();
                sb.AppendLine("Rootkit 启发式条目：" + root.Count);
                sb.AppendLine("已加载模块条目：" + modules.Count);
                sb.AppendLine("Bootkit 条目：" + boot.Count);
                sb.AppendLine();

                AppendFindings(sb, "ROOTKIT / 服务", root);
                AppendFindings(sb, "已加载模块", modules);
                AppendFindings(sb, "BOOTKIT / 引导", boot);

                int high = 0, mid = 0;
                foreach (Finding f in root) { if (f.Severity == "高") high++; else if (f.Severity == "中") mid++; }
                foreach (Finding f in modules) { if (f.Severity == "高") high++; else if (f.Severity == "中") mid++; }
                foreach (Finding f in boot) { if (f.Severity == "高") high++; else if (f.Severity == "中") mid++; }
                sb.AppendLine();
                sb.AppendLine("汇总：高危 " + high + " · 可疑 " + mid);
                sb.AppendLine("结束：" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            }
            catch (Exception ex)
            {
                sb.AppendLine("自检异常：" + ex);
            }

            try
            {
                string dir = Path.GetDirectoryName(outPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                File.WriteAllText(outPath, sb.ToString(), new UTF8Encoding(true));
            }
            catch { }
        }

        private static void RunJunkScan(string[] args)
        {
            string outPath = args.Length > 1 && args[1].Trim().Length > 0
                ? args[1].Trim()
                : Path.Combine(AppPaths.Root, "junk-scan.txt");
            StringBuilder sb = new StringBuilder();
            try
            {
                AppPaths.EnsureDirs();
                Config.Load();
                sb.AppendLine("CHESUN Uninstaller · 流氓软件持久化扫描自检");
                sb.AppendLine("时间：" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                sb.AppendLine("管理员：" + (Admin.IsAdmin ? "是" : "否"));
                sb.AppendLine("数据库：" + PupDatabase.FilePath);
                sb.AppendLine();
                List<InstalledApp> apps = SoftwareInventory.Load(null);
                List<JunkItem> items = PersistenceScanner.Scan(apps, delegate (string m) { sb.AppendLine("  · " + m); });
                sb.AppendLine("命中：" + items.Count + " 项");
                foreach (JunkItem it in items)
                {
                    sb.AppendLine();
                    sb.AppendLine("[" + it.Category + "] " + it.Name);
                    sb.AppendLine("  风险：" + it.RiskText + "  签名：" + it.SignatureText);
                    sb.AppendLine("  路径：" + it.Path);
                    sb.AppendLine("  命令：" + it.CommandLine);
                    sb.AppendLine("  来源：" + it.Source);
                    sb.AppendLine("  证据：" + it.Evidence);
                    sb.AppendLine("  动作：" + it.CleanupKind + " → " + it.Target +
                        (it.ValueName.Length > 0 ? " → " + it.ValueName : ""));
                }
            }
            catch (Exception ex) { sb.AppendLine("扫描异常：" + ex); }
            WriteTextFile(outPath, sb);
        }

        private static void RunBrutalPlan(string[] args)
        {
            string outPath = args.Length > 1 && args[1].Trim().Length > 0
                ? args[1].Trim()
                : Path.Combine(AppPaths.Root, "brutal-plan.txt");
            StringBuilder sb = new StringBuilder();
            try
            {
                AppPaths.EnsureDirs();
                Config.Load();
                sb.AppendLine("CHESUN Uninstaller · 暴力清除计划预览（只读，不执行）");
                sb.AppendLine("时间：" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                sb.AppendLine();
                List<InstalledApp> apps = SoftwareInventory.Load(null);
                List<JunkItem> items = PersistenceScanner.Scan(apps, null);
                BrutalPlan plan = BrutalCleaner.Build(items, delegate (string m) { sb.AppendLine("  · " + m); });
                sb.AppendLine(plan.Summary);
                sb.AppendLine();
                sb.AppendLine("[文件/目录]");
                foreach (BrutalTarget t in plan.Files)
                    sb.AppendLine((t.IsDirectory ? "[D] " : "[F] ") + t.Path + "  — " + t.Reason);
                sb.AppendLine();
                sb.AppendLine("[注册表]");
                foreach (BrutalRegTarget r in plan.Registry)
                    sb.AppendLine((r.DeleteKey ? "[KEY] " : "[VAL] ") + r.Key +
                        (r.ValueName.Length > 0 ? " → " + r.ValueName : "") + "  — " + r.Reason);
                sb.AppendLine();
                sb.AppendLine("[跳过]");
                foreach (string s in plan.Skipped) sb.AppendLine(s);
            }
            catch (Exception ex) { sb.AppendLine("计划异常：" + ex); }
            WriteTextFile(outPath, sb);
        }

        private static void WriteTextFile(string outPath, StringBuilder sb)
        {
            try
            {
                string dir = Path.GetDirectoryName(outPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                File.WriteAllText(outPath, sb.ToString(), new UTF8Encoding(true));
            }
            catch { }
        }

        private static void AppendFindings(StringBuilder sb, string title, List<Finding> list)
        {
            sb.AppendLine("[" + title + "]");
            if (list == null || list.Count == 0)
            {
                sb.AppendLine("  无");
                sb.AppendLine();
                return;
            }
            foreach (Finding f in list)
                sb.AppendLine("  " + f.ToString());
            sb.AppendLine();
        }
    }
}



