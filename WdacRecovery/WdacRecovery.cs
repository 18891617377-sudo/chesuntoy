using System;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace ChesunWdacRecovery
{
    /// <summary>独立救援程序：WDAC Active 策略备份 / 清除 / 恢复 / 离线脚本。</summary>
    public class RecoveryForm : Form
    {
        private TextBox _log;
        private Button _scan, _clear, _restore, _offline;
        private string _backupDir = "";

        public RecoveryForm()
        {
            Text = "CHESUN WDAC Recovery · 独立策略救援";
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(760, 520);
            BackColor = Color.FromArgb(238, 238, 238);
            Font = new Font("Segoe UI", 10f);

            Label title = new Label();
            title.Text = "WDAC 策略救援";
            title.Font = new Font("Segoe UI Semibold", 20f);
            title.SetBounds(24, 18, 500, 40);
            Controls.Add(title);

            Label sub = new Label();
            sub.Text = "备份并清除本机 WDAC 策略；主程序被恶意策略拦住时，用同目录的离线脚本在 WinPE 里执行。";
            sub.ForeColor = Color.FromArgb(100, 100, 100);
            sub.SetBounds(26, 60, 700, 24);
            Controls.Add(sub);

            _scan = MakeButton("扫描策略", 26, 100, Color.FromArgb(27, 161, 226));
            _scan.Click += delegate { Scan(); };
            Controls.Add(_scan);

            _clear = MakeButton("备份并清除全部", 160, 100, Color.FromArgb(190, 60, 60));
            _clear.Click += delegate { ClearAll(); };
            Controls.Add(_clear);

            _restore = MakeButton("恢复最近备份", 320, 100, Color.FromArgb(80, 80, 80));
            _restore.Click += delegate { Restore(); };
            Controls.Add(_restore);

            _offline = MakeButton("生成离线脚本", 480, 100, Color.FromArgb(60, 120, 110));
            _offline.Click += delegate { Offline(); };
            Controls.Add(_offline);

            _log = new TextBox();
            _log.Multiline = true;
            _log.ScrollBars = ScrollBars.Vertical;
            _log.ReadOnly = true;
            _log.BackColor = Color.White;
            _log.SetBounds(24, 160, 712, 340);
            Controls.Add(_log);

            Scan();
        }

        private Button MakeButton(string text, int x, int y, Color color)
        {
            Button b = new Button();
            b.Text = text;
            b.SetBounds(x, y, 150, 44);
            b.BackColor = color;
            b.ForeColor = Color.White;
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 0;
            return b;
        }

        private static string ActiveDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\CodeIntegrity\CiPolicies\Active"); }
        }

        private static string LegacyPath
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\CodeIntegrity\SiPolicy.p7b"); }
        }

        private void Log(string text)
        {
            _log.AppendText("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + text + Environment.NewLine);
        }

        private void Scan()
        {
            _log.Clear();
            int n = 0;
            try
            {
                if (Directory.Exists(ActiveDir))
                {
                    foreach (string f in Directory.GetFiles(ActiveDir, "*.cip"))
                    {
                        FileInfo fi = new FileInfo(f);
                        Log("Active：" + fi.Name + "  " + fi.Length + " B");
                        n++;
                    }
                }
                if (File.Exists(LegacyPath))
                {
                    Log("Legacy：SiPolicy.p7b  " + new FileInfo(LegacyPath).Length + " B");
                    n++;
                }
            }
            catch (Exception ex) { Log("扫描失败：" + ex.Message); }
            Log("共 " + n + " 个 WDAC 策略。");
            if (!IsAdmin()) Log("当前不是管理员；清除/恢复会失败。");
        }

        private static bool IsAdmin()
        {
            try
            {
                var id = System.Security.Principal.WindowsIdentity.GetCurrent();
                var p = new System.Security.Principal.WindowsPrincipal(id);
                return p.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        private string BackupRoot()
        {
            string dir = Path.Combine(Path.GetDirectoryName(Application.ExecutablePath), "wdac-backup-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
            try { Directory.CreateDirectory(dir); return dir; }
            catch { dir = Path.Combine(Path.GetTempPath(), "CHESUN-wdac-backup-" + DateTime.Now.ToString("yyyyMMdd-HHmmss")); Directory.CreateDirectory(dir); return dir; }
        }

        private void ClearAll()
        {
            if (!IsAdmin())
            {
                MessageBox.Show("需要管理员权限。请右键“以管理员身份运行”。", "CHESUN WDAC Recovery", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (MessageBox.Show("将先备份，再删除全部 WDAC Active .cip 与 SiPolicy.p7b。\n重启后生效。\n\n只在你确认这是恶意策略时继续。",
                "确认清除 WDAC", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            string dir = BackupRoot();
            _backupDir = dir;
            int n = 0;
            try
            {
                if (Directory.Exists(ActiveDir))
                {
                    foreach (string f in Directory.GetFiles(ActiveDir, "*.cip"))
                    {
                        try
                        {
                            File.Copy(f, Path.Combine(dir, Path.GetFileName(f)), true);
                            File.SetAttributes(f, FileAttributes.Normal);
                            File.Delete(f);
                            Log("清除 " + Path.GetFileName(f));
                            n++;
                        }
                        catch (Exception ex) { Log("失败 " + Path.GetFileName(f) + "：" + ex.Message); }
                    }
                }
                if (File.Exists(LegacyPath))
                {
                    try
                    {
                        File.Copy(LegacyPath, Path.Combine(dir, "SiPolicy.p7b"), true);
                        File.SetAttributes(LegacyPath, FileAttributes.Normal);
                        File.Delete(LegacyPath);
                        Log("清除 SiPolicy.p7b");
                        n++;
                    }
                    catch (Exception ex) { Log("清除 SiPolicy.p7b 失败：" + ex.Message); }
                }
            }
            catch (Exception ex) { Log("清除异常：" + ex.Message); }
            Log("完成 " + n + " 项，备份：" + dir + "。请重启。");
            MessageBox.Show("已备份并清除 " + n + " 项。\n备份：" + dir + "\n请重启后生效。", "CHESUN WDAC Recovery",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void Restore()
        {
            string root = Path.GetDirectoryName(Application.ExecutablePath);
            string[] dirs = Directory.GetDirectories(root, "wdac-backup-*");
            if (dirs.Length == 0)
            {
                MessageBox.Show("没有找到 wdac-backup-* 目录。", "CHESUN WDAC Recovery", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            Array.Sort(dirs);
            string dir = dirs[dirs.Length - 1];
            try
            {
                Directory.CreateDirectory(ActiveDir);
                foreach (string f in Directory.GetFiles(dir, "*.cip"))
                    File.Copy(f, Path.Combine(ActiveDir, Path.GetFileName(f)), true);
                string si = Path.Combine(dir, "SiPolicy.p7b");
                if (File.Exists(si)) File.Copy(si, LegacyPath, true);
                Log("已从 " + dir + " 恢复，重启后生效。");
            }
            catch (Exception ex) { Log("恢复失败：" + ex.Message); }
        }

        private void Offline()
        {
            string dir = Path.GetDirectoryName(Application.ExecutablePath);
            string ps1 = Path.Combine(dir, "CHESUN-WdacRecovery.ps1");
            StringBuilder sb = new StringBuilder();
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
            File.WriteAllText(Path.Combine(dir, "CHESUN-WdacRecovery.cmd"),
                "@echo off\r\nnet session >nul 2>&1 || (echo 需要管理员权限 & pause & exit /b 1)\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%~dp0CHESUN-WdacRecovery.ps1\"\r\npause\r\n",
                new UTF8Encoding(false));
            Log("已生成离线脚本：" + ps1);
        }
    }

    public static class Program
    {
        [STAThread]
        public static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new RecoveryForm());
        }
    }
}
