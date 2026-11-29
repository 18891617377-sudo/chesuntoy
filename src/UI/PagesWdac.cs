using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading;
using System.Windows.Forms;

namespace MetroUninstaller
{
    /// <summary>WDAC 策略救援页：备份并清除本机全部 WDAC 策略，恢复最近备份，生成离线脚本。</summary>
    public class WdacPage : MetroPage
    {
        private MetroButton _scan, _clear, _restore, _offline, _backup;
        private ScrollPanel _list;
        private Label _count, _empty, _note;
        private List<WdacPolicyInfo> _items = new List<WdacPolicyInfo>();
        private bool _busy;

        public WdacPage(MainForm main) : base(main)
        {
            PageTitle = "WDAC 策略救援";
            PageSubtitle = "备份并清除 Active .cip / SiPolicy.p7b；生成 WinPE 离线救援脚本";

            _scan = new MetroButton();
            _scan.Text = "扫描策略";
            _scan.Accent = true;
            _scan.FontSize = 10f;
            _scan.Click += delegate { StartScan(); };
            Controls.Add(_scan);

            _clear = new MetroButton();
            _clear.Text = "备份并清除全部";
            _clear.FontSize = 9.5f;
            _clear.Outline = true;
            _clear.Click += delegate { ConfirmClear(); };
            Controls.Add(_clear);

            _restore = new MetroButton();
            _restore.Text = "恢复最近备份";
            _restore.FontSize = 9.5f;
            _restore.Click += delegate { Restore(); };
            Controls.Add(_restore);

            _offline = new MetroButton();
            _offline.Text = "生成离线脚本";
            _offline.FontSize = 9.5f;
            _offline.Click += delegate { BuildOffline(); };
            Controls.Add(_offline);

            _backup = new MetroButton();
            _backup.Text = "打开备份";
            _backup.FontSize = 9.5f;
            _backup.Click += delegate { MainForm.OpenPath(AppPaths.Backups); };
            Controls.Add(_backup);

            _count = new Label();
            _count.AutoSize = false;
            _count.BackColor = Theme.Bg;
            _count.ForeColor = Theme.InkSoft;
            _count.Font = Theme.Text(9f);
            _count.TextAlign = ContentAlignment.MiddleRight;
            Controls.Add(_count);

            _list = new ScrollPanel();
            _list.Resize += delegate { LayoutRows(); };
            Controls.Add(_list);

            _empty = new Label();
            _empty.AutoSize = false;
            _empty.BackColor = Theme.Bg;
            _empty.ForeColor = Theme.InkSoft;
            _empty.Font = Theme.Display(17f);
            _empty.TextAlign = ContentAlignment.MiddleCenter;
            _empty.Text = "扫描本机 WDAC Active 策略。清除前会完整备份，重启后解除限制。";
            Controls.Add(_empty);

            _note = new Label();
            _note.AutoSize = false;
            _note.BackColor = Theme.Bg;
            _note.ForeColor = Theme.InkFaint;
            _note.Font = Theme.Text(8.5f);
            _note.TextAlign = ContentAlignment.MiddleLeft;
            _note.Text = "警告：清除 WDAC 会降低系统内核/应用控制强度；只在自己的机器、确认恶意策略后使用。";
            Controls.Add(_note);
        }

        protected override void OnVisibleChanged(EventArgs e)
        {
            base.OnVisibleChanged(e);
            if (Visible && _items.Count == 0 && !_busy) StartScan();
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (_list == null || _count == null) return;
            int pad = Theme.S(24);
            int top = Theme.S(8);
            int h = Theme.S(42);
            _scan.SetBounds(pad, top, Theme.S(110), h);
            _clear.SetBounds(_scan.Right + Theme.S(8), top, Theme.S(150), h);
            _restore.SetBounds(_clear.Right + Theme.S(8), top, Theme.S(130), h);
            _offline.SetBounds(_restore.Right + Theme.S(8), top, Theme.S(130), h);
            _backup.SetBounds(_offline.Right + Theme.S(8), top, Theme.S(100), h);
            _count.SetBounds(Width - pad - Theme.S(180), top, Theme.S(180), h);
            _list.SetBounds(0, Theme.S(62), Width, Math.Max(0, Height - Theme.S(94)));
            _empty.SetBounds(0, Theme.S(130), Width, Theme.S(150));
            _note.SetBounds(Theme.S(28), Height - Theme.S(28), Math.Max(0, Width - Theme.S(56)), Theme.S(22));
            LayoutRows();
        }

        private void StartScan()
        {
            if (_busy) return;
            _busy = true;
            _scan.Text = "扫描中…";
            Thread t = new Thread(delegate ()
            {
                List<WdacPolicyInfo> result = null;
                try { result = WdacPolicyManager.Scan(); } catch (Exception ex) { Log.Warn("WDAC 扫描失败：" + ex.Message); }
                try
                {
                    if (IsHandleCreated && !IsDisposed)
                        BeginInvoke((MethodInvoker)delegate
                        {
                            _busy = false;
                            _scan.Text = "扫描策略";
                            _items = result ?? new List<WdacPolicyInfo>();
                            BuildList();
                        });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Name = "wdac-scanner";
            t.Start();
        }

        private void BuildList()
        {
            _list.SuspendLayout();
            _list.Controls.Clear();
            foreach (WdacPolicyInfo p in _items)
            {
                MetroRow row = new MetroRow();
                row.Title = p.Name;
                row.Subtitle = p.Kind + " · " + p.Path + "  ·  " + Ui.FormatSize(p.Size);
                row.Chip = p.Kind;
                row.ChipColor = p.Kind == "Legacy" ? Theme.Orange : Theme.Red;
                row.RightText = "存在";
                row.IconColor = Theme.Red;
                row.Height = Theme.S(70);
                _list.Controls.Add(row);
            }
            _list.ResumeLayout();
            _empty.Visible = _items.Count == 0;
            _empty.Text = _busy ? "正在扫描…" : (_items.Count == 0 ? "没有发现 Active WDAC 策略。" : "已发现策略，清除前会先备份。");
            _count.Text = _items.Count + " 项";
            LayoutRows();
        }

        private void ConfirmClear()
        {
            if (_busy) return;
            Overlay ov = new Overlay();
            ov.Title = "备份并清除全部 WDAC 策略";
            ov.Subtitle = "这是破坏性操作：会解除本机所有 WDAC 策略限制";
            ov.Items = new List<string>
            {
                "将扫描 " + WdacPolicyManager.ActiveDir,
                "以及旧式 " + WdacPolicyManager.LegacyPolicy,
                "所有 .cip / SiPolicy.p7b 会先复制到备份目录，再删除。",
                "重启后 WDAC 不再拦截；企业/学校管理的设备可能违反组织策略。",
                "只在你确认是恶意软件塞入的 WDAC 策略时使用。",
                "主程序已经被 WDAC 拦住时，请用“生成离线脚本”在 WinPE/WinRE 里执行。"
            };
            RiskNotice.AddWdac(ov.Items);
            ov.PrimaryText = "确认清除";
            ov.Danger = true;
            ov.TwoStep = true;
            ov.SecondaryText = "取消";
            ov.Primary += delegate
            {
                ov.Parent.Controls.Remove(ov); ov.Dispose();
                string backup = WdacPolicyManager.BackupAndClearAll(delegate (string m) { Log.Info(m); });
                StartScan();
                MessageBox.Show("已备份到：\n" + backup + "\n\n请重启后生效。", "CHESUN Uninstaller",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            };
            ov.Secondary += delegate { ov.Parent.Controls.Remove(ov); ov.Dispose(); };
            ov.Attach(this);
        }

        private void Restore()
        {
            bool ok = WdacPolicyManager.RestoreLatest(delegate (string m) { Log.Info(m); });
            StartScan();
            MessageBox.Show(ok ? "已从最近备份恢复，重启后生效。" : "没有可恢复的 WDAC 备份，或恢复失败。",
                "CHESUN Uninstaller", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private void BuildOffline()
        {
            try
            {
                string dir = System.IO.Path.Combine(AppPaths.Root, "WdacRecovery");
                string ps1 = WdacPolicyManager.BuildOfflineScript(dir);
                MainForm.OpenPath(dir);
                MessageBox.Show("已生成：\n" + ps1 + "\n\nWinPE 下用 CHESUN-WdacRecovery.cmd 管理员运行；会先备份再清除。",
                    "CHESUN Uninstaller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("生成离线脚本失败：\n" + ex.Message, "CHESUN Uninstaller",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void LayoutRows()
        {
            if (_list == null) return;
            int w = Math.Max(Theme.S(320), _list.ClientSize.Width - Theme.S(18));
            int y = Theme.S(4);
            foreach (Control c in _list.Controls)
            {
                if (c is MetroRow)
                {
                    c.SetBounds(Theme.S(8), y, w - Theme.S(8), c.Height);
                    y += c.Height + 1;
                }
            }
            _list.AutoScrollMinSize = new Size(0, y + Theme.S(6));
        }
    }
}
