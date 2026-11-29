using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading;
using System.Windows.Forms;

namespace MetroUninstaller
{
    /// <summary>
    /// 流氓清理页：只列出已安装软件中命中已知 PUP 名单的项。
    /// 强度介于普通卸载和暴力清除之间：卸载器（若存在）+ Geek/IObit 风格残留回扫
    /// + SoftCNKiller folder 标签目录清理；不执行暴力模式的整盘/同目录未签名 PE 扩展。
    /// </summary>
    public class PupPage : MetroPage
    {
        private class PupRow
        {
            public InstalledApp App;
            public MetroRow Row;
        }

        private MetroSearch _search;
        private MetroButton _refresh, _clean, _deep, _brutal;
        private ScrollPanel _list;
        private Label _count, _note, _empty;
        private List<PupRow> _rows = new List<PupRow>();
        private InstalledApp _selected;
        private bool _busy;

        public PupPage(MainForm main) : base(main)
        {
            PageTitle = "流氓清理";
            PageSubtitle = "已知名单命中 · 卸载 + 深度残留回扫 + SoftCNKiller 目录标签；不启用暴力清除";

            _search = new MetroSearch();
            _search.SetPlaceholder("搜索名称、发布者、安装目录或命中证据…");
            _search.QueryChanged += delegate { ApplyFilter(); };
            Controls.Add(_search);

            _refresh = new MetroButton();
            _refresh.Text = "刷新名单";
            _refresh.Accent = true;
            _refresh.FontSize = 10f;
            _refresh.Click += delegate { RefreshList(); };
            Controls.Add(_refresh);

            _clean = new MetroButton();
            _clean.Text = "清理选中";
            _clean.FontSize = 10f;
            _clean.Click += delegate { ConfirmClean(); };
            Controls.Add(_clean);

            _deep = new MetroButton();
            _deep.Text = "持久化扫描";
            _deep.FontSize = 9.5f;
            _deep.Outline = true;
            _deep.Click += delegate { Main.Navigate(new JunkPage(Main)); };
            Controls.Add(_deep);

            _brutal = new MetroButton();
            _brutal.Text = "暴力清除";
            _brutal.FontSize = 9.5f;
            _brutal.Outline = true;
            _brutal.Click += delegate { Main.Navigate(new JunkPage(Main)); };
            Controls.Add(_brutal);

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
            _empty.Text = "未命中已知流氓名单。\n可先用“持久化扫描”检查启动项、服务、任务、浏览器扩展。";
            Controls.Add(_empty);

            _note = new Label();
            _note.AutoSize = false;
            _note.BackColor = Theme.Bg;
            _note.ForeColor = Theme.InkFaint;
            _note.Font = Theme.Text(8.5f);
            _note.TextAlign = ContentAlignment.MiddleLeft;
            _note.Text = "名单：" + PupDatabase.FilePath + "  +  blacklists\\sign.txt（Malware-Patch MIT 证书）";
            Controls.Add(_note);

            Main.DataReady += delegate
            {
                if (!IsDisposed) BeginInvoke((MethodInvoker)delegate { BuildList(); });
            };
            BuildList();
            UpdateButtons();
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (_search == null || _list == null || _count == null) return;
            int pad = Theme.S(24);
            int top = Theme.S(8);
            int h = Theme.S(42);
            _search.SetBounds(pad, top, Math.Max(Theme.S(150), Math.Min(Theme.S(300), Width / 4)), h);
            _refresh.SetBounds(_search.Right + Theme.S(10), top, Theme.S(104), h);
            _clean.SetBounds(_refresh.Right + Theme.S(8), top, Theme.S(104), h);
            _deep.SetBounds(_clean.Right + Theme.S(8), top, Theme.S(104), h);
            _brutal.SetBounds(_deep.Right + Theme.S(8), top, Theme.S(104), h);
            _count.SetBounds(Width - pad - Theme.S(210), top, Theme.S(210), h);
            _list.SetBounds(0, Theme.S(62), Width, Math.Max(0, Height - Theme.S(92)));
            _empty.SetBounds(0, Theme.S(140), Width, Theme.S(150));
            _note.SetBounds(Theme.S(28), Height - Theme.S(26), Math.Max(0, Width - Theme.S(56)), Theme.S(22));
            LayoutRows();
        }

        private void RefreshList()
        {
            if (_busy) return;
            _busy = true;
            _refresh.Text = "刷新中…";
            _empty.Visible = true;
            _empty.Text = "正在重新读取已安装程序并匹配名单…";

            Thread t = new Thread(delegate ()
            {
                List<InstalledApp> apps = null;
                try { apps = SoftwareInventory.Load(delegate (string m) { Log.Info(m); }); }
                catch (Exception ex) { Log.Warn("流氓清理刷新失败：" + ex.Message); }
                try
                {
                    if (IsHandleCreated && !IsDisposed)
                        BeginInvoke((MethodInvoker)delegate
                        {
                            if (apps != null) Main.Apps = apps;
                            _busy = false;
                            _refresh.Text = "刷新名单";
                            _selected = null;
                            BuildList();
                            UpdateButtons();
                        });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Name = "pup-refresh";
            t.Start();
        }

        private void BuildList()
        {
            if (_list == null) return;
            _list.SuspendLayout();
            _list.Controls.Clear();
            _rows.Clear();
            _selected = null;

            if (Main.Apps != null)
            {
                foreach (InstalledApp app in Main.Apps)
                {
                    if (app == null || app.SystemComponent) continue;
                    if (app.SuspicionScore <= 0) continue;

                    PupRow r = new PupRow();
                    r.App = app;
                    r.Row = new MetroRow();
                    r.Row.Title = app.Name;
                    r.Row.Subtitle = BuildSub(app);
                    r.Row.Chip = app.SuspicionScore >= 70 ? "高危流氓" :
                        (app.SuspicionScore >= 45 ? "流氓名单" : "疑似流氓");
                    r.Row.ChipColor = app.SuspicionScore >= 70 ? Theme.Red : Theme.Orange;
                    r.Row.RightText = app.SuspicionScore + " 分";
                    r.Row.IconColor = app.SuspicionScore >= 70 ? Theme.Red : Theme.Orange;
                    r.Row.Initial = app.Name.Length > 0 ? app.Name.Substring(0, 1) : "?";
                    r.Row.Height = Theme.S(78);
                    r.Row.Data = app;
                    r.Row.Click += delegate (object s, EventArgs e) { SelectApp(r); };
                    _list.Controls.Add(r.Row);
                    _rows.Add(r);
                }
            }
            _list.ResumeLayout();
            ApplyFilter();
            _empty.Visible = _rows.Count == 0;
            if (_rows.Count == 0) _empty.Text = "未命中已知流氓名单。\n可先用“持久化扫描”检查启动项、服务、任务、浏览器扩展。";
            LayoutRows();
        }

        private string BuildSub(InstalledApp app)
        {
            string pub = app.Publisher.Length > 0 ? app.Publisher : "未知发布者";
            string loc = app.InstallLocation.Length > 0 ? "  ·  " + app.InstallLocation : "  ·  安装目录未登记";
            string ev = app.SuspicionEvidence.Length > 0 ? "  ·  " + app.SuspicionEvidence : "";
            string orphan = app.Orphan ? "  ·  卸载器缺失" : "";
            return pub + loc + ev + orphan;
        }

        private void ApplyFilter()
        {
            string q = _search.Query.ToLowerInvariant();
            int shown = 0;
            foreach (PupRow r in _rows)
            {
                bool match = q.Length == 0 ||
                    r.App.Name.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.App.Publisher.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.App.InstallLocation.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.App.SuspicionEvidence.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0;
                r.Row.Visible = match;
                if (match) shown++;
            }
            if (_count != null) _count.Text = shown + " / " + _rows.Count + " 个命中项";
            LayoutRows();
        }

        private void LayoutRows()
        {
            if (_list == null) return;
            int w = Math.Max(Theme.S(320), _list.ClientSize.Width - Theme.S(18));
            int y = Theme.S(4);
            foreach (PupRow r in _rows)
            {
                if (!r.Row.Visible) continue;
                r.Row.SetBounds(Theme.S(8), y, w - Theme.S(8), r.Row.Height);
                y += r.Row.Height + 1;
            }
            _list.AutoScrollMinSize = new Size(0, y + Theme.S(6));
        }

        private void SelectApp(PupRow row)
        {
            foreach (PupRow other in _rows)
            {
                other.Row.Selected = other == row;
                other.Row.Invalidate();
            }
            _selected = row.App;
            UpdateButtons();
        }

        private void UpdateButtons()
        {
            _clean.Enabled = !_busy && _selected != null;
            _refresh.Enabled = !_busy;
            _deep.Enabled = !_busy;
            _brutal.Enabled = !_busy;
            _clean.Text = _busy ? "处理中…" : "清理选中";
        }

        private void ConfirmClean()
        {
            if (_selected == null || _busy) return;
            InstalledApp app = _selected;
            string msg = "流氓清理：" + app.Name + "\n\n"
                + "1) 若卸载器存在，先执行卸载；\n"
                + "2) 按 Geek / IObit 方式回扫残留；\n"
                + "3) 清理 SoftCNKiller folder 标签命中的已知目录；\n"
                + "4) 删除前自动备份并创建还原点（若设置开启）。\n\n"
                + RiskNotice.ActiveDefenseText + "\n\n"
                + "这比普通卸载强，但不会进入暴力清除模式的同目录未签名 PE 扩展。继续？";
            if (MessageBox.Show(msg, "CHESUN 流氓清理", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;

            _busy = true;
            _clean.Enabled = false;
            UpdateButtons();
            Thread t = new Thread(delegate ()
            {
                bool ok = false;
                string wdacDir = "";
                try
                {
                    string err;
                    wdacDir = WdacBlocker.Prepare(app, out err);
                }
                catch (Exception ex) { Log.Warn("PUP WDAC 预生成异常：" + ex.Message); }
                try { ok = JunkCleaner.RunUninstall(app, delegate (string m) { Log.Info(m); }); }
                catch (Exception ex) { Log.Warn("流氓清理失败：" + ex.Message); }
                try
                {
                    if (IsHandleCreated && !IsDisposed)
                        BeginInvoke((MethodInvoker)delegate
                        {
                            _busy = false;
                            UpdateButtons();
                            MessageBox.Show(ok ? "流氓清理完成。\n建议重启后再做一次“持久化扫描”。" :
                                "清理存在失败项，请查看日志与备份。", "CHESUN 流氓清理",
                                MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                            if (ok && wdacDir.Length > 0) ShowWdacPrompt(app, wdacDir);
                            RefreshList();
                        });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Name = "pup-cleaner";
            t.Start();
        }

        private void ShowWdacPrompt(InstalledApp app, string wdacDir)
        {
            Overlay ov = new Overlay();
            ov.Title = "永久 WDAC 拉黑？";
            ov.Subtitle = app.Name + " · 重启后按哈希拒绝";
            List<string> items = new List<string>
            {
                "策略目录：" + wdacDir,
                "只拒绝该应用主程序哈希；不影响其他软件。",
                "需要管理员权限；部署后重启生效。",
                "误判可在“WDAC 策略救援”页恢复最近备份。"
            };
            RiskNotice.AddWdac(items);
            ov.Items = items;
            ov.PrimaryText = "是，部署 WDAC";
            ov.Danger = true;
            ov.SecondaryText = "否";
            ov.Primary += delegate
            {
                ov.Parent.Controls.Remove(ov); ov.Dispose();
                bool d = WdacBlocker.Deploy(wdacDir, delegate (string m) { Log.Info(m); });
                MessageBox.Show(d ? "WDAC 已部署，重启后生效。" : "WDAC 部署失败，详见日志。", "CHESUN 流氓清理",
                    MessageBoxButtons.OK, d ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            };
            ov.Secondary += delegate { ov.Parent.Controls.Remove(ov); ov.Dispose(); };
            ov.Attach(this);
        }
    }
}
