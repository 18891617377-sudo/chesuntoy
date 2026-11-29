using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace MetroUninstaller
{
    /// <summary>
    /// 流氓软件扫描页：按持久化位置分类展示，支持单条清理、批量高危清理，
    /// 以及独立的“暴力清除模式”（仅限严重流氓软件，执行前警告 + 预览 + 二次确认）。
    /// </summary>
    public class JunkPage : MetroPage
    {
        private class JunkRow
        {
            public JunkItem Item;
            public MetroRow Row;
        }

        private MetroSearch _search;
        private MetroButton _scan, _clean, _cleanHigh, _brutal;
        private ScrollPanel _list;
        private Label _count, _note, _empty;
        private List<JunkItem> _items = new List<JunkItem>();
        private List<JunkRow> _rows = new List<JunkRow>();
        private JunkItem _selected;
        private bool _busy;

        public JunkPage(MainForm main) : base(main)
        {
            PageTitle = "持久化扫描";
            PageSubtitle = "启动项 · 服务 · 驱动 · 计划任务 · 右键菜单 · 文件关联 · 输入法 · 浏览器扩展 · 已知名单卸载项";

            _search = new MetroSearch();
            _search.SetPlaceholder("搜索名称、路径、签名或证据…");
            _search.QueryChanged += delegate { ApplyFilter(); };
            Controls.Add(_search);

            _scan = new MetroButton();
            _scan.Text = "一键扫描";
            _scan.Accent = true;
            _scan.FontSize = 10f;
            _scan.Click += delegate { StartScan(); };
            Controls.Add(_scan);

            _clean = new MetroButton();
            _clean.Text = "清理选中";
            _clean.FontSize = 9.5f;
            _clean.Click += delegate { ConfirmCleanSelected(); };
            Controls.Add(_clean);

            _cleanHigh = new MetroButton();
            _cleanHigh.Text = "清理高危";
            _cleanHigh.FontSize = 9.5f;
            _cleanHigh.Click += delegate { ConfirmCleanHigh(); };
            Controls.Add(_cleanHigh);

            _brutal = new MetroButton();
            _brutal.Text = "暴力清除模式";
            _brutal.FontSize = 9.5f;
            _brutal.Outline = true;
            _brutal.Click += delegate { ShowBrutalWarning(); };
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
            _empty.Font = Theme.Display(18f);
            _empty.TextAlign = ContentAlignment.MiddleCenter;
            _empty.Text = "点击“一键扫描”，检查启动项、服务、任务、右键菜单等持久化位置。";
            Controls.Add(_empty);

            _note = new Label();
            _note.AutoSize = false;
            _note.BackColor = Theme.Bg;
            _note.ForeColor = Theme.InkFaint;
            _note.Font = Theme.Text(8.5f);
            _note.TextAlign = ContentAlignment.MiddleLeft;
            _note.Text = "名单：" + PupDatabase.FilePath + "  +  Blacklists\\sign.txt（Malware-Patch MIT 证书）";
            Controls.Add(_note);

            UpdateButtons();
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (_search == null || _list == null || _count == null) return;
            int pad = Theme.S(24);
            int top = Theme.S(8);
            int h = Theme.S(42);
            _search.SetBounds(pad, top, Math.Max(Theme.S(160), Math.Min(Theme.S(300), Width / 4)), h);
            _scan.SetBounds(_search.Right + Theme.S(10), top, Theme.S(110), h);
            _clean.SetBounds(_scan.Right + Theme.S(8), top, Theme.S(110), h);
            _cleanHigh.SetBounds(_clean.Right + Theme.S(8), top, Theme.S(110), h);
            _brutal.SetBounds(_cleanHigh.Right + Theme.S(8), top, Theme.S(160), h);
            _count.SetBounds(Width - pad - Theme.S(210), top, Theme.S(210), h);
            _list.SetBounds(0, Theme.S(62), Width, Math.Max(0, Height - Theme.S(92)));
            _empty.SetBounds(0, Theme.S(130), Width, Theme.S(130));
            _note.SetBounds(Theme.S(28), Height - Theme.S(26), Math.Max(0, Width - Theme.S(56)), Theme.S(22));
            LayoutRows();
        }

        private void StartScan()
        {
            if (_busy) return;
            _busy = true;
            _scan.Text = "扫描中…";
            _clean.Enabled = false;
            _cleanHigh.Enabled = false;
            _brutal.Enabled = false;
            _empty.Visible = true;
            _empty.Text = "正在扫描启动项、服务、计划任务、Shell 扩展…";
            _items = new List<JunkItem>();
            BuildList();

            Thread t = new Thread(delegate ()
            {
                List<JunkItem> result = null;
                try
                {
                    result = PersistenceScanner.Scan(Main.Apps, delegate (string m) { Log.Info(m); });
                }
                catch (Exception ex) { Log.Warn("流氓扫描异常：" + ex.Message); }
                try
                {
                    if (IsHandleCreated && !IsDisposed)
                        BeginInvoke((MethodInvoker)delegate
                        {
                            _busy = false;
                            _scan.Text = "一键扫描";
                            _items = result ?? new List<JunkItem>();
                            _selected = null;
                            BuildList();
                            UpdateButtons();
                        });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Name = "junk-scanner";
            t.Start();
        }

        private void BuildList()
        {
            _list.SuspendLayout();
            _list.Controls.Clear();
            _rows.Clear();

            foreach (JunkItem it in _items)
            {
                JunkRow r = new JunkRow();
                r.Item = it;
                r.Row = new MetroRow();
                r.Row.Title = it.Name;
                r.Row.Subtitle = (it.Category + " · " + it.Evidence + (it.Path.Length > 0 ? "  ·  " + it.Path : ""));
                r.Row.Chip = it.Category;
                r.Row.ChipColor = ChipColor(it);
                r.Row.RightText = it.RiskText;
                r.Row.IconColor = it.Risk >= 70 ? Theme.Red : (it.Risk >= 45 ? Theme.Orange : Theme.Slate);
                r.Row.Initial = it.Name.Length > 0 ? it.Name.Substring(0, 1) : "?";
                r.Row.Height = Theme.S(76);
                r.Row.Data = it;
                r.Row.Click += delegate (object s, EventArgs e) { SelectItem(r); };
                _list.Controls.Add(r.Row);
                _rows.Add(r);
            }

            _list.ResumeLayout();
            ApplyFilter();
            _empty.Visible = _rows.Count == 0;
            if (_rows.Count == 0)
                _empty.Text = _busy ? "正在扫描…" : "未发现可疑持久化项。若确认存在严重流氓软件，可尝试“暴力清除模式”扩大范围。";
            LayoutRows();
        }

        private Color ChipColor(JunkItem it)
        {
            if (it.Category == "驱动") return Theme.Red;
            if (it.Risk >= 70) return Theme.Red;
            if (it.Risk >= 45) return Theme.Orange;
            return Theme.Slate;
        }

        private void ApplyFilter()
        {
            string q = (_search.Query ?? "").ToLowerInvariant();
            int shown = 0;
            foreach (JunkRow r in _rows)
            {
                bool match = q.Length == 0 ||
                    (r.Item.Name ?? "").ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    (r.Item.Path ?? "").ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    (r.Item.Signer ?? "").ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    (r.Item.Evidence ?? "").ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    (r.Item.Category ?? "").ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0;
                r.Row.Visible = match;
                if (match) shown++;
            }
            _count.Text = shown + " / " + _rows.Count + " 项 · 高危 " + CountRisk(70);
            LayoutRows();
        }

        private int CountRisk(int min)
        {
            int n = 0;
            foreach (JunkItem i in _items) if (!i.Protected && i.Risk >= min) n++;
            return n;
        }

        private void LayoutRows()
        {
            if (_list == null) return;
            int w = Math.Max(Theme.S(320), _list.ClientSize.Width - Theme.S(18));
            int y = Theme.S(4);
            foreach (JunkRow r in _rows)
            {
                if (!r.Row.Visible) continue;
                r.Row.SetBounds(Theme.S(8), y, w - Theme.S(8), r.Row.Height);
                y += r.Row.Height + 1;
            }
            _list.AutoScrollMinSize = new Size(0, y + Theme.S(6));
        }

        private void SelectItem(JunkRow target)
        {
            foreach (JunkRow r in _rows)
            {
                r.Row.Selected = (r == target);
                r.Row.Invalidate();
            }
            _selected = target.Item;
            UpdateButtons();
        }

        private void UpdateButtons()
        {
            _clean.Enabled = !_busy && _selected != null && !_selected.Cleaned && !_selected.Protected;
            _cleanHigh.Enabled = !_busy && CountRisk(60) > 0;
            _brutal.Enabled = !_busy;
            _scan.Enabled = !_busy;
        }

        private void ConfirmCleanSelected()
        {
            if (_selected == null) return;
            List<JunkItem> one = new List<JunkItem>();
            one.Add(_selected);
            ConfirmClean(one, "清理选中项");
        }

        private void ConfirmCleanHigh()
        {
            List<JunkItem> high = new List<JunkItem>();
            foreach (JunkItem it in _items)
                if (!it.Protected && it.Risk >= 60 && !it.Cleaned) high.Add(it);
            if (high.Count == 0) return;
            ConfirmClean(high, "清理全部高危项");
        }

        private void ConfirmClean(List<JunkItem> targets, string title)
        {
            if (targets.Count == 0) return;
            Overlay ov = new Overlay();
            ov.Title = title;
            ov.Subtitle = "将删除持久化入口；文件本体按 TI → SYSTEM → 重启删除分级处理。";
            ov.Items = new List<string>();
            int count = Math.Min(targets.Count, 8);
            for (int i = 0; i < count; i++)
            {
                JunkItem it = targets[i];
                ov.Items.Add((it.Risk >= 70 ? "!" : "~") + it.Category + " · " + it.Name +
                    (it.Path.Length > 0 ? "  →  " + it.Path : ""));
            }
            if (targets.Count > count) ov.Items.Add("… 其余 " + (targets.Count - count) + " 项");
            ov.PrimaryText = "开始清理";
            ov.SecondaryText = "取消";
            ov.Danger = true;
            ov.Primary += delegate
            {
                Controls.Remove(ov);
                ov.Dispose();
                RunClean(targets);
            };
            ov.Secondary += delegate { Controls.Remove(ov); ov.Dispose(); };
            ov.Attach(this);
        }

        private void RunClean(List<JunkItem> targets)
        {
            if (_busy || targets.Count == 0) return;
            _busy = true;
            UpdateButtons();
            Thread t = new Thread(delegate ()
            {
                int ok = 0;
                try { ok = JunkCleaner.Clean(targets, delegate (string m) { Log.Info(m); }); }
                catch (Exception ex) { Log.Warn("清理异常：" + ex.Message); }
                try
                {
                    if (IsHandleCreated && !IsDisposed)
                        BeginInvoke((MethodInvoker)delegate
                        {
                            _busy = false;
                            List<JunkItem> remain = new List<JunkItem>();
                            foreach (JunkItem it in _items)
                                if (!it.Cleaned) remain.Add(it);
                            _items = remain;
                            _selected = null;
                            BuildList();
                            UpdateButtons();
                            MessageBox.Show("清理完成：成功 " + ok + " / " + targets.Count + " 项。",
                                "CHESUN Uninstaller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Name = "junk-cleaner";
            t.Start();
        }

        // ------------------------------------------------------------ brutal mode

        private void ShowBrutalWarning()
        {
            if (_busy) return;
            if (_items.Count == 0)
            {
                MessageBox.Show("请先执行“一键扫描”，再进入暴力清除模式。暴力模式只扩展已命中项，不遍历整盘。",
                    "CHESUN Uninstaller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            Overlay ov = new Overlay();
            ov.Title = "暴力清除模式 · 严重威胁专用";
            ov.Subtitle = "只建议在普通卸载完全无效、确认遭遇严重流氓软件时使用。";
            ov.Items = new List<string>
            {
                "!会删除扫描命中的无签名/签名无效 EXE、DLL、SYS 及同名或相似文件夹",
                "!会删除注册表中指向这些路径的启动项、服务、任务、COM、卸载项",
                "!可能误删仍在使用的重要软件组件，导致部分系统功能或软件缺失",
                "!执行前会尝试创建系统还原点；建议先自行备份重要资料",
                "~不会删除 Microsoft 签名、Windows 系统目录、关键服务与用户白名单",
                "~有效签名且不在 PUP 黑名单中的正常软件默认跳过",
                "~扫描规则：" + PupDatabase.FilePath + "（可编辑）",
                "信任签名：" + PupDatabase.TrustedSignerSummary(),
                "范围：扫描命中的流氓软件根系 + 同目录未签名组件，不格式化全盘"
            };
            RiskNotice.AddActiveDefense(ov.Items);
            ov.PrimaryText = "创建还原点并预览计划";
            ov.SecondaryText = "取消";
            ov.Danger = true;
            ov.TwoStep = true;
            ov.Primary += delegate
            {
                Controls.Remove(ov);
                ov.Dispose();
                BuildBrutalPlan();
            };
            ov.Secondary += delegate { Controls.Remove(ov); ov.Dispose(); };
            ov.Attach(this);
        }

        private void BuildBrutalPlan()
        {
            if (_busy) return;
            _busy = true;
            UpdateButtons();
            _empty.Visible = true;
            _empty.Text = "正在构建暴力清除计划（只扩展已命中根系）…";
            Thread t = new Thread(delegate ()
            {
                BrutalPlan plan = null;
                try { plan = BrutalCleaner.Build(_items, delegate (string m) { Log.Info(m); }); }
                catch (Exception ex) { Log.Warn("暴力计划构建失败：" + ex.Message); }
                try
                {
                    if (IsHandleCreated && !IsDisposed)
                        BeginInvoke((MethodInvoker)delegate
                        {
                            _busy = false;
                            _empty.Visible = false;
                            UpdateButtons();
                            if (plan == null || plan.Total == 0)
                            {
                                _empty.Visible = true;
                                _empty.Text = "计划为空：没有可安全删除的未签名/已知 PUP 目标。\n可检查 pup-blacklist.txt 是否命中了目标。";
                                MessageBox.Show("计划为空：没有可安全删除的未签名/已知 PUP 目标。\n" +
                                    "可检查 pup-blacklist.txt 是否命中了目标。", "CHESUN Uninstaller",
                                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                                return;
                            }
                            ShowBrutalPlan(plan);
                        });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Name = "brutal-plan";
            t.Start();
        }

        private void ShowBrutalPlan(BrutalPlan plan)
        {
            Overlay ov = new Overlay();
            ov.Title = "暴力清除计划预览";
            ov.Subtitle = plan.Summary;
            ov.Items = new List<string>();
            int shown = 0;
            foreach (BrutalTarget t in plan.Files)
            {
                if (shown >= 5) break;
                ov.Items.Add((t.IsDirectory ? "~[目录] " : "![文件] ") + t.Path);
                shown++;
            }
            shown = 0;
            foreach (BrutalRegTarget r in plan.Registry)
            {
                if (shown >= 3) break;
                ov.Items.Add("~[注册表] " + r.Key + (r.ValueName.Length > 0 ? " → " + r.ValueName : ""));
                shown++;
            }
            if (plan.Total > 8) ov.Items.Add("… 其余 " + (plan.Total - 8) + " 项，详见执行后的报告");
            ov.Items.Add("~执行前会创建系统还原点；小文件会复制到备份目录");
            ov.PrimaryText = "执行暴力清除";
            ov.SecondaryText = "取消";
            ov.Danger = true;
            ov.TwoStep = true;
            ov.Primary += delegate
            {
                Controls.Remove(ov);
                ov.Dispose();
                ExecuteBrutal(plan);
            };
            ov.Secondary += delegate { Controls.Remove(ov); ov.Dispose(); };
            ov.Attach(this);
        }

        private void ExecuteBrutal(BrutalPlan plan)
        {
            if (_busy) return;
            _busy = true;
            UpdateButtons();
            Thread t = new Thread(delegate ()
            {
                int ok = 0;
                try { ok = BrutalCleaner.Execute(plan, delegate (string m) { Log.Info(m); }); }
                catch (Exception ex) { Log.Warn("暴力清除异常：" + ex.Message); }
                try
                {
                    if (IsHandleCreated && !IsDisposed)
                        BeginInvoke((MethodInvoker)delegate
                        {
                            _busy = false;
                            BuildList();
                            UpdateButtons();
                            MessageBox.Show("暴力清除完成：成功 " + ok + " / " + plan.Total +
                                " 项。\n请重启后复查；如系统功能异常，使用还原点/备份恢复。",
                                "CHESUN Uninstaller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Name = "brutal-clean";
            t.Start();
        }
    }
}
