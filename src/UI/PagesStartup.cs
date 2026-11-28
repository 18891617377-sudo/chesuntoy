using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading;
using System.Windows.Forms;

namespace MetroUninstaller
{
    /// <summary>
    /// 启动项管理：全量列出 Run/RunOnce/启动文件夹、服务、驱动（含 Microsoft 驱动）、计划任务。
    /// 不做“可疑过滤”，只把风险分作为参考，删不删由用户判断。
    /// </summary>
    public class StartupPage : MetroPage
    {
        private class StartupRow
        {
            public JunkItem Item;
            public MetroRow Row;
        }

        private MetroSearch _search;
        private MetroButton _scan, _disable, _delete;
        private ScrollPanel _list;
        private Label _count, _empty, _note;
        private List<JunkItem> _items = new List<JunkItem>();
        private List<StartupRow> _rows = new List<StartupRow>();
        private JunkItem _selected;
        private bool _busy;

        public StartupPage(MainForm main) : base(main)
        {
            PageTitle = "启动项管理";
            PageSubtitle = "全量开机自启：Run/RunOnce · 启动文件夹 · 服务 · 驱动（含系统驱动） · 计划任务";

            _search = new MetroSearch();
            _search.SetPlaceholder("搜索名称、路径、签名或来源…");
            _search.QueryChanged += delegate { ApplyFilter(); };
            Controls.Add(_search);

            _scan = new MetroButton();
            _scan.Text = "扫描全部启动项";
            _scan.Accent = true;
            _scan.FontSize = 10f;
            _scan.Click += delegate { StartScan(); };
            Controls.Add(_scan);

            _disable = new MetroButton();
            _disable.Text = "禁用选中";
            _disable.FontSize = 9.5f;
            _disable.Click += delegate { ConfirmAction(false); };
            Controls.Add(_disable);

            _delete = new MetroButton();
            _delete.Text = "删除选中";
            _delete.FontSize = 9.5f;
            _delete.Outline = true;
            _delete.Click += delegate { ConfirmAction(true); };
            Controls.Add(_delete);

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
            _empty.Text = "点击“扫描全部启动项”，把系统自带和第三方开机自启一起列出来。";
            Controls.Add(_empty);

            _note = new Label();
            _note.AutoSize = false;
            _note.BackColor = Theme.Bg;
            _note.ForeColor = Theme.InkFaint;
            _note.Font = Theme.Text(8.5f);
            _note.TextAlign = ContentAlignment.MiddleLeft;
            _note.Text = "说明：Microsoft 驱动、关键系统服务标记为保护项，只展示不可删；禁用服务只改 Start=disabled，不删驱动文件。";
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
            _search.SetBounds(pad, top, Math.Max(Theme.S(150), Math.Min(Theme.S(300), Width / 4)), h);
            _scan.SetBounds(_search.Right + Theme.S(10), top, Theme.S(150), h);
            _disable.SetBounds(_scan.Right + Theme.S(8), top, Theme.S(110), h);
            _delete.SetBounds(_disable.Right + Theme.S(8), top, Theme.S(110), h);
            _count.SetBounds(Width - pad - Theme.S(220), top, Theme.S(220), h);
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
            _disable.Enabled = false;
            _delete.Enabled = false;
            _empty.Visible = true;
            _empty.Text = "正在枚举 Run/RunOnce、启动文件夹、服务、驱动、计划任务…";
            _items = new List<JunkItem>();
            BuildList();

            Thread t = new Thread(delegate ()
            {
                List<JunkItem> result = null;
                try { result = PersistenceScanner.ScanStartupAll(Main.Apps, delegate (string m) { Log.Info(m); }); }
                catch (Exception ex) { Log.Warn("启动项扫描失败：" + ex.Message); }
                try
                {
                    if (IsHandleCreated && !IsDisposed)
                        BeginInvoke((MethodInvoker)delegate
                        {
                            _busy = false;
                            _scan.Text = "扫描全部启动项";
                            _items = result ?? new List<JunkItem>();
                            _selected = null;
                            BuildList();
                            UpdateButtons();
                        });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Name = "startup-scanner";
            t.Start();
        }

        private void BuildList()
        {
            _list.SuspendLayout();
            _list.Controls.Clear();
            _rows.Clear();

            foreach (JunkItem it in _items)
            {
                StartupRow r = new StartupRow();
                r.Item = it;
                r.Row = new MetroRow();
                r.Row.Title = it.Name;
                r.Row.Subtitle = it.Category + " · " + (it.Source.Length > 0 ? it.Source : "未知来源") +
                    (it.Path.Length > 0 ? "  ·  " + it.Path : "") +
                    (it.Protected ? "  ·  系统保护项（只读）" : "");
                r.Row.Chip = it.Category;
                r.Row.ChipColor = it.Protected ? Theme.Slate :
                    (it.Risk >= 55 ? Theme.Red : (it.Risk >= 40 ? Theme.Orange : Theme.Accent));
                r.Row.RightText = it.Protected ? "保护" : it.RiskText;
                r.Row.IconColor = it.Protected ? Theme.Slate : (it.Risk >= 55 ? Theme.Red : Theme.Accent);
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
            if (_rows.Count == 0) _empty.Text = _busy ? "正在扫描…" : "没有扫描结果。点击“扫描全部启动项”。";
            LayoutRows();
        }

        private void SelectItem(StartupRow r)
        {
            foreach (StartupRow x in _rows) x.Row.Selected = false;
            r.Row.Selected = true;
            _selected = r.Item;
            UpdateButtons();
        }

        private void ApplyFilter()
        {
            string q = _search.Query.ToLowerInvariant();
            int shown = 0;
            foreach (StartupRow r in _rows)
            {
                bool match = q.Length == 0 ||
                    r.Item.Name.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.Item.Path.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.Item.Source.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.Item.Signer.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.Item.Category.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0;
                r.Row.Visible = match;
                if (match) shown++;
            }
            if (_count != null) _count.Text = shown + " / " + _items.Count + " 项";
        }

        private void UpdateButtons()
        {
            bool can = _selected != null && !_selected.Protected && !_busy;
            if (_disable != null) _disable.Enabled = can;
            if (_delete != null) _delete.Enabled = can;
        }

        private void ConfirmAction(bool delete)
        {
            if (_selected == null) return;
            JunkItem it = _selected;
            Overlay ov = new Overlay();
            ov.Title = delete ? "删除启动项" : "禁用启动项";
            ov.Subtitle = it.Name + " · " + it.Category;
            ov.Items = new List<string>
            {
                "来源：" + it.Source,
                "路径：" + it.Path,
                "签名：" + (it.SignatureState.Length > 0 ? it.SignatureState + (it.Signer.Length > 0 ? " / " + it.Signer : "") : "未知"),
                delete ? "删除会直接移除注册表值/服务/任务/驱动，可能影响依赖它的软件。" :
                    "禁用不会删除文件：Run 值会移除，服务/驱动改 Start=disabled，计划任务改 Disabled，启动快捷方式改名。",
                "系统关键项已在列表中标记为保护，不能在此处删除。"
            };
            ov.PrimaryText = delete ? "确认删除" : "确认禁用";
            ov.Danger = delete;
            ov.SecondaryText = "取消";
            ov.Primary += delegate
            {
                ov.Parent.Controls.Remove(ov); ov.Dispose();
                bool ok = delete ? StartupManager.Delete(it, delegate (string m) { Log.Info(m); }) :
                    StartupManager.Disable(it, delegate (string m) { Log.Info(m); });
                BuildList();
                _selected = null;
                UpdateButtons();
                MessageBox.Show(ok ? (delete ? "已删除。" : "已禁用。") : "操作失败，详见日志。",
                    "CHESUN Uninstaller", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            };
            ov.Secondary += delegate { ov.Parent.Controls.Remove(ov); ov.Dispose(); };
            ov.Attach(this);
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
