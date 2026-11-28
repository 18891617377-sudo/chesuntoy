using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading;
using System.Windows.Forms;

namespace MetroUninstaller
{
    /// <summary>右键菜单管理：列出全部 Shell 扩展与动词，备份后移除。</summary>
    public class ContextMenuPage : MetroPage
    {
        private class MenuRow
        {
            public ShellMenuItem Item;
            public MetroRow Row;
        }

        private MetroSearch _search;
        private MetroButton _scan, _remove, _backup;
        private ScrollPanel _list;
        private Label _count, _empty, _note;
        private List<ShellMenuItem> _items = new List<ShellMenuItem>();
        private List<MenuRow> _rows = new List<MenuRow>();
        private ShellMenuItem _selected;
        private bool _busy;

        public ContextMenuPage(MainForm main) : base(main)
        {
            PageTitle = "右键菜单管理";
            PageSubtitle = "Shell 扩展 · 文件/目录/桌面背景动词 · 备份后移除，支持系统级只读项";

            _search = new MetroSearch();
            _search.SetPlaceholder("搜索名称、CLSID、DLL/EXE 路径或签名…");
            _search.QueryChanged += delegate { ApplyFilter(); };
            Controls.Add(_search);

            _scan = new MetroButton();
            _scan.Text = "扫描右键菜单";
            _scan.Accent = true;
            _scan.FontSize = 10f;
            _scan.Click += delegate { StartScan(); };
            Controls.Add(_scan);

            _remove = new MetroButton();
            _remove.Text = "备份并移除";
            _remove.FontSize = 9.5f;
            _remove.Outline = true;
            _remove.Click += delegate { ConfirmRemove(); };
            Controls.Add(_remove);

            _backup = new MetroButton();
            _backup.Text = "备份目录";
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
            _empty.Text = "点击“扫描右键菜单”，列出资源管理器里所有第三方与系统 Shell 菜单项。";
            Controls.Add(_empty);

            _note = new Label();
            _note.AutoSize = false;
            _note.BackColor = Theme.Bg;
            _note.ForeColor = Theme.InkFaint;
            _note.Font = Theme.Text(8.5f);
            _note.TextAlign = ContentAlignment.MiddleLeft;
            _note.Text = "移除前自动 reg export 到 Backups；系统 System32/SystemWOW64 项标记为保护，不提供删除。";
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
            _scan.SetBounds(_search.Right + Theme.S(10), top, Theme.S(140), h);
            _remove.SetBounds(_scan.Right + Theme.S(8), top, Theme.S(120), h);
            _backup.SetBounds(_remove.Right + Theme.S(8), top, Theme.S(110), h);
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
            _remove.Enabled = false;
            _empty.Visible = true;
            _empty.Text = "正在枚举 ContextMenuHandlers 与 shell verb…";
            _items = new List<ShellMenuItem>();
            BuildList();

            Thread t = new Thread(delegate ()
            {
                List<ShellMenuItem> result = null;
                try { result = ShellMenuManager.Scan(delegate (string m) { Log.Info(m); }); }
                catch (Exception ex) { Log.Warn("右键菜单扫描异常：" + ex.Message); }
                try
                {
                    if (IsHandleCreated && !IsDisposed)
                        BeginInvoke((MethodInvoker)delegate
                        {
                            _busy = false;
                            _scan.Text = "扫描右键菜单";
                            _items = result ?? new List<ShellMenuItem>();
                            _selected = null;
                            BuildList();
                            UpdateButtons();
                        });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Name = "shellmenu-scanner";
            t.Start();
        }

        private void BuildList()
        {
            _list.SuspendLayout();
            _list.Controls.Clear();
            _rows.Clear();
            foreach (ShellMenuItem it in _items)
            {
                MenuRow r = new MenuRow();
                r.Item = it;
                r.Row = new MetroRow();
                r.Row.Title = it.Name;
                r.Row.Subtitle = it.Kind + " · " + it.Root + (it.Path.Length > 0 ? "  ·  " + it.Path : "") +
                    (it.Protected ? "  ·  系统保护项" : "");
                r.Row.Chip = it.Kind;
                r.Row.ChipColor = it.Protected ? Theme.Slate : (it.Risk >= 45 ? Theme.Orange : Theme.Accent);
                r.Row.RightText = it.Protected ? "保护" : it.RiskText;
                r.Row.IconColor = it.Protected ? Theme.Slate : (it.Risk >= 45 ? Theme.Orange : Theme.Accent);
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
            if (_rows.Count == 0) _empty.Text = _busy ? "正在扫描…" : "没有扫描结果。点击“扫描右键菜单”。";
            LayoutRows();
        }

        private void SelectItem(MenuRow r)
        {
            foreach (MenuRow x in _rows) x.Row.Selected = false;
            r.Row.Selected = true;
            _selected = r.Item;
            UpdateButtons();
        }

        private void ApplyFilter()
        {
            string q = _search.Query.ToLowerInvariant();
            int shown = 0;
            foreach (MenuRow r in _rows)
            {
                bool match = q.Length == 0 ||
                    r.Item.Name.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.Item.Path.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.Item.Clsid.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.Item.Root.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0;
                r.Row.Visible = match;
                if (match) shown++;
            }
            if (_count != null) _count.Text = shown + " / " + _items.Count + " 项";
        }

        private void UpdateButtons()
        {
            if (_remove != null) _remove.Enabled = _selected != null && !_selected.Protected && !_busy;
        }

        private void ConfirmRemove()
        {
            if (_selected == null) return;
            ShellMenuItem it = _selected;
            Overlay ov = new Overlay();
            ov.Title = "移除右键菜单";
            ov.Subtitle = it.Name + " · " + it.Kind;
            ov.Items = new List<string>
            {
                "注册表：" + it.Key,
                "CLSID：" + (it.Clsid.Length > 0 ? it.Clsid : "—"),
                "目标：" + (it.Path.Length > 0 ? it.Path : "—"),
                "签名：" + it.SignatureState + (it.Signer.Length > 0 ? " / " + it.Signer : ""),
                "删除前会自动导出 .reg 备份；可在备份目录手工恢复。"
            };
            ov.PrimaryText = "备份并移除";
            ov.Danger = true;
            ov.SecondaryText = "取消";
            ov.Primary += delegate
            {
                ov.Parent.Controls.Remove(ov); ov.Dispose();
                bool ok = ShellMenuManager.Remove(it, delegate (string m) { Log.Info(m); });
                _selected = null;
                BuildList();
                UpdateButtons();
                MessageBox.Show(ok ? "已移除并备份。" : "移除失败，详见日志。", "CHESUN Uninstaller",
                    MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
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
