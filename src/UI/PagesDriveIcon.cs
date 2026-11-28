using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading;
using System.Windows.Forms;

namespace MetroUninstaller
{
    /// <summary>磁盘图标管理：找出每个盘符被第三方塞进去的 DefaultIcon，恢复为系统默认。</summary>
    public class DriveIconPage : MetroPage
    {
        private class IconRow
        {
            public DriveIconInfo Item;
            public MetroRow Row;
        }

        private MetroSearch _search;
        private MetroButton _scan, _restore, _backup;
        private ScrollPanel _list;
        private Label _count, _empty, _note;
        private List<DriveIconInfo> _items = new List<DriveIconInfo>();
        private List<IconRow> _rows = new List<IconRow>();
        private DriveIconInfo _selected;
        private bool _busy;

        public DriveIconPage(MainForm main) : base(main)
        {
            PageTitle = "磁盘图标管理";
            PageSubtitle = "检查 C: / D: 等盘符的 DriveIcons\\DefaultIcon 是否被第三方改写";

            _search = new MetroSearch();
            _search.SetPlaceholder("搜索盘符、Hive、图标路径…");
            _search.QueryChanged += delegate { ApplyFilter(); };
            Controls.Add(_search);

            _scan = new MetroButton();
            _scan.Text = "扫描磁盘图标";
            _scan.Accent = true;
            _scan.FontSize = 10f;
            _scan.Click += delegate { StartScan(); };
            Controls.Add(_scan);

            _restore = new MetroButton();
            _restore.Text = "恢复默认";
            _restore.FontSize = 9.5f;
            _restore.Outline = true;
            _restore.Click += delegate { ConfirmRestore(); };
            Controls.Add(_restore);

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
            _empty.Text = "点击“扫描磁盘图标”，查看每个盘符有没有被写入自定义图标。";
            Controls.Add(_empty);

            _note = new Label();
            _note.AutoSize = false;
            _note.BackColor = Theme.Bg;
            _note.ForeColor = Theme.InkFaint;
            _note.Font = Theme.Text(8.5f);
            _note.TextAlign = ContentAlignment.MiddleLeft;
            _note.Text = "只处理 Explorer\\DriveIcons\\<盘符>，不动 HKCR\\Drive 全局项；删除前自动 reg export 备份。";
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
            _restore.SetBounds(_scan.Right + Theme.S(8), top, Theme.S(110), h);
            _backup.SetBounds(_restore.Right + Theme.S(8), top, Theme.S(110), h);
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
            _restore.Enabled = false;
            _empty.Visible = true;
            _empty.Text = "正在读取 DriveIcons / DefaultIcon…";
            _items = new List<DriveIconInfo>();
            BuildList();

            Thread t = new Thread(delegate ()
            {
                List<DriveIconInfo> result = null;
                try { result = DriveIconManager.Scan(delegate (string m) { Log.Info(m); }); }
                catch (Exception ex) { Log.Warn("磁盘图标扫描异常：" + ex.Message); }
                try
                {
                    if (IsHandleCreated && !IsDisposed)
                        BeginInvoke((MethodInvoker)delegate
                        {
                            _busy = false;
                            _scan.Text = "扫描磁盘图标";
                            _items = result ?? new List<DriveIconInfo>();
                            _selected = null;
                            BuildList();
                            UpdateButtons();
                        });
                }
                catch { }
            });
            t.IsBackground = true;
            t.Name = "driveicon-scanner";
            t.Start();
        }

        private void BuildList()
        {
            _list.SuspendLayout();
            _list.Controls.Clear();
            _rows.Clear();
            foreach (DriveIconInfo it in _items)
            {
                IconRow r = new IconRow();
                r.Item = it;
                r.Row = new MetroRow();
                r.Row.Title = it.Letter + "  " + it.Icon;
                r.Row.Subtitle = it.Hive + "  ·  " + it.Key + (it.Exists ? "" : "  ·  图标文件不存在") +
                    (it.Protected ? "  ·  全局/只读" : "");
                r.Row.Chip = it.Hive == "HKEY_LOCAL_MACHINE" ? "HKLM" : (it.Hive == "HKEY_CURRENT_USER" ? "HKCU" : "全局");
                r.Row.ChipColor = it.Protected ? Theme.Slate : (it.Risk >= 45 ? Theme.Orange : Theme.Accent);
                r.Row.RightText = it.Protected ? "只读" : it.RiskText;
                r.Row.IconColor = it.Protected ? Theme.Slate : Theme.Accent;
                r.Row.Initial = it.Letter.Length > 0 ? it.Letter.Substring(0, 1) : "?";
                r.Row.Height = Theme.S(76);
                r.Row.Data = it;
                r.Row.Click += delegate (object s, EventArgs e) { SelectItem(r); };
                _list.Controls.Add(r.Row);
                _rows.Add(r);
            }
            _list.ResumeLayout();
            ApplyFilter();
            _empty.Visible = _rows.Count == 0;
            if (_rows.Count == 0) _empty.Text = _busy ? "正在扫描…" : "没有发现自定义磁盘图标。";
            LayoutRows();
        }

        private void SelectItem(IconRow r)
        {
            foreach (IconRow x in _rows) x.Row.Selected = false;
            r.Row.Selected = true;
            _selected = r.Item;
            UpdateButtons();
        }

        private void ApplyFilter()
        {
            string q = _search.Query.ToLowerInvariant();
            int shown = 0;
            foreach (IconRow r in _rows)
            {
                bool match = q.Length == 0 ||
                    r.Item.Letter.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.Item.Hive.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.Item.Icon.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0 ||
                    r.Item.Key.ToLowerInvariant().IndexOf(q, StringComparison.Ordinal) >= 0;
                r.Row.Visible = match;
                if (match) shown++;
            }
            if (_count != null) _count.Text = shown + " / " + _items.Count + " 项";
        }

        private void UpdateButtons()
        {
            if (_restore != null) _restore.Enabled = _selected != null && !_selected.Protected && !_busy;
        }

        private void ConfirmRestore()
        {
            if (_selected == null) return;
            DriveIconInfo it = _selected;
            Overlay ov = new Overlay();
            ov.Title = "恢复磁盘默认图标";
            ov.Subtitle = it.Letter + " · " + it.Hive;
            ov.Items = new List<string>
            {
                "注册表：" + it.Key,
                "当前图标：" + it.Icon,
                "解析路径：" + it.Resolved + (it.Exists ? "" : "（文件不存在）"),
                "删除该盘符的 DefaultIcon 键后，资源管理器会回落到系统默认图标。",
                "会先 reg export 备份；重启资源管理器或重新登录后生效。"
            };
            ov.PrimaryText = "备份并恢复默认";
            ov.Danger = true;
            ov.SecondaryText = "取消";
            ov.Primary += delegate
            {
                ov.Parent.Controls.Remove(ov); ov.Dispose();
                bool ok = DriveIconManager.RestoreDefault(it, delegate (string m) { Log.Info(m); });
                _selected = null;
                BuildList();
                UpdateButtons();
                MessageBox.Show(ok ? "已恢复默认并备份。" : "恢复失败，详见日志。", "CHESUN Uninstaller",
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
