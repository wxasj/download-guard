using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Windows.Forms;
using DlGuard.Core;

namespace DlGuard.Agent
{
    internal static class UiUtil
    {
        public static Color C(string hex)
        {
            return ColorTranslator.FromHtml(hex);
        }

        public static Font F(float size, FontStyle style)
        {
            return new Font("Microsoft YaHei UI", size, style, GraphicsUnit.Point);
        }

        public static GraphicsPath Rounded(Rectangle bounds, int radius)
        {
            int d = radius * 2;
            GraphicsPath path = new GraphicsPath();
            path.AddArc(bounds.Left, bounds.Top, d, d, 180, 90);
            path.AddArc(bounds.Right - d, bounds.Top, d, d, 270, 90);
            path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
            path.AddArc(bounds.Left, bounds.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        public static Button Button(string text, Color fore, Color back, Color border, int width)
        {
            Button b = new Button();
            b.Text = text;
            b.Font = F(9.5f, FontStyle.Bold);
            b.ForeColor = fore;
            b.BackColor = back;
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderColor = border;
            b.FlatAppearance.BorderSize = 1;
            b.FlatAppearance.MouseOverBackColor = Color.FromArgb(
                Math.Max(0, back.R - 4), Math.Max(0, back.G - 4), Math.Max(0, back.B - 4));
            b.Size = new Size(width, 40);
            b.Cursor = Cursors.Hand;
            b.UseVisualStyleBackColor = false;
            return b;
        }

        public static void Place(Control c, int x, int y)
        {
            c.Location = new Point(x, y);
        }
    }

    internal class GradientHeader : Panel
    {
        public GradientHeader()
        {
            DoubleBuffered = true;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            using (LinearGradientBrush brush = new LinearGradientBrush(
                ClientRectangle, UiUtil.C("#115E59"), UiUtil.C("#0F766E"), 0f))
            {
                e.Graphics.FillRectangle(brush, ClientRectangle);
            }
            base.OnPaint(e);
        }
    }

    internal class ChipLabel : Label
    {
        public Color ChipBack = UiUtil.C("#FEF1F0");
        public Color ChipBorder = UiUtil.C("#B42318");
        public Color ChipFore = UiUtil.C("#B42318");

        public ChipLabel()
        {
            BackColor = Color.Transparent;
            TextAlign = ContentAlignment.MiddleCenter;
            Font = UiUtil.F(9f, FontStyle.Bold);
            ForeColor = ChipFore;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle r = new Rectangle(0, 0, Width - 1, Height - 1);
            using (GraphicsPath path = UiUtil.Rounded(r, 10))
            using (SolidBrush fill = new SolidBrush(ChipBack))
            using (Pen pen = new Pen(ChipBorder, 1.2f))
            {
                e.Graphics.FillPath(fill, path);
                e.Graphics.DrawPath(pen, path);
            }
            TextRenderer.DrawText(e.Graphics, Text, Font, r, ChipFore,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        }
    }

    public class RiskCardForm : Form
    {
        private readonly DownloadRecord _record;
        private readonly DownloadManager _manager;
        private readonly AgentUi _ui;
        private Label _error;
        private Button _detailsButton;
        private Button _keepButton;
        private Button _deleteButton;
        private Label _progressNote;

        public bool PreviewMode { get; set; }

        public string RecordId
        {
            get { return _record == null ? "" : _record.Id; }
        }

        protected override bool ShowWithoutActivation
        {
            get { return true; }
        }

        public RiskCardForm(DownloadRecord record, DownloadManager manager, AgentUi ui)
        {
            _record = record;
            _manager = manager;
            _ui = ui;
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            TopMost = true;
            BackColor = Color.White;
            ClientSize = new Size(560, 448);
            StartPosition = FormStartPosition.Manual;
            AutoScaleMode = AutoScaleMode.Dpi;
            Font = UiUtil.F(9f, FontStyle.Regular);
            DoubleBuffered = true;
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint, true);
            BuildUi();
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            using (GraphicsPath path = UiUtil.Rounded(new Rectangle(0, 0, Width, Height), 18))
            {
                Region = new Region(path);
            }
            if (PreviewMode) return;
            Rectangle area = Screen.FromPoint(Cursor.Position).WorkingArea;
            Location = new Point(area.Right - Width - 16, area.Bottom - Height - 16);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using (GraphicsPath path = UiUtil.Rounded(new Rectangle(0, 0, Width - 1, Height - 1), 18))
            using (Pen pen = new Pen(UiUtil.C("#D8E2EA"), 1))
            {
                e.Graphics.DrawPath(pen, path);
            }
        }

        private void BuildUi()
        {
            GradientHeader header = new GradientHeader();
            header.SetBounds(0, 0, ClientSize.Width, 84);
            Controls.Add(header);

            PictureBox logo = new PictureBox();
            logo.BackColor = Color.Transparent;
            logo.SetBounds(24, 20, 44, 44);
            string logoPath = Path.Combine(Tool.BaseDir(), "assets", "logo.png");
            string iconPath = Path.Combine(Tool.BaseDir(), "assets", "dlguard.ico");
            try
            {
                if (File.Exists(logoPath))
                {
                    logo.Image = Image.FromFile(logoPath);
                }
                else if (File.Exists(iconPath))
                {
                    using (Icon icon = new Icon(iconPath, 44, 44)) logo.Image = icon.ToBitmap();
                }
            }
            catch { }
            logo.SizeMode = PictureBoxSizeMode.Zoom;
            header.Controls.Add(logo);

            Label title = MakeLabel("下载安全防护", 12.5f, FontStyle.Bold, Color.White, 250, 22);
            title.Location = new Point(78, 18);
            header.Controls.Add(title);

            Label subtitle = MakeLabel("Download Guard · 下载开始时已介入分析", 8.2f, FontStyle.Regular,
                UiUtil.C("#CFFAFE"), 390, 20);
            subtitle.Location = new Point(79, 48);
            header.Controls.Add(subtitle);

            Label close = MakeLabel("×", 15f, FontStyle.Regular, Color.White, 24, 26);
            close.TextAlign = ContentAlignment.MiddleCenter;
            close.Location = new Point(520, 16);
            close.Cursor = Cursors.Hand;
            close.Click += delegate { Dismiss(); };
            header.Controls.Add(close);

            ChipLabel chip = new ChipLabel();
            chip.Text = RiskText.Of(_record.Risk);
            chip.ChipBack = _record.Risk == RiskLevel.KnownPup ? UiUtil.C("#FBE9E7") : UiUtil.C("#FEF1F0");
            chip.ChipBorder = _record.Risk == RiskLevel.KnownPup ? UiUtil.C("#7A271A") : UiUtil.C("#B42318");
            chip.ChipFore = chip.ChipBorder;
            chip.SetBounds(24, 102, 88, 28);
            Controls.Add(chip);

            int reasonCount = _record.Reasons == null ? 0 : Math.Min(3, _record.Reasons.Count);
            Label summary = MakeLabel(
                "发现 " + reasonCount + " 项风险  ·  " + (_record.Final ? "已完成分析" : "分析中/临时判定"),
                9.2f, FontStyle.Bold, chip.ChipFore, 430, 26);
            summary.Location = new Point(122, 103);
            Controls.Add(summary);

            Label file = MakeLabel(DisplayName(), 13.2f, FontStyle.Bold, UiUtil.C("#17263A"), 512, 28);
            file.AutoEllipsis = true;
            file.Location = new Point(24, 138);
            Controls.Add(file);

            Label source = MakeLabel(SourceLine(), 8.2f, FontStyle.Regular, UiUtil.C("#52677B"), 512, 20);
            source.AutoEllipsis = true;
            source.Location = new Point(24, 169);
            Controls.Add(source);

            Panel line = new Panel();
            line.BackColor = UiUtil.C("#E5EDF2");
            line.SetBounds(24, 194, 512, 1);
            Controls.Add(line);

            for (int i = 0; i < reasonCount; i++)
            {
                Label reason = MakeLabel((i + 1) + ". " + _record.Reasons[i], 9.1f, FontStyle.Regular,
                    UiUtil.C("#334155"), 500, 32);
                reason.AutoEllipsis = true;
                reason.Location = new Point(24, 206 + i * 38);
                Controls.Add(reason);
            }

            _progressNote = MakeLabel("在你选择前，文件不会被删除，也不会被阻止下载。", 8.1f,
                FontStyle.Regular, UiUtil.C("#7B8EA1"), 500, 20);
            _progressNote.Location = new Point(24, 324);
            Controls.Add(_progressNote);

            _detailsButton = UiUtil.Button("查看详情", Color.White, UiUtil.C("#0F766E"), UiUtil.C("#0F766E"), 152);
            _detailsButton.Location = new Point(24, 354);
            _detailsButton.Click += delegate { ShowDetails(); };
            Controls.Add(_detailsButton);

            _keepButton = UiUtil.Button("仍然保留", UiUtil.C("#475569"), Color.White, UiUtil.C("#94A3B8"), 136);
            _keepButton.Location = new Point(188, 354);
            _keepButton.Click += delegate { Keep(); };
            Controls.Add(_keepButton);

            _deleteButton = UiUtil.Button("拦截并删除", UiUtil.C("#B42318"), Color.White, UiUtil.C("#B42318"), 200);
            _deleteButton.Location = new Point(336, 354);
            _deleteButton.Click += delegate { Delete(); };
            Controls.Add(_deleteButton);

            _error = MakeLabel("", 8.0f, FontStyle.Regular, UiUtil.C("#B42318"), 512, 20);
            _error.Location = new Point(24, 401);
            Controls.Add(_error);

            Label footer = MakeLabel("你拥有最终决定权  ·  无静默阻止  ·  无强制删除", 8.2f,
                FontStyle.Bold, UiUtil.C("#115E59"), 500, 20);
            footer.Location = new Point(24, 420);
            Controls.Add(footer);

            ActiveControl = _detailsButton;
        }

        private string DisplayName()
        {
            if (!string.IsNullOrWhiteSpace(_record.ProductName)) return _record.ProductName;
            return Tool.SanitizeFileName(_record.FileName);
        }

        private string SourceLine()
        {
            string domain = "未知来源";
            try
            {
                string url = string.IsNullOrEmpty(_record.FinalUrl) ? _record.Url : _record.FinalUrl;
                Uri uri;
                if (Uri.TryCreate(url, UriKind.Absolute, out uri)) domain = uri.Host;
            }
            catch { }
            string size = "";
            if (_record.TotalBytes > 0) size = "  ·  " + FormatBytes(_record.TotalBytes);
            string progress = _record.Complete ? "已完成" : "下载中";
            return "来源：" + domain + size + "  ·  " + progress;
        }

        private static SignatureState ParseSignature(string status)
        {
            try { return (SignatureState)Enum.Parse(typeof(SignatureState), status ?? "NotChecked", true); }
            catch { return SignatureState.NotChecked; }
        }

        private static string FormatBytes(long b)
        {
            if (b >= 1024L * 1024L * 1024L) return (b / 1024.0 / 1024.0 / 1024.0).ToString("0.0") + " GB";
            if (b >= 1024L * 1024L) return (b / 1024.0 / 1024.0).ToString("0.0") + " MB";
            if (b >= 1024L) return (b / 1024.0).ToString("0") + " KB";
            return b + " B";
        }

        private Label MakeLabel(string text, float size, FontStyle style, Color color, int width, int height)
        {
            Label l = new Label();
            l.Text = text ?? "";
            l.Font = UiUtil.F(size, style);
            l.ForeColor = color;
            l.BackColor = Color.Transparent;
            l.AutoSize = false;
            l.Size = new Size(width, height);
            l.TextAlign = ContentAlignment.MiddleLeft;
            return l;
        }

        private void ShowDetails()
        {
            using (DetailsForm details = new DetailsForm(_record))
            {
                details.ShowDialog(this);
            }
        }

        private void Keep()
        {
            _manager.Keep(_record);
            Close();
        }

        private void Dismiss()
        {
            _manager.Dismiss(_record);
            Close();
        }

        private void Delete()
        {
            _detailsButton.Enabled = false;
            _keepButton.Enabled = false;
            _deleteButton.Enabled = false;
            _deleteButton.Text = "正在处理...";
            _error.ForeColor = UiUtil.C("#52677B");
            _error.Text = "正在取消下载并校验文件身份，请稍候…";
            _manager.DeleteAsync(_record, delegate(bool ok, string message)
            {
                if (IsDisposed) return;
                try
                {
                    BeginInvoke((Action)delegate
                    {
                        if (IsDisposed) return;
                        if (ok)
                        {
                            Close();
                        }
                        else
                        {
                            _error.ForeColor = UiUtil.C("#B42318");
                            _error.Text = message;
                            _detailsButton.Enabled = true;
                            _keepButton.Enabled = true;
                            _deleteButton.Enabled = true;
                            _deleteButton.Text = "拦截并删除";
                        }
                    });
                }
                catch { }
            });
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            base.OnFormClosed(e);
            if (_ui != null) _ui.NotifyCardClosed(this);
        }
    }

    public class DetailsForm : Form
    {
        private readonly DownloadRecord _record;

        public DetailsForm(DownloadRecord record)
        {
            _record = record;
            Text = "Download Guard - 风险详情";
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Color.White;
            ClientSize = new Size(680, 600);
            Font = UiUtil.F(9f, FontStyle.Regular);
            BuildUi();
        }

        private void BuildUi()
        {
            GradientHeader header = new GradientHeader();
            header.SetBounds(0, 0, ClientSize.Width, 76);
            Controls.Add(header);
            Label title = new Label();
            title.Text = "风险详情";
            title.Font = UiUtil.F(14f, FontStyle.Bold);
            title.ForeColor = Color.White;
            title.BackColor = Color.Transparent;
            title.SetBounds(24, 22, 300, 32);
            header.Controls.Add(title);

            ChipLabel chip = new ChipLabel();
            chip.Text = RiskText.Of(_record.Risk);
            chip.ChipBack = UiUtil.C("#FEF1F0");
            chip.ChipBorder = UiUtil.C("#B42318");
            chip.ChipFore = UiUtil.C("#B42318");
            chip.SetBounds(24, 94, 88, 28);
            Controls.Add(chip);

            Label name = LabelAt(DisplayName(), 12.5f, FontStyle.Bold, UiUtil.C("#17263A"), 24, 132, 600, 28);
            Controls.Add(name);
            Label sub = LabelAt("置信度：" + ConfidenceText(_record.Confidence) + "  ·  详情只读，不提供删除快捷键",
                8.2f, FontStyle.Regular, UiUtil.C("#52677B"), 24, 164, 620, 22);
            Controls.Add(sub);

            string meta = "文件：" + Tool.ShortPath(_record.CurrentPath ?? _record.SuggestedPath ?? "未定位", 95) + "\n" +
                          "来源：" + (_record.FinalUrl ?? _record.Url ?? "未知") + "\n" +
                          "签名：" + RiskText.Signature(ParseSignature(_record.SignatureStatus)) +
                          (string.IsNullOrEmpty(_record.Signer) ? "" : "  ·  " + _record.Signer) + "\n" +
                          "SHA-256：" + (string.IsNullOrEmpty(_record.Hash) ? "文件完整后计算" : _record.Hash) + "\n" +
                          "产品名：" + (string.IsNullOrEmpty(_record.ProductName) ? "—" : _record.ProductName);
            TextBox metaBox = new TextBox();
            metaBox.Multiline = true;
            metaBox.ReadOnly = true;
            metaBox.BorderStyle = BorderStyle.FixedSingle;
            metaBox.BackColor = UiUtil.C("#F8FAFC");
            metaBox.ForeColor = UiUtil.C("#334155");
            metaBox.Font = UiUtil.F(8.5f, FontStyle.Regular);
            metaBox.Text = meta;
            metaBox.SetBounds(24, 196, 632, 100);
            Controls.Add(metaBox);

            Label evidenceTitle = LabelAt("判定依据", 9.2f, FontStyle.Bold, UiUtil.C("#0F766E"), 24, 310, 200, 22);
            Controls.Add(evidenceTitle);

            ListView list = new ListView();
            list.View = View.Details;
            list.FullRowSelect = true;
            list.GridLines = false;
            list.HeaderStyle = ColumnHeaderStyle.Nonclickable;
            list.Font = UiUtil.F(8.4f, FontStyle.Regular);
            list.Columns.Add("证据", 400);
            list.Columns.Add("规则", 150);
            list.Columns.Add("权重", 60);
            list.SetBounds(24, 336, 632, 168);
            if (_record.Evidences != null && _record.Evidences.Count > 0)
            {
                foreach (Evidence ev in _record.Evidences)
                {
                    ListViewItem item = new ListViewItem(string.IsNullOrEmpty(ev.Title) ? ev.Detail : ev.Title);
                    item.SubItems.Add(ev.RuleId ?? "");
                    item.SubItems.Add(Math.Round(ev.Weight).ToString());
                    list.Items.Add(item);
                }
            }
            else
            {
                foreach (string reason in _record.Reasons ?? new List<string>())
                {
                    ListViewItem item = new ListViewItem(reason);
                    item.SubItems.Add("—");
                    item.SubItems.Add("—");
                    list.Items.Add(item);
                }
            }
            Controls.Add(list);

            Label note = LabelAt("详情窗口只展示证据，不提供删除快捷键。删除必须在风险卡片中由你确认。",
                8.2f, FontStyle.Regular, UiUtil.C("#7B8EA1"), 24, 512, 632, 20);
            Controls.Add(note);

            Button folder = UiUtil.Button("打开所在文件夹", UiUtil.C("#0F766E"), Color.White, UiUtil.C("#0F766E"), 150);
            folder.Location = new Point(24, 546);
            folder.Click += delegate { OpenFolder(); };
            Controls.Add(folder);

            Button copy = UiUtil.Button("复制指纹", UiUtil.C("#475569"), Color.White, UiUtil.C("#94A3B8"), 110);
            copy.Location = new Point(186, 546);
            copy.Click += delegate { CopyHash(); };
            Controls.Add(copy);

            Button close = UiUtil.Button("关闭", Color.White, UiUtil.C("#115E59"), UiUtil.C("#115E59"), 100);
            close.Location = new Point(556, 546);
            close.Click += delegate { Close(); };
            Controls.Add(close);
        }

        private string DisplayName()
        {
            return string.IsNullOrWhiteSpace(_record.ProductName) ? _record.FileName : _record.ProductName;
        }

        private static string ConfidenceText(string c)
        {
            if (c == "high") return "高";
            if (c == "medium") return "中";
            return "低";
        }

        private static SignatureState ParseSignature(string status)
        {
            try { return (SignatureState)Enum.Parse(typeof(SignatureState), status ?? "NotChecked", true); }
            catch { return SignatureState.NotChecked; }
        }

        private static Label LabelAt(string text, float size, FontStyle style, Color color, int x, int y, int w, int h)
        {
            Label l = new Label();
            l.Text = text ?? "";
            l.Font = UiUtil.F(size, style);
            l.ForeColor = color;
            l.AutoSize = false;
            l.SetBounds(x, y, w, h);
            return l;
        }

        private void OpenFolder()
        {
            try
            {
                string path = _record.CurrentPath;
                if (string.IsNullOrEmpty(path) || !File.Exists(path))
                {
                    MessageBox.Show(this, "尚未定位到本地文件。", "Download Guard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                Process.Start("explorer.exe", "/select,\"" + path + "\"");
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Download Guard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void CopyHash()
        {
            if (string.IsNullOrEmpty(_record.Hash))
            {
                MessageBox.Show(this, "完整哈希尚未计算。", "Download Guard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            try { Clipboard.SetText(_record.Hash); }
            catch { }
        }
    }

    public class HistoryForm : Form
    {
        private readonly RecordStore _store;
        private readonly AgentUi _ui;
        private readonly ListView _list;

        public HistoryForm(RecordStore store, AgentUi ui)
        {
            _store = store;
            _ui = ui;
            Text = "Download Guard - 处理中心";
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.White;
            ClientSize = new Size(800, 520);
            Font = UiUtil.F(9f, FontStyle.Regular);
            MinimumSize = new Size(700, 420);

            GradientHeader header = new GradientHeader();
            header.SetBounds(0, 0, ClientSize.Width, 72);
            header.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(header);
            Label title = new Label();
            title.Text = "处理中心";
            title.Font = UiUtil.F(14f, FontStyle.Bold);
            title.ForeColor = Color.White;
            title.BackColor = Color.Transparent;
            title.SetBounds(24, 20, 300, 32);
            header.Controls.Add(title);

            _list = new ListView();
            _list.View = View.Details;
            _list.FullRowSelect = true;
            _list.GridLines = false;
            _list.Font = UiUtil.F(8.6f, FontStyle.Regular);
            _list.Columns.Add("时间", 130);
            _list.Columns.Add("文件", 300);
            _list.Columns.Add("等级", 100);
            _list.Columns.Add("状态", 180);
            _list.SetBounds(20, 92, 760, 340);
            _list.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
            _list.DoubleClick += delegate { OpenSelected(); };
            Controls.Add(_list);

            Button refresh = UiUtil.Button("刷新", UiUtil.C("#0F766E"), Color.White, UiUtil.C("#0F766E"), 100);
            refresh.Location = new Point(20, 448);
            refresh.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;
            refresh.Click += delegate { Reload(); };
            Controls.Add(refresh);

            Button details = UiUtil.Button("查看详情", UiUtil.C("#475569"), Color.White, UiUtil.C("#94A3B8"), 120);
            details.Location = new Point(132, 448);
            details.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;
            details.Click += delegate { OpenSelected(); };
            Controls.Add(details);

            Button close = UiUtil.Button("关闭", Color.White, UiUtil.C("#115E59"), UiUtil.C("#115E59"), 100);
            close.Location = new Point(680, 448);
            close.Anchor = AnchorStyles.Bottom | AnchorStyles.Right;
            close.Click += delegate { Close(); };
            Controls.Add(close);

            Reload();
        }

        public void Reload()
        {
            if (_list.IsDisposed) return;
            _list.BeginUpdate();
            _list.Items.Clear();
            foreach (DownloadRecord record in _store.All())
            {
                ListViewItem item = new ListViewItem(Tool.LocalTime(record.CreatedAt));
                item.SubItems.Add(record.FileName ?? "");
                item.SubItems.Add(RiskText.Of(record.Risk));
                item.SubItems.Add(StatusText(record));
                item.Tag = record;
                if (record.Risk == RiskLevel.High || record.Risk == RiskLevel.KnownPup)
                    item.ForeColor = UiUtil.C("#B42318");
                _list.Items.Add(item);
            }
            _list.EndUpdate();
        }

        private static string StatusText(DownloadRecord record)
        {
            if (record.Deleted) return "已删除";
            if (record.Decision == "keep") return "用户保留";
            if (record.Decision == "dismissed") return "已收起";
            if (!record.Final) return "分析中";
            return "待处理";
        }

        private void OpenSelected()
        {
            if (_list.SelectedItems.Count == 0) return;
            DownloadRecord record = _list.SelectedItems[0].Tag as DownloadRecord;
            if (record != null && _ui != null) _ui.ShowDetails(record);
        }
    }

    public class AgentUi : ApplicationContext, IUserInterface
    {
        private readonly AgentRuntime _runtime;
        private readonly NotifyIcon _notify;
        private readonly Form _hidden;
        private readonly Queue<DownloadRecord> _queue = new Queue<DownloadRecord>();
        private RiskCardForm _card;
        private HistoryForm _history;

        public AgentUi(AgentRuntime runtime)
        {
            _runtime = runtime;
            _hidden = new Form();
            _hidden.FormBorderStyle = FormBorderStyle.None;
            _hidden.ShowInTaskbar = false;
            _hidden.StartPosition = FormStartPosition.Manual;
            _hidden.Location = new Point(-32000, -32000);
            _hidden.Size = new Size(1, 1);
            _hidden.Show();
            _hidden.Hide();

            Icon icon = SystemIcons.Shield;
            try
            {
                string iconPath = Path.Combine(Tool.BaseDir(), "assets", "dlguard.ico");
                if (File.Exists(iconPath)) icon = new Icon(iconPath);
            }
            catch { }

            _notify = new NotifyIcon();
            _notify.Icon = icon;
            _notify.Visible = true;
            _notify.Text = "Download Guard · 防护运行中";
            _notify.DoubleClick += delegate { ShowHistory(); };

            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Items.Add("打开处理中心", null, delegate { ShowHistory(); });
            menu.Items.Add("查看最近提示", null, delegate { ShowLatest(); });
            menu.Items.Add("打开日志目录", null, delegate { OpenLogs(); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("退出 Download Guard", null, delegate { ExitApp(); });
            _notify.ContextMenuStrip = menu;
        }

        public void Post(Action action)
        {
            try
            {
                if (_hidden.IsHandleCreated)
                    _hidden.BeginInvoke(action);
                else
                    action();
            }
            catch { }
        }

        public void ShowPrompt(DownloadRecord record)
        {
            Post(delegate
            {
                if (record == null || record.Deleted) return;
                if (record.Decision == "keep" || record.Decision == "delete") return;
                if (_queue.Any(x => x.Id == record.Id)) return;
                if (_card != null && _card.Visible && _card.RecordId == record.Id) return;
                _queue.Enqueue(record);
                ShowNextCard();
            });
        }

        public void ClosePrompt(DownloadRecord record)
        {
            Post(delegate
            {
                if (record == null) return;
                if (_card != null && _card.RecordId == record.Id)
                {
                    _card.Close();
                }
                List<DownloadRecord> keep = new List<DownloadRecord>();
                while (_queue.Count > 0)
                {
                    DownloadRecord r = _queue.Dequeue();
                    if (r.Id != record.Id) keep.Add(r);
                }
                foreach (DownloadRecord r in keep) _queue.Enqueue(r);
            });
        }

        private void ShowNextCard()
        {
            if (_card != null && _card.Visible) return;
            while (_queue.Count > 0)
            {
                DownloadRecord record = _queue.Dequeue();
                if (record.Deleted || record.Decision == "keep" || record.Decision == "delete") continue;
                _card = new RiskCardForm(record, _runtime.Manager, this);
                _card.Show();
                _notify.Text = "Download Guard · 发现" + RiskText.Of(record.Risk) + "下载";
                return;
            }
            _notify.Text = "Download Guard · 防护运行中";
        }

        public void NotifyCardClosed(RiskCardForm card)        {
            Post(delegate
            {
                if (_card == card) _card = null;
                ShowNextCard();
            });
        }

        public void ShowDetails(DownloadRecord record)
        {
            if (record == null) return;
            Post(delegate
            {
                DetailsForm form = new DetailsForm(record);
                if (_card != null && _card.Visible) form.ShowDialog(_card);
                else form.ShowDialog();
            });
        }

        public void ShowHistory()
        {
            Post(delegate
            {
                if (_history != null && !_history.IsDisposed)
                {
                    _history.Reload();
                    _history.Activate();
                    return;
                }
                _history = new HistoryForm(_runtime.Store, this);
                _history.FormClosed += delegate { _history = null; };
                _history.Show();
            });
        }

        private void ShowLatest()
        {
            DownloadRecord latest = _runtime.Store.All().FirstOrDefault(x =>
                (x.Risk == RiskLevel.High || x.Risk == RiskLevel.KnownPup) && x.Pending);
            if (latest != null) ShowPrompt(latest);
            else ShowHistory();
        }

        public void RefreshHistory()
        {
            Post(delegate
            {
                if (_history != null && !_history.IsDisposed) _history.Reload();
            });
        }

        public void ShowError(string message)
        {
            Post(delegate
            {
                MessageBox.Show(message, "Download Guard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            });
        }

        public void SetStatus(string status)
        {
            Post(delegate
            {
                string text = "Download Guard · " + (status ?? "");
                if (text.Length > 63) text = text.Substring(0, 60) + "...";
                _notify.Text = text;
            });
        }

        private void OpenLogs()
        {
            try { Process.Start("explorer.exe", "\"" + Tool.LogDir() + "\""); }
            catch { }
        }

        private void ExitApp()
        {
            try { _notify.Visible = false; _notify.Dispose(); } catch { }
            try { _runtime.Stop(); } catch { }
            ExitThread();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                try { if (_notify != null) _notify.Dispose(); } catch { }
                try { if (_hidden != null) _hidden.Dispose(); } catch { }
            }
            base.Dispose(disposing);
        }
    }
}
