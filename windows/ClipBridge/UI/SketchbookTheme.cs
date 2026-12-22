using System.ComponentModel;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace ClipBridge.UI;

internal static class SketchbookTheme
{
    public static readonly Color PaperBg = Color.FromArgb(250, 246, 238);       // #FAF6EE
    public static readonly Color CardBg = Color.FromArgb(255, 253, 248);        // #FFFDF8
    public static readonly Color LogBg = Color.FromArgb(252, 249, 242);         // #FCF9F2
    public static readonly Color Ink = Color.FromArgb(36, 41, 47);              // #24292F
    public static readonly Color MutedInk = Color.FromArgb(95, 107, 122);       // #5F6B7A
    public static readonly Color Shadow = Color.FromArgb(214, 207, 194);        // #D6CFC2
    public static readonly Color AccentOrange = Color.FromArgb(230, 100, 36);   // #E66424
    public static readonly Color AccentTeal = Color.FromArgb(15, 118, 110);     // #0F766E
    public static readonly Color AccentGreen = Color.FromArgb(16, 185, 129);    // #10B981
    public static readonly Color AccentAmber = Color.FromArgb(180, 83, 9);      // #B45309
    public static readonly Color SoftPillBg = Color.FromArgb(243, 236, 224);    // #F3ECE0

    public static void StylePrimaryButton(Button btn)
    {
        btn.FlatStyle = FlatStyle.Flat;
        btn.FlatAppearance.BorderColor = Ink;
        btn.FlatAppearance.BorderSize = 2;
        btn.FlatAppearance.MouseOverBackColor = Color.FromArgb(214, 88, 26);
        btn.BackColor = AccentOrange;
        btn.ForeColor = Color.White;
        btn.Font = new Font("Segoe UI", 9.2f, FontStyle.Bold);
        btn.Cursor = Cursors.Hand;
    }

    public static void StyleSecondaryButton(Button btn)
    {
        btn.FlatStyle = FlatStyle.Flat;
        btn.FlatAppearance.BorderColor = Ink;
        btn.FlatAppearance.BorderSize = 1;
        btn.FlatAppearance.MouseOverBackColor = SoftPillBg;
        btn.BackColor = CardBg;
        btn.ForeColor = Ink;
        btn.Font = new Font("Segoe UI", 9.0f, FontStyle.Regular);
        btn.Cursor = Cursors.Hand;
    }

    public static void StylePillButton(Button btn)
    {
        btn.FlatStyle = FlatStyle.Flat;
        btn.FlatAppearance.BorderColor = Ink;
        btn.FlatAppearance.BorderSize = 2;
        btn.FlatAppearance.MouseOverBackColor = SoftPillBg;
        btn.BackColor = CardBg;
        btn.ForeColor = Ink;
        btn.Font = new Font("Segoe UI", 8.8f, FontStyle.Bold);
        btn.Cursor = Cursors.Hand;
    }

    public static Icon CreateTrayIcon(bool active)
    {
        using var bmp = new Bitmap(32, 32);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Color.Transparent);

        // Offset sketchbook shadow
        using var shadowBrush = new SolidBrush(Shadow);
        FillRoundedRect(g, shadowBrush, new Rectangle(5, 5, 24, 24), 6);

        // Warm sketch card base
        using var cardBrush = new SolidBrush(CardBg);
        FillRoundedRect(g, cardBrush, new Rectangle(3, 3, 24, 24), 6);

        // Ink border
        using var inkPen = new Pen(Ink, 2.2f);
        DrawRoundedRect(g, inkPen, new Rectangle(3, 3, 24, 24), 6);

        // Hand-drawn clipboard bridge emblem (two linked strokes)
        using var bridgePen = new Pen(active ? AccentTeal : Ink, 2.2f)
        {
            StartCap = LineCap.Round,
            EndCap = LineCap.Round
        };
        g.DrawArc(bridgePen, 8, 10, 14, 12, 195, 150);
        g.DrawLine(bridgePen, 10, 19, 20, 19);

        // Status ink dot (top-right inside badge)
        using var dotBrush = new SolidBrush(active ? AccentGreen : AccentOrange);
        g.FillEllipse(dotBrush, 19, 6, 6, 6);
        using var dotPen = new Pen(Ink, 1.2f);
        g.DrawEllipse(dotPen, 19, 6, 6, 6);

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var tempIcon = Icon.FromHandle(hIcon);
            return (Icon)tempIcon.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    public static GraphicsPath CreateRoundedRectPath(Rectangle bounds, int radius)
    {
        int d = radius * 2;
        var path = new GraphicsPath();
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    private static void FillRoundedRect(Graphics g, Brush brush, Rectangle rect, int radius)
    {
        using var path = CreateRoundedRectPath(rect, radius);
        g.FillPath(brush, path);
    }

    private static void DrawRoundedRect(Graphics g, Pen pen, Rectangle rect, int radius)
    {
        using var path = CreateRoundedRectPath(rect, radius);
        g.DrawPath(pen, path);
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);
}

internal sealed class SketchCardPanel : Panel
{
    private readonly Label titleLabel = new();
    public Panel ContentPanel { get; } = new();

    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public string CardTitle
    {
        get => titleLabel.Text;
        set => titleLabel.Text = value;
    }

    public SketchCardPanel(string title)
    {
        DoubleBuffered = true;
        Dock = DockStyle.Fill;
        BackColor = Color.Transparent;
        Padding = new Padding(12, 10, 15, 15);

        titleLabel.Text = title;
        titleLabel.AutoSize = true;
        titleLabel.Dock = DockStyle.Top;
        titleLabel.Font = new Font("Segoe UI", 9.6f, FontStyle.Bold);
        titleLabel.ForeColor = SketchbookTheme.Ink;
        titleLabel.BackColor = SketchbookTheme.CardBg;
        titleLabel.Padding = new Padding(2, 0, 2, 6);

        ContentPanel.Dock = DockStyle.Fill;
        ContentPanel.BackColor = SketchbookTheme.CardBg;
        ContentPanel.Padding = new Padding(2, 4, 2, 2);

        Controls.Add(ContentPanel);
        Controls.Add(titleLabel);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;

        var shadowRect = new Rectangle(4, 4, Width - 7, Height - 7);
        var cardRect = new Rectangle(1, 1, Width - 7, Height - 7);
        if (cardRect.Width <= 10 || cardRect.Height <= 10) return;

        using var shadowPath = SketchbookTheme.CreateRoundedRectPath(shadowRect, 10);
        using var shadowBrush = new SolidBrush(SketchbookTheme.Shadow);
        g.FillPath(shadowBrush, shadowPath);

        using var cardPath = SketchbookTheme.CreateRoundedRectPath(cardRect, 10);
        using var cardBrush = new SolidBrush(SketchbookTheme.CardBg);
        g.FillPath(cardBrush, cardPath);

        using var borderPen = new Pen(SketchbookTheme.Ink, 1.8f);
        g.DrawPath(borderPen, cardPath);
    }
}
