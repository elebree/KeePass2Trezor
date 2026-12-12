using KeePass.UI;
using System;
using System.ComponentModel;
using System.Drawing;
using System.Windows.Forms;

namespace KeePass2Trezor.Forms
{
    /// <summary>
    /// A dialog laid out in code: a KeePass banner, a column of controls and a row of buttons.
    /// </summary>
    /// <remarks>
    /// <para>Sizes are those of KeePass's own dialogs, which are designed for a 6x13 pixel font (Microsoft Sans Serif
    /// 8.25 pt at 96 DPI) and scale with the font (<see cref="AutoScaleMode.Font"/>). They are scaled here by the same
    /// factor once the font is final, so buttons and fields match KeePass's dialogs at any DPI and with a custom UI
    /// font. Buttons are 75x23, 6 apart; the content keeps 12 from the edges.</para>
    /// <para>The dialog registers with <see cref="GlobalWindowManager"/> like KeePass's own dialogs, which also makes
    /// KeePass wait for it before locking the workspace.</para>
    /// </remarks>
    internal class PluginDialog : Form
    {
        private static readonly SizeF DesignFontSize = new SizeF(6F, 13F);

        private const int ContentWidth = 420;
        private const int BannerHeight = 60;
        private const int Edge = 12;
        private const int RowGap = 6;
        private const int ButtonWidth = 75;
        private const int ButtonHeight = 23;
        private const int ButtonGap = 6;
        private const int ProgressBarHeight = 16;
        private const int HideButtonWidth = 32;

        private readonly string _caption;
        private readonly string _description;
        private readonly IContainer _components = new Container();
        private readonly ToolTip _toolTip;
        private readonly PictureBox _banner = new PictureBox();
        private readonly TableLayoutPanel _content = new TableLayoutPanel();
        private readonly FlowLayoutPanel _buttons = new FlowLayoutPanel();
        private SizeF _scale = new SizeF(1F, 1F);

        protected PluginDialog(string windowTitle, string caption, string description)
        {
            _caption = caption;
            _description = description;
            _toolTip = new ToolTip(_components);

            Text = windowTitle;
            AutoScaleMode = AutoScaleMode.None;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            if (KeePass.Program.MainForm != null)
                Icon = KeePass.Program.MainForm.Icon;

            _content.ColumnCount = 1;
            _content.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));

            _buttons.FlowDirection = FlowDirection.RightToLeft;
            _buttons.WrapContents = false;
            _buttons.AutoSize = true;
            _buttons.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            _buttons.Anchor = AnchorStyles.Right;

            Controls.Add(_banner);
            Controls.Add(_content);
        }

        protected Label AddLabel(string text)
        {
            var label = new Label { Text = text, AutoSize = true, UseMnemonic = false };
            AddControl(label);
            return label;
        }

        protected ProgressBar AddProgressBar()
        {
            var bar = new ProgressBar { Anchor = AnchorStyles.Left | AnchorStyles.Right, Minimum = 0, Maximum = 100 };
            AddControl(bar);
            return bar;
        }

        protected PasswordField AddPasswordField(string value)
        {
            var field = new PasswordField(value, _toolTip) { Anchor = AnchorStyles.Left | AnchorStyles.Right };
            AddControl(field);
            return field;
        }

        private void AddControl(Control control)
        {
            _content.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            _content.Controls.Add(control, 0, _content.RowStyles.Count - 1);
        }

        /// <summary>
        /// Add a button. The first one added is the rightmost.
        /// </summary>
        protected Button AddButton(string text, DialogResult result)
        {
            var button = new Button { Text = text, DialogResult = result, UseVisualStyleBackColor = true };
            _buttons.Controls.Add(button);
            return button;
        }

        protected override void OnLoad(EventArgs e)
        {
            // First, because it may change the font, and the sizes follow the font.
            GlobalWindowManager.AddWindow(this);
            _scale = GetScale(Font);

            int width = ScaleX(ContentWidth);
            int innerWidth = width - 2 * ScaleX(Edge);
            _content.Padding = new Padding(ScaleX(Edge), ScaleY(Edge), ScaleX(Edge), ScaleY(Edge));

            foreach (Control row in _content.Controls)
            {
                row.Margin = new Padding(0, 0, 0, ScaleY(RowGap));

                var label = row as Label;
                if (label != null)
                    label.MaximumSize = new Size(innerWidth, 0);

                var bar = row as ProgressBar;
                if (bar != null)
                    bar.Height = ScaleY(ProgressBarHeight);

                var field = row as PasswordField;
                if (field != null)
                    field.SetHideButtonSize(new Size(ScaleX(HideButtonWidth), ScaleY(ButtonHeight)), ScaleX(RowGap));
            }

            // Wider than KeePass's 75 only when the text needs it.
            foreach (Button button in _buttons.Controls)
            {
                int buttonWidth = Math.Max(ScaleX(ButtonWidth), button.GetPreferredSize(Size.Empty).Width);
                button.Size = new Size(buttonWidth, ScaleY(ButtonHeight));
                button.Margin = new Padding(ScaleX(ButtonGap), 0, 0, 0);
            }
            _buttons.Margin = new Padding(0, ScaleY(Edge - RowGap), 0, 0);
            AddControl(_buttons);

            int bannerHeight = ScaleY(BannerHeight);
            _banner.SetBounds(0, 0, width, bannerHeight);
            var contentSize = _content.GetPreferredSize(new Size(width, 0));
            _content.SetBounds(0, bannerHeight, width, contentSize.Height);
            ClientSize = new Size(width, bannerHeight + contentSize.Height);

            BannerFactory.CreateBannerEx(this, _banner, Utility.LoadImageResource("trezor48x48.png"), _caption, _description);

            base.OnLoad(e);
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            GlobalWindowManager.RemoveWindow(this);
            base.OnFormClosed(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                _components.Dispose();
            base.Dispose(disposing);
        }

        private int ScaleX(int value)
        {
            return (int)Math.Round(value * _scale.Width);
        }

        private int ScaleY(int value)
        {
            return (int)Math.Round(value * _scale.Height);
        }

        /// <summary>
        /// The factor by which a form with <see cref="AutoScaleMode.Font"/> designed like KeePass's dialogs scales for
        /// this font.
        /// </summary>
        internal static SizeF GetScale(Font font)
        {
            using (var probe = new ContainerControl())
            {
                probe.Font = font;
                probe.AutoScaleMode = AutoScaleMode.Font;
                var current = probe.CurrentAutoScaleDimensions;
                if (current.Width <= 0F || current.Height <= 0F)
                    return new SizeF(DpiUtil.ScaleIntX(1000) / 1000F, DpiUtil.ScaleIntY(1000) / 1000F);
                return new SizeF(current.Width / DesignFontSize.Width, current.Height / DesignFontSize.Height);
            }
        }
    }
}
