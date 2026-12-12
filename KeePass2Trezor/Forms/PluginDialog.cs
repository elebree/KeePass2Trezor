using KeePass.UI;
using System;
using System.Drawing;
using System.Windows.Forms;

namespace KeePass2Trezor.Forms
{
    /// <summary>
    /// A dialog laid out in code: a KeePass banner, a column of controls and a row of buttons.
    /// </summary>
    /// <remarks>
    /// Sizes are in pixels scaled with <see cref="DpiUtil"/>; text sizes follow the font, so there is no auto-scaling.
    /// The dialog registers with <see cref="GlobalWindowManager"/> like KeePass's own dialogs, which also makes KeePass
    /// wait for it before locking the workspace.
    /// </remarks>
    internal class PluginDialog : Form
    {
        private const int ContentWidth = 420;
        private const int BannerHeight = 60;
        private const int Gap = 10;

        private readonly string _caption;
        private readonly string _description;
        private readonly PictureBox _banner = new PictureBox();
        private readonly TableLayoutPanel _content = new TableLayoutPanel();
        private readonly FlowLayoutPanel _buttons = new FlowLayoutPanel();

        protected PluginDialog(string windowTitle, string caption, string description)
        {
            _caption = caption;
            _description = description;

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
            _content.Padding = new Padding(DpiUtil.ScaleIntX(Gap));

            _buttons.FlowDirection = FlowDirection.RightToLeft;
            _buttons.WrapContents = false;
            _buttons.AutoSize = true;
            _buttons.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            _buttons.Anchor = AnchorStyles.Right;
            _buttons.Margin = new Padding(0, DpiUtil.ScaleIntY(Gap), 0, 0);

            Controls.Add(_banner);
            Controls.Add(_content);
        }

        /// <summary>Width available to content controls.</summary>
        protected int InnerWidth
        {
            get { return DpiUtil.ScaleIntX(ContentWidth) - 2 * DpiUtil.ScaleIntX(Gap); }
        }

        protected Label AddLabel(string text)
        {
            var label = new Label
            {
                Text = text,
                AutoSize = true,
                MaximumSize = new Size(InnerWidth, 0),
                Margin = new Padding(0, 0, 0, DpiUtil.ScaleIntY(Gap / 2)),
                UseMnemonic = false
            };
            AddControl(label);
            return label;
        }

        protected void AddControl(Control control)
        {
            _content.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            _content.Controls.Add(control, 0, _content.RowStyles.Count - 1);
        }

        /// <summary>
        /// Add a button. The first one added is the rightmost.
        /// </summary>
        protected Button AddButton(string text, DialogResult result)
        {
            var button = new Button
            {
                Text = text,
                DialogResult = result,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                MinimumSize = new Size(DpiUtil.ScaleIntX(80), 0),
                Padding = new Padding(DpiUtil.ScaleIntX(4), 0, DpiUtil.ScaleIntX(4), 0)
            };
            _buttons.Controls.Add(button);
            return button;
        }

        protected override void OnLoad(EventArgs e)
        {
            // First, because it may change the font.
            GlobalWindowManager.AddWindow(this);

            AddControl(_buttons);

            int width = DpiUtil.ScaleIntX(ContentWidth);
            int bannerHeight = DpiUtil.ScaleIntY(BannerHeight);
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
    }
}
