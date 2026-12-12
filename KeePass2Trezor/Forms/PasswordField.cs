using KeePass.Resources;
using KeePass.UI;
using KeePassLib.Utility;
using System;
using System.Drawing;
using System.Resources;
using System.Windows.Forms;

namespace KeePass2Trezor.Forms
{
    /// <summary>
    /// A read-only password box with a show/hide toggle next to it, built like the password fields of KeePass's own
    /// dialogs: the toggle is a button showing three dots, pressed while the password is hidden.
    /// </summary>
    internal sealed class PasswordField : Panel
    {
        /// <summary>
        /// KeePass leaves the font alone on Mono when the password is shown or hidden (its Mono workaround 5795).
        /// </summary>
        private const uint MonoFontWorkaround = 5795;

        private readonly TextBox _box = new TextBox { ReadOnly = true, UseSystemPasswordChar = true };
        private readonly CheckBox _hide = new CheckBox
        {
            Appearance = Appearance.Button,
            Checked = true,
            TextAlign = ContentAlignment.MiddleCenter,
            UseVisualStyleBackColor = true
        };
        private readonly Image _dots;
        private Size _hideSize = new Size(32, 23);
        private int _gap = 6;

        public PasswordField(string value, ToolTip toolTip)
        {
            _box.Text = value ?? string.Empty;

            // KeePass's own image for the toggle; its text, if a KeePass version lacks the image.
            _dots = LoadDotsImage();
            if (_dots != null)
                _hide.Image = _dots;
            else
                _hide.Text = "***";
            if (toolTip != null)
                toolTip.SetToolTip(_hide, KPRes.TogglePasswordAsterisks);
            _hide.CheckedChanged += OnHideChanged;
            _box.SizeChanged += (sender, e) => UpdateHeight();

            Controls.Add(_box);
            Controls.Add(_hide);
            UpdateHeight();
        }

        /// <summary>
        /// The toggle's size and its distance from the box, in pixels.
        /// </summary>
        public void SetHideButtonSize(Size size, int gap)
        {
            _hideSize = size;
            _gap = gap;
            UpdateHeight();
            PerformLayout();
        }

        /// <summary>
        /// Remove the password from the control.
        /// </summary>
        public void Clear()
        {
            _box.Text = string.Empty;
        }

        private void OnHideChanged(object sender, EventArgs e)
        {
            bool hide = _hide.Checked;

            // As KeePass's password fields do: the UI font while hidden, the password font (monospace unless the user
            // chose another) while shown.
            if (!MonoWorkarounds.IsRequired(MonoFontWorkaround))
            {
                if (hide)
                {
                    FontUtil.AssignDefault(_box);
                }
                else
                {
                    FontUtil.SetDefaultFont(_box);
                    FontUtil.AssignDefaultMono(_box, true);
                }
            }
            _box.UseSystemPasswordChar = hide;
        }

        private void UpdateHeight()
        {
            Height = Math.Max(_box.Height, _hideSize.Height);
        }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            base.OnLayout(levent);
            int boxWidth = Math.Max(0, ClientSize.Width - _gap - _hideSize.Width);
            _box.SetBounds(0, (Height - _box.Height) / 2, boxWidth, _box.Height);
            _hide.SetBounds(boxWidth + _gap, (Height - _hideSize.Height) / 2, _hideSize.Width, _hideSize.Height);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _dots != null)
            {
                _hide.Image = null;
                _dots.Dispose();
            }
            base.Dispose(disposing);
        }

        private static Image LoadDotsImage()
        {
            try
            {
                var resources = new ResourceManager("KeePass.Properties.Resources", typeof(KeePass.Program).Assembly);
                var image = resources.GetObject("B19x07_3BlackDots") as Image;
                if (image == null || !UIUtil.IsDarkTheme)
                    return image;
                using (image)
                {
                    return UIUtil.InvertImage(image);
                }
            }
            catch (MissingManifestResourceException)
            {
                return null;
            }
        }
    }
}
