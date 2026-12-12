using KeePass2Trezor.Properties;
using System;
using System.Windows.Forms;

namespace KeePass2Trezor.Forms
{
    /// <summary>
    /// Shows a decrypted password, hidden until the user asks to see it.
    /// </summary>
    internal sealed class RevealForm : PluginDialog
    {
        private readonly TextBox _value;

        public RevealForm(string entryTitle, string password)
            : base(Resources.DecryptWindowTitle, Resources.RevealCaption, string.Format(Resources.EntryDescription, entryTitle))
        {
            _value = new TextBox
            {
                ReadOnly = true,
                UseSystemPasswordChar = true,
                Text = password ?? string.Empty,
                Width = InnerWidth
            };
            AddControl(_value);

            var show = new CheckBox { Text = Resources.RevealShow, AutoSize = true };
            show.CheckedChanged += (sender, e) => _value.UseSystemPasswordChar = !show.Checked;
            AddControl(show);

            var close = AddButton(Resources.ButtonClose, DialogResult.OK);
            AcceptButton = close;
            CancelButton = close;
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            // Drop the control's copy of the text; the string itself is left to the garbage collector.
            _value.Text = string.Empty;
            base.OnFormClosed(e);
        }
    }
}
