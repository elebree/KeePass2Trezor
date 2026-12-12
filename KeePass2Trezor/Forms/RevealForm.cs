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
        private readonly PasswordField _value;
        private readonly Button _close;

        public RevealForm(string entryTitle, string password)
            : base(Resources.RevealWindowTitle, Resources.RevealCaption, string.Format(Resources.EntryDescription, entryTitle))
        {
            AddLabel(Resources.RevealMessage);
            _value = AddPasswordField(password);

            _close = AddButton(Resources.ButtonClose, DialogResult.OK);
            AcceptButton = _close;
            CancelButton = _close;
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);

            // Not the box: it would open with the dots selected.
            ActiveControl = _close;
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            // Drop the control's copy of the text; the string itself is left to the garbage collector.
            _value.Clear();
            base.OnFormClosed(e);
        }
    }
}
