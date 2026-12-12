using KeePass2Trezor.Properties;
using System.Windows.Forms;

namespace KeePass2Trezor.Forms
{
    internal enum UnprotectedSaveChoice
    {
        Retry,
        SaveAnyway,
        CancelSave,
    }

    /// <summary>
    /// Asked before a save when protected passwords are plain text and the Trezor could not encrypt them.
    /// </summary>
    internal sealed class UnprotectedSaveForm : PluginDialog
    {
        public UnprotectedSaveForm(string databaseName, int count, string reason)
            : base(KeePass.Resources.KPRes.SaveDatabase, Resources.UnsavedCaption, databaseName)
        {
            AddLabel(Utility.FormatCount(count, Resources.UnsavedMessageOne, Resources.UnsavedMessage));
            if (!string.IsNullOrEmpty(reason))
                AddLabel(reason);

            // Right to left.
            var cancel = AddButton(Resources.ButtonCancelSave, DialogResult.Cancel);
            AddButton(Resources.ButtonSaveAnyway, DialogResult.Ignore);
            var retry = AddButton(Resources.ButtonRetry, DialogResult.Retry);
            AcceptButton = retry;
            CancelButton = cancel;
        }

        public static UnprotectedSaveChoice Ask(string databaseName, int count, string reason)
        {
            using (var form = new UnprotectedSaveForm(databaseName, count, reason))
            {
                switch (form.ShowDialog(KeePass.Program.MainForm))
                {
                    case DialogResult.Retry:
                        return UnprotectedSaveChoice.Retry;
                    case DialogResult.Ignore:
                        return UnprotectedSaveChoice.SaveAnyway;
                    default:
                        return UnprotectedSaveChoice.CancelSave;
                }
            }
        }
    }
}
