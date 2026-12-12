using KeePass2Trezor.Properties;
using KeePassLib.Utility;
using System.Windows.Forms;

namespace KeePass2Trezor.Forms
{
    /// <summary>
    /// Progress of a bulk operation, shown without blocking: the work runs on the UI thread and pumps messages.
    /// </summary>
    internal sealed class ProgressForm : PluginDialog
    {
        private readonly Label _status;
        private readonly ProgressBar _bar;

        public ProgressForm(string windowTitle, string description)
            : base(windowTitle, Resources.ProgressCaption, description)
        {
            _status = AddLabel(string.Empty);
            _bar = new ProgressBar { Width = InnerWidth, Minimum = 0, Maximum = 100 };
            AddControl(_bar);

            var cancel = AddButton(KeePass.Resources.KPRes.Cancel, DialogResult.None);
            cancel.Click += (sender, e) => CancelRequested = true;
            CancelButton = cancel;
        }

        public bool CancelRequested { get; private set; }

        private bool _done;

        public void SetProgress(int done, int total, string item)
        {
            _status.Text = string.Format(Resources.ProgressStatus, done + 1, total, item);
            _bar.Value = total > 0 ? (int)(100L * done / total) : 0;
            Application.DoEvents();
        }

        /// <summary>
        /// Close the window when the work has stopped.
        /// </summary>
        public void CloseWhenDone()
        {
            _done = true;
            Close();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            // Closing the window only asks the work to stop; it closes when the work has stopped.
            if (!_done && e.CloseReason == CloseReason.UserClosing)
            {
                CancelRequested = true;
                e.Cancel = true;
                return;
            }
            base.OnFormClosing(e);
        }

        internal static string Shorten(string text, int max)
        {
            text = StrUtil.MultiToSingleLine(text ?? string.Empty);
            return text.Length <= max ? text : text.Substring(0, max - 3) + "...";
        }
    }
}
