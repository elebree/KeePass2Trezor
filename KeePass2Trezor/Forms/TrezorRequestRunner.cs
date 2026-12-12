using KeePass.UI;
using KeePass2Trezor.Device;
using KeePass2Trezor.Properties;
using System;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace KeePass2Trezor.Forms
{
    /// <summary>
    /// Texts of the dialogs shown while a request runs.
    /// </summary>
    internal sealed class RequestTexts
    {
        /// <summary>Window title of every dialog.</summary>
        public string WindowTitle { get; set; }

        /// <summary>Banner description: the database path, or the entry.</summary>
        public string Description { get; set; }

        /// <summary>Shown while the device waits for the user to confirm.</summary>
        public string ConfirmMessage { get; set; }
    }

    /// <summary>
    /// How a request is presented.
    /// </summary>
    internal sealed class RunOptions
    {
        /// <summary>
        /// Show no dialog while the device is merely working; the caller shows its own progress.
        /// </summary>
        public bool QuietWhileWorking { get; set; }

        /// <summary>
        /// If positive: fail with <see cref="NoDeviceException"/> when no Trezor is found within this time, instead of
        /// asking the user to connect one.
        /// </summary>
        public int NoDeviceTimeoutMs { get; set; }

        /// <summary>Keep the dialogs above other windows, for auto-type.</summary>
        public bool TopMost { get; set; }

        /// <summary>Polled while the request runs; true cancels it, e.g. from a progress dialog.</summary>
        public Func<bool> CancelRequested { get; set; }
    }

    /// <summary>
    /// No Trezor was connected within <see cref="RunOptions.NoDeviceTimeoutMs"/>.
    /// </summary>
    internal sealed class NoDeviceException : Exception
    {
        public NoDeviceException() : base(Resources.ExceptionNoDevice)
        {
        }
    }

    /// <summary>
    /// Runs a device request on the UI thread and shows a dialog for each device state: connect, PIN, confirm.
    /// </summary>
    /// <remarks>
    /// The loop keeps KeePass responsive while it waits. When the device changes state, the event handler closes the
    /// current dialog and the loop opens the one for the new state (the close-and-reopen contract). A state change that
    /// arrives before a dialog is shown is caught by comparing <see cref="IKeyProviderDevice.StateVersion"/> when the
    /// dialog appears; otherwise a missed change could leave the PIN prompt unshown. Short-lived states show no dialog
    /// at all.
    /// </remarks>
    internal sealed class TrezorRequestRunner
    {
        /// <summary>
        /// How long a transient state (connecting, working) may last before a dialog appears for it.
        /// </summary>
        private const int GraceMs = 400;

        private static int s_activeCount;

        private readonly Func<Form, DialogResult> _showDialog;
        private volatile Form _dlg;

        public TrezorRequestRunner()
            : this(UIUtil.ShowDialogAndDestroy)
        {
        }

        public TrezorRequestRunner(Func<Form, DialogResult> showDialog)
        {
            if (showDialog == null)
                throw new ArgumentNullException("showDialog");
            _showDialog = showDialog;
        }

        /// <summary>
        /// True while any request is being run. KeePass code can run meanwhile, because the loop pumps messages.
        /// </summary>
        public static bool IsActive
        {
            get { return Volatile.Read(ref s_activeCount) > 0; }
        }

        /// <summary>
        /// Whether the last <see cref="Run"/> showed a dialog.
        /// </summary>
        public bool ShowedDialog { get; private set; }

        /// <summary>
        /// Run a request and wait for it, showing dialogs as the device asks for them.
        /// </summary>
        /// <returns>The result, or null if the user cancelled.</returns>
        /// <exception cref="NoDeviceException">See <see cref="RunOptions.NoDeviceTimeoutMs"/>.</exception>
        /// <exception cref="Exception">The device or the connection failed; the original exception is rethrown.</exception>
        public byte[] Run(IKeyProviderDevice device, Func<IKeyProviderDevice, Task<byte[]>> request, RequestTexts texts, RunOptions options)
        {
            if (device == null)
                throw new ArgumentNullException("device");
            if (request == null)
                throw new ArgumentNullException("request");
            if (texts == null)
                throw new ArgumentNullException("texts");
            if (options == null)
                options = new RunOptions();

            ShowedDialog = false;
            EventHandler<KeyDeviceStateEvent> onChangeState = (sender, e) => CloseCurrentDialog();
            device.OnChangeState += onChangeState;
            Interlocked.Increment(ref s_activeCount);

            Task<byte[]> task = null;
            try
            {
                task = request(device);

                int seenVersion = device.StateVersion;
                int stateSince = Environment.TickCount;
                while (!task.IsCompleted)
                {
                    if (options.CancelRequested != null && options.CancelRequested())
                        return null;

                    int version = device.StateVersion;
                    var state = device.State;
                    if (version != seenVersion)
                    {
                        seenVersion = version;
                        stateSince = Environment.TickCount;
                    }
                    bool settled = unchecked(Environment.TickCount - stateSince) >= GraceMs;

                    DialogResult? result = null;
                    switch (state)
                    {
                        case KeyDeviceState.Disconnected:
                            if (options.NoDeviceTimeoutMs > 0)
                            {
                                if (unchecked(Environment.TickCount - stateSince) >= options.NoDeviceTimeoutMs)
                                    throw new NoDeviceException();
                            }
                            else if (settled)
                            {
                                result = ShowInfo(device, version, texts, options, Resources.ConnectTrezorCaption, Resources.ConnectTrezorMessage);
                            }
                            break;

                        case KeyDeviceState.Connected:
                            if (settled && !options.QuietWhileWorking)
                                result = ShowInfo(device, version, texts, options, Resources.ConnectedTrezorCaption, device.StateMessage);
                            break;

                        case KeyDeviceState.Processing:
                            if (settled && !options.QuietWhileWorking)
                                result = ShowInfo(device, version, texts, options, Resources.TrezorWorkingCaption, Resources.TrezorWorkingMessage);
                            break;

                        case KeyDeviceState.WaitConfirmation:
                            result = ShowInfo(device, version, texts, options, Resources.ConfirmTrezorCaption, texts.ConfirmMessage);
                            break;

                        case KeyDeviceState.WaitPIN:
                        case KeyDeviceState.WaitPassphrase:
                            using (var dlg = new TrezorPinPromptForm(texts.WindowTitle))
                            {
                                result = ShowStateDialog(device, version, options, dlg);
                                if (result == DialogResult.OK)
                                    device.SetPin(dlg.Pin);
                            }
                            break;

                        default:
                            // Confirmed or Error: the task completes by itself.
                            break;
                    }

                    if (result == DialogResult.Cancel)
                        return null;

                    if (result == null)
                    {
                        // Nothing shown: keep KeePass responsive without spinning a CPU core.
                        Application.DoEvents();
                        Thread.Sleep(10);
                    }
                }

                CloseCurrentDialog();

                if (task.IsCanceled)
                    return null;
                if (task.IsFaulted)
                    Rethrow(task.Exception);
                return task.Result;
            }
            finally
            {
                device.OnChangeState -= onChangeState;
                Interlocked.Decrement(ref s_activeCount);

                if (task != null && !task.IsCompleted)
                {
                    // Cancelled, or the loop failed. Never wait for the task here: a USB read may take a while to end,
                    // and blocking the UI thread on it can freeze KeePass.
                    device.Cancel();
                    task.ContinueWith(t => { var ignored = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                }
            }
        }

        private DialogResult ShowInfo(IKeyProviderDevice device, int version, RequestTexts texts, RunOptions options, string caption, string message)
        {
            using (var dlg = new TrezorConnectForm(texts.WindowTitle, caption, texts.Description, message))
            {
                return ShowStateDialog(device, version, options, dlg);
            }
        }

        private DialogResult ShowStateDialog(IKeyProviderDevice device, int version, RunOptions options, Form form)
        {
            if (options.TopMost)
                form.TopMost = true;

            // The state may have changed after the loop read it, before this dialog existed to be closed.
            form.Shown += (sender, e) =>
            {
                if (device.StateVersion != version)
                    CloseCurrentDialog();
            };

            ShowedDialog = true;
            _dlg = form;
            try
            {
                return _showDialog(form);
            }
            finally
            {
                _dlg = null;
            }
        }

        /// <summary>
        /// Close the current dialog so that the loop shows the one for the new state. Called on device threads.
        /// </summary>
        private void CloseCurrentDialog()
        {
            // Copy the field: the UI thread may clear it at any time.
            var dlg = _dlg;
            if (dlg == null)
                return;

            try
            {
                if (dlg.IsDisposed || !dlg.IsHandleCreated)
                    return;

                dlg.BeginInvoke((MethodInvoker)delegate
                {
                    if (dlg.IsDisposed || !dlg.Visible)
                        return;
                    dlg.DialogResult = DialogResult.Retry;
                    dlg.Close();
                });
            }
            catch (ObjectDisposedException)
            {
                // Closed meanwhile.
            }
            catch (InvalidOperationException)
            {
                // The handle was destroyed meanwhile.
            }
        }

        private static void Rethrow(AggregateException ex)
        {
            Exception inner = ex;
            while (inner is AggregateException && inner.InnerException != null)
                inner = inner.InnerException;
            ExceptionDispatchInfo.Capture(inner).Throw();
        }
    }
}
