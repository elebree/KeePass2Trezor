using KeePass.UI;
using KeePass2Trezor.Device;
using KeePass2Trezor.PerEntry;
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
    /// Runs a device request on the UI thread, with one dialog for whatever the device asks for: connect, PIN, confirm.
    /// </summary>
    /// <remarks>
    /// The runner waits quietly while the request needs nothing from the user, pumping messages to keep KeePass
    /// responsive; short-lived states show no dialog at all. Once the device needs the user, or a state lasts, it shows a
    /// <see cref="TrezorRequestForm"/> for the rest of the request. That one window follows the device state until the
    /// request ends, and on an error offers to retry it.
    /// </remarks>
    internal sealed class TrezorRequestRunner
    {
        /// <summary>
        /// How long a transient state (connecting, working) may last before a dialog appears for it.
        /// </summary>
        private const int GraceMs = 400;

        private static int s_activeCount;

        private readonly Func<Form, DialogResult> _showDialog;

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
        /// Run a request and wait for it, showing a dialog when the device needs the user.
        /// </summary>
        /// <param name="request">Starts the request. Called again when the user retries after an error.</param>
        /// <returns>The result, or null if the user cancelled.</returns>
        /// <exception cref="NoDeviceException">See <see cref="RunOptions.NoDeviceTimeoutMs"/>.</exception>
        /// <exception cref="Exception">The device or the connection failed, and the dialog did not offer a retry (see
        /// <see cref="OffersRetry"/>) or did not appear; the original exception is rethrown.</exception>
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
            Interlocked.Increment(ref s_activeCount);

            Task<byte[]> task = null;
            try
            {
                task = request(device);
                if (!WaitUntilDialogNeeded(device, task, options))
                    return null;

                // Ended without needing the user. An error that offers a retry still gets the dialog.
                if (task.IsCompleted && !(task.IsFaulted && OffersRetry(Unwrap(task.Exception), options)))
                    return Result(task);

                var form = new TrezorRequestForm(device, request, task, texts, options);
                DialogResult result;
                try
                {
                    ShowedDialog = true;
                    result = _showDialog(form);
                }
                finally
                {
                    // A retry replaces the request.
                    task = form.Task;
                    form.Dispose();
                }

                if (form.NoDevice)
                    throw new NoDeviceException();
                if ((result == DialogResult.OK || result == DialogResult.Abort) && task.IsCompleted)
                    return Result(task);
                return null;
            }
            finally
            {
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

        /// <summary>
        /// Whether the dialog shows an error with a Retry button, instead of the caller getting the exception. Not for a
        /// rejection on the device, which is the user's answer, and not when the caller asked to fail fast.
        /// </summary>
        internal static bool OffersRetry(Exception error, RunOptions options)
        {
            return options.NoDeviceTimeoutMs <= 0 && !DeviceErrors.IsUserCancel(error);
        }

        internal static Exception Unwrap(Exception ex)
        {
            while (ex is AggregateException && ex.InnerException != null)
                ex = ex.InnerException;
            return ex;
        }

        /// <summary>
        /// Wait while the request needs nothing from the user, keeping KeePass responsive.
        /// </summary>
        /// <returns>True when a dialog is needed or the request ended; false when the caller cancelled.</returns>
        private static bool WaitUntilDialogNeeded(IKeyProviderDevice device, Task<byte[]> task, RunOptions options)
        {
            int seenVersion = device.StateVersion;
            int stateSince = Environment.TickCount;
            while (!task.IsCompleted)
            {
                if (options.CancelRequested != null && options.CancelRequested())
                    return false;

                int version = device.StateVersion;
                var state = device.State;
                if (version != seenVersion)
                {
                    seenVersion = version;
                    stateSince = Environment.TickCount;
                }
                if (NeedsDialog(state, unchecked(Environment.TickCount - stateSince), options))
                    return true;

                // Keep KeePass responsive without spinning a CPU core.
                Application.DoEvents();
                Thread.Sleep(10);
            }
            return true;
        }

        private static bool NeedsDialog(KeyDeviceState state, int elapsedMs, RunOptions options)
        {
            switch (state)
            {
                case KeyDeviceState.Disconnected:
                    if (options.NoDeviceTimeoutMs > 0)
                    {
                        if (elapsedMs >= options.NoDeviceTimeoutMs)
                            throw new NoDeviceException();
                        return false;
                    }
                    return elapsedMs >= GraceMs;

                case KeyDeviceState.Connected:
                case KeyDeviceState.Processing:
                    return !options.QuietWhileWorking && elapsedMs >= GraceMs;

                case KeyDeviceState.WaitConfirmation:
                case KeyDeviceState.WaitPIN:
                case KeyDeviceState.WaitPassphrase:
                    return true;

                default:
                    // Confirmed or Error: the task completes by itself.
                    return false;
            }
        }

        private static byte[] Result(Task<byte[]> task)
        {
            if (task.IsCanceled)
                return null;
            if (task.IsFaulted)
                ExceptionDispatchInfo.Capture(Unwrap(task.Exception)).Throw();
            return task.Result;
        }
    }
}
