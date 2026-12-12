using KeePass2Trezor.Forms;
using KeePass2Trezor.Properties;
using KeePassLib;
using System;
using System.Collections.Generic;

namespace KeePass2Trezor.PerEntry
{
    internal sealed class ProtectionOutcome
    {
        /// <summary>Entries protected now, or already protected.</summary>
        public int Protected { get; set; }

        /// <summary>Entries whose password is a field reference.</summary>
        public int SkippedReferences { get; set; }

        /// <summary>Entries this run changed.</summary>
        public int Changed { get; set; }

        public bool Cancelled { get; set; }

        /// <summary>The device or the connection failed; the entries not done yet are unchanged.</summary>
        public Exception Error { get; set; }

        public bool Completed
        {
            get { return !Cancelled && Error == null; }
        }
    }

    /// <summary>
    /// Protects a list of entries on the UI thread, with a progress window for more than one.
    /// </summary>
    internal static class ProtectionWorker
    {
        public static ProtectionOutcome Protect(PwDatabase database, IList<PwEntry> entries, RunOptions options, string description)
        {
            var outcome = new ProtectionOutcome();
            if (entries == null || entries.Count == 0)
                return outcome;

            var mainForm = KeePass.Program.MainForm;
            ProgressForm progress = null;
            if (entries.Count > 1)
            {
                progress = new ProgressForm(Resources.EncryptWindowTitle, description);
                progress.Show(mainForm);
                mainForm.UIBlockInteraction(true);
            }

            var runOptions = new RunOptions
            {
                // The progress window shows the work; the device dialog only appears when the device needs the user.
                QuietWhileWorking = progress != null || options.QuietWhileWorking,
                NoDeviceTimeoutMs = options.NoDeviceTimeoutMs,
                TopMost = options.TopMost,
                CancelRequested = progress != null ? (Func<bool>)(() => progress.CancelRequested) : options.CancelRequested
            };
            var wrapper = DeviceKeyWrapper.ForEncryption(runOptions);

            try
            {
                for (int i = 0; i < entries.Count; i++)
                {
                    var entry = entries[i];
                    if (progress != null)
                    {
                        progress.SetProgress(i, entries.Count, ProgressForm.Shorten(entry.Strings.ReadSafe(PwDefs.TitleField), 60));
                        if (progress.CancelRequested)
                        {
                            outcome.Cancelled = true;
                            break;
                        }
                    }

                    // The database may have been closed while the device waited.
                    if (database != null && !database.IsOpen)
                    {
                        outcome.Cancelled = true;
                        break;
                    }

                    ProtectResult result;
                    try
                    {
                        result = EntryProtection.Protect(entry, wrapper);
                    }
                    catch (Exception ex)
                    {
                        if (DeviceErrors.IsUserCancel(ex))
                        {
                            outcome.Cancelled = true;
                        }
                        else
                        {
                            outcome.Error = ex;
                        }
                        break;
                    }

                    if (result == ProtectResult.Cancelled)
                    {
                        outcome.Cancelled = true;
                        break;
                    }
                    if (result == ProtectResult.SkippedReference)
                    {
                        outcome.SkippedReferences++;
                        continue;
                    }

                    outcome.Protected++;
                    if (result == ProtectResult.Protected)
                        outcome.Changed++;
                }
            }
            finally
            {
                if (progress != null)
                {
                    mainForm.UIBlockInteraction(false);
                    progress.CloseWhenDone();
                    progress.Dispose();
                }
            }
            return outcome;
        }
    }
}
