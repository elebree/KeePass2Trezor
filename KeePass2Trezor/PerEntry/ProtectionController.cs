using KeePass.Forms;
using KeePass.Plugins;
using KeePass.UI;
using KeePass.Util;
using KeePass.Util.Spr;
using KeePass2Trezor.Device;
using KeePass2Trezor.Forms;
using KeePass2Trezor.Properties;
using KeePassLib;
using KeePassLib.Delegates;
using KeePassLib.Native;
using KeePassLib.Utility;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Windows.Forms;

namespace KeePass2Trezor.PerEntry
{
    /// <summary>
    /// Connects per-entry protection to KeePass: menu commands, placeholder and auto-type hooks, re-encryption after
    /// edits and before saves, and the lifetime of the device session.
    /// </summary>
    internal sealed class ProtectionController : IDisposable
    {
        /// <summary>
        /// Re-encryption after an edit or before a save does not ask the user to connect the Trezor; it waits this long
        /// for one and then gives up.
        /// </summary>
        private const int AutomaticNoDeviceTimeoutMs = 1500;

        /// <summary>How often to check whether the device session is still needed.</summary>
        private const int SessionCheckIntervalMs = 10000;

        private readonly IPluginHost _host;
        private readonly PlaceholderHandler _placeholders;
        private readonly ProtectionColumnProvider _column = new ProtectionColumnProvider();

        private readonly ToolStripSeparator _entrySeparator = new ToolStripSeparator();
        private readonly ToolStripMenuItem _entryMenu;
        private readonly ToolStripMenuItem _protect;
        private readonly ToolStripMenuItem _reveal;
        private readonly ToolStripMenuItem _unprotect;
        private readonly ToolStripMenuItem _rekey;
        private readonly ToolStripSeparator _groupSeparator = new ToolStripSeparator();
        private readonly ToolStripMenuItem _protectGroup;

        private int _lastSessionCheck = Environment.TickCount;
        private bool _sessionCheckDue;

        public ProtectionController(IPluginHost host)
        {
            if (host == null)
                throw new ArgumentNullException("host");
            _host = host;

            var keePass = typeof(KeePass.Program).Assembly;
            _placeholders = new PlaceholderHandler(
                Decrypt,
                () => !_host.MainWindow.InvokeRequired,
                () => CallerCheck.IsKeePassAction(keePass),
                () => !NativeLib.IsUnix(),
                ForegroundWindow.Get,
                ForegroundWindow.Restore,
                message => MessageService.ShowInfo(message),
                null);

            var icon = Utility.LoadImageResource("trezor16x16.png");
            _protect = new ToolStripMenuItem(Resources.MenuProtectPassword, null, OnProtect);
            _reveal = new ToolStripMenuItem(Resources.MenuRevealPassword, null, OnReveal);
            _unprotect = new ToolStripMenuItem(Resources.MenuRemoveProtection, null, OnUnprotect);
            _rekey = new ToolStripMenuItem(Resources.MenuRekey, null, OnRekey);
            _entryMenu = new ToolStripMenuItem(Resources.MenuTrezor, icon);
            _entryMenu.DropDownItems.AddRange(new ToolStripItem[] { _protect, _reveal, _unprotect, _rekey });
            _protectGroup = new ToolStripMenuItem(Resources.MenuProtectGroup, icon, OnProtectGroup);

            var mainWindow = _host.MainWindow;
            mainWindow.EntryContextMenu.Items.Add(_entrySeparator);
            mainWindow.EntryContextMenu.Items.Add(_entryMenu);
            mainWindow.EntryContextMenu.Opening += OnEntryMenuOpening;
            mainWindow.GroupContextMenu.Items.Add(_groupSeparator);
            mainWindow.GroupContextMenu.Items.Add(_protectGroup);
            mainWindow.GroupContextMenu.Opening += OnGroupMenuOpening;
            _host.ColumnProviderPool.Add(_column);

            SprEngine.FilterCompile += _placeholders.OnFilterCompile;
            AutoType.FilterCompilePre += _placeholders.OnAutoTypeCompilePre;
            AutoType.FilterSendPre += _placeholders.OnAutoTypeSendPre;
            GlobalWindowManager.WindowAdded += OnWindowAdded;
            mainWindow.FileClosed += OnFileClosed;
            Application.Idle += OnIdle;
        }

        public void Dispose()
        {
            Application.Idle -= OnIdle;
            var mainWindow = _host.MainWindow;
            mainWindow.FileClosed -= OnFileClosed;
            GlobalWindowManager.WindowAdded -= OnWindowAdded;
            AutoType.FilterSendPre -= _placeholders.OnAutoTypeSendPre;
            AutoType.FilterCompilePre -= _placeholders.OnAutoTypeCompilePre;
            SprEngine.FilterCompile -= _placeholders.OnFilterCompile;

            _host.ColumnProviderPool.Remove(_column);
            mainWindow.GroupContextMenu.Opening -= OnGroupMenuOpening;
            mainWindow.GroupContextMenu.Items.Remove(_protectGroup);
            mainWindow.GroupContextMenu.Items.Remove(_groupSeparator);
            mainWindow.EntryContextMenu.Opening -= OnEntryMenuOpening;
            mainWindow.EntryContextMenu.Items.Remove(_entryMenu);
            mainWindow.EntryContextMenu.Items.Remove(_entrySeparator);

            _placeholders.ClearCache();
        }

        #region Decryption

        private string Decrypt(TrezorPayload payload, PwEntry entry, bool autoType)
        {
            // Auto-type: the target window keeps the focus until the dialog appears; keep the dialog above it.
            var wrapper = DeviceKeyWrapper.ForDecryption(entry, new RunOptions { TopMost = autoType });
            try
            {
                return PayloadCipher.Open(payload, wrapper);
            }
            catch (Exception ex)
            {
                if (!DeviceErrors.IsUserCancel(ex))
                    MessageService.ShowWarning(DeviceErrors.Describe(ex));
                return null;
            }
        }

        private bool IsDeviceBusy
        {
            get { return TrezorRequestRunner.IsActive || _placeholders.IsBusy; }
        }

        #endregion

        #region Menus

        private PwEntry[] SelectedEntries()
        {
            var database = _host.Database;
            if (database == null || !database.IsOpen)
                return new PwEntry[0];
            return _host.MainWindow.GetSelectedEntries() ?? new PwEntry[0];
        }

        private void OnEntryMenuOpening(object sender, CancelEventArgs e)
        {
            var entries = SelectedEntries();
            _entryMenu.Enabled = entries.Length > 0;
            _protect.Enabled = entries.Any(EntryProtection.CanProtect);
            _reveal.Enabled = entries.Length == 1 && EntryProtection.HasPayload(entries[0]);
            _unprotect.Enabled = entries.Any(EntryProtection.IsProtected);
            _rekey.Enabled = entries.Any(EntryProtection.NeedsRekey);
        }

        private void OnGroupMenuOpening(object sender, CancelEventArgs e)
        {
            var database = _host.Database;
            _protectGroup.Enabled = database != null && database.IsOpen && _host.MainWindow.GetSelectedGroup() != null;
        }

        private void OnProtect(object sender, EventArgs e)
        {
            var database = _host.Database;
            var entries = SelectedEntries().Where(EntryProtection.CanProtect).ToList();
            if (entries.Count == 0 || IsDeviceBusy)
                return;
            RunProtect(database, entries);
        }

        private void OnProtectGroup(object sender, EventArgs e)
        {
            var database = _host.Database;
            var group = _host.MainWindow.GetSelectedGroup();
            if (database == null || !database.IsOpen || group == null || IsDeviceBusy)
                return;

            var entries = group.GetEntries(true).Where(EntryProtection.CanProtect).ToList();
            if (entries.Count == 0)
            {
                MessageService.ShowInfo(Resources.ResultNothingToDo);
                return;
            }
            if (!MessageService.AskYesNo(Utility.FormatCount(entries.Count, Resources.ConfirmProtectGroupOne, Resources.ConfirmProtectGroup)))
                return;
            RunProtect(database, entries);
        }

        private void RunProtect(PwDatabase database, IList<PwEntry> entries)
        {
            var outcome = ProtectionWorker.Protect(database, entries, new RunOptions(), DisplayName(database));
            if (outcome.Changed > 0 && database.IsOpen)
                MarkModified();

            if (outcome.Error != null)
            {
                MessageService.ShowWarning(DeviceErrors.Describe(outcome.Error));
                return;
            }
            if (outcome.Cancelled)
                return;

            _host.MainWindow.SetStatusEx(Utility.FormatCount(outcome.Protected, Resources.ResultProtectedOne, Resources.ResultProtected));
            if (outcome.SkippedReferences > 0)
                MessageService.ShowInfo(Utility.FormatCount(outcome.SkippedReferences, Resources.ResultSkippedReferencesOne, Resources.ResultSkippedReferences));
        }

        private void OnReveal(object sender, EventArgs e)
        {
            var database = _host.Database;
            var entries = SelectedEntries();
            if (entries.Length != 1 || !EntryProtection.HasPayload(entries[0]) || IsDeviceBusy)
                return;
            var entry = entries[0];

            string password;
            try
            {
                password = EntryProtection.Reveal(entry, DeviceKeyWrapper.ForDecryption(entry, new RunOptions()));
            }
            catch (Exception ex)
            {
                if (!DeviceErrors.IsUserCancel(ex))
                    MessageService.ShowWarning(DeviceErrors.Describe(ex));
                return;
            }
            if (password == null || !database.IsOpen)
                return;

            using (var form = new RevealForm(entry.Strings.ReadSafe(PwDefs.TitleField), password))
            {
                form.ShowDialog(_host.MainWindow);
            }
        }

        private void OnUnprotect(object sender, EventArgs e)
        {
            var database = _host.Database;
            var entries = SelectedEntries().Where(EntryProtection.IsProtected).ToList();
            if (entries.Count == 0 || IsDeviceBusy)
                return;

            int confirmations = entries.Count(EntryProtection.HasPayload);
            if (confirmations > 1 && !MessageService.AskYesNo(string.Format(Resources.ConfirmUnprotectMany, confirmations)))
                return;

            int done = 0;
            foreach (var entry in entries)
            {
                if (!database.IsOpen)
                    break;
                try
                {
                    if (!EntryProtection.Unprotect(entry, DeviceKeyWrapper.ForDecryption(entry, new RunOptions())))
                        break;
                    done++;
                }
                catch (Exception ex)
                {
                    if (!DeviceErrors.IsUserCancel(ex))
                        MessageService.ShowWarning(DeviceErrors.Describe(ex));
                    break;
                }
            }

            if (done > 0 && database.IsOpen)
            {
                MarkModified();
                _host.MainWindow.SetStatusEx(Utility.FormatCount(done, Resources.ResultUnprotectedOne, Resources.ResultUnprotected));
            }
        }

        private void OnRekey(object sender, EventArgs e)
        {
            var database = _host.Database;
            var entries = SelectedEntries().Where(EntryProtection.NeedsRekey).ToList();
            if (entries.Count == 0 || IsDeviceBusy)
                return;

            int rekeyed = 0;
            bool stopped = false;
            foreach (var entry in entries)
            {
                if (!database.IsOpen)
                {
                    stopped = true;
                    break;
                }
                try
                {
                    var result = EntryProtection.Rekey(entry, DeviceKeyWrapper.ForDecryption(entry, new RunOptions()));
                    if (result == RekeyResult.Cancelled)
                    {
                        stopped = true;
                        break;
                    }
                    if (result == RekeyResult.Rekeyed)
                        rekeyed++;
                }
                catch (Exception ex)
                {
                    if (!DeviceErrors.IsUserCancel(ex))
                        MessageService.ShowWarning(DeviceErrors.Describe(ex));
                    stopped = true;
                    break;
                }
            }

            if (rekeyed > 0 && database.IsOpen)
            {
                MarkModified();
                _host.MainWindow.SetStatusEx(Utility.FormatCount(rekeyed, Resources.ResultRekeyedOne, Resources.ResultRekeyed));
            }
            else if (!stopped)
            {
                MessageService.ShowInfo(Resources.ResultRekeyUnchanged);
            }
        }

        private void MarkModified()
        {
            _host.MainWindow.UpdateUI(false, null, false, null, true, null, true);
        }

        private static string DisplayName(PwDatabase database)
        {
            if (database == null || database.IOConnectionInfo == null)
                return string.Empty;
            return database.IOConnectionInfo.GetDisplayName();
        }

        #endregion

        #region Re-encryption

        private void OnWindowAdded(object sender, GwmWindowEventArgs e)
        {
            var form = e != null ? e.Form as PwEntryForm : null;
            if (form != null)
                form.EntrySaved += OnEntrySaved;
        }

        /// <summary>
        /// A protected entry was edited and may hold a new plain text password. By now KeePass has backed up the state
        /// before the edit, which still holds the payload.
        /// </summary>
        private void OnEntrySaved(object sender, EventArgs e)
        {
            // KeePass also raises this for a throw-away copy, to check for changes when the dialog closes; the copy is
            // not the entry, so only the entry itself is looked at.
            var form = sender as PwEntryForm;
            var entry = form != null ? form.EntryRef : null;
            if (entry == null || !EntryProtection.NeedsEncryption(entry) || IsDeviceBusy)
                return;

            var outcome = ProtectionWorker.Protect(null, new[] { entry }, new RunOptions { NoDeviceTimeoutMs = AutomaticNoDeviceTimeoutMs }, null);

            // Anything not encrypted now is encrypted before the database is saved, or the user is asked then.
            if (outcome.Error != null && !(outcome.Error is NoDeviceException))
                MessageService.ShowWarning(DeviceErrors.Describe(outcome.Error));
        }

        /// <summary>
        /// Encrypt flagged plain text passwords before the database is saved. Edits from anywhere but the entry dialog
        /// end up here: browser plugins, import, synchronization.
        /// </summary>
        public void OnFileSavingPre(FileSavingEventArgs e)
        {
            var database = e != null ? e.Database : null;
            if (database == null || !database.IsOpen || database.RootGroup == null)
                return;

            while (true)
            {
                var pending = PendingEntries(database);
                if (pending.Count == 0)
                    return;

                string reason;
                if (IsDeviceBusy)
                {
                    reason = Resources.SaveDeviceBusy;
                }
                else
                {
                    var outcome = ProtectionWorker.Protect(database, pending, new RunOptions { NoDeviceTimeoutMs = AutomaticNoDeviceTimeoutMs }, DisplayName(database));
                    if (outcome.Completed)
                        return;
                    reason = outcome.Error != null ? DeviceErrors.Describe(outcome.Error) : null;
                }

                if (!database.IsOpen)
                    return;
                int count = PendingEntries(database).Count;
                if (count == 0)
                    return;

                switch (UnprotectedSaveForm.Ask(DisplayName(database), count, reason))
                {
                    case UnprotectedSaveChoice.Retry:
                        continue;
                    case UnprotectedSaveChoice.SaveAnyway:
                        // The flag stays: the next save with the Trezor encrypts them.
                        return;
                    default:
                        e.Cancel = true;
                        return;
                }
            }
        }

        private static List<PwEntry> PendingEntries(PwDatabase database)
        {
            return database.RootGroup.GetEntries(true).Where(EntryProtection.NeedsEncryption).ToList();
        }

        #endregion

        #region Session

        private void OnFileClosed(object sender, FileClosedEventArgs e)
        {
            // Locking closes the database too.
            _placeholders.ClearCache();
            _sessionCheckDue = true;
        }

        private void OnIdle(object sender, EventArgs e)
        {
            _placeholders.OnIdle(TrezorRequestRunner.IsActive);

            int now = Environment.TickCount;
            if (!_sessionCheckDue && unchecked(now - _lastSessionCheck) < SessionCheckIntervalMs)
                return;
            _lastSessionCheck = now;
            _sessionCheckDue = false;

            // Closed when no unlocked database needs the Trezor: a closed or locked one, or a key prompt the user
            // cancelled. An open connection probably keeps other applications such as Trezor Suite from the device.
            if (TrezorSession.IsOpen && !IsDeviceBusy && !AnyOpenDatabaseUsesTrezor())
                TrezorSession.Close();
        }

        private bool AnyOpenDatabaseUsesTrezor()
        {
            foreach (var document in _host.MainWindow.DocumentManager.Documents)
            {
                var database = document.Database;
                if (database == null || !database.IsOpen)
                    continue;
                if (TrezorKeyProvider.FindTrezorKey(database.MasterKey) != null || HasFlaggedEntry(database))
                    return true;
            }
            return false;
        }

        private static bool HasFlaggedEntry(PwDatabase database)
        {
            if (database.RootGroup == null)
                return false;
            bool found = false;
            EntryHandler handler = entry =>
            {
                found = EntryProtection.IsFlagged(entry);
                return !found;
            };
            database.RootGroup.TraverseTree(TraversalMethod.PreOrder, null, handler);
            return found;
        }

        #endregion
    }
}
