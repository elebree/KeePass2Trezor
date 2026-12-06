using KeePass.Resources;
using KeePass.UI;
using KeePass2Trezor.Device;
using KeePass2Trezor.Forms;
using KeePass2Trezor.Properties;
using KeePassLib;
using KeePassLib.Interfaces;
using KeePassLib.Keys;
using KeePassLib.Serialization;
using KeePassLib.Utility;
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Windows.Forms;
using Trezor.Net;

namespace KeePass2Trezor
{
    public sealed class TrezorKeyProvider : KeyProvider
    {
        private readonly Func<Form, DialogResult> _showDialogAndDestroyHandler;
        private Form _dlg = null;

        private DialogResult ShowTrezorInfoDialog(string title, string caption, string description, string message)
        {
            using (var dlg = new TrezorConnectForm(title, caption, description, message))
            {
                return _showDialogAndDestroyHandler(dlg);
            }
        }
        private DialogResult ShowDialogAndDestroy(Form form)
        {
            _dlg = form;
            var result = UIUtil.ShowDialogAndDestroy(form);
            _dlg = null;
            return result;
        }

        private void CloseCurrentDialog(DialogResult result = DialogResult.Retry)
        {
            if (_dlg != null && _dlg.Created)
                _dlg.Invoke((MethodInvoker)delegate
                {
                    // close the form on the forms thread
                    _dlg.DialogResult = result;
                    _dlg.Close();
                });
        }

        public TrezorKeyProvider()
        {
            _showDialogAndDestroyHandler = ShowDialogAndDestroy;
        }

        public TrezorKeyProvider(Func<Form, DialogResult> ShowDialogAndDestroy)
        {
            _showDialogAndDestroyHandler = ShowDialogAndDestroy;
        }

        public static string ProviderName
        {
            get
            {
                return Resources.TrezorKeyProvider;
            }
        }

        public override string Name
        {
            get
            {
                return ProviderName;
            }
        }

        public override bool SecureDesktopCompatible
        {
            get
            {
                return true;
            }
        }

        /// <summary>
        /// Read Trezor key Id from source.
        /// </summary>
        /// <param name="ioSource">Source connection.</param>
        /// <returns>Trezor key Id</returns>
        private byte[] ReadTrezorKeyId(IOConnectionInfo ioSource)
        {
            PwDatabase db;
            System.Reflection.MethodInfo loadHeaderMethod = typeof(PwDatabase).GetMethod("LoadHeader");
            if (loadHeaderMethod != null)
            {
                // Use the static method PwDatabase.LoadHeader(ioSource) to load header through reflection for KeePass v2.52+
                db = loadHeaderMethod.Invoke(null, new[] { ioSource }) as PwDatabase;
            }
            else
            {
                // Use the tricky way for older versions of the KeePass
                db = new PwDatabase()
                {
                    MasterKey = new CompositeKey(),
                    RootGroup = new PwGroup()
                };
                KdbxFile kdbx = new KdbxFile(db);
                try
                {
                    using (Stream s = IOConnection.OpenRead(ioSource))
                    {
                        kdbx.Load(s, KdbxFormat.Default, new NullStatusLogger());
                    }
                }
                catch (InvalidCompositeKeyException)
                {
                    // HACK:
                    // The KeePass API prior to version 2.52 did not have a proper method for reading
                    // database headers without attempt to decrypt it so all we have to do is try to
                    // decrypt the database with a dummy master key and ignore the thrown exception.
                }
            }

            return db.PublicCustomData.GetByteArray(TrezorKeysCache.TrezorPropertyKey);
        }

        public override byte[] GetKey(KeyProviderQueryContext ctx)
        {
            try
            {
                byte[] keyId;
                byte[] pb = Create(ctx, ctx.CreatingNewKey, out keyId);
                if (pb == null)
                    return null;

                if (ctx.CreatingNewKey)
                {
                    // Only now that the device has produced the key. FileSavingPre writes the ID into the
                    // database when, and only when, the database is saved with this key.
                    RememberNewKeyId(pb, keyId);
                }

                // KeePass clears the returned byte array, thus make a copy
                byte[] pbRet = new byte[pb.Length];
                Array.Copy(pb, pbRet, pb.Length);
                return pbRet;
            }
            catch (Exception ex)
            {
                var message = ex.Message;
                if (ex is AggregateException)
                {
                    ex = ex.InnerException;
                    message = ex.Message;
                }

                var fex = ex as FailureException<Trezor.Net.Contracts.Common.Failure>;
                if (fex != null)
                {
                    message = fex.Failure.Message;
                }

                MessageService.ShowWarning(message);
            }

            return null;
        }

        /// <summary>
        /// Convert a key to the string representation.
        /// </summary>
        /// <param name="keyId"></param>
        /// <returns></returns>
        private static string KeyToString(byte[] keyId)
        {
            return Convert.ToBase64String(keyId.Skip(1).ToArray());
        }

        /// <summary>
        /// Remember the ID of a newly created key until a database using the key is saved.
        /// </summary>
        /// <param name="key">The key returned to KeePass.</param>
        /// <param name="keyId">Trezor key ID the key was derived with.</param>
        private void RememberNewKeyId(byte[] key, byte[] keyId)
        {
            // KeePass stores the key returned by GetKey in a KcpCustomKey, hashed with SHA-256 unless
            // DirectKey is set. Cache it in the same form, so FileSavingPre can match it against KeyData.
            if (DirectKey)
            {
                TrezorKeysCache.Instance.Add(key, keyId);
                return;
            }

            using (var sha256 = new SHA256Managed())
            {
                byte[] keyData = sha256.ComputeHash(key);
                TrezorKeysCache.Instance.Add(keyData, keyId);
                MemUtil.ZeroByteArray(keyData);
            }
        }

        /// <summary>
        /// Find the Trezor part of a composite master key.
        /// </summary>
        /// <param name="masterKey">Master key of a database.</param>
        /// <returns>The Trezor key, or null if the master key does not use Trezor.</returns>
        internal static KcpCustomKey FindTrezorKey(CompositeKey masterKey)
        {
            if (masterKey == null)
                return null;

            return masterKey.UserKeys.OfType<KcpCustomKey>().FirstOrDefault(k => k.Name == ProviderName);
        }

        /// <summary>
        /// Get the key ID of a database that is open in KeePass with a Trezor key created in this session
        /// and not saved yet, so the file does not contain the ID.
        /// </summary>
        /// <param name="ioc">Database connection.</param>
        /// <returns>Trezor key ID, or null.</returns>
        private static byte[] GetUnsavedKeyId(IOConnectionInfo ioc)
        {
            var host = KeePass2TrezorExt.Host;
            if (host == null || host.MainWindow == null)
                return null;

            foreach (var document in host.MainWindow.DocumentManager.Documents)
            {
                var db = document.Database;
                if (db == null || !db.IsOpen || db.IOConnectionInfo.Path != ioc.Path)
                    continue;

                var trezorKey = FindTrezorKey(db.MasterKey);
                return trezorKey != null ? TrezorKeysCache.Instance.Get(trezorKey.KeyData) : null;
            }

            return null;
        }

        private byte[] Create(KeyProviderQueryContext ctx, bool creatingNewKey, out byte[] keyId)
        {
            keyId = null;
            if (creatingNewKey)
            {
                // Generate a random key ID unique for each database encrypted with Trezor.
                keyId = KeePassLib.Cryptography.CryptoRandom.Instance.GetRandomBytes(7);
                // The first byte of the key ID is zero and is reserved for future use.
                keyId[0] = 0;
            }
            else
            {
                keyId = ReadTrezorKeyId(ctx.DatabaseIOInfo);
                if (keyId == null)
                {
                    // The file has no key ID yet, but the open database may already use a new Trezor key.
                    keyId = GetUnsavedKeyId(ctx.DatabaseIOInfo);
                }
                else if (keyId.Length == 0 || keyId.First() > 0)
                {
                    throw new Exception(Resources.ExceptionInvalidTrezorMasterKeyVersion);
                }
            }

            IKeyProviderDevice device = null;
            Task<byte[]> task = null;

            try
            {
                device = new TrezorDevice(null);
                device.OnChangeState += (Object sender, KeyDeviceStateEvent stateEvent) =>
                {
                    var state = stateEvent.State;
                    //if (state == TrezorDevice.TrezorState.Connected)
                    {
                        CloseCurrentDialog();
                    }
                };

                string databasePath = ctx.DatabasePath;
                string databaseName = UrlUtil.GetFileName(databasePath);
                string windowTitle = KPRes.OpenDatabase + ((!string.IsNullOrEmpty(databaseName)) ? " - " + databaseName : "");

                byte[] secret;
                var startTime = DateTime.Now;
                var request = string.Format("Unlock encrypted KeePass storage{0}?", keyId != null ? " " + KeyToString(keyId) : "");
                task = device.GetKeyByRequest(request);
                {
                    while (!task.IsCompleted)
                    {
                        if (device.State == KeyDeviceState.Disconnected)
                        {
                            if (DialogResult.Cancel == ShowTrezorInfoDialog(
                                windowTitle,
                                Resources.ConnectTrezorCaption,
                                databasePath,
                                Resources.ConnectTrezorMessage))
                            {
                                return null;
                            }
                        }
                        else if (device.State == KeyDeviceState.Connected)
                        {
                            if (DialogResult.Cancel == ShowTrezorInfoDialog(
                                windowTitle,
                                Resources.ConnectedTrezorCaption,
                                databasePath,
                                device.StateMessage))
                            {
                                return null;
                            }
                        }
                        else if (device.State == KeyDeviceState.WaitConfirmation)
                        {
                            if (DialogResult.Cancel == ShowTrezorInfoDialog(
                                windowTitle,
                                Resources.ConfirmTrezorCaption,
                                databasePath,
                                Resources.ConfirmTrezorMessage + (keyId != null ? string.Format(Resources.ConfirmTrezorKeyID, KeyToString(keyId)) : "")))
                            {
                                return null;
                            }
                        }
                        else if (device.State == KeyDeviceState.Processing)
                        {
                            if (DialogResult.Cancel == ShowTrezorInfoDialog(
                                windowTitle,
                                Resources.TrezorWorkingCaption,
                                databasePath,
                                Resources.TrezorWorkingMessage))
                                return null;
                        }
                        else if (device.State == KeyDeviceState.WaitPIN || device.State == KeyDeviceState.WaitPassphrase)
                        {
                            using (var dlg = new TrezorPinPromptForm(windowTitle))
                            {
                                switch (_showDialogAndDestroyHandler(dlg))
                                {
                                    case DialogResult.OK:
                                        device.SetPin(dlg.Pin);
                                        break;
                                    case DialogResult.Cancel:
                                        return null;
                                }
                            }
                        }
                        else if (device.State == KeyDeviceState.Error)
                        {
                            throw new Exception(device.StateMessage);
                        }

                        Application.DoEvents();
                    }
                    CloseCurrentDialog();
                    if (task.Status == TaskStatus.Faulted)
                    {
                        throw new Exception(device.StateMessage);
                    }
                    secret = task.Result;
                }
                return secret;
            }
            finally
            {
                device?.Close();

                // Wait for the task complete
                task?.Wait();
                task?.Dispose();

                // Dispose resources
                device?.Dispose();
            }
        }
    }
}
