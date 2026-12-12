using KeePass2Trezor.Device;
using KeePass2Trezor.Forms;
using KeePass2Trezor.Properties;
using KeePassLib;
using System;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Trezor.Net;
using Trezor.Net.Contracts.Common;

namespace KeePass2Trezor.PerEntry
{
    /// <summary>
    /// Wraps and unwraps entry keys on the Trezor of the shared session, with the usual dialogs.
    /// </summary>
    /// <remarks>
    /// Both directions use <c>ask_on_encrypt=false, ask_on_decrypt=true</c>: the flags are part of the key derivation,
    /// so they must be the same for both. Wrapping therefore needs no confirmation and unwrapping needs one. The master
    /// key uses both flags set, so an entry key never equals the master key, even for the same text.
    /// </remarks>
    internal sealed class DeviceKeyWrapper : IEntryKeyWrapper
    {
        private readonly TrezorRequestRunner _runner = new TrezorRequestRunner();
        private readonly Func<string, RequestTexts> _texts;
        private readonly RunOptions _options;

        private DeviceKeyWrapper(Func<string, RequestTexts> texts, RunOptions options)
        {
            _texts = texts;
            _options = options ?? new RunOptions();
        }

        /// <summary>Whether any request showed a dialog.</summary>
        public bool ShowedDialog { get; private set; }

        public static DeviceKeyWrapper ForEncryption(RunOptions options)
        {
            return new DeviceKeyWrapper(prompt => new RequestTexts
            {
                WindowTitle = Resources.EncryptWindowTitle,
                Description = Resources.EncryptDescription,
                ConfirmMessage = string.Format(Resources.ConfirmPromptMessage, prompt)
            }, options);
        }

        public static DeviceKeyWrapper ForDecryption(PwEntry entry, RunOptions options)
        {
            string title = entry != null ? entry.Strings.ReadSafe(PwDefs.TitleField) : string.Empty;
            return new DeviceKeyWrapper(prompt => new RequestTexts
            {
                WindowTitle = Resources.DecryptWindowTitle,
                Description = string.Format(Resources.EntryDescription, title),
                // The device shows the prompt stored in the payload. KeePass shows the same text, and the entry, so the
                // user can check that the device is asking about the entry they chose.
                ConfirmMessage = string.Format(Resources.ConfirmPromptMessage, prompt)
            }, options);
        }

        public byte[] Wrap(string prompt, byte[] entryKey)
        {
            return Run(prompt, device => device.CipherKeyValueAsync(prompt, entryKey, true, false, true));
        }

        public byte[] Unwrap(string prompt, byte[] wrappedKey)
        {
            return Run(prompt, device => device.CipherKeyValueAsync(prompt, wrappedKey, false, false, true));
        }

        private byte[] Run(string prompt, Func<IKeyProviderDevice, Task<byte[]>> request)
        {
            try
            {
                return _runner.Run(TrezorSession.Device, request, _texts(prompt), _options);
            }
            catch (Exception ex)
            {
                if (DeviceErrors.IsUserCancel(ex))
                    return null;
                throw;
            }
            finally
            {
                if (_runner.ShowedDialog)
                    ShowedDialog = true;
            }
        }
    }

    internal static class DeviceErrors
    {
        /// <summary>
        /// Whether the user rejected the request on the device or cancelled the PIN.
        /// </summary>
        public static bool IsUserCancel(Exception ex)
        {
            if (ex is OperationCanceledException)
                return true;
            var failure = ex as FailureException<Failure>;
            return failure != null && failure.Failure != null
                && (failure.Failure.Code == Failure.FailureType.FailureActionCancelled
                    || failure.Failure.Code == Failure.FailureType.FailurePinCancelled);
        }

        /// <summary>
        /// A message for the user.
        /// </summary>
        public static string Describe(Exception ex)
        {
            if (ex is CryptographicException)
                return Resources.ExceptionDecryptFailed;
            if (ex is System.NotSupportedException)
                return Resources.ExceptionUnsupportedPayload;
            if (ex is FormatException)
                return Resources.ExceptionInvalidPayload;

            var failure = ex as FailureException<Failure>;
            if (failure != null && failure.Failure != null && !string.IsNullOrEmpty(failure.Failure.Message))
                return failure.Failure.Message;
            return ex.Message;
        }
    }
}
