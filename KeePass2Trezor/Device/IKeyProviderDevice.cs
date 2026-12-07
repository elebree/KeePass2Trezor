using System;
using System.Threading.Tasks;

namespace KeePass2Trezor.Device
{
    internal interface IKeyProviderDevice : IDisposable
    {
        KeyDeviceState State { get; }
        string StateMessage { get; }

        /// <summary>
        /// Incremented on every state change, also when a new request starts in the same state. A dialog that was built
        /// for an older version is out of date.
        /// </summary>
        int StateVersion { get; }

        event EventHandler<KeyDeviceStateEvent> OnChangeState;

        /// <summary>
        /// Send a <c>CipherKeyValue</c> request on path m/10016'/0. Requests run one at a time; the connection to the device
        /// is opened on first use and kept open until <see cref="Close"/>.
        /// </summary>
        /// <param name="key">Text shown on the device. It is part of the key derivation.</param>
        /// <param name="value">Data to encrypt or decrypt, a multiple of 16 bytes.</param>
        /// <param name="encrypt">Encrypt (true) or decrypt (false).</param>
        /// <param name="askOnEncrypt">Part of the key derivation; the device asks for confirmation when encrypting.</param>
        /// <param name="askOnDecrypt">Part of the key derivation; the device asks for confirmation when decrypting.</param>
        /// <returns>The result, or a cancelled task when <see cref="Cancel"/> was called.</returns>
        Task<byte[]> CipherKeyValueAsync(string key, byte[] value, bool encrypt, bool askOnEncrypt, bool askOnDecrypt);

        void SetPin(string pin);

        /// <summary>
        /// Cancel the request in progress, if any. The connection is closed, because a pending USB read cannot be
        /// interrupted otherwise; the next request reconnects.
        /// </summary>
        void Cancel();

        /// <summary>
        /// Cancel the request in progress and close the connection to the device.
        /// </summary>
        void Close();
    }
}
