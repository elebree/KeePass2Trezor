using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace KeePass2Trezor.PerEntry
{
    /// <summary>
    /// Wraps and unwraps entry keys. The device implementation sends
    /// <c>CipherKeyValue(m/10016'/0, prompt, ask_on_encrypt=false, ask_on_decrypt=true)</c> without an IV, so wrapping
    /// needs no confirmation and unwrapping needs one.
    /// </summary>
    internal interface IEntryKeyWrapper
    {
        /// <summary>Wrap a 32-byte entry key.</summary>
        /// <returns>The 32-byte wrapped key, or null if the user cancelled.</returns>
        byte[] Wrap(string prompt, byte[] entryKey);

        /// <summary>Unwrap a 32-byte wrapped key. The device shows the prompt and waits for confirmation.</summary>
        /// <returns>The 32-byte entry key, or null if the user cancelled.</returns>
        byte[] Unwrap(string prompt, byte[] wrappedKey);
    }

    /// <summary>
    /// Encrypts and decrypts protected values in the format of <see cref="TrezorPayload"/>.
    /// </summary>
    /// <remarks>
    /// Everything here is symmetric: AES-256-CBC with PKCS7 padding, then HMAC-SHA256 over the whole payload
    /// (encrypt-then-MAC). Both keys come from the entry key, which only the device can unwrap. The device's own
    /// AES-CBC has no authentication, so unwrapping with the wrong prompt or wallet yields a wrong key, and the MAC
    /// check is what detects it.
    /// </remarks>
    internal static class PayloadCipher
    {
        public const string EncryptionKeyLabel = "KP2T/enc";
        public const string MacKeyLabel = "KP2T/mac";

        private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);

        /// <summary>
        /// Encrypt a secret under a new random entry key. Needs no device confirmation.
        /// </summary>
        /// <returns>The payload, or null if the user cancelled.</returns>
        public static TrezorPayload Seal(string plaintext, string prompt, IEntryKeyWrapper wrapper)
        {
            using (var sealer = new PayloadSealer(wrapper))
            {
                return sealer.Seal(plaintext, prompt);
            }
        }

        /// <summary>
        /// Encrypt a secret with a given entry key, wrapped key and IV. Deterministic; for test vectors and for
        /// <see cref="PayloadSealer"/>.
        /// </summary>
        public static TrezorPayload Seal(string plaintext, string prompt, byte[] entryKey, byte[] wrappedKey, byte[] iv)
        {
            if (plaintext == null)
                throw new ArgumentNullException("plaintext");
            CheckLength(entryKey, TrezorPayload.KeyLength, "entryKey");
            CheckLength(wrappedKey, TrezorPayload.KeyLength, "wrappedKey");
            CheckLength(iv, TrezorPayload.IvLength, "iv");

            byte[] encryptionKey = DeriveKey(entryKey, EncryptionKeyLabel);
            byte[] macKey = DeriveKey(entryKey, MacKeyLabel);
            byte[] plain = StrictUtf8.GetBytes(plaintext);
            try
            {
                byte[] ciphertext = Transform(encryptionKey, iv, plain, true);
                byte[] mac = ComputeMac(macKey, TrezorPayload.AuthenticatedData(prompt, wrappedKey, iv, ciphertext));
                return new TrezorPayload(prompt, wrappedKey, iv, ciphertext, mac);
            }
            finally
            {
                Clear(encryptionKey);
                Clear(macKey);
                Clear(plain);
            }
        }

        /// <summary>
        /// Decrypt a payload. The device asks the user to confirm.
        /// </summary>
        /// <returns>The secret, or null if the user cancelled.</returns>
        /// <exception cref="CryptographicException">Wrong device or wallet, or the payload was changed.</exception>
        public static string Open(TrezorPayload payload, IEntryKeyWrapper wrapper)
        {
            if (payload == null)
                throw new ArgumentNullException("payload");
            if (wrapper == null)
                throw new ArgumentNullException("wrapper");

            byte[] entryKey = wrapper.Unwrap(payload.Prompt, payload.WrappedKey);
            if (entryKey == null)
                return null;
            try
            {
                return Open(payload, entryKey);
            }
            finally
            {
                Clear(entryKey);
            }
        }

        /// <summary>
        /// Decrypt a payload with its entry key.
        /// </summary>
        /// <exception cref="CryptographicException">The key is wrong or the payload was changed.</exception>
        public static string Open(TrezorPayload payload, byte[] entryKey)
        {
            if (payload == null)
                throw new ArgumentNullException("payload");
            if (entryKey == null || entryKey.Length != TrezorPayload.KeyLength)
                throw new CryptographicException("The device returned a key of the wrong length.");

            byte[] encryptionKey = DeriveKey(entryKey, EncryptionKeyLabel);
            byte[] macKey = DeriveKey(entryKey, MacKeyLabel);
            byte[] plain = null;
            try
            {
                byte[] expected = ComputeMac(macKey, payload.AuthenticatedData());
                if (!FixedTimeEquals(expected, payload.Mac))
                    throw new CryptographicException("The protected value does not match this Trezor, or it was changed.");

                plain = Transform(encryptionKey, payload.Iv, payload.Ciphertext, false);
                return StrictUtf8.GetString(plain);
            }
            finally
            {
                Clear(encryptionKey);
                Clear(macKey);
                Clear(plain);
            }
        }

        internal static byte[] DeriveKey(byte[] entryKey, string label)
        {
            using (var hmac = new HMACSHA256(entryKey))
            {
                return hmac.ComputeHash(Encoding.ASCII.GetBytes(label));
            }
        }

        internal static byte[] RandomBytes(int count)
        {
            var data = new byte[count];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(data);
            }
            return data;
        }

        internal static void Clear(byte[] data)
        {
            if (data != null)
                Array.Clear(data, 0, data.Length);
        }

        private static byte[] ComputeMac(byte[] macKey, byte[] data)
        {
            using (var hmac = new HMACSHA256(macKey))
            {
                return hmac.ComputeHash(data);
            }
        }

        private static byte[] Transform(byte[] key, byte[] iv, byte[] data, bool encrypt)
        {
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.KeySize = 256;
                aes.Key = key;
                aes.IV = iv;
                using (var transform = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor())
                {
                    return transform.TransformFinalBlock(data, 0, data.Length);
                }
            }
        }

        private static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length)
                return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
                diff |= a[i] ^ b[i];
            return diff == 0;
        }

        private static void CheckLength(byte[] data, int length, string name)
        {
            if (data == null || data.Length != length)
                throw new ArgumentException(string.Format("{0} must be {1} bytes.", name, length), name);
        }
    }

    /// <summary>
    /// Encrypts several secrets of one entry, typically its password and the passwords in its history snapshots.
    /// </summary>
    /// <remarks>
    /// Secrets with the same prompt share one entry key, so the device wraps it once. Each payload still gets its own
    /// random IV. Use a new instance per entry: entries never share keys, so approving one entry on the device never
    /// unlocks another.
    /// </remarks>
    internal sealed class PayloadSealer : IDisposable
    {
        private readonly IEntryKeyWrapper _wrapper;
        private readonly Dictionary<string, KeyValuePair<byte[], byte[]>> _keys = new Dictionary<string, KeyValuePair<byte[], byte[]>>(StringComparer.Ordinal);

        public PayloadSealer(IEntryKeyWrapper wrapper)
        {
            if (wrapper == null)
                throw new ArgumentNullException("wrapper");
            _wrapper = wrapper;
        }

        /// <returns>The payload, or null if the user cancelled.</returns>
        public TrezorPayload Seal(string plaintext, string prompt)
        {
            KeyValuePair<byte[], byte[]> keys;
            if (!_keys.TryGetValue(prompt, out keys))
            {
                byte[] entryKey = PayloadCipher.RandomBytes(TrezorPayload.KeyLength);
                byte[] wrapped = _wrapper.Wrap(prompt, entryKey);
                if (wrapped == null)
                {
                    PayloadCipher.Clear(entryKey);
                    return null;
                }
                if (wrapped.Length != TrezorPayload.KeyLength)
                {
                    PayloadCipher.Clear(entryKey);
                    throw new CryptographicException("The device returned a wrapped key of the wrong length.");
                }
                keys = new KeyValuePair<byte[], byte[]>(entryKey, wrapped);
                _keys.Add(prompt, keys);
            }

            return PayloadCipher.Seal(plaintext, prompt, keys.Key, keys.Value, PayloadCipher.RandomBytes(TrezorPayload.IvLength));
        }

        public void Dispose()
        {
            foreach (var keys in _keys.Values)
                PayloadCipher.Clear(keys.Key);
            _keys.Clear();
        }
    }
}
