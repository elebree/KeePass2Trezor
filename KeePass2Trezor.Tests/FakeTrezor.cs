using KeePass2Trezor.PerEntry;
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace KeePass2Trezor.Tests
{
    /// <summary>
    /// A software model of the Trezor's <c>CipherKeyValue</c> as the plugin uses it for entry keys: the AES key and IV
    /// come from HMAC-SHA512 over the key text and the confirmation flags, keyed with the node's private key, and the
    /// value is encrypted with AES-256-CBC without padding.
    /// </summary>
    internal sealed class FakeTrezor : IEntryKeyWrapper
    {
        private readonly byte[] _nodeKey;

        public FakeTrezor(byte[] nodeKey)
        {
            _nodeKey = (byte[])nodeKey.Clone();
        }

        /// <summary>A device with a node key derived from a seed byte; different seeds are different wallets.</summary>
        public static FakeTrezor WithSeed(byte seed)
        {
            var key = new byte[32];
            for (int i = 0; i < key.Length; i++)
                key[i] = (byte)(seed + i);
            return new FakeTrezor(key);
        }

        public List<string> WrapPrompts { get; } = new List<string>();
        public List<string> UnwrapPrompts { get; } = new List<string>();

        /// <summary>Simulates the user cancelling a request: return true to cancel.</summary>
        public Func<string, bool> CancelWrap { get; set; }

        public Func<string, bool> CancelUnwrap { get; set; }

        public byte[] Wrap(string prompt, byte[] entryKey)
        {
            WrapPrompts.Add(prompt);
            if (CancelWrap != null && CancelWrap(prompt))
                return null;
            return Cipher(prompt, entryKey, true);
        }

        public byte[] Unwrap(string prompt, byte[] wrappedKey)
        {
            UnwrapPrompts.Add(prompt);
            if (CancelUnwrap != null && CancelUnwrap(prompt))
                return null;
            return Cipher(prompt, wrappedKey, false);
        }

        private byte[] Cipher(string prompt, byte[] value, bool encrypt)
        {
            byte[] derived;
            using (var hmac = new HMACSHA512(_nodeKey))
            {
                derived = hmac.ComputeHash(Encoding.ASCII.GetBytes(prompt + "E0" + "D1"));
            }
            var key = new byte[32];
            var iv = new byte[16];
            Buffer.BlockCopy(derived, 0, key, 0, 32);
            Buffer.BlockCopy(derived, 32, iv, 0, 16);

            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                aes.IV = iv;
                using (var transform = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor())
                {
                    return transform.TransformFinalBlock(value, 0, value.Length);
                }
            }
        }
    }

    internal static class Bytes
    {
        public static byte[] Range(int start, int count)
        {
            var data = new byte[count];
            for (int i = 0; i < count; i++)
                data[i] = (byte)(start + i);
            return data;
        }

        public static byte[] FromHex(string hex)
        {
            var data = new byte[hex.Length / 2];
            for (int i = 0; i < data.Length; i++)
                data[i] = Convert.ToByte(hex.Substring(2 * i, 2), 16);
            return data;
        }
    }
}
