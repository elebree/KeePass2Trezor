using KeePassLib.Security;
using KeePassLib.Utility;
using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace KeePass2Trezor
{
    /// <summary>
    /// Cache containing IDs of Trezor keys created in this session, until a database using the key is saved.
    /// </summary>
    /// <remarks>
    /// Entries are looked up by a fingerprint of the key itself, never by file path. A path can hold a different
    /// database, or the same database still encrypted with its previous key after a cancelled or discarded master
    /// key change. Writing an ID that does not belong to the database's key makes the database impossible to open.
    /// </remarks>
    class TrezorKeysCache
    {
        public static readonly string TrezorPropertyKey = "trezor";
        private readonly Dictionary<string, byte[]> cache = new Dictionary<string, byte[]>();
        private TrezorKeysCache() { }

        private static readonly TrezorKeysCache instance = new TrezorKeysCache();
        public static TrezorKeysCache Instance
        {
            get
            {
                return instance;
            }
        }

        /// <summary>
        /// Add the ID of a newly created Trezor key.
        /// </summary>
        /// <param name="keyData">The key as KeePass stores it in <see cref="KeePassLib.Keys.KcpCustomKey.KeyData"/>.</param>
        /// <param name="keyId">Trezor key ID</param>
        public void Add(byte[] keyData, byte[] keyId)
        {
            var fingerprint = Fingerprint(keyData);
            lock (cache)
            {
                cache[fingerprint] = keyId;
            }
        }

        /// <summary>
        /// Get the ID of a Trezor key created in this session.
        /// </summary>
        /// <param name="keyData"><see cref="KeePassLib.Keys.KcpCustomKey.KeyData"/> of the database's Trezor key.</param>
        /// <returns>Trezor key ID, or null if the key was not created in this session.</returns>
        public byte[] Get(ProtectedBinary keyData)
        {
            byte[] data = keyData.ReadData();
            try
            {
                var fingerprint = Fingerprint(data);
                lock (cache)
                {
                    byte[] keyId;
                    return cache.TryGetValue(fingerprint, out keyId) ? keyId : null;
                }
            }
            finally
            {
                MemUtil.ZeroByteArray(data);
            }
        }

        /// <summary>
        /// Hash the key data, so that the cache does not hold a copy of the key itself.
        /// </summary>
        private static string Fingerprint(byte[] keyData)
        {
            using (var sha256 = new SHA256Managed())
            {
                return Convert.ToBase64String(sha256.ComputeHash(keyData));
            }
        }
    }
}
