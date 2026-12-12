using KeePass2Trezor.PerEntry;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Linq;
using System.Security.Cryptography;

namespace KeePass2Trezor.Tests
{
    [TestClass]
    public class PayloadCipherTests
    {
        private const string Prompt = "Unlock Example Mail for user jane.doe@example.com?";

        // Computed independently: Python's hmac/hashlib for the keys and the MAC, OpenSSL for AES-256-CBC.
        private const string KnownToken =
            "{TREZOR:ATJVbmxvY2sgRXhhbXBsZSBNYWlsIGZvciB1c2VyIGphbmUuZG9lQGV4YW1wbGUuY29tPyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5" +
            "Ojs8PT4_QEFCQ0RFRkdISUpLTE1OTwhLNjFlp_A6J5KAP7pnQGUr9GUzllW2n06HQR4qw6RkR3hKeYqau4eB0XKyUdBAcA}";

        private const string KnownPlaintext = "Pässwort 123";

        [TestMethod]
        public void Seal_MatchesKnownAnswer()
        {
            var payload = PayloadCipher.Seal(KnownPlaintext, Prompt, Bytes.Range(0x00, 32), Bytes.Range(0x20, 32), Bytes.Range(0x40, 16));
            Assert.AreEqual(KnownToken, payload.ToToken());
        }

        [TestMethod]
        public void Open_MatchesKnownAnswer()
        {
            var payload = TrezorPayload.FromToken(KnownToken);
            Assert.AreEqual(KnownPlaintext, PayloadCipher.Open(payload, Bytes.Range(0x00, 32)));
        }

        [TestMethod]
        public void FakeTrezor_MatchesDeviceAlgorithm()
        {
            // Same reference implementation, node key 0xA0..0xBF, key text + "E0" + "D1".
            var device = new FakeTrezor(Bytes.Range(0xA0, 32));
            var wrapped = device.Wrap(Prompt, Bytes.Range(0x00, 32));
            CollectionAssert.AreEqual(Bytes.FromHex("2c6c29bb7619442bd5f7cdfd59b086dcd5af87d4d13689c882b6124a1168319a"), wrapped);
            CollectionAssert.AreEqual(Bytes.Range(0x00, 32), device.Unwrap(Prompt, wrapped));
        }

        [DataTestMethod]
        [DataRow("correct horse battery staple")]
        [DataRow("")]
        [DataRow("exactly 16 bytes")]
        [DataRow("пароль 日本 🔑")]
        public void RoundTrip_WithDevice(string secret)
        {
            var device = FakeTrezor.WithSeed(1);
            var payload = PayloadCipher.Seal(secret, Prompt, device);
            var parsed = TrezorPayload.FromToken(payload.ToToken());

            Assert.AreEqual(secret, PayloadCipher.Open(parsed, device));
            CollectionAssert.AreEqual(new[] { Prompt }, device.WrapPrompts);
            CollectionAssert.AreEqual(new[] { Prompt }, device.UnwrapPrompts);
        }

        [TestMethod]
        public void Seal_IsRandomized()
        {
            var device = FakeTrezor.WithSeed(1);
            var a = PayloadCipher.Seal("secret", Prompt, device);
            var b = PayloadCipher.Seal("secret", Prompt, device);
            Assert.AreNotEqual(a.ToToken(), b.ToToken());
            CollectionAssert.AreNotEqual(a.WrappedKey, b.WrappedKey);
            CollectionAssert.AreNotEqual(a.Iv, b.Iv);
        }

        [TestMethod]
        public void Open_WithOtherWallet_Fails()
        {
            var payload = PayloadCipher.Seal("secret", Prompt, FakeTrezor.WithSeed(1));
            Assert.ThrowsException<CryptographicException>(() => PayloadCipher.Open(payload, FakeTrezor.WithSeed(2)));
        }

        [TestMethod]
        public void Open_DetectsTampering()
        {
            var device = FakeTrezor.WithSeed(1);
            var bytes = PayloadCipher.Seal("secret", Prompt, device).ToBytes();

            // Every byte after the prompt length: prompt, wrapped key, IV, ciphertext and MAC.
            for (int i = 2; i < bytes.Length; i++)
            {
                var tampered = (byte[])bytes.Clone();
                tampered[i] ^= 0x01;
                TrezorPayload payload;
                try
                {
                    payload = TrezorPayload.FromBytes(tampered);
                }
                catch (System.FormatException)
                {
                    continue; // A prompt byte that became unprintable.
                }
                Assert.ThrowsException<CryptographicException>(() => PayloadCipher.Open(payload, device), "byte " + i);
            }
        }

        [TestMethod]
        public void Open_WithWrongKeyLength_Fails()
        {
            var payload = TrezorPayload.FromToken(KnownToken);
            Assert.ThrowsException<CryptographicException>(() => PayloadCipher.Open(payload, Bytes.Range(0, 16)));
        }

        [TestMethod]
        public void Cancel_ReturnsNull()
        {
            var device = FakeTrezor.WithSeed(1);
            var payload = PayloadCipher.Seal("secret", Prompt, device);

            device.CancelWrap = p => true;
            device.CancelUnwrap = p => true;
            Assert.IsNull(PayloadCipher.Seal("secret", Prompt, device));
            Assert.IsNull(PayloadCipher.Open(payload, device));
        }

        [TestMethod]
        public void DerivedKeys_DifferFromEachOtherAndFromEntryKey()
        {
            var entryKey = Bytes.Range(0, 32);
            var enc = PayloadCipher.DeriveKey(entryKey, PayloadCipher.EncryptionKeyLabel);
            var mac = PayloadCipher.DeriveKey(entryKey, PayloadCipher.MacKeyLabel);
            Assert.IsFalse(enc.SequenceEqual(mac));
            Assert.IsFalse(enc.SequenceEqual(entryKey));
        }
    }

    [TestClass]
    public class PayloadSealerTests
    {
        [TestMethod]
        public void SamePrompt_WrapsOnce_WithFreshIvs()
        {
            var device = FakeTrezor.WithSeed(1);
            using (var sealer = new PayloadSealer(device))
            {
                var a = sealer.Seal("current", "Unlock Example?");
                var b = sealer.Seal("previous", "Unlock Example?");

                Assert.AreEqual(1, device.WrapPrompts.Count);
                CollectionAssert.AreEqual(a.WrappedKey, b.WrappedKey);
                CollectionAssert.AreNotEqual(a.Iv, b.Iv);
                Assert.AreEqual("current", PayloadCipher.Open(a, device));
                Assert.AreEqual("previous", PayloadCipher.Open(b, device));
            }
        }

        [TestMethod]
        public void DifferentPrompts_WrapSeparately()
        {
            var device = FakeTrezor.WithSeed(1);
            using (var sealer = new PayloadSealer(device))
            {
                sealer.Seal("a", "Unlock Example?");
                sealer.Seal("b", "Unlock Old Example?");
            }
            CollectionAssert.AreEqual(new[] { "Unlock Example?", "Unlock Old Example?" }, device.WrapPrompts);
        }

        [TestMethod]
        public void Cancel_IsNotRemembered()
        {
            var device = FakeTrezor.WithSeed(1);
            bool cancel = true;
            device.CancelWrap = p => cancel;
            using (var sealer = new PayloadSealer(device))
            {
                Assert.IsNull(sealer.Seal("a", "Unlock Example?"));
                cancel = false;
                Assert.IsNotNull(sealer.Seal("a", "Unlock Example?"));
            }
            Assert.AreEqual(2, device.WrapPrompts.Count);
        }
    }
}
