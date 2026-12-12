using KeePass2Trezor.PerEntry;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Linq;

namespace KeePass2Trezor.Tests
{
    [TestClass]
    public class TrezorPayloadTests
    {
        private const string Prompt = "Unlock Example Mail for user jane.doe@example.com?";

        private static TrezorPayload Sample(int ciphertextBlocks = 2)
        {
            return new TrezorPayload(Prompt, Bytes.Range(0x20, 32), Bytes.Range(0x40, 16), Bytes.Range(0x60, 16 * ciphertextBlocks), Bytes.Range(0xA0, 32));
        }

        [TestMethod]
        public void Token_RoundTrips()
        {
            var payload = Sample();
            var parsed = TrezorPayload.FromToken(payload.ToToken());

            Assert.AreEqual(Prompt, parsed.Prompt);
            CollectionAssert.AreEqual(payload.WrappedKey, parsed.WrappedKey);
            CollectionAssert.AreEqual(payload.Iv, parsed.Iv);
            CollectionAssert.AreEqual(payload.Ciphertext, parsed.Ciphertext);
            CollectionAssert.AreEqual(payload.Mac, parsed.Mac);
        }

        [TestMethod]
        public void ToBytes_FollowsLayout()
        {
            var bytes = Sample(1).ToBytes();

            Assert.AreEqual(1, bytes[0], "version");
            Assert.AreEqual(Prompt.Length, bytes[1], "prompt length");
            Assert.AreEqual(2 + Prompt.Length + 32 + 16 + 16 + 32, bytes.Length);
            Assert.AreEqual(0x20, bytes[2 + Prompt.Length], "wrapped key follows the prompt");
            Assert.AreEqual(0xA0, bytes[bytes.Length - 32], "MAC is last");
        }

        [TestMethod]
        public void Token_UsesOnlyCharactersSprEngineLeavesAlone()
        {
            for (int blocks = 1; blocks < 8; blocks++)
            {
                var token = Sample(blocks).ToToken();
                var body = token.Substring("{TREZOR:".Length, token.Length - "{TREZOR:".Length - 1);
                Assert.IsTrue(body.All(c => char.IsLetterOrDigit(c) || c == '-' || c == '_'), token);
                Assert.IsTrue(token.StartsWith("{TREZOR:", StringComparison.Ordinal) && token.EndsWith("}", StringComparison.Ordinal));
            }
        }

        [DataTestMethod]
        [DataRow("{TREZOR:abc_-09}", true)]
        [DataRow("{TREZOR:}", false)]
        [DataRow("{TREZOR:a+b}", false)]
        [DataRow("{TREZOR:abc}x", false)]
        [DataRow(" {TREZOR:abc}", false)]
        [DataRow("{trezor:abc}", false)]
        [DataRow("", false)]
        [DataRow(null, false)]
        public void IsToken(string value, bool expected)
        {
            Assert.AreEqual(expected, TrezorPayload.IsToken(value));
        }

        [TestMethod]
        public void ContainsToken_FindsTokenInsideText()
        {
            Assert.IsTrue(TrezorPayload.ContainsToken("user{TAB}{TREZOR:abc}{ENTER}"));
            Assert.IsFalse(TrezorPayload.ContainsToken("{PASSWORD}{ENTER}"));
            Assert.IsFalse(TrezorPayload.ContainsToken("{TREZOR:}"));
            Assert.IsFalse(TrezorPayload.ContainsToken(null));
        }

        [TestMethod]
        public void ReplaceTokens_ReplacesEachToken()
        {
            var result = TrezorPayload.ReplaceTokens("a{TREZOR:one}b{TREZOR:two}c", t => t == "{TREZOR:one}" ? "1" : null);
            Assert.AreEqual("a1bc", result);
        }

        [TestMethod]
        public void FromToken_RejectsNonToken()
        {
            Assert.ThrowsException<FormatException>(() => TrezorPayload.FromToken("plain text"));
        }

        [TestMethod]
        public void FromBytes_RejectsNewerVersion()
        {
            var bytes = Sample().ToBytes();
            bytes[0] = 2;
            Assert.ThrowsException<NotSupportedException>(() => TrezorPayload.FromBytes(bytes));
        }

        [TestMethod]
        public void FromBytes_RejectsTruncatedData()
        {
            var bytes = Sample(1).ToBytes();
            Assert.ThrowsException<FormatException>(() => TrezorPayload.FromBytes(bytes.Take(bytes.Length - 1).ToArray()));
            Assert.ThrowsException<FormatException>(() => TrezorPayload.FromBytes(bytes.Take(bytes.Length - 16).ToArray()));
            Assert.ThrowsException<FormatException>(() => TrezorPayload.FromBytes(new byte[] { 1 }));
            Assert.ThrowsException<FormatException>(() => TrezorPayload.FromBytes(null));
        }

        [TestMethod]
        public void FromBytes_RejectsNonPrintablePrompt()
        {
            var bytes = Sample().ToBytes();
            bytes[2] = 0x07;
            Assert.ThrowsException<FormatException>(() => TrezorPayload.FromBytes(bytes));
        }

        [TestMethod]
        public void FromBytes_RejectsOverlongPrompt()
        {
            var bytes = new byte[2 + 201 + 32 + 16 + 16 + 32];
            bytes[0] = 1;
            bytes[1] = 201;
            for (int i = 0; i < 201; i++)
                bytes[2 + i] = (byte)'a';
            Assert.ThrowsException<FormatException>(() => TrezorPayload.FromBytes(bytes));
        }

        [TestMethod]
        public void Constructor_ValidatesArguments()
        {
            var key = Bytes.Range(0, 32);
            var iv = Bytes.Range(0, 16);
            var ct = Bytes.Range(0, 16);
            var mac = Bytes.Range(0, 32);

            Assert.ThrowsException<ArgumentException>(() => new TrezorPayload("", key, iv, ct, mac));
            Assert.ThrowsException<ArgumentException>(() => new TrezorPayload("Unlock Café?", key, iv, ct, mac));
            Assert.ThrowsException<ArgumentException>(() => new TrezorPayload(new string('a', 201), key, iv, ct, mac));
            Assert.ThrowsException<ArgumentException>(() => new TrezorPayload(Prompt, Bytes.Range(0, 31), iv, ct, mac));
            Assert.ThrowsException<ArgumentException>(() => new TrezorPayload(Prompt, key, Bytes.Range(0, 15), ct, mac));
            Assert.ThrowsException<ArgumentException>(() => new TrezorPayload(Prompt, key, iv, Bytes.Range(0, 17), mac));
            Assert.ThrowsException<ArgumentException>(() => new TrezorPayload(Prompt, key, iv, new byte[0], mac));
            Assert.ThrowsException<ArgumentException>(() => new TrezorPayload(Prompt, key, iv, ct, Bytes.Range(0, 31)));
        }

        [TestMethod]
        public void Properties_ReturnCopies()
        {
            var payload = Sample();
            payload.WrappedKey[0] ^= 0xFF;
            payload.Mac[0] ^= 0xFF;
            Assert.AreEqual(0x20, payload.WrappedKey[0]);
            Assert.AreEqual(0xA0, payload.Mac[0]);
        }
    }

    [TestClass]
    public class Base64UrlTests
    {
        [TestMethod]
        public void RoundTrips_AllLengths()
        {
            for (int length = 0; length < 40; length++)
            {
                var data = Bytes.Range(0xF0, length);
                var text = Base64Url.Encode(data);
                Assert.IsFalse(text.Contains("=") || text.Contains("+") || text.Contains("/"), text);
                CollectionAssert.AreEqual(data, Base64Url.Decode(text));
            }
        }

        [DataTestMethod]
        [DataRow("ab+c")]
        [DataRow("ab/c")]
        [DataRow("abc=")]
        [DataRow("a")]
        [DataRow("abcde")]
        public void Decode_RejectsInvalidText(string text)
        {
            Assert.ThrowsException<FormatException>(() => Base64Url.Decode(text));
        }
    }
}
