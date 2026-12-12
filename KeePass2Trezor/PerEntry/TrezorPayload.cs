using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace KeePass2Trezor.PerEntry
{
    /// <summary>
    /// A protected value in its stored form, <c>{TREZOR:&lt;base64url payload, unpadded&gt;}</c>.
    /// </summary>
    /// <remarks>
    /// Payload layout, version 1:
    /// <code>
    /// version    1      1
    /// promptLen  1      length of prompt
    /// prompt     ≤ 200  key_text, exactly as sent to the device, printable ASCII
    /// wrappedKey 32     CipherKeyValue(encrypt, ask_on_encrypt=false, ask_on_decrypt=true) of the entry key
    /// iv         16     random
    /// ciphertext 16·n   AES-256-CBC with PKCS7 padding of the UTF-8 secret
    /// mac        32     HMAC-SHA256 over all bytes before it
    /// </code>
    /// This class only reads and writes the format; <see cref="PayloadCipher"/> does the cryptography.
    /// </remarks>
    internal sealed class TrezorPayload
    {
        public const byte Version1 = 1;
        public const int KeyLength = 32;
        public const int IvLength = 16;
        public const int MacLength = 32;
        public const int BlockLength = 16;
        public const int MaxPromptLength = 200;

        private const string Prefix = "{TREZOR:";
        private const string Suffix = "}";

        private static readonly Regex TokenPattern = new Regex(@"\{TREZOR:[A-Za-z0-9_-]+\}", RegexOptions.CultureInvariant);
        private static readonly Regex WholeTokenPattern = new Regex(@"^\{TREZOR:[A-Za-z0-9_-]+\}$", RegexOptions.CultureInvariant);

        private readonly byte[] _wrappedKey;
        private readonly byte[] _iv;
        private readonly byte[] _ciphertext;
        private readonly byte[] _mac;

        public TrezorPayload(string prompt, byte[] wrappedKey, byte[] iv, byte[] ciphertext, byte[] mac)
        {
            ValidatePrompt(prompt);
            if (wrappedKey == null || wrappedKey.Length != KeyLength)
                throw new ArgumentException("The wrapped key must be 32 bytes.", "wrappedKey");
            if (iv == null || iv.Length != IvLength)
                throw new ArgumentException("The IV must be 16 bytes.", "iv");
            if (ciphertext == null || ciphertext.Length == 0 || ciphertext.Length % BlockLength != 0)
                throw new ArgumentException("The ciphertext must be a non-empty multiple of 16 bytes.", "ciphertext");
            if (mac == null || mac.Length != MacLength)
                throw new ArgumentException("The MAC must be 32 bytes.", "mac");

            Prompt = prompt;
            _wrappedKey = (byte[])wrappedKey.Clone();
            _iv = (byte[])iv.Clone();
            _ciphertext = (byte[])ciphertext.Clone();
            _mac = (byte[])mac.Clone();
        }

        public byte Version
        {
            get { return Version1; }
        }

        /// <summary>The text the device shows; part of the key derivation.</summary>
        public string Prompt { get; private set; }

        public byte[] WrappedKey
        {
            get { return (byte[])_wrappedKey.Clone(); }
        }

        public byte[] Iv
        {
            get { return (byte[])_iv.Clone(); }
        }

        public byte[] Ciphertext
        {
            get { return (byte[])_ciphertext.Clone(); }
        }

        public byte[] Mac
        {
            get { return (byte[])_mac.Clone(); }
        }

        /// <summary>
        /// Whether the whole value is exactly one payload placeholder.
        /// </summary>
        public static bool IsToken(string value)
        {
            return !string.IsNullOrEmpty(value) && WholeTokenPattern.IsMatch(value);
        }

        /// <summary>
        /// Whether the text contains a payload placeholder anywhere.
        /// </summary>
        public static bool ContainsToken(string text)
        {
            return !string.IsNullOrEmpty(text) && text.IndexOf(Prefix, StringComparison.Ordinal) >= 0 && TokenPattern.IsMatch(text);
        }

        /// <summary>
        /// Replace every payload placeholder in the text.
        /// </summary>
        public static string ReplaceTokens(string text, Func<string, string> replace)
        {
            if (replace == null)
                throw new ArgumentNullException("replace");
            if (string.IsNullOrEmpty(text))
                return text;
            return TokenPattern.Replace(text, m => replace(m.Value) ?? string.Empty);
        }

        /// <summary>
        /// The bytes the MAC covers: everything before it.
        /// </summary>
        public static byte[] AuthenticatedData(string prompt, byte[] wrappedKey, byte[] iv, byte[] ciphertext)
        {
            ValidatePrompt(prompt);
            using (var ms = new MemoryStream())
            {
                var promptBytes = Encoding.ASCII.GetBytes(prompt);
                ms.WriteByte(Version1);
                ms.WriteByte((byte)promptBytes.Length);
                ms.Write(promptBytes, 0, promptBytes.Length);
                ms.Write(wrappedKey, 0, wrappedKey.Length);
                ms.Write(iv, 0, iv.Length);
                ms.Write(ciphertext, 0, ciphertext.Length);
                return ms.ToArray();
            }
        }

        public byte[] AuthenticatedData()
        {
            return AuthenticatedData(Prompt, _wrappedKey, _iv, _ciphertext);
        }

        public byte[] ToBytes()
        {
            var data = AuthenticatedData();
            var result = new byte[data.Length + MacLength];
            Buffer.BlockCopy(data, 0, result, 0, data.Length);
            Buffer.BlockCopy(_mac, 0, result, data.Length, MacLength);
            return result;
        }

        public string ToToken()
        {
            return Prefix + Base64Url.Encode(ToBytes()) + Suffix;
        }

        /// <summary>
        /// Parse a placeholder.
        /// </summary>
        /// <exception cref="FormatException">The value is not a valid payload.</exception>
        /// <exception cref="NotSupportedException">The payload has a newer format version.</exception>
        public static TrezorPayload FromToken(string token)
        {
            if (!IsToken(token))
                throw new FormatException("The value is not a Trezor-protected value.");
            var body = token.Substring(Prefix.Length, token.Length - Prefix.Length - Suffix.Length);
            return FromBytes(Base64Url.Decode(body));
        }

        /// <exception cref="FormatException">The data is not a valid payload.</exception>
        /// <exception cref="NotSupportedException">The payload has a newer format version.</exception>
        public static TrezorPayload FromBytes(byte[] data)
        {
            if (data == null || data.Length < 2)
                throw new FormatException("The protected value is too short.");
            if (data[0] != Version1)
                throw new NotSupportedException(string.Format("Protected value format version {0} is not supported.", data[0]));

            int promptLength = data[1];
            int fixedLength = 2 + promptLength + KeyLength + IvLength + MacLength;
            if (promptLength > MaxPromptLength || data.Length < fixedLength + BlockLength)
                throw new FormatException("The protected value is too short.");
            int ciphertextLength = data.Length - fixedLength;
            if (ciphertextLength % BlockLength != 0)
                throw new FormatException("The protected value has an invalid length.");

            int offset = 2;
            for (int i = offset; i < offset + promptLength; i++)
            {
                if (!IsPrintableAscii((char)data[i]))
                    throw new FormatException("The prompt of the protected value is not printable ASCII.");
            }
            var prompt = Encoding.ASCII.GetString(data, offset, promptLength);
            offset += promptLength;

            var wrappedKey = Slice(data, ref offset, KeyLength);
            var iv = Slice(data, ref offset, IvLength);
            var ciphertext = Slice(data, ref offset, ciphertextLength);
            var mac = Slice(data, ref offset, MacLength);
            return new TrezorPayload(prompt, wrappedKey, iv, ciphertext, mac);
        }

        internal static bool IsPrintableAscii(char c)
        {
            return c >= 0x20 && c <= 0x7E;
        }

        private static void ValidatePrompt(string prompt)
        {
            if (string.IsNullOrEmpty(prompt))
                throw new ArgumentException("The prompt must not be empty.", "prompt");
            if (prompt.Length > MaxPromptLength)
                throw new ArgumentException("The prompt is longer than 200 characters.", "prompt");
            foreach (char c in prompt)
            {
                if (!IsPrintableAscii(c))
                    throw new ArgumentException("The prompt must be printable ASCII.", "prompt");
            }
        }

        private static byte[] Slice(byte[] data, ref int offset, int length)
        {
            var result = new byte[length];
            Buffer.BlockCopy(data, offset, result, 0, length);
            offset += length;
            return result;
        }
    }

    /// <summary>
    /// Base64url without padding (RFC 4648, section 5). SprEngine runs other passes over a field before the plugin
    /// sees it, so the stored value must not contain '+', '=', '%' or '{'.
    /// </summary>
    internal static class Base64Url
    {
        public static string Encode(byte[] data)
        {
            return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        /// <exception cref="FormatException">Not valid base64url.</exception>
        public static byte[] Decode(string text)
        {
            if (text == null)
                throw new ArgumentNullException("text");
            foreach (char c in text)
            {
                bool valid = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
                if (!valid)
                    throw new FormatException("Invalid base64url character.");
            }
            if (text.Length % 4 == 1)
                throw new FormatException("Invalid base64url length.");

            var s = text.Replace('-', '+').Replace('_', '/');
            s += new string('=', (4 - s.Length % 4) % 4);
            return Convert.FromBase64String(s);
        }
    }
}
