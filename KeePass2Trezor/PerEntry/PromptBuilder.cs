using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace KeePass2Trezor.PerEntry
{
    /// <summary>
    /// Builds the text the Trezor shows before it decrypts an entry, SLIP-0016 style:
    /// <c>Unlock &lt;title&gt; for user &lt;user name&gt;?</c>.
    /// </summary>
    /// <remarks>
    /// The text is part of the key derivation, so it is built once, when a secret is encrypted, and stored with it.
    /// It is printable ASCII, because that is all a Trezor One can display, and at most 64 characters, the part of it a
    /// Trezor One shows on one screen. Titles in Cyrillic, Greek or Latin with diacritics are transliterated. A title
    /// with nothing readable left, such as a CJK title, is replaced by a short entry code that KeePass also shows, so
    /// the user can still match the device screen to the entry.
    /// </remarks>
    internal static class PromptBuilder
    {
        public const int MaxLength = 64;

        private const string Head = "Unlock ";
        private const string UserPart = " for user ";
        private const string Tail = "?";
        private const string Ellipsis = "..";

        private static readonly Dictionary<char, string> Transliterations = CreateTransliterations();

        /// <summary>
        /// Build the prompt for an entry.
        /// </summary>
        /// <param name="title">Entry title.</param>
        /// <param name="userName">Entry user name.</param>
        /// <param name="entryUuid">Entry UUID, for the fallback code.</param>
        public static string Build(string title, string userName, byte[] entryUuid)
        {
            string t = ToAscii(title);
            if (!HasLetterOrDigit(t))
                t = EntryCode(entryUuid);

            string u = ToAscii(userName);
            if (!HasLetterOrDigit(u))
                u = string.Empty;

            if (u.Length == 0)
                return Head + Truncate(t, MaxLength - Head.Length - Tail.Length) + Tail;

            int budget = MaxLength - Head.Length - UserPart.Length - Tail.Length;
            if (t.Length + u.Length > budget)
            {
                // The title identifies the entry best, so it keeps at least three fifths of the space.
                int titleMax = Math.Max(budget - u.Length, budget * 3 / 5);
                t = Truncate(t, titleMax);
                u = Truncate(u, budget - t.Length);
            }
            return Head + t + UserPart + u + Tail;
        }

        /// <summary>
        /// A short code for an entry: '#' and the first three bytes of its UUID in hex.
        /// </summary>
        public static string EntryCode(byte[] entryUuid)
        {
            var sb = new StringBuilder("#");
            for (int i = 0; i < 3; i++)
            {
                byte b = entryUuid != null && i < entryUuid.Length ? entryUuid[i] : (byte)0;
                sb.Append(b.ToString("X2", CultureInfo.InvariantCulture));
            }
            return sb.ToString();
        }

        /// <summary>
        /// Reduce text to printable ASCII: transliterate what can be read in Latin letters and drop the rest.
        /// Whitespace and control characters become single spaces.
        /// </summary>
        public static string ToAscii(string text)
        {
            if (string.IsNullOrEmpty(text))
                return string.Empty;

            string composed;
            try
            {
                composed = text.Normalize(NormalizationForm.FormC);
            }
            catch (ArgumentException)
            {
                // Invalid UTF-16, such as a lone surrogate: transliterate it character by character.
                composed = text;
            }

            var sb = new StringBuilder(composed.Length);
            foreach (char c in composed)
            {
                if (TrezorPayload.IsPrintableAscii(c))
                {
                    sb.Append(c);
                }
                else if (char.IsWhiteSpace(c) || char.IsControl(c))
                {
                    sb.Append(' ');
                }
                else if (!char.IsSurrogate(c))
                {
                    sb.Append(Transliterate(c));
                }
            }
            return CollapseSpaces(sb.ToString());
        }

        private static string Transliterate(char c)
        {
            string mapped;
            if (Transliterations.TryGetValue(c, out mapped))
                return mapped;

            // A letter with diacritics: keep its base letter (é → e, ά → α → a).
            string decomposed = c.ToString().Normalize(NormalizationForm.FormD);
            if (decomposed.Length > 1 || decomposed[0] != c)
            {
                char baseChar = decomposed[0];
                if (TrezorPayload.IsPrintableAscii(baseChar))
                    return baseChar.ToString();
                if (Transliterations.TryGetValue(baseChar, out mapped))
                    return mapped;
            }
            return string.Empty;
        }

        private static bool HasLetterOrDigit(string text)
        {
            foreach (char c in text)
            {
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
                    return true;
            }
            return false;
        }

        private static string Truncate(string text, int max)
        {
            if (text.Length <= max)
                return text;
            if (max <= Ellipsis.Length + 1)
                return text.Substring(0, Math.Max(0, max));
            return text.Substring(0, max - Ellipsis.Length).TrimEnd() + Ellipsis;
        }

        private static string CollapseSpaces(string text)
        {
            var sb = new StringBuilder(text.Length);
            bool space = false;
            foreach (char c in text)
            {
                if (c == ' ')
                {
                    space = true;
                    continue;
                }
                if (space && sb.Length > 0)
                    sb.Append(' ');
                space = false;
                sb.Append(c);
            }
            return sb.ToString();
        }

        private static Dictionary<char, string> CreateTransliterations()
        {
            var map = new Dictionary<char, string>();

            // Capital letter, its Latin form. The lower-case letter maps to the lower-case form.
            string[] cyrillic =
            {
                "А", "A", "Б", "B", "В", "V", "Г", "G", "Д", "D", "Е", "E", "Ё", "Yo", "Ж", "Zh", "З", "Z", "И", "I",
                "Й", "Y", "К", "K", "Л", "L", "М", "M", "Н", "N", "О", "O", "П", "P", "Р", "R", "С", "S", "Т", "T",
                "У", "U", "Ф", "F", "Х", "Kh", "Ц", "Ts", "Ч", "Ch", "Ш", "Sh", "Щ", "Shch", "Ъ", "", "Ы", "Y", "Ь", "",
                "Э", "E", "Ю", "Yu", "Я", "Ya",
                // Ukrainian, Belarusian, Serbian and Macedonian letters
                "Є", "Ye", "І", "I", "Ї", "Yi", "Ґ", "G", "Ў", "U", "Ђ", "Dj", "Ј", "J", "Љ", "Lj", "Њ", "Nj", "Ћ", "C",
                "Џ", "Dz", "Ѓ", "Gj", "Ќ", "Kj", "Ѕ", "Dz",
            };
            string[] greek =
            {
                "Α", "A", "Β", "V", "Γ", "G", "Δ", "D", "Ε", "E", "Ζ", "Z", "Η", "I", "Θ", "Th", "Ι", "I", "Κ", "K",
                "Λ", "L", "Μ", "M", "Ν", "N", "Ξ", "X", "Ο", "O", "Π", "P", "Ρ", "R", "Σ", "S", "Τ", "T", "Υ", "Y",
                "Φ", "F", "Χ", "Ch", "Ψ", "Ps", "Ω", "O",
            };
            string[] latin =
            {
                "Æ", "AE", "Œ", "OE", "Ø", "O", "Đ", "D", "Ð", "D", "Þ", "Th", "Ł", "L", "Ħ", "H", "ẞ", "SS",
            };

            foreach (var table in new[] { cyrillic, greek, latin })
            {
                for (int i = 0; i < table.Length; i += 2)
                {
                    char upper = table[i][0];
                    map[upper] = table[i + 1];
                    char lower = char.ToLowerInvariant(upper);
                    if (lower != upper)
                        map[lower] = table[i + 1].ToLowerInvariant();
                }
            }

            map['ς'] = "s";
            map['ß'] = "ss";
            map['ı'] = "i";

            // Typographic punctuation that titles often contain
            map['‘'] = "'";
            map['’'] = "'";
            map['“'] = "\"";
            map['”'] = "\"";
            map['«'] = "\"";
            map['»'] = "\"";
            map['–'] = "-";
            map['—'] = "-";
            map['…'] = "...";
            return map;
        }
    }
}
