using KeePass2Trezor.PerEntry;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Linq;
using System.Text;

namespace KeePass2Trezor.Tests
{
    [TestClass]
    public class PromptBuilderTests
    {
        private static readonly byte[] Uuid = { 0xAB, 0xCD, 0xEF, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

        [TestMethod]
        public void TitleAndUser()
        {
            Assert.AreEqual("Unlock Example Mail for user jane.doe?", PromptBuilder.Build("Example Mail", "jane.doe", Uuid));
        }

        [TestMethod]
        public void TitleOnly()
        {
            Assert.AreEqual("Unlock Example Mail?", PromptBuilder.Build("Example Mail", "", Uuid));
            Assert.AreEqual("Unlock Example Mail?", PromptBuilder.Build("Example Mail", null, Uuid));
        }

        [TestMethod]
        public void UnreadableTitle_UsesEntryCode()
        {
            Assert.AreEqual("Unlock #ABCDEF?", PromptBuilder.Build("日本語", "", Uuid));
            Assert.AreEqual("Unlock #ABCDEF for user jane.doe?", PromptBuilder.Build("", "jane.doe", Uuid));
            Assert.AreEqual("Unlock #ABCDEF?", PromptBuilder.Build("---", null, Uuid));
        }

        [TestMethod]
        public void UnreadableUser_IsLeftOut()
        {
            Assert.AreEqual("Unlock Example?", PromptBuilder.Build("Example", "山田", Uuid));
        }

        [TestMethod]
        public void EntryCode_IsFirstThreeUuidBytes()
        {
            Assert.AreEqual("#ABCDEF", PromptBuilder.EntryCode(Uuid));
            Assert.AreEqual("#000000", PromptBuilder.EntryCode(null));
        }

        [DataTestMethod]
        [DataRow("Café Zürich", "Cafe Zurich")]
        [DataRow("Łódź", "Lodz")]
        [DataRow("Straße", "Strasse")]
        [DataRow("Ærø Øresund", "AEro Oresund")]
        [DataRow("Почта", "Pochta")]
        [DataRow("Щука", "Shchuka")]
        [DataRow("Їжак", "Yizhak")]
        [DataRow("Αθήνα", "Athina")]
        [DataRow("Mail 🔑", "Mail")]
        [DataRow("Jane’s “Mail” – Work", "Jane's \"Mail\" - Work")]
        [DataRow("  Example \t Mail \n", "Example Mail")]
        [DataRow("Examplé", "Example")]
        public void ToAscii(string text, string expected)
        {
            Assert.AreEqual(expected, PromptBuilder.ToAscii(text));
        }

        [TestMethod]
        public void ToAscii_DropsLoneSurrogate()
        {
            Assert.AreEqual("ab", PromptBuilder.ToAscii("a\uD800b"));
        }

        [TestMethod]
        public void LongTitle_IsTruncated()
        {
            var prompt = PromptBuilder.Build(new string('a', 100), null, Uuid);
            Assert.AreEqual(PromptBuilder.MaxLength, prompt.Length);
            Assert.AreEqual("Unlock " + new string('a', 54) + "..?", prompt);
        }

        [TestMethod]
        public void LongTitle_ShortUser_KeepsUser()
        {
            var prompt = PromptBuilder.Build(new string('a', 100), "jane", Uuid);
            Assert.AreEqual("Unlock " + new string('a', 40) + ".. for user jane?", prompt);
            Assert.AreEqual(PromptBuilder.MaxLength, prompt.Length);
        }

        [TestMethod]
        public void LongTitle_LongUser_TitleKeepsThreeFifths()
        {
            var prompt = PromptBuilder.Build(new string('a', 100), new string('b', 100), Uuid);
            Assert.AreEqual("Unlock " + new string('a', 25) + ".. for user " + new string('b', 17) + "..?", prompt);
            Assert.AreEqual(PromptBuilder.MaxLength, prompt.Length);
        }

        [TestMethod]
        public void AnyInput_GivesShortPrintableAscii()
        {
            var random = new Random(12345);
            for (int i = 0; i < 2000; i++)
            {
                string title = RandomText(random);
                string user = RandomText(random);
                string prompt = PromptBuilder.Build(title, user, Uuid);

                Assert.IsTrue(prompt.Length <= PromptBuilder.MaxLength, prompt);
                Assert.IsTrue(prompt.All(c => c >= 0x20 && c <= 0x7E), prompt);
                Assert.IsTrue(prompt.StartsWith("Unlock ", StringComparison.Ordinal) && prompt.EndsWith("?", StringComparison.Ordinal), prompt);

                // Valid as the prompt of a payload.
                new TrezorPayload(prompt, new byte[32], new byte[16], new byte[16], new byte[32]);
            }
        }

        private static string RandomText(Random random)
        {
            // ASCII, Latin-1, Cyrillic, Greek, CJK, surrogates, controls.
            int[][] ranges = { new[] { 0x20, 0x7E }, new[] { 0xA0, 0x17F }, new[] { 0x400, 0x45F }, new[] { 0x370, 0x3FF }, new[] { 0x4E00, 0x4E80 }, new[] { 0xD800, 0xDFFF }, new[] { 0x00, 0x1F } };
            var sb = new StringBuilder();
            int length = random.Next(0, 120);
            for (int i = 0; i < length; i++)
            {
                var range = ranges[random.Next(ranges.Length)];
                sb.Append((char)random.Next(range[0], range[1] + 1));
            }
            return sb.ToString();
        }
    }
}
