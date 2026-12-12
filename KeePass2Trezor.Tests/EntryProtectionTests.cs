using KeePass2Trezor.PerEntry;
using KeePassLib;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Linq;

namespace KeePass2Trezor.Tests
{
    [TestClass]
    public class EntryProtectionTests
    {
        private const string Reference = "{REF:P@I:00000000000000000000000000000000}";

        private static PwEntry NewEntry(string title, string userName, string password)
        {
            var entry = new PwEntry(true, true);
            entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, title));
            entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, userName));
            entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, password));
            return entry;
        }

        private static void SetPassword(PwEntry entry, string password)
        {
            entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, password));
        }

        /// <summary>Adds a history snapshot of the current state, then changes title and password.</summary>
        private static void Edit(PwEntry entry, string title, string password)
        {
            entry.CreateBackup(null);
            entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, title));
            SetPassword(entry, password);
        }

        [TestMethod]
        public void Protect_EncryptsPasswordAndSetsFlag()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example Mail", "jane.doe", "secret");

            Assert.AreEqual(ProtectResult.Protected, EntryProtection.Protect(entry, device));

            var stored = EntryProtection.GetPassword(entry);
            Assert.IsTrue(TrezorPayload.IsToken(stored));
            Assert.IsFalse(stored.Contains("secret"));
            Assert.IsTrue(EntryProtection.IsFlagged(entry));
            Assert.IsTrue(entry.Strings.Get(PwDefs.PasswordField).IsProtected, "in-memory protection is kept");
            Assert.AreEqual("Unlock Example Mail for user jane.doe?", TrezorPayload.FromToken(stored).Prompt);
            Assert.AreEqual("secret", EntryProtection.Reveal(entry, device));
        }

        [TestMethod]
        public void Protect_KeepsUnprotectedInMemorySetting()
        {
            var entry = NewEntry("Example", "", "secret");
            entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(false, "secret"));

            EntryProtection.Protect(entry, FakeTrezor.WithSeed(1));

            Assert.IsFalse(entry.Strings.Get(PwDefs.PasswordField).IsProtected);
        }

        [TestMethod]
        public void Protect_EncryptsHistory_EachWithItsOwnPrompt()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Old Example", "jane.doe", "first");
            Edit(entry, "Example", "second");

            EntryProtection.Protect(entry, device);

            var snapshot = entry.History.Single();
            var payload = TrezorPayload.FromToken(EntryProtection.GetPassword(snapshot));
            Assert.AreEqual("Unlock Old Example for user jane.doe?", payload.Prompt);
            Assert.AreEqual("first", PayloadCipher.Open(payload, device));
            Assert.IsTrue(EntryProtection.IsFlagged(snapshot));
            Assert.AreEqual("second", EntryProtection.Reveal(entry, device));
        }

        [TestMethod]
        public void Protect_SharesOneWrapPerPrompt()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example", "", "first");
            Edit(entry, "Example", "second");
            Edit(entry, "Example", "third");

            EntryProtection.Protect(entry, device);

            Assert.AreEqual(1, device.WrapPrompts.Count);
        }

        [TestMethod]
        public void Protect_Cancelled_LeavesEntryUnchanged()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Old Example", "", "first");
            Edit(entry, "Example", "second");
            device.CancelWrap = prompt => prompt == "Unlock Old Example?";

            Assert.AreEqual(ProtectResult.Cancelled, EntryProtection.Protect(entry, device));

            Assert.AreEqual("second", EntryProtection.GetPassword(entry));
            Assert.AreEqual("first", EntryProtection.GetPassword(entry.History.Single()));
            Assert.IsFalse(EntryProtection.IsFlagged(entry));
        }

        [TestMethod]
        public void Protect_SkipsFieldReference()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example", "", Reference);

            Assert.AreEqual(ProtectResult.SkippedReference, EntryProtection.Protect(entry, device));

            Assert.AreEqual(Reference, EntryProtection.GetPassword(entry));
            Assert.IsFalse(EntryProtection.IsFlagged(entry));
            Assert.AreEqual(0, device.WrapPrompts.Count);
        }

        [TestMethod]
        public void Protect_EmptyPassword_OnlySetsFlag()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example", "", "");

            Assert.AreEqual(ProtectResult.Protected, EntryProtection.Protect(entry, device));

            Assert.AreEqual("", EntryProtection.GetPassword(entry));
            Assert.IsTrue(EntryProtection.IsFlagged(entry));
            Assert.AreEqual(0, device.WrapPrompts.Count);
        }

        [TestMethod]
        public void Protect_AlreadyProtected_DoesNothing()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example", "", "secret");
            EntryProtection.Protect(entry, device);
            var token = EntryProtection.GetPassword(entry);
            device.WrapPrompts.Clear();

            Assert.AreEqual(ProtectResult.AlreadyProtected, EntryProtection.Protect(entry, device));

            Assert.AreEqual(token, EntryProtection.GetPassword(entry));
            Assert.AreEqual(0, device.WrapPrompts.Count);
        }

        [TestMethod]
        public void NeedsEncryption()
        {
            var device = FakeTrezor.WithSeed(1);

            var plain = NewEntry("Example", "", "secret");
            Assert.IsFalse(EntryProtection.NeedsEncryption(plain), "not flagged");

            var entry = NewEntry("Example", "", "secret");
            EntryProtection.Protect(entry, device);
            Assert.IsFalse(EntryProtection.NeedsEncryption(entry), "protected");

            SetPassword(entry, "typed over the placeholder");
            Assert.IsTrue(EntryProtection.NeedsEncryption(entry), "flagged plain text");

            SetPassword(entry, Reference);
            Assert.IsFalse(EntryProtection.NeedsEncryption(entry), "reference");

            SetPassword(entry, "");
            Assert.IsFalse(EntryProtection.NeedsEncryption(entry), "empty");
        }

        [TestMethod]
        public void NeedsEncryption_PlainTextInHistory()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example", "", "secret");
            EntryProtection.Protect(entry, device);

            // As brought in by synchronization with a copy that has a plain text snapshot.
            var snapshot = NewEntry("Example", "", "older secret");
            entry.History.Add(snapshot);
            Assert.IsTrue(EntryProtection.NeedsEncryption(entry));

            EntryProtection.Protect(entry, device);
            Assert.IsFalse(EntryProtection.NeedsEncryption(entry));
            Assert.AreEqual("older secret", PayloadCipher.Open(TrezorPayload.FromToken(EntryProtection.GetPassword(snapshot)), device));
        }

        [TestMethod]
        public void EditedProtectedEntry_IsEncryptedAgain_AndHistoryKeepsOldPayload()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example", "", "secret");
            EntryProtection.Protect(entry, device);
            var oldToken = EntryProtection.GetPassword(entry);

            // What the entry dialog does: back up the state before the edit, then store the new password.
            entry.CreateBackup(null);
            SetPassword(entry, "new secret");
            Assert.IsTrue(EntryProtection.NeedsEncryption(entry));

            Assert.AreEqual(ProtectResult.Protected, EntryProtection.Protect(entry, device));

            Assert.AreEqual("new secret", EntryProtection.Reveal(entry, device));
            Assert.AreEqual(oldToken, EntryProtection.GetPassword(entry.History.Single()));
        }

        [TestMethod]
        public void CanProtect()
        {
            var device = FakeTrezor.WithSeed(1);
            Assert.IsTrue(EntryProtection.CanProtect(NewEntry("Example", "", "secret")));
            Assert.IsTrue(EntryProtection.CanProtect(NewEntry("Example", "", "")));
            Assert.IsFalse(EntryProtection.CanProtect(NewEntry("Example", "", Reference)));

            var entry = NewEntry("Example", "", "secret");
            EntryProtection.Protect(entry, device);
            Assert.IsFalse(EntryProtection.CanProtect(entry));

            SetPassword(entry, "typed over");
            Assert.IsTrue(EntryProtection.CanProtect(entry));
        }

        [TestMethod]
        public void Unprotect_RestoresPassword_HistoryStaysProtected()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example", "", "first");
            Edit(entry, "Example", "second");
            EntryProtection.Protect(entry, device);

            Assert.IsTrue(EntryProtection.Unprotect(entry, device));

            Assert.AreEqual("second", EntryProtection.GetPassword(entry));
            Assert.IsFalse(EntryProtection.IsFlagged(entry));
            Assert.IsTrue(EntryProtection.HasPayload(entry.History.Single()));
            Assert.AreEqual(1, device.UnwrapPrompts.Count, "one confirmation");
        }

        [TestMethod]
        public void Unprotect_Cancelled_LeavesEntryUnchanged()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example", "", "secret");
            EntryProtection.Protect(entry, device);
            var token = EntryProtection.GetPassword(entry);
            device.CancelUnwrap = p => true;

            Assert.IsFalse(EntryProtection.Unprotect(entry, device));

            Assert.AreEqual(token, EntryProtection.GetPassword(entry));
            Assert.IsTrue(EntryProtection.IsFlagged(entry));
        }

        [TestMethod]
        public void Unprotect_FlaggedPlainText_ClearsFlagWithoutDevice()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example", "", "secret");
            EntryProtection.Protect(entry, device);
            SetPassword(entry, "typed over");
            device.UnwrapPrompts.Clear();

            Assert.IsTrue(EntryProtection.Unprotect(entry, device));

            Assert.AreEqual("typed over", EntryProtection.GetPassword(entry));
            Assert.IsFalse(EntryProtection.IsFlagged(entry));
            Assert.AreEqual(0, device.UnwrapPrompts.Count);
        }

        [TestMethod]
        public void Rekey_UsesNewTitle()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example", "jane.doe", "secret");
            EntryProtection.Protect(entry, device);
            entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Renamed Example"));

            Assert.AreEqual(RekeyResult.Rekeyed, EntryProtection.Rekey(entry, device));

            var payload = TrezorPayload.FromToken(EntryProtection.GetPassword(entry));
            Assert.AreEqual("Unlock Renamed Example for user jane.doe?", payload.Prompt);
            Assert.AreEqual("secret", PayloadCipher.Open(payload, device));
            CollectionAssert.AreEqual(new[] { "Unlock Example for user jane.doe?", "Unlock Renamed Example for user jane.doe?" }, device.UnwrapPrompts);
        }

        [TestMethod]
        public void Rekey_OtherResults()
        {
            var device = FakeTrezor.WithSeed(1);
            Assert.AreEqual(RekeyResult.NotProtected, EntryProtection.Rekey(NewEntry("Example", "", "secret"), device));

            var entry = NewEntry("Example", "", "secret");
            EntryProtection.Protect(entry, device);
            Assert.AreEqual(RekeyResult.Unchanged, EntryProtection.Rekey(entry, device));
            Assert.AreEqual(0, device.UnwrapPrompts.Count);

            entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Renamed Example"));
            var token = EntryProtection.GetPassword(entry);
            device.CancelUnwrap = p => true;
            Assert.AreEqual(RekeyResult.Cancelled, EntryProtection.Rekey(entry, device));
            Assert.AreEqual(token, EntryProtection.GetPassword(entry));
        }

        [TestMethod]
        public void NeedsRekey_WhenTitleOrUserNameChanged()
        {
            var device = FakeTrezor.WithSeed(1);
            var entry = NewEntry("Example", "jane.doe", "secret");
            Assert.IsFalse(EntryProtection.NeedsRekey(entry), "not protected");

            EntryProtection.Protect(entry, device);
            Assert.IsFalse(EntryProtection.NeedsRekey(entry), "prompt matches");

            entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Renamed Example"));
            Assert.IsTrue(EntryProtection.NeedsRekey(entry), "title changed");
            Assert.AreEqual(0, device.UnwrapPrompts.Count, "the check needs no device");

            EntryProtection.Rekey(entry, device);
            Assert.IsFalse(EntryProtection.NeedsRekey(entry), "after the update");

            entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "max.mustermann"));
            Assert.IsTrue(EntryProtection.NeedsRekey(entry), "user name changed");
        }

        [DataTestMethod]
        [DataRow("{TREZOR:AQAA}")]
        [DataRow("{TREZOR:AgAA}")]
        public void NeedsRekey_DamagedPayload_IsFalse(string token)
        {
            var entry = NewEntry("Example", "", token);
            Assert.IsTrue(EntryProtection.HasPayload(entry));
            Assert.IsFalse(EntryProtection.NeedsRekey(entry));
        }

        [TestMethod]
        public void UsesProtection()
        {
            var database = new PwDatabase();
            database.New(new IOConnectionInfo(), new CompositeKey());
            var entry = NewEntry("Example", "", "secret");
            database.RootGroup.AddEntry(entry, true);

            Assert.IsFalse(EntryProtection.UsesProtection(database));
            EntryProtection.Protect(entry, FakeTrezor.WithSeed(1));
            Assert.IsTrue(EntryProtection.UsesProtection(database));

            database.Close();
            Assert.IsFalse(EntryProtection.UsesProtection(database));
        }
    }
}
