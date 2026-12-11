using KeePass.UI;
using KeePass2Trezor.PerEntry;
using KeePassLib;
using KeePassLib.Security;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace KeePass2Trezor.Tests
{
    [TestClass]
    public class ProtectionColumnProviderTests
    {
        private static PwEntry NewEntry(string password)
        {
            var entry = new PwEntry(true, true);
            entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Example"));
            entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, password));
            return entry;
        }

        private static string Cell(PwEntry entry)
        {
            // Through KeePass's pool, as the entry list asks for it.
            var pool = new ColumnProviderPool();
            pool.Add(new ProtectionColumnProvider());
            return pool.GetCellData(ProtectionColumnProvider.ColumnName, entry);
        }

        [TestMethod]
        public void ProtectedEntry_ShowsLock()
        {
            var entry = NewEntry("secret");
            EntryProtection.Protect(entry, FakeTrezor.WithSeed(1));
            Assert.AreEqual(ProtectionColumnProvider.Lock, Cell(entry));
        }

        [TestMethod]
        public void FlaggedEntryWithoutPassword_ShowsLock()
        {
            var entry = NewEntry("");
            EntryProtection.Protect(entry, FakeTrezor.WithSeed(1));
            Assert.IsFalse(EntryProtection.HasPayload(entry));
            Assert.AreEqual(ProtectionColumnProvider.Lock, Cell(entry));
        }

        [TestMethod]
        public void PlainEntry_ShowsNothing()
        {
            Assert.AreEqual("", Cell(NewEntry("secret")));
        }

        [TestMethod]
        public void OtherColumn_ShowsNothing()
        {
            var entry = NewEntry("secret");
            EntryProtection.Protect(entry, FakeTrezor.WithSeed(1));
            Assert.AreEqual("", new ProtectionColumnProvider().GetCellData("Other", entry));
        }

        [TestMethod]
        public void Lock_IsU1F512()
        {
            Assert.AreEqual(0x1F512, char.ConvertToUtf32(ProtectionColumnProvider.Lock, 0));
            Assert.AreEqual(2, ProtectionColumnProvider.Lock.Length);
        }
    }
}
