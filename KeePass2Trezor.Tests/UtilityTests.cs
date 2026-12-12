using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace KeePass2Trezor.Tests
{
    [TestClass]
    public class UtilityTests
    {
        [DataTestMethod]
        [DataRow(1, "1 entry")]
        [DataRow(0, "0 entries")]
        [DataRow(2, "2 entries")]
        public void FormatCount_UsesSingularForOneOnly(int count, string expected)
        {
            Assert.AreEqual(expected, Utility.FormatCount(count, "{0} entry", "{0} entries"));
        }
    }
}
