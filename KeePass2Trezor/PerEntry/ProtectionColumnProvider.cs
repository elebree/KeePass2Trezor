using KeePass.UI;
using KeePassLib;
using System.Windows.Forms;

namespace KeePass2Trezor.PerEntry
{
    /// <summary>
    /// The <c>Trezor</c> column of the entry list: a lock for each entry whose password is protected. Like every plugin
    /// column it is off until the user turns it on in View, Configure Columns.
    /// </summary>
    internal sealed class ProtectionColumnProvider : ColumnProvider
    {
        /// <summary>
        /// KeePass remembers a plugin column by this name in its configuration. Not translated, and renaming it drops
        /// the column from the users' views.
        /// </summary>
        public const string ColumnName = "Trezor";

        /// <summary>
        /// U+1F512 LOCK. Windows draws it from a fallback font when the list font lacks it.
        /// </summary>
        public const string Lock = "\U0001F512";

        private static readonly string[] Names = { ColumnName };

        public override string[] ColumnNames
        {
            get { return Names; }
        }

        public override HorizontalAlignment TextAlign
        {
            get { return HorizontalAlignment.Center; }
        }

        public override string GetCellData(string strColumnName, PwEntry pe)
        {
            if (strColumnName != ColumnName || pe == null)
                return string.Empty;
            return EntryProtection.IsProtected(pe) ? Lock : string.Empty;
        }
    }
}
