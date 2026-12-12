using System.Drawing;
using System.Reflection;

namespace KeePass2Trezor
{
    class Utility
    {
        internal static Image LoadImageResource(string path)
        {
            Assembly assembly = Assembly.GetExecutingAssembly();
            using (var ms = assembly.GetManifestResourceStream("KeePass2Trezor.Images." + path))
            {
                return Image.FromStream(ms, true);
            }
        }

        /// <summary>
        /// Format a text about a number of things, with the singular wording for one and the plural for any other count.
        /// </summary>
        internal static string FormatCount(int count, string one, string other)
        {
            return string.Format(count == 1 ? one : other, count);
        }
    }
}
