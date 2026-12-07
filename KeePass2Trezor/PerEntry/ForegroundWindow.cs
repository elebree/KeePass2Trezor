using KeePassLib.Native;
using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace KeePass2Trezor.PerEntry
{
    /// <summary>
    /// Saves and restores the foreground window around the device dialogs during auto-type. Windows only.
    /// </summary>
    internal static class ForegroundWindow
    {
        public static IntPtr Get()
        {
            if (NativeLib.IsUnix())
                return IntPtr.Zero;
            try
            {
                return GetForegroundWindow();
            }
            catch (Exception)
            {
                return IntPtr.Zero;
            }
        }

        /// <summary>
        /// Bring a window back to the foreground. Windows may refuse the first attempts while a dialog is closing.
        /// </summary>
        public static void Restore(IntPtr window)
        {
            if (window == IntPtr.Zero || NativeLib.IsUnix())
                return;
            try
            {
                if (!IsWindow(window))
                    return;
                for (int i = 0; i < 10; i++)
                {
                    if (GetForegroundWindow() == window)
                        return;
                    SetForegroundWindow(window);
                    Thread.Sleep(20);
                }
            }
            catch (Exception)
            {
                // Typing goes to whatever has the focus; nothing more can be done.
            }
        }

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsWindow(IntPtr hWnd);
    }
}
