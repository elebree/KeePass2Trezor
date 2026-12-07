namespace KeePass2Trezor.Device
{
    /// <summary>
    /// The one Trezor connection of this KeePass process, shared by the master key provider and per-entry protection.
    /// </summary>
    /// <remarks>
    /// The connection opens on the first request and stays open while a database that uses the Trezor is unlocked
    /// and closes when the last one is closed or locked. While it is open, other applications such as Trezor Suite probably
    /// cannot use the device.
    /// </remarks>
    internal static class TrezorSession
    {
        private static readonly object s_sync = new object();
        private static TrezorDevice s_device;

        public static IKeyProviderDevice Device
        {
            get
            {
                lock (s_sync)
                {
                    if (s_device == null)
                        s_device = new TrezorDevice(null);
                    return s_device;
                }
            }
        }

        public static bool IsOpen
        {
            get
            {
                lock (s_sync)
                {
                    return s_device != null && s_device.IsOpen;
                }
            }
        }

        /// <summary>
        /// Close the USB connection. The next request opens it again.
        /// </summary>
        public static void Close()
        {
            TrezorDevice device;
            lock (s_sync)
            {
                device = s_device;
            }
            if (device != null)
                device.Close();
        }

        /// <summary>
        /// Close the connection for good, when the plugin is unloaded.
        /// </summary>
        public static void Shutdown()
        {
            TrezorDevice device;
            lock (s_sync)
            {
                device = s_device;
                s_device = null;
            }
            if (device != null)
                device.Dispose();
        }
    }
}
