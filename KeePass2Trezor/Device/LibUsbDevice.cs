using Device.Net;
using System.Threading;
using System.Threading.Tasks;

namespace KeePass2Trezor.Device
{
    /// <summary>
    /// Wraps a LibUsb device so that reads wait for data: LibUsb returns zero-byte transfers when its 1 s read
    /// timeout expires, and Trezor.Net does not tolerate them.
    /// </summary>
    internal class LibUsbDevice : IDevice
    {
        private readonly IDevice device;

        // Cancelled by Close and Dispose. After either, Device.Net.LibUsb keeps returning zero-byte reads (it ignores the
        // error code), so without this a pending read would retry forever.
        private readonly CancellationTokenSource closed = new CancellationTokenSource();

        public LibUsbDevice(IDevice device)
        {
            this.device = device;
        }

        public bool IsInitialized
        {
            get { return device.IsInitialized; }
        }

        public string DeviceId
        {
            get { return device.DeviceId; }
        }

        public ConnectedDeviceDefinition ConnectedDeviceDefinition
        {
            get { return device.ConnectedDeviceDefinition; }
        }

        public void Close()
        {
            closed.Cancel();
            device.Close();
        }

        public void Dispose()
        {
            closed.Cancel();
            device.Dispose();
        }

        public Task Flush(CancellationToken cancellationToken)
        {
            return device.Flush(cancellationToken);
        }

        public Task InitializeAsync(CancellationToken cancellationToken = default(CancellationToken))
        {
            return device.InitializeAsync(cancellationToken);
        }

        public async Task<TransferResult> ReadAsync(CancellationToken cancellationToken = default(CancellationToken))
        {
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, closed.Token))
            {
                var token = linked.Token;
                while (true)
                {
                    token.ThrowIfCancellationRequested();
                    var res = await device.ReadAsync(token).ConfigureAwait(false);
                    if (res.BytesTransferred > 0)
                    {
                        return res;
                    }
                    await Task.Delay(100, token).ConfigureAwait(false);
                }
            }
        }

        public async Task<TransferResult> WriteAndReadAsync(byte[] writeBuffer, CancellationToken cancellationToken = default(CancellationToken))
        {
            return await device.WriteAndReadAsync(writeBuffer, cancellationToken).ConfigureAwait(false);
        }

        public async Task<uint> WriteAsync(byte[] data, CancellationToken cancellationToken = default(CancellationToken))
        {
            return await device.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        }
    }
}
