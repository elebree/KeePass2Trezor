
using Device.Net;
using Hardwarewallets.Net.AddressManagement;
using KeePass2Trezor.Properties;
using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Trezor.Net;
using Trezor.Net.Contracts.Common;
using Trezor.Net.Contracts.Crypto;
using Trezor.Net.Manager;

namespace KeePass2Trezor.Device
{
    /// <summary>
    /// A connection to a Trezor that serves <c>CipherKeyValue</c> requests one at a time.
    /// </summary>
    /// <remarks>
    /// The connection is opened by the first request and reused by the following ones, until a request is cancelled
    /// or fails, or <see cref="Close"/> is called. After that the next request connects again. One instance is shared
    /// by the master key provider and per-entry protection (see <see cref="TrezorSession"/>).
    /// </remarks>
    internal sealed class TrezorDevice : IKeyProviderDevice, IDeviceStateEventReceiver
    {
        // Source 256-bit message used to generate a master key in Trezor:
        // a239b39a000e121a7782e945fc5c178f739b3c4174a54076f54b7d3593ce5979
        private static readonly byte[] s_masterKeySalt = new byte[32] {
            0xa2, 0x39, 0xb3, 0x9a, 0x00, 0x0e, 0x12, 0x1a,
            0x77, 0x82, 0xe9, 0x45, 0xfc, 0x5c, 0x17, 0x8f,
            0x73, 0x9b, 0x3c, 0x41, 0x74, 0xa5, 0x40, 0x76,
            0xf5, 0x4b, 0x7d, 0x35, 0x93, 0xce, 0x59, 0x79};

        private const string KeyPath = "m/10016'/0";

        private sealed class Request
        {
            public readonly CancellationTokenSource Cancellation = new CancellationTokenSource();
            public Task<byte[]> Task;
        }

        #region Constructors
        public TrezorDevice(ILogger logger)
        {
            _logger = logger;
        }
        #endregion Constructors

        #region Public Methods

        /// <summary>
        /// The value encrypted with the master key prompt to derive a database master key. A copy.
        /// </summary>
        public static byte[] MasterKeySalt
        {
            get { return (byte[])s_masterKeySalt.Clone(); }
        }

        /// <summary>
        /// Get a master key matching the specified request from a Trezor device.
        /// </summary>
        /// <param name="request">Text shown on the device.</param>
        /// <returns>An encryption key</returns>
        public Task<byte[]> GetKeyByRequest(string request)
        {
            return CipherKeyValueAsync(request, s_masterKeySalt, true, true, true);
        }

        public Task<byte[]> CipherKeyValueAsync(string key, byte[] value, bool encrypt, bool askOnEncrypt, bool askOnDecrypt)
        {
            if (key == null)
                throw new ArgumentNullException("key");
            if (value == null)
                throw new ArgumentNullException("value");

            // The caller may clear its array as soon as the task is started.
            var data = (byte[])value.Clone();
            var request = new Request();
            Task previous;
            lock (_sync)
            {
                if (_disposed)
                    throw new ObjectDisposedException(GetType().Name);
                previous = _current != null ? _current.Task : null;
                _current = request;
            }

            // Run off the calling (UI) thread: starting the broker scans USB synchronously.
            request.Task = Task.Run(() => RunAsync(request, previous, key, data, encrypt, askOnEncrypt, askOnDecrypt));
            return request.Task;
        }

        public void Cancel()
        {
            Request request;
            TrezorManagerBroker broker;
            lock (_sync)
            {
                request = _current;
                broker = _broker;
            }
            if (request == null)
                return;

            try
            {
                request.Cancellation.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // The request has just finished.
                return;
            }

            // A USB read in progress does not see the token. Closing the connection ends it.
            // Only this connection: by the time this runs, the next request may already have opened a new one.
            if (broker != null)
                ThreadPool.QueueUserWorkItem(_ => Disconnect(broker));
        }

        public void Close()
        {
            Cancel();
            Disconnect();
            SetState(KeyDeviceState.Disconnected);
        }

        /// <summary>
        /// Whether a USB connection is open, or a request is running and may open one.
        /// </summary>
        public bool IsOpen
        {
            get
            {
                lock (_sync)
                {
                    return _broker != null || _current != null;
                }
            }
        }

        public void SetPin(string pin)
        {
            if (pin == null)
                throw new ArgumentNullException("pin");
            _lastPin = pin;
            if (State == KeyDeviceState.WaitPIN)
                SetState(KeyDeviceState.Processing);
            _pinEvent.Set();
        }

        public KeyDeviceState State
        {
            get
            {
                lock (_sync)
                {
                    return _state;
                }
            }
        }

        public string StateMessage
        {
            get
            {
                lock (_sync)
                {
                    return _stateMessage;
                }
            }
        }

        public int StateVersion
        {
            get
            {
                lock (_sync)
                {
                    return _stateVersion;
                }
            }
        }

        public event EventHandler<KeyDeviceStateEvent> OnChangeState;

        public void Dispose()
        {
            lock (_sync)
            {
                if (_disposed)
                    return;
                _disposed = true;
            }
            Close();
            // The wait handles are not disposed: a cancelled request may still be finishing on the thread pool.
        }

        #endregion Public Methods

        #region Private Fields
        private readonly object _sync = new object();
        private readonly ILogger _logger;
        private IDeviceFactory _deviceFactory;
        private TrezorManagerBroker _broker;
        private TrezorManager _manager;
        private Request _current;
        private readonly ManualResetEvent _pinEvent = new ManualResetEvent(false);
        private readonly ManualResetEvent _connectionLost = new ManualResetEvent(false);
        private volatile string _lastPin = null;
        private KeyDeviceState _state = KeyDeviceState.Disconnected;
        private string _stateMessage;
        private int _stateVersion;
        private bool _disposed;
        #endregion Private Fields

        #region Private Methods

        private sealed class Connection
        {
            public TrezorManagerBroker Broker;
            public TrezorManager Manager;
        }

        private async Task<byte[]> RunAsync(Request request, Task previous, string key, byte[] value, bool encrypt, bool askOnEncrypt, bool askOnDecrypt)
        {
            var token = request.Cancellation.Token;
            Connection connection = null;
            try
            {
                if (previous != null && !previous.IsCompleted)
                {
                    // A cancelled request may still be closing its connection. Give it a moment, then drop it.
                    var done = await Task.WhenAny(previous, Task.Delay(3000)).ConfigureAwait(false);
                    if (done != previous)
                        Disconnect(null);
                }
                token.ThrowIfCancellationRequested();

                connection = await ConnectAsync(token).ConfigureAwait(false);
                var manager = connection.Manager;

                var cipherKeyValue = new CipherKeyValue()
                {
                    Key = key,
                    AskOnDecrypt = askOnDecrypt,
                    AskOnEncrypt = askOnEncrypt,
                    Encrypt = encrypt,
                    Value = value,
                    // No Iv: the device derives it from the key text. Per-entry payloads rely on that.
                    AddressNs = AddressPathBase.Parse<BIP44AddressPath>(KeyPath).ToArray()
                };
                var res = await manager.SendMessageAsync<CipheredKeyValue, CipherKeyValue>(cipherKeyValue).ConfigureAwait(false);
                token.ThrowIfCancellationRequested();

                SetState(KeyDeviceState.Confirmed, Resources.OperationConfirmedMessage);
                return res.Value;
            }
            catch (Exception ex)
            {
                bool cancelled = token.IsCancellationRequested;
                bool lost = _connectionLost.WaitOne(0);

                // A failure the device reported leaves it ready for the next request. After anything else the device may
                // still be waiting for this one, so start the next request from a fresh connection.
                if (connection != null && (cancelled || lost || !(ex is FailureException<Failure>)))
                    Disconnect(connection.Broker);

                if (cancelled)
                    throw new OperationCanceledException(token);

                if (ex is UnsupportedProtocolException)
                {
                    //The device only speaks the Trezor Host Protocol (Trezor Safe 7 and newer).
                    SetState(KeyDeviceState.Error, Resources.ExceptionUnsupportedProtocol);
                    throw new Exception(Resources.ExceptionUnsupportedProtocol, ex);
                }

                if (lost)
                {
                    SetState(KeyDeviceState.Error, Resources.ExceptionDeviceDisconnected);
                    throw new IOException(Resources.ExceptionDeviceDisconnected, ex);
                }

                SetState(KeyDeviceState.Error, DescribeError(ex));
                throw;
            }
            finally
            {
                lock (_sync)
                {
                    if (_current == request)
                        _current = null;
                }
                request.Cancellation.Dispose();
            }
        }

        /// <summary>
        /// Return the open connection, or connect to the first Trezor that appears.
        /// </summary>
        private async Task<Connection> ConnectAsync(CancellationToken token)
        {
            Connection open = null;
            lock (_sync)
            {
                if (_manager != null)
                    open = new Connection { Broker = _broker, Manager = _manager };
            }
            if (open != null)
            {
                SetState(KeyDeviceState.Processing, null, true);
                return open;
            }

            // A broker whose device went away never reports a new one: its first-device task has completed.
            Disconnect(null);
            _connectionLost.Reset();
            SetState(KeyDeviceState.Disconnected, null, true);

            TrezorManagerBroker broker;
            lock (_sync)
            {
                if (_deviceFactory == null)
                {
                    // Owned by this instance, so its loggers report state changes to it and to no earlier instance.
                    _deviceFactory = new IDeviceFactory[]
                    {
                        new LibUsbDeviceFactory(new EventLoggerFactory(this, _logger)),
                    }.Aggregate();
                }
                broker = new TrezorManagerBroker(this.GetPin, this.GetPassphrase, 2000, _deviceFactory, new DefaultCoinUtility(), new EventLoggerFactory(this, _logger) as ILoggerFactory);
                broker.TrezorDisconnected += OnTrezorDisconnected;
                _broker = broker;
            }
            TrezorManager manager;
            try
            {
                broker.Start();

                // WaitForFirstTrezorAsync only passes the token to the first USB scan; stopping the broker ends the wait.
                using (token.Register(() => StopQuietly(broker)))
                {
                    manager = await broker.WaitForFirstTrezorAsync(token).ConfigureAwait(false);
                }
                token.ThrowIfCancellationRequested();

                lock (_sync)
                {
                    if (_broker != broker)
                        throw new OperationCanceledException(token);
                    _manager = manager;
                }
            }
            catch (Exception)
            {
                Disconnect(broker);
                throw;
            }

            // The broker has already initialized the manager; a second Initialize would only cost a round trip.
            // The name the user gave the device, or its model.
            string name = !string.IsNullOrEmpty(manager.Features.Label)
                ? manager.Features.Label
                : string.Format(Resources.TrezorModelName, manager.Features.Model);
            SetState(KeyDeviceState.Connected, name, true);
            return new Connection { Broker = broker, Manager = manager };
        }

        private void Disconnect()
        {
            Disconnect(null);
        }

        /// <summary>
        /// Close a connection. The device's USB handle is released.
        /// </summary>
        /// <param name="only">The connection to close, or null for the current one.</param>
        private void Disconnect(TrezorManagerBroker only)
        {
            TrezorManagerBroker broker;
            lock (_sync)
            {
                if (only == null || ReferenceEquals(only, _broker))
                {
                    broker = _broker;
                    _broker = null;
                    _manager = null;
                }
                else
                {
                    // Already replaced by a newer connection, which stays open.
                    broker = only;
                }
            }
            if (broker == null)
                return;

            broker.TrezorDisconnected -= OnTrezorDisconnected;
            try
            {
                broker.Dispose();
            }
            catch (Exception)
            {
                // Nothing more can be released.
            }
        }

        private static void StopQuietly(TrezorManagerBroker broker)
        {
            try
            {
                broker.Stop();
            }
            catch (Exception)
            {
                // Already stopped or disposed.
            }
        }

        /// <summary>
        /// Event handler called when Trezor is disconnected.
        /// </summary>
        private void OnTrezorDisconnected(object sender, TrezorManagerConnectionEventArgs<Trezor.Net.Contracts.MessageType> e)
        {
            lock (_sync)
            {
                if (!ReferenceEquals(sender, _broker))
                    return;
                _manager = null;
            }
            // Ends a PIN prompt that would otherwise wait forever for a device that is gone.
            _connectionLost.Set();
            SetState(KeyDeviceState.Disconnected);
        }

        private void SetState(KeyDeviceState state, string message = null, bool force = false)
        {
            EventHandler<KeyDeviceStateEvent> handler;
            lock (_sync)
            {
                if (!force && _state == state)
                    return;
                _state = state;
                _stateMessage = message;
                _stateVersion++;
                handler = OnChangeState;
            }

            if (handler == null)
                return;
            try
            {
                handler(this, new KeyDeviceStateEvent(state, message));
            }
            catch (Exception)
            {
                // A failure in the UI must never break the device protocol.
            }
        }

        private static string DescribeError(Exception ex)
        {
            var failure = ex as FailureException<Failure>;
            if (failure != null && failure.Failure != null && !string.IsNullOrEmpty(failure.Failure.Message))
                return failure.Failure.Message;

            if (ex.InnerException != null && ex.InnerException.Message != ex.Message)
                return ex.Message + "\r\n\r\n" + ex.InnerException.Message;
            return ex.Message;
        }

        private Task<string> GetPin()
        {
            CancellationToken token;
            lock (_sync)
            {
                token = _current != null ? _current.Cancellation.Token : CancellationToken.None;
            }

            return Task.Run(() =>
            {
                _pinEvent.Reset();
                SetState(KeyDeviceState.WaitPIN, null, true);
                int index = WaitHandle.WaitAny(new[] { _pinEvent, token.WaitHandle, _connectionLost });
                token.ThrowIfCancellationRequested();
                if (index == 2)
                    throw new IOException(Resources.ExceptionDeviceDisconnected);
                SetState(KeyDeviceState.Processing);
                _pinEvent.Reset();
                return _lastPin;
            });
        }

        private Task<string> GetPassphrase()
        {
            return Task.FromResult("");
        }

        #endregion Private Methods

        #region ITrezorStateEventReceiver implementation
        public void KeyDeviceEventFired(KeyDeviceStateEvent e)
        {
            SetState(e.State, e.Message);
        }
        #endregion ITrezorStateEventReceiver implementation
    }
}
