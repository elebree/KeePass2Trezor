using Device.Net;
using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Trezor.Net.Manager
{
    //TODO: Add logging (Inject the logger factory)

    public abstract class TrezorManagerBrokerBase<T, TMessageType> where T : TrezorManagerBase<TMessageType>, IDisposable
    {
        protected ILoggerFactory LoggerFactory { get; private set; }

        #region Fields
        private volatile bool _disposed;
        private readonly DeviceListener _DeviceListener;
        private readonly SemaphoreSlim _Lock = new SemaphoreSlim(1, 1);
        private readonly TaskCompletionSource<T> _FirstTrezorTaskCompletionSource = new TaskCompletionSource<T>();
        #endregion

        #region Events
        /// <summary>
        /// Occurs after the TrezorManagerBroker notices that a device hasbeen connected, and initialized
        /// </summary>
        public event EventHandler<TrezorManagerConnectionEventArgs<TMessageType>> TrezorInitialized;

        /// <summary>
        /// Occurs after the TrezorManagerBroker notices that the device has been disconnected, but before the TrezorManager is disposed
        /// </summary>
        public event EventHandler<TrezorManagerConnectionEventArgs<TMessageType>> TrezorDisconnected;
        #endregion

        #region Public Properties
        public ReadOnlyCollection<T> TrezorManagers { get; private set; }
        public EnterPinArgs EnterPinArgs { get; private set; }
        public EnterPinArgs EnterPassphraseArgs { get; private set; }
        public ICoinUtility CoinUtility { get; private set; }
        public int? PollInterval { get; private set; }
        #endregion

        #region Constructor
        protected TrezorManagerBrokerBase(
            EnterPinArgs enterPinArgs,
            EnterPinArgs enterPassphraseArgs,
            int? pollInterval,
            IDeviceFactory deviceFactory,
            ICoinUtility coinUtility = null,
            ILoggerFactory loggerFactory = null
            )
        {
            TrezorManagers = new ReadOnlyCollection<T>(new List<T>());
            EnterPinArgs = enterPinArgs;
            EnterPassphraseArgs = enterPassphraseArgs;
            CoinUtility = coinUtility ?? new DefaultCoinUtility();
            PollInterval = pollInterval;
            LoggerFactory = loggerFactory;

#if TREZORNET4
            _DeviceListener = new DeviceListener(deviceFactory, PollInterval);
#else
            _DeviceListener = new DeviceListener(deviceFactory, PollInterval, loggerFactory);          
#endif
            _DeviceListener.DeviceDisconnected += DevicePoller_DeviceDisconnected;
            _DeviceListener.DeviceInitialized += DevicePoller_DeviceInitialized;
        }
        #endregion

        #region Protected Abstract Methods
        protected abstract T CreateTrezorManager(IDevice device);
        #endregion

        #region Event Handlers
        //Both handlers are async void: an exception that escapes them is rethrown on the thread pool and
        //terminates the host process. They therefore catch everything.
        private async void DevicePoller_DeviceInitialized(object sender, DeviceEventArgs e)
        {
            try
            {
                await _Lock.WaitAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
                return;
            }

            try
            {
                if (_disposed)
                {
                    //Disposed while the listener was still polling: release the USB handle it just opened.
                    e.Device?.Dispose();
                    return;
                }

                var trezorManager = TrezorManagers.FirstOrDefault(t => ReferenceEquals(t.Device, e.Device));

                if (trezorManager != null) return;

                trezorManager = CreateTrezorManager(e.Device);

                var tempList = new List<T>(TrezorManagers)
                {
                    trezorManager
                };

                TrezorManagers = new ReadOnlyCollection<T>(tempList);

                try
                {
                    await trezorManager.InitializeAsync().ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    if (_FirstTrezorTaskCompletionSource.Task.Status == TaskStatus.WaitingForActivation)
                        _FirstTrezorTaskCompletionSource.TrySetException(ex);

                    //The manager stays in TrezorManagers so the device listener does not retry it
                    //on every poll. It is disposed when the device is disconnected.
                    return;
                }

                if (_disposed)
                {
                    //Dispose ran while the device was initializing and may have missed this manager.
                    trezorManager.Dispose();
                    return;
                }

                if (_FirstTrezorTaskCompletionSource.Task.Status == TaskStatus.WaitingForActivation)
                    _FirstTrezorTaskCompletionSource.TrySetResult(trezorManager);

                if (TrezorInitialized != null)
                    TrezorInitialized.Invoke(this, new TrezorManagerConnectionEventArgs<TMessageType>(trezorManager));
            }
            catch (Exception)
            {
                //See the comment above the method.
            }
            finally
            {
                _Lock.Release();
            }
        }

        private async void DevicePoller_DeviceDisconnected(object sender, DeviceEventArgs e)
        {
            try
            {
                await _Lock.WaitAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
                return;
            }

            try
            {
                var trezorManager = TrezorManagers.FirstOrDefault(t => ReferenceEquals(t.Device, e.Device));

                if (trezorManager == null) return;

                if (TrezorDisconnected != null)
                    TrezorDisconnected.Invoke(this, new TrezorManagerConnectionEventArgs<TMessageType>(trezorManager));

                trezorManager.Dispose();

                var tempList = new List<T>(TrezorManagers);

                tempList.Remove(trezorManager);

                TrezorManagers = new ReadOnlyCollection<T>(tempList);
            }
            catch (Exception)
            {
                //See the comment above DevicePoller_DeviceInitialized.
            }
            finally
            {
                _Lock.Release();
            }
        }
        #endregion

        #region Public Methods

        /// <summary>
        /// Initialize listening.
        /// </summary>
        public void Start()
        {
            _DeviceListener.Start();

            //TODO: Call Start on the DeviceListener when it is implemented...
        }

        public void Stop()
        {
            if (_DeviceListener != null)
                _DeviceListener.Stop();

            if (_FirstTrezorTaskCompletionSource.Task.Status == TaskStatus.WaitingForActivation)
                _FirstTrezorTaskCompletionSource.TrySetCanceled();
        }

        /// <summary>
        /// Check to see if there are any devices connected
        /// </summary>
        public async Task CheckForDevicesAsync()
        {
            try
            {
                await _DeviceListener.CheckForDevicesAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }

        /// <summary>
        /// Starts the device listener and waits for the first connected Trezor to be initialized
        /// </summary>
        /// <returns></returns>
        public async Task<T> WaitForFirstTrezorAsync(CancellationToken cancellation = new CancellationToken())
        {
            if (_DeviceListener == null) Start();
            await _DeviceListener.CheckForDevicesAsync(cancellation).ConfigureAwait(false);
            return await _FirstTrezorTaskCompletionSource.Task.ConfigureAwait(false);
        }

        /// <summary>
        /// Stop listening and dispose every TrezorManager, which closes their USB handles.
        /// </summary>
        /// <remarks>
        /// The lock and the device listener are stopped, not disposed: a poll that is still running uses them from
        /// an async void handler, where an <see cref="ObjectDisposedException"/> would terminate the process.
        /// A manager that such a poll creates after this point is disposed by the handler itself.
        /// </remarks>
        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;

            _DeviceListener.Stop();

            if (_FirstTrezorTaskCompletionSource.Task.Status == TaskStatus.WaitingForActivation)
                _FirstTrezorTaskCompletionSource.TrySetCanceled();

            foreach (var trezorManager in TrezorManagers)
            {
                try
                {
                    trezorManager.Dispose();
                }
                catch (Exception)
                {
                    //Keep closing the others.
                }
            }

            GC.SuppressFinalize(this);
        }
        #endregion
    }
}



