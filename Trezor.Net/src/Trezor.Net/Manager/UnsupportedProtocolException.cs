namespace Trezor.Net
{
    /// <summary>
    /// Thrown when the connected device does not speak the legacy wire protocol (codec v1) that
    /// this library implements.
    ///
    /// Devices built with the Trezor Host Protocol (THP) enabled - the Trezor Safe 7 and newer -
    /// replace codec v1 entirely: the firmware picks one protocol at build time and there is no
    /// negotiation or fallback. Such a device either answers with a Failure carrying
    /// <see cref="Contracts.Common.Failure.FailureType.FailureInvalidProtocol"/> or replies with a
    /// frame that does not start with the codec v1 magic bytes.
    /// </summary>
    public class UnsupportedProtocolException : ManagerException
    {
        public UnsupportedProtocolException(string message) : base(message)
        {
        }

        public UnsupportedProtocolException(string message, object lastWrittenMessage) : base(message)
        {
            LastWrittenMessage = lastWrittenMessage;
        }

        /// <summary>
        /// The message that was written to the device immediately before the unsupported response.
        /// </summary>
        public object LastWrittenMessage { get; }
    }
}
