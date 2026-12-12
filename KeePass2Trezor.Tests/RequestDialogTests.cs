using KeePass2Trezor.Forms;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.IO;

namespace KeePass2Trezor.Tests
{
    [TestClass]
    public class RequestDialogTests
    {
        [TestMethod]
        public void Retry_IsOfferedForDeviceErrors()
        {
            Assert.IsTrue(TrezorRequestRunner.OffersRetry(new IOException("Disconnected."), new RunOptions()));
            Assert.IsTrue(TrezorRequestRunner.OffersRetry(new Exception("Failure."), new RunOptions()));
        }

        [TestMethod]
        public void Retry_IsNotOfferedForACancel()
        {
            Assert.IsFalse(TrezorRequestRunner.OffersRetry(new OperationCanceledException(), new RunOptions()));
        }

        [TestMethod]
        public void Retry_IsNotOfferedWhenTheCallerFailsFast()
        {
            var options = new RunOptions { NoDeviceTimeoutMs = 1000 };
            Assert.IsFalse(TrezorRequestRunner.OffersRetry(new IOException("Disconnected."), options));
        }

        [TestMethod]
        public void Unwrap_ReturnsTheInnermostException()
        {
            var inner = new IOException("Disconnected.");
            var wrapped = new AggregateException(new AggregateException(inner));
            Assert.AreSame(inner, TrezorRequestRunner.Unwrap(wrapped));
        }
    }
}
