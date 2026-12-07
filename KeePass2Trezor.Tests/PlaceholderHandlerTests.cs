using KeePass.Util;
using KeePass.Util.Spr;
using KeePass2Trezor.PerEntry;
using KeePassLib;
using KeePassLib.Keys;
using KeePassLib.Serialization;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using Res = KeePass2Trezor.Properties.Resources;

namespace KeePass2Trezor.Tests
{
    [TestClass]
    public class PlaceholderHandlerTests
    {
        private static readonly IntPtr TargetWindow = new IntPtr(42);

        private PwDatabase _database;
        private PwEntry _entry;
        private string _token;
        private string _otherToken;

        private int _decryptCalls;
        private Func<TrezorPayload, string> _decrypt;
        private bool _uiThread;
        private bool _keePassAction;
        private bool _autoTypeSupported;
        private List<IntPtr> _restored;
        private List<string> _notes;
        private PlaceholderHandler _handler;

        [TestInitialize]
        public void SetUp()
        {
            _database = new PwDatabase();
            _database.New(new IOConnectionInfo(), new CompositeKey());
            _entry = new PwEntry(true, true);
            _database.RootGroup.AddEntry(_entry, true);

            var device = FakeTrezor.WithSeed(1);
            _token = PayloadCipher.Seal("secret", "Unlock Example?", device).ToToken();
            _otherToken = PayloadCipher.Seal("other", "Unlock Other Example?", device).ToToken();

            _decryptCalls = 0;
            _decrypt = payload => payload.Prompt == "Unlock Example?" ? "secret" : "other";
            _uiThread = true;
            _keePassAction = true;
            _autoTypeSupported = true;
            _restored = new List<IntPtr>();
            _notes = new List<string>();
            _handler = new PlaceholderHandler(
                (payload, entry, autoType) =>
                {
                    _decryptCalls++;
                    return _decrypt(payload);
                },
                () => _uiThread,
                () => _keePassAction,
                () => _autoTypeSupported,
                () => TargetWindow,
                h => _restored.Add(h),
                n => _notes.Add(n),
                (text, context) => text);
        }

        private SprContext Context(SprCompileFlags flags = SprCompileFlags.All)
        {
            return new SprContext(_entry, _database, flags);
        }

        private AutoTypeEventArgs StartAutoType()
        {
            var e = new AutoTypeEventArgs("{USERNAME}{TAB}{PASSWORD}{ENTER}", false, _entry, _database);
            _handler.OnAutoTypeCompilePre(null, e);
            return e;
        }

        [TestMethod]
        public void UserAction_Decrypts()
        {
            Assert.AreEqual("a secret b", _handler.Compile("a " + _token + " b", Context()));
            Assert.AreEqual(1, _decryptCalls);
            Assert.IsFalse(_handler.IsBusy);
        }

        [DataTestMethod]
        [DataRow(SprCompileFlags.NonActive)]
        [DataRow(SprCompileFlags.Deref)]
        [DataRow(SprCompileFlags.ExtNonActive)]
        public void DisplayAndSearch_DoNotDecrypt(SprCompileFlags flags)
        {
            Assert.AreEqual(_token, _handler.Compile(_token, Context(flags)));
            Assert.AreEqual(0, _decryptCalls);
        }

        [TestMethod]
        public void TextWithoutToken_IsUnchanged()
        {
            Assert.AreEqual("{PASSWORD}", _handler.Compile("{PASSWORD}", Context()));
            Assert.AreEqual(0, _decryptCalls);
        }

        [TestMethod]
        public void OtherPlugin_GetsEmptyString()
        {
            _keePassAction = false;
            Assert.AreEqual("", _handler.Compile(_token, Context()));
            Assert.AreEqual(0, _decryptCalls);
        }

        [TestMethod]
        public void OtherPlugin_DoesNotGetCachedValue()
        {
            _handler.Compile(_token, Context());
            _keePassAction = false;
            Assert.AreEqual("", _handler.Compile(_token, Context()));
        }

        [TestMethod]
        public void OtherThread_GetsEmptyString_WithoutTouchingAutoType()
        {
            var e = StartAutoType();
            _uiThread = false;
            Assert.AreEqual("x - y", _handler.Compile("x " + _token + "-" + _otherToken + " y", Context()));
            _uiThread = true;

            Assert.AreEqual("secret", _handler.Compile(_token, Context()));
            _handler.OnAutoTypeSendPre(null, e);
            Assert.AreEqual(1, _decryptCalls);
            Assert.AreNotEqual("", e.Sequence);
        }

        [TestMethod]
        public void AutoTypeStartedByPlugin_IsCancelled()
        {
            _keePassAction = false;
            var e = StartAutoType();
            Assert.AreEqual("", _handler.Compile(_token, Context()));
            _handler.OnAutoTypeSendPre(null, e);

            Assert.AreEqual("", e.Sequence);
            Assert.AreEqual(0, _decryptCalls);
        }

        [TestMethod]
        public void OtherPluginWhileConfirmationPending_DoesNotCancelAutoType()
        {
            var e = StartAutoType();
            _decrypt = payload =>
            {
                _keePassAction = false;
                _handler.Compile(_otherToken, Context());
                _keePassAction = true;
                return "secret";
            };

            Assert.AreEqual("secret", _handler.Compile(_token, Context()));
            _handler.OnAutoTypeSendPre(null, e);
            Assert.AreNotEqual("", e.Sequence);
        }

        [TestMethod]
        public void SameAction_DecryptsOnce()
        {
            _handler.Compile(_token, Context());
            Assert.AreEqual("secret", _handler.Compile(_token, Context()));
            Assert.AreEqual(1, _decryptCalls);
        }

        [TestMethod]
        public void Idle_EndsAction()
        {
            _handler.Compile(_token, Context());
            _handler.OnIdle(true);
            _handler.Compile(_token, Context());
            Assert.AreEqual(1, _decryptCalls, "dialogs open: still the same action");

            _handler.OnIdle(false);
            _handler.Compile(_token, Context());
            Assert.AreEqual(2, _decryptCalls);
        }

        [TestMethod]
        public void Cancel_GivesEmptyString_AndDoesNotAskAgainInSameAction()
        {
            _decrypt = payload => null;
            Assert.AreEqual("", _handler.Compile(_token, Context()));
            Assert.AreEqual("", _handler.Compile(_token, Context()));
            Assert.AreEqual(1, _decryptCalls);
        }

        [TestMethod]
        public void DatabaseClosedWhileWaiting_DiscardsPlaintext()
        {
            _decrypt = payload =>
            {
                _database.Close();
                return "secret";
            };
            Assert.AreEqual("", _handler.Compile(_token, Context()));
        }

        [TestMethod]
        public void SecondRequestWhileBusy_IsRefused()
        {
            string inner = null;
            _decrypt = payload =>
            {
                if (payload.Prompt == "Unlock Example?")
                    inner = _handler.Compile(_otherToken, Context());
                return "secret";
            };

            Assert.AreEqual("secret", _handler.Compile(_token, Context()));
            Assert.AreEqual("", inner);
            Assert.AreEqual(1, _decryptCalls);
        }

        [TestMethod]
        public void TransformContent_IsApplied()
        {
            var handler = new PlaceholderHandler((p, e, a) => "s+1", () => true, () => true, () => true, null, null, null, (text, context) => "[" + text + "]");
            Assert.AreEqual("x[s+1]y", handler.Compile("x" + _token + "y", Context()));
        }

        [DataTestMethod]
        [DataRow("{TREZOR:AQAA}", "invalid")]
        [DataRow("{TREZOR:A}", "invalid")]
        [DataRow("{TREZOR:AgAA}", "unsupported")]
        public void DamagedPayload_IsReported(string token, string kind)
        {
            Assert.AreEqual("", _handler.Compile(token, Context()));
            Assert.AreEqual(0, _decryptCalls);
            Assert.AreEqual(kind == "invalid" ? Res.ExceptionInvalidPayload : Res.ExceptionUnsupportedPayload, _notes[0]);
        }

        [TestMethod]
        public void AutoType_Decrypts_AndRestoresTargetWindow()
        {
            var e = StartAutoType();
            Assert.AreEqual("secret", _handler.Compile(_token, Context()));
            _handler.OnAutoTypeSendPre(null, e);

            Assert.AreEqual("{USERNAME}{TAB}{PASSWORD}{ENTER}", e.Sequence);
            CollectionAssert.AreEqual(new[] { TargetWindow }, _restored);
        }

        [TestMethod]
        public void AutoType_Cancel_ClearsSequence_AndAsksNoMore()
        {
            _decrypt = payload => null;
            var e = StartAutoType();
            Assert.AreEqual("", _handler.Compile(_token, Context()));
            Assert.AreEqual("", _handler.Compile(_otherToken, Context()));
            _handler.OnAutoTypeSendPre(null, e);

            Assert.AreEqual("", e.Sequence);
            Assert.AreEqual(1, _decryptCalls);
        }

        [TestMethod]
        public void AutoType_AbortSurvivesIdleUntilSend()
        {
            _decrypt = payload => null;
            var e = StartAutoType();
            _handler.Compile(_token, Context());
            _handler.OnIdle(false);
            _handler.OnAutoTypeSendPre(null, e);

            Assert.AreEqual("", e.Sequence);
        }

        [TestMethod]
        public void AutoType_Unsupported_TypesNothing()
        {
            _autoTypeSupported = false;
            var e = StartAutoType();
            Assert.AreEqual("", _handler.Compile(_token, Context()));
            _handler.OnAutoTypeSendPre(null, e);

            Assert.AreEqual("", e.Sequence);
            Assert.AreEqual(0, _decryptCalls);
            CollectionAssert.AreEqual(new[] { Res.AutoTypeNotSupported }, _notes);
        }

        [TestMethod]
        public void NewAutoType_StartsNewAction()
        {
            var first = StartAutoType();
            _handler.Compile(_token, Context());
            _handler.OnAutoTypeSendPre(null, first);

            var second = StartAutoType();
            _handler.Compile(_token, Context());
            _handler.OnAutoTypeSendPre(null, second);

            Assert.AreEqual(2, _decryptCalls);
        }

        [TestMethod]
        public void ClearCache_ForgetsPlaintext()
        {
            _handler.Compile(_token, Context());
            _handler.ClearCache();
            _handler.Compile(_token, Context());
            Assert.AreEqual(2, _decryptCalls);
        }
    }

    [TestClass]
    public class CallerCheckTests
    {
        [TestMethod]
        public void FrameworkAssemblies()
        {
            Assert.IsTrue(CallerCheck.IsFramework(typeof(object).Assembly));
            Assert.IsTrue(CallerCheck.IsFramework(typeof(System.Windows.Forms.Form).Assembly));
            Assert.IsFalse(CallerCheck.IsFramework(typeof(PwEntry).Assembly), "KeePass");
            Assert.IsFalse(CallerCheck.IsFramework(typeof(CallerCheckTests).Assembly), "another plugin");
        }

        [TestMethod]
        public void OtherAssemblyOnStack_IsNotKeePassAction()
        {
            var stack = new StackTrace(false);
            Assert.IsFalse(CallerCheck.IsKeePassAction(stack, typeof(PwEntry).Assembly, typeof(CallerCheck).Assembly));
        }
    }
}
