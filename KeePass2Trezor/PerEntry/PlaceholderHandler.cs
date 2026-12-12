using KeePass.Util;
using KeePass.Util.Spr;
using KeePassLib;
using System;
using System.Collections.Generic;
using System.Linq;

namespace KeePass2Trezor.PerEntry
{
    /// <summary>
    /// Decrypts <c>{TREZOR:…}</c> placeholders when KeePass resolves placeholders for a user action: copy, drag,
    /// auto-type, opening a URL, triggers.
    /// </summary>
    /// <remarks>
    /// <para>KeePass sends every interactive use of a field through <see cref="SprEngine"/>, so one hook covers all copy
    /// commands. The plugin decrypts only when the context has <see cref="SprCompileFlags.ExtActive"/>, which KeePass
    /// sets for user actions and leaves out for display, search, reports and window matching. The event also fires for
    /// those (<see cref="SprCompileFlags.ExtNonActive"/>), so the check is essential.</para>
    /// <para>The plaintext is a temporary string for one action; it is never written back into the entry. On cancel or
    /// error the placeholder becomes an empty string, never the payload, so that the payload is not typed into
    /// whatever window has the focus; auto-type is then cancelled altogether.</para>
    /// </remarks>
    internal sealed class PlaceholderHandler
    {
        /// <summary>
        /// Decrypt a payload, showing any dialogs.
        /// </summary>
        /// <param name="payload">The payload.</param>
        /// <param name="entry">The entry the placeholder belongs to; for a field reference, the referenced entry.</param>
        /// <param name="autoType">Whether this is part of an auto-type sequence.</param>
        /// <returns>The secret, or null if cancelled or failed (the decryptor reports errors itself).</returns>
        internal delegate string Decryptor(TrezorPayload payload, PwEntry entry, bool autoType);

        private sealed class AutoTypeScope
        {
            public IntPtr TargetWindow;
            public bool Abort;
        }

        private readonly Decryptor _decrypt;
        private readonly Func<bool> _isUiThread;
        private readonly Func<bool> _isKeePassAction;
        private readonly Func<bool> _isAutoTypeSupported;
        private readonly Func<IntPtr> _getForegroundWindow;
        private readonly Action<IntPtr> _restoreForegroundWindow;
        private readonly Action<string> _notify;
        private readonly Func<string, SprContext, string> _transformContent;

        // One user action can resolve the same placeholder several times: {PASSWORD} twice in a sequence, or a
        // {REF} to the same entry. Cached per action, so the action costs one confirmation.
        private readonly Dictionary<string, string> _cache = new Dictionary<string, string>(StringComparer.Ordinal);

        // Auto-type runs nested when the global hotkey is pressed while a confirmation is pending.
        private readonly Stack<AutoTypeScope> _autoType = new Stack<AutoTypeScope>();

        private bool _busy;

        public PlaceholderHandler(
            Decryptor decrypt,
            Func<bool> isUiThread,
            Func<bool> isKeePassAction,
            Func<bool> isAutoTypeSupported,
            Func<IntPtr> getForegroundWindow,
            Action<IntPtr> restoreForegroundWindow,
            Action<string> notify,
            Func<string, SprContext, string> transformContent)
        {
            if (decrypt == null)
                throw new ArgumentNullException("decrypt");
            _decrypt = decrypt;
            _isUiThread = isUiThread ?? (() => true);
            _isKeePassAction = isKeePassAction ?? (() => true);
            _isAutoTypeSupported = isAutoTypeSupported ?? (() => true);
            _getForegroundWindow = getForegroundWindow ?? (() => IntPtr.Zero);
            _restoreForegroundWindow = restoreForegroundWindow ?? (h => { });
            _notify = notify ?? (s => { });
            _transformContent = transformContent ?? SprEngine.TransformContent;
        }

        /// <summary>
        /// Whether a decryption is in progress. KeePass code can run meanwhile, because the dialogs pump messages.
        /// </summary>
        public bool IsBusy
        {
            get { return _busy; }
        }

        public void OnFilterCompile(object sender, SprEventArgs e)
        {
            if (e == null)
                return;
            e.Text = Compile(e.Text, e.Context);
        }

        /// <summary>
        /// Replace the payload placeholders in a text that SprEngine is compiling.
        /// </summary>
        internal string Compile(string text, SprContext context)
        {
            if (string.IsNullOrEmpty(text) || context == null)
                return text;
            if ((context.Flags & SprCompileFlags.ExtActive) != SprCompileFlags.ExtActive)
                return text;
            if (!TrezorPayload.ContainsToken(text))
                return text;

            // Only other plugins compile on other threads. Nothing here is thread-safe, and the device dialogs need the
            // UI thread, so they get an empty string and no state is touched.
            if (!_isUiThread())
                return TrezorPayload.ReplaceTokens(text, token => string.Empty);

            // Inside {PASSWORD} KeePass compiles the field without content transformations and applies them to the
            // result itself, so this does nothing there. For a placeholder compiled directly (copy, drag), it applies
            // the auto-type or command-line encoding that KeePass would otherwise skip.
            return TrezorPayload.ReplaceTokens(text, token => _transformContent(Resolve(token, context), context));
        }

        private string Resolve(string token, SprContext context)
        {
            var scope = _autoType.Count > 0 ? _autoType.Peek() : null;

            // Browser integrations and other plugins can resolve placeholders for every matching entry on each page
            // load. Only KeePass's own actions may set off a device prompt, or use a value decrypted for one. An
            // auto-type started by a plugin is cancelled rather than typing the rest of its sequence. While a
            // confirmation is pending the request comes from elsewhere, and the auto-type waiting for it goes on.
            if (!_isKeePassAction())
                return _busy ? string.Empty : Refuse(scope);

            string cached;
            if (_cache.TryGetValue(token, out cached))
                return cached;

            // This auto-type is cancelled already; do not ask about the rest of its sequence.
            if (scope != null && scope.Abort)
                return string.Empty;

            // A second action while a confirmation is pending: refuse it rather than queue a second prompt.
            if (_busy)
                return Refuse(scope);

            if (scope != null && !_isAutoTypeSupported())
            {
                _notify(Properties.Resources.AutoTypeNotSupported);
                return Refuse(scope);
            }

            TrezorPayload payload;
            try
            {
                payload = TrezorPayload.FromToken(token);
            }
            catch (NotSupportedException)
            {
                _notify(Properties.Resources.ExceptionUnsupportedPayload);
                return Refuse(scope);
            }
            catch (FormatException)
            {
                _notify(Properties.Resources.ExceptionInvalidPayload);
                return Refuse(scope);
            }

            _busy = true;
            try
            {
                string plaintext = _decrypt(payload, context.Entry, scope != null);

                // The database may have been locked or closed while the device waited.
                if (plaintext == null || (context.Database != null && !context.Database.IsOpen))
                {
                    // Cancelled: the same placeholder later in this action must not ask again.
                    _cache[token] = string.Empty;
                    return Refuse(scope);
                }

                _cache[token] = plaintext;
                return plaintext;
            }
            finally
            {
                _busy = false;

                // KeePass compiles the sequence after the target window has the focus and types into whatever has it
                // then. The device dialogs took it away; give it back.
                if (scope != null)
                    _restoreForegroundWindow(scope.TargetWindow);
            }
        }

        private static string Refuse(AutoTypeScope scope)
        {
            if (scope != null)
                scope.Abort = true;
            return string.Empty;
        }

        public void OnAutoTypeCompilePre(object sender, AutoTypeEventArgs e)
        {
            if (!_busy)
            {
                // A new user action. Scopes left by an auto-type whose sequence failed validation are stale.
                _autoType.Clear();
                _cache.Clear();
            }
            _autoType.Push(new AutoTypeScope { TargetWindow = _getForegroundWindow() });
        }

        public void OnAutoTypeSendPre(object sender, AutoTypeEventArgs e)
        {
            if (_autoType.Count == 0)
                return;
            var scope = _autoType.Pop();
            if (scope.Abort && e != null)
                e.Sequence = string.Empty;
        }

        /// <summary>
        /// The current user action has ended. Call on <see cref="System.Windows.Forms.Application.Idle"/>.
        /// </summary>
        /// <param name="dialogsOpen">Whether device dialogs are open. Modal dialogs raise Idle too, also in the middle
        /// of an action, so nothing is cleared then.</param>
        public void OnIdle(bool dialogsOpen)
        {
            if (_busy || dialogsOpen)
                return;
            _cache.Clear();

            // An aborted scope must survive until its FilterSendPre clears the sequence.
            if (_autoType.Count > 0 && !_autoType.Any(s => s.Abort))
                _autoType.Clear();
        }

        /// <summary>
        /// Forget decrypted values, e.g. when a database is locked.
        /// </summary>
        public void ClearCache()
        {
            _cache.Clear();
        }
    }
}
