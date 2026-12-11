using KeePassLib;
using KeePassLib.Security;
using System;
using System.Collections.Generic;

namespace KeePass2Trezor.PerEntry
{
    internal enum ProtectResult
    {
        /// <summary>The password is protected now.</summary>
        Protected,

        /// <summary>The password was protected already; nothing changed.</summary>
        AlreadyProtected,

        /// <summary>The password is a field reference; references are not protected.</summary>
        SkippedReference,

        /// <summary>The user cancelled; the entry is unchanged.</summary>
        Cancelled,
    }

    internal enum RekeyResult
    {
        Rekeyed,
        Unchanged,
        NotProtected,
        Cancelled,
    }

    /// <summary>
    /// Per-entry protection of the password field.
    /// </summary>
    /// <remarks>
    /// A protected password holds a <see cref="TrezorPayload"/> placeholder instead of the secret. The entry also carries
    /// a <i>protected</i> flag in its custom data. The flag makes protection sticky: a flagged entry whose password is
    /// plain text again (typed over the placeholder, saved by a browser plugin, imported) is encrypted again before the
    /// database is saved. Only <see cref="Unprotect"/> clears it. The payload decrypts with or without the flag.
    /// </remarks>
    internal static class EntryProtection
    {
        public const string FlagKey = "KeePass2Trezor.Protected";
        public const string FlagValue = "1";

        public static string GetPassword(PwEntry entry)
        {
            return entry.Strings.ReadSafe(PwDefs.PasswordField);
        }

        public static bool IsFlagged(PwEntry entry)
        {
            return entry.CustomData.Exists(FlagKey);
        }

        public static bool HasPayload(PwEntry entry)
        {
            return TrezorPayload.IsToken(GetPassword(entry));
        }

        /// <summary>
        /// Whether a value can be encrypted: not empty, not already a payload, not a field reference. A reference is
        /// resolved by KeePass before the plugin sees it, so encrypting it would break it without protecting anything.
        /// </summary>
        public static bool CanEncrypt(string value)
        {
            return !string.IsNullOrEmpty(value)
                && !TrezorPayload.IsToken(value)
                && !IsReference(value);
        }

        private static bool IsReference(string value)
        {
            return value != null && value.IndexOf("{REF:", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <summary>
        /// A flagged entry that holds a plain text password, in its current state or in a history snapshot (brought in
        /// by synchronization or import), and must be encrypted again.
        /// </summary>
        public static bool NeedsEncryption(PwEntry entry)
        {
            if (!IsFlagged(entry))
                return false;
            string password = GetPassword(entry);
            if (IsReference(password))
                return false;
            if (CanEncrypt(password))
                return true;
            foreach (var snapshot in entry.History)
            {
                if (CanEncrypt(GetPassword(snapshot)))
                    return true;
            }
            return false;
        }

        /// <summary>
        /// Whether <see cref="Protect"/> has anything to do: the entry is not flagged yet, or holds plain text. An empty
        /// password can be protected too: the flag makes sure a password typed later is encrypted.
        /// </summary>
        public static bool CanProtect(PwEntry entry)
        {
            if (IsReference(GetPassword(entry)))
                return false;
            return !IsFlagged(entry) || NeedsEncryption(entry);
        }

        /// <summary>
        /// Whether the entry is protected in any way: flagged, or with a payload in its password.
        /// </summary>
        public static bool IsProtected(PwEntry entry)
        {
            return IsFlagged(entry) || HasPayload(entry);
        }

        /// <summary>
        /// Whether any entry of the database is protected.
        /// </summary>
        public static bool UsesProtection(PwDatabase database)
        {
            if (database == null || !database.IsOpen || database.RootGroup == null)
                return false;
            foreach (var entry in database.RootGroup.GetEntries(true))
            {
                if (IsProtected(entry))
                    return true;
            }
            return false;
        }

        public static string BuildPrompt(PwEntry entry)
        {
            return PromptBuilder.Build(
                entry.Strings.ReadSafe(PwDefs.TitleField),
                entry.Strings.ReadSafe(PwDefs.UserNameField),
                entry.Uuid.UuidBytes);
        }

        /// <summary>
        /// Whether <see cref="Rekey"/> has anything to do: the password is protected and the prompt stored with it
        /// differs from the one built from the current title and user name. Reads the stored prompt only, so it needs
        /// no device. False for a damaged payload: a new prompt would not repair it.
        /// </summary>
        public static bool NeedsRekey(PwEntry entry)
        {
            if (!HasPayload(entry))
                return false;
            try
            {
                return TrezorPayload.FromToken(GetPassword(entry)).Prompt != BuildPrompt(entry);
            }
            catch (FormatException)
            {
                return false;
            }
            catch (NotSupportedException)
            {
                return false;
            }
        }

        /// <summary>
        /// Encrypt the password of an entry and of every history snapshot, and flag them. Needs the device but no
        /// confirmation. All or nothing: when cancelled, nothing is changed.
        /// </summary>
        public static ProtectResult Protect(PwEntry entry, IEntryKeyWrapper wrapper)
        {
            if (entry == null)
                throw new ArgumentNullException("entry");
            if (wrapper == null)
                throw new ArgumentNullException("wrapper");

            string password = GetPassword(entry);
            if (IsReference(password))
                return ProtectResult.SkippedReference;

            // Encrypt everything first, then change the entry, so that a cancel leaves it as it was.
            var updates = new List<KeyValuePair<PwEntry, string>>();
            using (var sealer = new PayloadSealer(wrapper))
            {
                if (CanEncrypt(password))
                {
                    var payload = sealer.Seal(password, BuildPrompt(entry));
                    if (payload == null)
                        return ProtectResult.Cancelled;
                    updates.Add(new KeyValuePair<PwEntry, string>(entry, payload.ToToken()));
                }

                foreach (var snapshot in entry.History)
                {
                    string old = GetPassword(snapshot);
                    if (!CanEncrypt(old))
                        continue;
                    // Each snapshot shows its own title: that is what the user sees in the history list.
                    var payload = sealer.Seal(old, BuildPrompt(snapshot));
                    if (payload == null)
                        return ProtectResult.Cancelled;
                    updates.Add(new KeyValuePair<PwEntry, string>(snapshot, payload.ToToken()));
                }
            }

            bool changed = !IsFlagged(entry);
            foreach (var update in updates)
            {
                SetPassword(update.Key, update.Value);
                changed = true;
            }
            SetFlag(entry);
            foreach (var snapshot in entry.History)
            {
                if (HasPayload(snapshot))
                    SetFlag(snapshot);
            }

            if (!changed)
                return ProtectResult.AlreadyProtected;
            entry.Touch(true, false);
            return ProtectResult.Protected;
        }

        /// <summary>
        /// Decrypt the password of an entry. The device asks the user to confirm.
        /// </summary>
        /// <returns>The password, or null if the user cancelled.</returns>
        public static string Reveal(PwEntry entry, IEntryKeyWrapper wrapper)
        {
            if (!HasPayload(entry))
                throw new InvalidOperationException("The password of this entry is not protected.");
            return PayloadCipher.Open(TrezorPayload.FromToken(GetPassword(entry)), wrapper);
        }

        /// <summary>
        /// Remove protection: decrypt the password (the device asks the user to confirm) and clear the flag. History
        /// snapshots stay protected, because each would cost another confirmation.
        /// </summary>
        /// <returns>False if the user cancelled; the entry is then unchanged.</returns>
        public static bool Unprotect(PwEntry entry, IEntryKeyWrapper wrapper)
        {
            if (entry == null)
                throw new ArgumentNullException("entry");

            if (HasPayload(entry))
            {
                string password = Reveal(entry, wrapper);
                if (password == null)
                    return false;
                SetPassword(entry, password);
            }
            else if (!IsFlagged(entry))
            {
                return true;
            }

            entry.CustomData.Remove(FlagKey);
            entry.Touch(true, false);
            return true;
        }

        /// <summary>
        /// Encrypt the password again with a prompt built from the current title and user name. The device asks the
        /// user to confirm the old prompt.
        /// </summary>
        public static RekeyResult Rekey(PwEntry entry, IEntryKeyWrapper wrapper)
        {
            if (entry == null)
                throw new ArgumentNullException("entry");
            if (!HasPayload(entry))
                return RekeyResult.NotProtected;

            var payload = TrezorPayload.FromToken(GetPassword(entry));
            string prompt = BuildPrompt(entry);
            if (payload.Prompt == prompt)
                return RekeyResult.Unchanged;

            string password = PayloadCipher.Open(payload, wrapper);
            if (password == null)
                return RekeyResult.Cancelled;

            var rekeyed = PayloadCipher.Seal(password, prompt, wrapper);
            if (rekeyed == null)
                return RekeyResult.Cancelled;

            SetPassword(entry, rekeyed.ToToken());
            SetFlag(entry);
            entry.Touch(true, false);
            return RekeyResult.Rekeyed;
        }

        private static void SetPassword(PwEntry entry, string value)
        {
            var current = entry.Strings.Get(PwDefs.PasswordField);
            bool inMemoryProtection = current == null || current.IsProtected;
            entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(inMemoryProtection, value));
        }

        private static void SetFlag(PwEntry entry)
        {
            entry.CustomData.Set(FlagKey, FlagValue);
        }
    }
}
