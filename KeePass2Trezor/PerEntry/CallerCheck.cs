using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;

namespace KeePass2Trezor.PerEntry
{
    /// <summary>
    /// Tells KeePass's own actions apart from requests by other plugins, by the assemblies on the call stack.
    /// </summary>
    /// <remarks>
    /// This is a heuristic to keep well-behaved plugins, such as browser integrations, from setting off device prompts.
    /// It is not a security boundary: code running inside KeePass can do anything the plugin can.
    /// </remarks>
    internal static class CallerCheck
    {
        // Public key tokens of .NET Framework and Mono class libraries.
        private static readonly HashSet<string> FrameworkKeyTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "b77a5c561934e089", // ECMA: mscorlib, System
            "b03f5f7f11d50a3a", // Microsoft: System.Windows.Forms, System.Drawing
            "31bf3856ad364e35", // Microsoft shared
            "cc7b13ffcd2ddd51", // .NET Foundation
            "0738eb9f132ed756", // Mono
        };

        /// <summary>
        /// Whether the current call comes from KeePass itself: no frame on the stack belongs to an assembly other than
        /// KeePass, this plugin or the framework.
        /// </summary>
        public static bool IsKeePassAction(Assembly keePass)
        {
            return IsKeePassAction(new StackTrace(1, false), keePass, typeof(CallerCheck).Assembly);
        }

        internal static bool IsKeePassAction(StackTrace stackTrace, Assembly keePass, Assembly self)
        {
            foreach (var frame in stackTrace.GetFrames() ?? new StackFrame[0])
            {
                var method = frame.GetMethod();
                if (method == null || method.DeclaringType == null)
                    continue;
                var assembly = method.DeclaringType.Assembly;
                if (assembly == keePass || assembly == self || IsFramework(assembly))
                    continue;
                return false;
            }
            return true;
        }

        internal static bool IsFramework(Assembly assembly)
        {
            if (assembly.IsDynamic)
                return false;
            if (assembly.GlobalAssemblyCache)
                return true;

            var token = assembly.GetName().GetPublicKeyToken();
            if (token == null || token.Length == 0)
                return false;
            return FrameworkKeyTokens.Contains(BitConverter.ToString(token).Replace("-", string.Empty));
        }
    }
}
