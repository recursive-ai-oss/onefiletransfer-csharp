using System;

namespace RecursiveAI.OneFileTransfer.AspNetCore;

/// <summary>A mistake in the file transfer configuration. It stops the application from starting.</summary>
public sealed class FileTransferConfigurationException : Exception
{
    internal FileTransferConfigurationException(string setting, string reason, Exception? innerException = null)
        : base($"File transfer configuration, {setting}: {reason}.", innerException) => Setting = setting;

    /// <summary>The setting at fault, as a configuration key such as <c>FileTransfer:ftp:port</c>.</summary>
    public string Setting { get; }
}
