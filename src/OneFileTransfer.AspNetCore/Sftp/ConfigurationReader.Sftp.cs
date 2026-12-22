namespace RecursiveAI.OneFileTransfer.AspNetCore.Configuration;

// Where a hosted SFTP server is set up; compiled only with the SFTP package.
internal sealed partial class ConfigurationReader
{
    private static void ReadSftp(SettingsObject? settings)
    {
        if (settings is not null)
        {
            throw new FileTransferConfigurationException(settings.Path, "a hosted SFTP server is not available yet");
        }
    }
}
