using System;
using System.IO;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using RecursiveAI.OneFileTransfer.AspNetCore;

namespace AspNetCoreHost;

/// <summary>SFTP, FTPS, S3, WebDAV and AS2 for the same users in one ASP.NET Core application.</summary>
public static class SampleHost
{
    /// <summary>Builds the application.</summary>
    public static WebApplication Build(string[] args)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
        DevelopmentCertificates.CreateMissing(Path.Combine(builder.Environment.ContentRootPath, "data", "certificates"));

        // SFTP needs a host key of your own, which is never made for you. Once, in the sample's directory:
        //   ssh-keygen -t ed25519 -N "" -f data/ssh_host_ed25519_key
        // The environment and the command line are added again so that they still override the file.
        builder.Configuration.AddJsonFile("appsettings.Sftp.json", optional: false).AddEnvironmentVariables().AddCommandLine(args);

        // Users, storage and the FTPS server come from the FileTransfer section of appsettings.json.
        builder.Services.AddOneFileTransfer(builder.Configuration.GetSection("FileTransfer"));

        WebApplication app = builder.Build();
        // "S3Path": "/" suits clients whose endpoint cannot have a path, s3cmd among them.
        app.MapS3(builder.Configuration["S3Path"] ?? "/s3");
        app.MapWebDav("/dav");
        app.MapAs2("/as2");
        return app;
    }
}
