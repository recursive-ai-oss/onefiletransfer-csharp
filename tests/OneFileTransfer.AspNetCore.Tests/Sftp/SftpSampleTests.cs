using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AspNetCoreHost;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using RecursiveAI.OneFileTransfer.AspNetCore;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.AspNetCore.Tests;

public partial class SampleTests
{
    // The sample built with SFTP reads a second file and needs a host key, which it never makes itself.
    static partial void PrepareSftp(string sample, string root, List<string> arguments)
    {
        File.Copy(System.IO.Path.Combine(sample, "appsettings.Sftp.json"), System.IO.Path.Combine(root, "appsettings.Sftp.json"));
        HostKeyFile.Write(System.IO.Path.Combine(root, "data", "ssh_host_ed25519_key"));
        arguments.Add("--FileTransfer:sftp:port=0");
    }

    [Fact]
    public async Task WhatOpenSshSftpUploadsTheWebProtocolsReadAndTheReverse()
    {
        string? tools = Environment.GetEnvironmentVariable("ONEFILETRANSFER_OPENSSH");
        Assert.SkipWhen(string.IsNullOrEmpty(tools) || OperatingSystem.IsWindows(), "No OpenSSH directory is configured.");
        string root = Directory.CreateTempSubdirectory("sample-sftp").FullName;
        try
        {
            await using WebApplication app = Build(root);
            await app.StartAsync();
            var url = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single());
            int port = app.Services.GetRequiredService<SftpServerService>().LocalEndPoint!.Port;
            using X509Certificate2 server = X509CertificateLoader.LoadCertificateFromFile(
                System.IO.Path.Combine(root, "data", "certificates", "server.pem"));
            SocketsHttpHandler Handler() => new()
            {
                SslOptions = { RemoteCertificateValidationCallback = (_, certificate, _, _) => certificate!.GetRawCertData().AsSpan().SequenceEqual(server.RawData) },
            };
            using var http = new HttpClient(Handler());
            http.DefaultRequestHeaders.Authorization = Rig.Basic(password: Password);
            var s3 = new S3Client(new S3ClientSettings
            {
                Endpoint = new Uri(url, "/s3"),
                Addressing = S3AddressingStyle.Path,
                Credentials = AwsCredentialProviders.Static("SAMPLEACCESSKEY", "sample-secret-key-change-me"),
                HttpHandler = Handler(),
            });

            byte[] first = RandomNumberGenerator.GetBytes(3_000_001);
            await File.WriteAllBytesAsync(System.IO.Path.Combine(root, "first"), first);
            await SftpAsync(tools!, root, port, "mkdir shared", "put first shared/from-sftp");
            await using (Stream read = await s3.GetObjectAsync("shared", "from-sftp"))
            {
                var copy = new MemoryStream();
                await read.CopyToAsync(copy);
                Assert.Equal(first, copy.ToArray());
            }

            Assert.Equal(first, await http.GetByteArrayAsync(new Uri(url, "/dav/shared/from-sftp")));

            byte[] second = RandomNumberGenerator.GetBytes(100_000);
            byte[] third = RandomNumberGenerator.GetBytes(100_000);
            await s3.PutObjectAsync("shared", "from-s3", second);
            using (HttpResponseMessage put = await http.PutAsync(new Uri(url, "/dav/shared/from-webdav"), new ByteArrayContent(third)))
            {
                Assert.Equal(HttpStatusCode.Created, put.StatusCode);
            }

            await SftpAsync(tools!, root, port, "get shared/from-s3 second", "get shared/from-webdav third");
            Assert.Equal(second, await File.ReadAllBytesAsync(System.IO.Path.Combine(root, "second")));
            Assert.Equal(third, await File.ReadAllBytesAsync(System.IO.Path.Combine(root, "third")));
            await app.StopAsync();
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    // OpenSSH's sftp with the sample's password, reading nothing of the user's own configuration.
    private static async Task SftpAsync(string tools, string directory, int port, params string[] commands)
    {
        string At(string name) => System.IO.Path.Combine(directory, name);
        await File.WriteAllLinesAsync(At("batch"), commands);
        await File.WriteAllTextAsync(At("askpass"), $"#!/bin/sh\necho '{Password}'\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(At("askpass"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        var start = new ProcessStartInfo(System.IO.Path.Combine(tools, "sftp"))
        {
            WorkingDirectory = directory,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        // The options come before -b, which would otherwise turn password prompts off: the first setting of an option wins.
        foreach (string argument in (string[])
        [
            "-F", "none", "-o", "BatchMode=no", "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + At("known_hosts"),
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
            "-b", At("batch"), "-P", port.ToString(System.Globalization.CultureInfo.InvariantCulture), "alice@127.0.0.1",
        ])
        {
            start.ArgumentList.Add(argument);
        }

        start.Environment["HOME"] = directory;
        start.Environment.Remove("SSH_AUTH_SOCK");
        start.Environment["SSH_ASKPASS"] = At("askpass");
        start.Environment["SSH_ASKPASS_REQUIRE"] = "force";
        using Process process = Process.Start(start)!;
        process.StandardInput.Close();
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        try
        {
            await process.WaitForExitAsync(limit.Token);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill();
            }
        }

        Assert.True(process.ExitCode == 0, await output + await error);
    }
}
