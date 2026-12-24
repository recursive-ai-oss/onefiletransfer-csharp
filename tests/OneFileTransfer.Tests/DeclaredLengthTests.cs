using System.Net;
using System.Net.Sockets;
using System.Text;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;

namespace OneFileTransfer.Tests;

/// <summary>A length that is only declared, and could never be stored, is refused before anything of it is read.</summary>
public sealed class DeclaredLengthTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    [Theory]
    [InlineData(null, 8L << 40, typeof(LimitExceededException))]
    [InlineData(100L, 101L, typeof(QuotaExceededException))]
    public async Task ASessionRefusesItBeforeTheStoreHearsOfTheUpload(long? quota, long declared, Type refusal)
    {
        var rig = new Rig { Quota = quota };
        await rig.SeedAsync("alice/f", "0123456789");
        await using TransferSession session = await rig.LoginAsync();

        Exception thrown = await Assert.ThrowsAnyAsync<Exception>(async () =>
            await session.OpenUploadAsync(Rig.P("new"), new UploadOptions { ExpectedLength = declared }));

        Assert.IsType(refusal, thrown);
        Assert.Null(await session.StatAsync(Rig.P("new")));
    }

    [Fact]
    public async Task WhatAnUploadReplacesNeedsNoNewRoom()
    {
        var rig = new Rig { Quota = 100 };
        await rig.SeedAsync("alice/f", new string('x', 90));
        await using TransferSession session = await rig.LoginAsync();

        await using FileUpload upload = await session.OpenUploadAsync(Rig.P("f"), new UploadOptions { ExpectedLength = 100 });
    }

    [Theory]
    [InlineData(null, 8L << 40, 413)]
    [InlineData(1000L, 5000L, 507)]
    public async Task WebDavAnswersWithoutAskingForTheBody(long? quota, long declared, int status)
    {
        var rig = new Rig { Quota = quota };
        await using var server = RecursiveAI.OneFileTransfer.WebDav.WebDavServer.Start(new()
        {
            Host = rig.Host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AllowBasicOverPlaintext = true,
        });

        string head = await FirstLineAsync(
            server.LocalEndPoint,
            $"PUT /f HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {WebDavRig.Basic("alice")}\r\n"
            + $"Content-Length: {declared}\r\nExpect: 100-continue\r\n\r\n");

        Assert.StartsWith($"HTTP/1.1 {status} ", head, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task S3AnswersWithoutAskingForTheBody(bool part)
    {
        await using var rig = new S3Rig(new TransferLimits { MaxFileBytes = 1000 });
        await rig.WithBucketsAsync();
        string target = "/bkt/f";
        if (part)
        {
            S3Reply created = await rig.SendAsync("alice", "POST", "/bkt/f?uploads");
            target += "?partNumber=1&uploadId=" + System.Xml.Linq.XDocument.Parse(created.Text).Root!.Elements().Single(e => e.Name.LocalName == "UploadId").Value;
        }

        string head = await FirstLineAsync(
            rig.Server.LocalEndPoint,
            rig.Sign("alice", "PUT", target).Head + "Content-Length: 500000000\r\nExpect: 100-continue\r\n\r\n");

        Assert.StartsWith("HTTP/1.1 400 ", head, StringComparison.Ordinal);
    }

    private static async Task<string> FirstLineAsync(IPEndPoint server, string request)
    {
        using var client = new TcpClient();
        using var patience = new CancellationTokenSource(Patience);
        await client.ConnectAsync(server.Address, server.Port, patience.Token);
        NetworkStream stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request), patience.Token);
        using var reader = new StreamReader(stream, Encoding.ASCII);
        return await reader.ReadLineAsync(patience.Token) ?? string.Empty;
    }
}
