using System;
using System.Buffers;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using RecursiveAI.OneFileTransfer.As2;
using RecursiveAI.OneFileTransfer.AspNetCore.Kestrel;
using RecursiveAI.OneFileTransfer.AspNetCore.Logging;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.WebDav;

namespace RecursiveAI.OneFileTransfer.AspNetCore;

/// <summary>
/// Serves the HTTP protocols from the application's own web server, on its ports and with its TLS.
/// <para>
/// The protocols authenticate requests themselves: the application's authentication and authorization are not involved, and
/// a fallback authorization policy has to be lifted with <c>AllowAnonymous()</c> on what these return. Behind a proxy that
/// ends TLS, use the forwarded headers middleware with the proxy listed as known, so that the client's address and scheme
/// are the real ones.
/// </para>
/// </summary>
public static class OneFileTransferEndpointExtensions
{
    /// <summary>Serves the S3-compatible server under a path.</summary>
    /// <param name="endpoints">The application's routes.</param>
    /// <param name="path">A literal path such as <c>/s3</c>; <c>/</c> for the root.</param>
    /// <param name="configure">Changes the settings read from the <c>s3</c> object of the configuration.</param>
    public static IEndpointConventionBuilder MapS3(
        this IEndpointRouteBuilder endpoints, string path = "/", Func<S3ServerSettings, S3ServerSettings>? configure = null)
    {
        FileTransferRuntime runtime = Runtime(endpoints);
        string prefix = Prefix(path);
        var settings = new S3ServerSettings { Host = runtime.Host, EndPoint = new IPEndPoint(IPAddress.None, 0), PathBase = prefix };
        settings = runtime.Configuration.S3(settings);
        settings = configure?.Invoke(settings) ?? settings;
        Action<Exception>? reported = settings.OnError;
        settings = settings with
        {
            OnError = error =>
            {
                FileTransferLog.ProtocolError(runtime.Logger, error, "s3");
                reported?.Invoke(error);
            },
        };
        var handler = new S3RequestHandler(settings);
        return Map(endpoints, prefix, "s3", runtime, handler.HandleAsync, settings.PathBase.TrimEnd('/'));
    }

    /// <summary>Serves the WebDAV server under a path.</summary>
    /// <param name="endpoints">The application's routes.</param>
    /// <param name="path">A literal path such as <c>/dav</c>; <c>/</c> for the root.</param>
    /// <param name="configure">Changes the settings read from the <c>webDav</c> object of the configuration.</param>
    public static IEndpointConventionBuilder MapWebDav(
        this IEndpointRouteBuilder endpoints, string path = "/", Func<WebDavSettings, WebDavSettings>? configure = null)
    {
        FileTransferRuntime runtime = Runtime(endpoints);
        string prefix = Prefix(path);
        var settings = new WebDavSettings { Host = runtime.Host, PathBase = prefix };
        settings = runtime.Configuration.WebDav(settings);
        settings = configure?.Invoke(settings) ?? settings;
        var handler = new WebDavHandler(settings);
        return Map(endpoints, prefix, "webdav", runtime, handler.HandleAsync, settings.PathBase.TrimEnd('/'));
    }

    /// <summary>
    /// Receives AS2 messages and asynchronous receipts under a path, as the <c>as2</c> object of the configuration describes.
    /// </summary>
    /// <param name="endpoints">The application's routes.</param>
    /// <param name="path">A literal path such as <c>/as2</c>; <c>/</c> for the root.</param>
    /// <param name="configure">Changes the settings read from configuration, such as the store or the receipt callback.</param>
    /// <exception cref="FileTransferConfigurationException">There is no <c>as2</c> object.</exception>
    public static IEndpointConventionBuilder MapAs2(
        this IEndpointRouteBuilder endpoints, string path = "/", Func<As2ServerSettings, As2ServerSettings>? configure = null)
    {
        FileTransferRuntime runtime = Runtime(endpoints);
        var as2 = runtime.Configuration.As2
            ?? throw new FileTransferConfigurationException(runtime.Setting("as2"), "MapAs2 needs it");
        var settings = as2.Apply(new As2ServerSettings { Host = runtime.Host, Identity = as2.Identity, Partners = as2.Partners });
        if (as2.StateDirectory is { } state)
        {
            settings = settings with { Store = runtime.As2Store(state) };
        }

        return MapAs2(endpoints, configure?.Invoke(settings) ?? settings, path);
    }

    /// <summary>Receives AS2 messages under a path, with settings made in code.</summary>
    /// <param name="endpoints">The application's routes.</param>
    /// <param name="settings">The settings. Use the <see cref="Sessions.TransferHost"/> service as their host.</param>
    /// <param name="path">A literal path such as <c>/as2</c>; <c>/</c> for the root.</param>
    public static IEndpointConventionBuilder MapAs2(this IEndpointRouteBuilder endpoints, As2ServerSettings settings, string path = "/")
    {
        ArgumentNullException.ThrowIfNull(settings);
        FileTransferRuntime runtime = Runtime(endpoints);
        Action<Exception>? reported = settings.OnError;
        var handler = new As2Handler(settings with
        {
            OnError = error =>
            {
                FileTransferLog.ProtocolError(runtime.Logger, error, "as2");
                reported?.Invoke(error);
            },
        });
        runtime.Track(handler);
        return Map(endpoints, Prefix(path), "as2", runtime, handler.HandleAsync, pathBase: null);
    }

    private static readonly SearchValues<char> Unreserved =
        SearchValues.Create("-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");

    private static FileTransferRuntime Runtime(IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        return endpoints.ServiceProvider.GetService<FileTransferRuntime>()
            ?? throw new InvalidOperationException("Call AddOneFileTransfer on the services first.");
    }

    // Literal segments of unreserved characters only: the handlers compare the path as sent, so it must have one spelling.
    private static string Prefix(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        string prefix = path.TrimEnd('/');
        if (prefix.Length == 0)
        {
            return "";
        }

        if (prefix[0] == '/')
        {
            bool literal = true;
            foreach (string segment in prefix[1..].Split('/'))
            {
                literal &= segment is not ("" or "." or "..")
                    && !segment.AsSpan().ContainsAnyExcept(Unreserved);
            }

            if (literal)
            {
                return prefix;
            }
        }

        throw new ArgumentException("The path is / or literal segments of letters, digits and -._~, such as /files.", nameof(path));
    }

    private static IEndpointConventionBuilder Map(
        IEndpointRouteBuilder endpoints, string prefix, string protocol, FileTransferRuntime runtime, HttpHandler handler, string? pathBase)
    {
        var endpoint = new FileTransferEndpoint(runtime, protocol, handler, prefix, pathBase);
        return endpoints.Map(prefix + "/{**path}", (RequestDelegate)endpoint.InvokeAsync).WithDisplayName($"File transfer: {protocol} {prefix}/");
    }
}
