using System.Net.Http;
using System.Text.Json;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// Keeps a credential until shortly before it expires. One refresh runs at a time and is shared by everyone waiting for it. A
/// failed refresh is an error unless the credential held is still valid.
/// </summary>
internal sealed class CredentialCache<T>(Func<CancellationToken, ValueTask<(T Value, DateTimeOffset? Expiration)>> resolve, TimeProvider time, TimeSpan refreshBefore)
    where T : class
{
    // Sources without an expiry, such as files, are read again now and then so that rotation is picked up.
    private static readonly TimeSpan NoExpiryLifetime = TimeSpan.FromMinutes(5);

    private readonly Lock _sync = new();
    private Cached? _cached;
    private Task<T>? _refresh;

    public void Invalidate() => Volatile.Write(ref _cached, null);

    public async ValueTask<T> GetAsync(CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _cached) is { } cached && time.GetUtcNow() < cached.RefreshAt)
        {
            return cached.Value;
        }

        Task<T> refresh;
        lock (_sync)
        {
            if (_refresh is null || _refresh.IsCompleted)
            {
                // Not tied to one caller's cancellation; every request made while resolving has its own timeout.
                _refresh = Task.Run(RefreshAsync, CancellationToken.None);
            }

            refresh = _refresh;
        }

        return await refresh.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<T> RefreshAsync()
    {
        DateTimeOffset now = time.GetUtcNow();
        Cached? current = Volatile.Read(ref _cached);
        if (current is not null && now < current.RefreshAt)
        {
            return current.Value;
        }

        try
        {
            (T value, DateTimeOffset? expiration) = await resolve(CancellationToken.None).ConfigureAwait(false);
            Volatile.Write(ref _cached, new Cached(value, expiration, expiration is { } e ? e - refreshBefore : now + NoExpiryLifetime));
            return value;
        }
        catch (RemoteStorageException) when (current?.Expiration is { } expiry && now < expiry)
        {
            Volatile.Write(ref _cached, current with { RefreshAt = now + TimeSpan.FromSeconds(30) });
            return current.Value;
        }
    }

    private sealed record Cached(T Value, DateTimeOffset? Expiration, DateTimeOffset RefreshAt);
}

/// <summary>Reading of small JSON replies and credential files without reflection.</summary>
internal static class CloudJson
{
    /// <summary>The root object, detached from its document, or null if the bytes are not a JSON object.</summary>
    public static JsonElement? Parse(ReadOnlyMemory<byte> body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            Decode(document.RootElement);
            return document.RootElement.Clone();
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
            return null;
        }
    }

    // The parser leaves strings undecoded: invalid UTF-8 or half a surrogate pair would only throw where one is read.
    private static void Decode(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                _ = element.GetString();
                break;
            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                {
                    Decode(item);
                }

                break;
            case JsonValueKind.Object:
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    _ = property.Name;
                    Decode(property.Value);
                }

                break;
        }
    }

    public static JsonElement? Child(this JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out JsonElement value) ? value : null;

    public static string? Text(this JsonElement element, string name) =>
        element.Child(name) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;

    /// <summary>A number, which some services send as a string.</summary>
    public static long? Integer(this JsonElement element, string name) => element.Child(name) switch
    {
        { ValueKind: JsonValueKind.Number } value when value.TryGetInt64(out long number) => number,
        { ValueKind: JsonValueKind.String } value when long.TryParse(value.GetString(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long number) => number,
        _ => null,
    };

    public static IEnumerable<JsonElement> Items(this JsonElement element, string name)
    {
        if (element.Child(name) is { ValueKind: JsonValueKind.Array } array)
        {
            foreach (JsonElement item in array.EnumerateArray())
            {
                yield return item;
            }
        }
    }

    public static byte[] Write(Action<Utf8JsonWriter> write)
    {
        var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            write(writer);
        }

        return buffer.ToArray();
    }
}

/// <summary>A response body that reports a cut-off or stalled download as a storage failure.</summary>
internal sealed class CloudDownloadStream(string service, HttpResponseMessage response, Stream body, TimeSpan stallTimeout, long? limit) : Stream
{
    private CancellationTokenSource _stall = new();
    private long _left = limit ?? long.MaxValue;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    // What the service declared this response to hold, cut where reading stops. Some responses declare nothing.
    public override long Length => response.Content.Headers.ContentLength is { } declared
        ? Math.Min(declared, limit ?? declared)
        : throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_left == 0)
        {
            return 0;
        }

        if (buffer.Length > _left)
        {
            buffer = buffer[..(int)_left];
        }

        _stall.CancelAfter(stallTimeout);
        using CancellationTokenRegistration caller = cancellationToken.UnsafeRegister(static s => ((CancellationTokenSource)s!).Cancel(), _stall);
        try
        {
            int read = await body.ReadAsync(buffer, _stall.Token).ConfigureAwait(false);
            _left -= read;
            return read;
        }
        catch (Exception e) when (e is IOException or HttpRequestException or OperationCanceledException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            throw new RemoteStorageException($"The download from {service} broke off ({e.GetType().Name}).");
        }
        finally
        {
            if (!_stall.TryReset())
            {
                _stall.Dispose();
                _stall = new CancellationTokenSource();
            }
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _stall.Dispose();
            body.Dispose();
            response.Dispose();
        }

        base.Dispose(disposing);
    }
}
