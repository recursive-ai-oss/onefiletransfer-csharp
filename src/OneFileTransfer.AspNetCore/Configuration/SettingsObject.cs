using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Microsoft.Extensions.Configuration;

namespace RecursiveAI.OneFileTransfer.AspNetCore.Configuration;

/// <summary>
/// One object of the configuration, read by hand: no reflection, a setting nobody asked for is an error, and no message
/// repeats a value, which may be a secret.
/// </summary>
internal sealed class SettingsObject
{
    private readonly Dictionary<string, IConfigurationSection> _children;
    private readonly HashSet<string> _read = new(StringComparer.OrdinalIgnoreCase);

    public SettingsObject(IConfiguration configuration, string path)
    {
        Path = path;
        _children = configuration.GetChildren().ToDictionary(c => c.Key, StringComparer.OrdinalIgnoreCase);
    }

    public string Path { get; }

    public IReadOnlyCollection<string> Names => _children.Keys;

    public bool Has(string name) => _children.ContainsKey(name);

    public string Place(string name) => Path.Length == 0 ? name : $"{Path}:{name}";

    public FileTransferConfigurationException Problem(string name, string reason, Exception? inner = null) =>
        new(Place(name), reason, inner);

    public string? String(string name) => Take(name) is { } section ? Scalar(section, name) : null;

    public string Required(string name) =>
        String(name) is { Length: > 0 } value ? value : throw Problem(name, "a value is required");

    public bool? Bool(string name)
    {
        if (Take(name) is not { } section)
        {
            return null;
        }

        return bool.TryParse(Scalar(section, name), out bool value) ? value : throw Problem(name, "expected true or false");
    }

    public int? Int(string name) =>
        Long(name) is not { } value ? null
        : value is >= int.MinValue and <= int.MaxValue ? (int)value : throw Problem(name, "the number is out of range");

    public long? Long(string name)
    {
        if (Value(name) is not { } text)
        {
            return null;
        }

        return long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long value)
            ? value : throw Problem(name, "expected a whole number");
    }

    // longest: what the setting the time goes into accepts.
    public TimeSpan? Time(string name, TimeSpan? longest = null)
    {
        if (Value(name) is not { } text)
        {
            return null;
        }

        // TimeSpan reads a bare number as days, which nobody means by "30".
        if (!text.Contains(':', StringComparison.Ordinal) || !TimeSpan.TryParse(text, CultureInfo.InvariantCulture, out TimeSpan value)
            || value < TimeSpan.Zero)
        {
            throw Problem(name, "expected a duration such as 00:00:30 or 1.00:00:00");
        }

        return longest is { } most && value > most
            ? throw Problem(name, "the duration is longer than " + most.Days.ToString(CultureInfo.InvariantCulture) + " days")
            : value;
    }

    public Uri? Url(string name)
    {
        if (Value(name) is not { } text)
        {
            return null;
        }

        return Uri.TryCreate(text, UriKind.Absolute, out Uri? url) && (url.Scheme == Uri.UriSchemeHttp || url.Scheme == Uri.UriSchemeHttps)
            ? url : throw Problem(name, "expected an http or https URL");
    }

    public T? Choice<T>(string name)
        where T : struct, Enum =>
        Value(name) is { } text ? ParseChoice<T>(name, text) : null;

    public T ParseChoice<T>(string name, string text)
        where T : struct, Enum
    {
        // By name only: Enum.TryParse alone would also take any number.
        foreach (T value in Enum.GetValues<T>())
        {
            if (string.Equals(value.ToString(), text, StringComparison.OrdinalIgnoreCase))
            {
                return value;
            }
        }

        throw Problem(name, "expected one of " + string.Join(", ", Enum.GetNames<T>()));
    }

    /// <summary>A list of values: null when absent, empty when written as <c>[]</c>.</summary>
    public List<string>? Strings(string name)
    {
        if (Take(name) is not { } section)
        {
            return null;
        }

        return Items(section, name).Select(item => Scalar(item, $"{name}:{item.Key}")).ToList();
    }

    public SettingsObject? Object(string name)
    {
        if (Take(name) is not { } section)
        {
            return null;
        }

        return string.IsNullOrEmpty(section.Value) ? new SettingsObject(section, Place(name)) : throw Problem(name, "expected an object");
    }

    public List<SettingsObject>? Objects(string name)
    {
        if (Take(name) is not { } section)
        {
            return null;
        }

        return Items(section, name)
            .Select(item => string.IsNullOrEmpty(item.Value)
                ? new SettingsObject(item, Place($"{name}:{item.Key}"))
                : throw Problem($"{name}:{item.Key}", "expected an object"))
            .ToList();
    }

    /// <summary>Refuses whatever was not asked for, so that a misspelled setting does not pass for its default.</summary>
    public void Done()
    {
        foreach (string name in _children.Keys)
        {
            if (!_read.Contains(name))
            {
                throw Problem(Printable(name), "unknown setting");
            }
        }
    }

    private static string Printable(string name) =>
        string.Concat(name.Take(64).Select(static c => c is >= ' ' and <= '~' ? c : '?'));

    private IConfigurationSection? Take(string name)
    {
        _read.Add(name);
        return _children.GetValueOrDefault(name);
    }

    // A setting written as null reads as not set.
    private string? Value(string name) =>
        Take(name) is not { } section ? null
        : section.Value is null && !section.GetChildren().Any() ? null
        : Scalar(section, name);

    private string Scalar(IConfigurationSection section, string name) =>
        section.Value is { } value && !section.GetChildren().Any() ? value : throw Problem(name, "expected a value");

    // An empty array reads as an empty value. Null, or an empty object, is refused rather than taken for an absent list: for a
    // list of permissions the two mean opposite things.
    private List<IConfigurationSection> Items(IConfigurationSection section, string name)
    {
        List<IConfigurationSection> items = [.. section.GetChildren()];
        if (items.Count == 0 ? section.Value != "" : section.Value is { Length: > 0 }
            || items.Any(item => !int.TryParse(item.Key, NumberStyles.None, CultureInfo.InvariantCulture, out _)))
        {
            throw Problem(name, "expected a list");
        }

        return items;
    }
}
