using System.Globalization;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>
/// A list of users could not be read. The message names the place and the problem and never repeats what was written there, so
/// it is safe to log.
/// </summary>
public sealed class UserConfigurationException : FormatException
{
    internal UserConfigurationException(string reason, int? line = null, string? jsonPath = null, Exception? innerException = null)
        : base(Describe(reason, line, jsonPath), innerException)
    {
        Line = line;
        JsonPath = jsonPath;
    }

    /// <summary>The line, counted from 1, when the problem is tied to one.</summary>
    public int? Line { get; }

    /// <summary>The JSON path, such as <c>$.users[1].passwordHash</c>, when the problem is in a JSON configuration.</summary>
    public string? JsonPath { get; }

    private static string Describe(string reason, int? line, string? jsonPath)
    {
        string place = jsonPath ?? "";
        if (line is { } number)
        {
            place += string.Create(CultureInfo.InvariantCulture, $"{(place.Length == 0 ? "line" : ", line")} {number}");
        }

        return place.Length == 0 ? $"Invalid users: {reason}." : $"Invalid users at {place}: {reason}.";
    }
}
