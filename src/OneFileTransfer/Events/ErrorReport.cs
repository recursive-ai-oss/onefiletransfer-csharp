namespace RecursiveAI.OneFileTransfer.Events;

/// <summary>Where a failure goes when the application gave nowhere else for it: standard error.</summary>
internal static class ErrorReport
{
    // Messages are left out: an exception thrown over a file or a login can quote what it was reading, and this output ends up
    // in consoles and logs that must not hold file contents or credentials. Types and stack frames hold neither.
    public static void ToStandardError(Exception error)
    {
        var text = new System.Text.StringBuilder("OneFileTransfer: an application callback or a storage operation failed. ")
            .AppendLine("Pass onError (or set OnHandlerError or OnError) to receive the exception with its message.");
        int depth = 0;
        for (Exception? at = error; at is not null && depth < 8; at = at.InnerException, depth++)
        {
            text.Append(depth == 0 ? "  " : "  caused by ").AppendLine(at.GetType().FullName);
            if (at.StackTrace is { } trace)
            {
                text.AppendLine(trace);
            }
        }

        try
        {
            Console.Error.Write(text.ToString());
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            // Nowhere left to report to.
        }
    }
}
