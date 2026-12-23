using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

public sealed partial class LocalFileStoreTests
{
    [Fact]
    public async Task PagingMatchesTheMemoryStoreHoweverFewNamesAreKept()
    {
        var memory = new MemoryFileStore();
        string[] directories = ["/a", "/a/z", "/a-b", "/a0", "/empty", "/a/z/deep"];
        string[] files = ["/a.txt", "/a/1", "/a/z/2", "/a/z/deep/3", "/a/z/deep/4", "/a-b/4", "/a0/5", "/B", "/z", "/\uFF01", "/\U0001F600"];
        foreach (IFileStore store in (IFileStore[])[memory, _store])
        {
            foreach (string directory in directories)
            {
                await store.CreateDirectoryAsync(P(directory));
            }

            foreach (string file in files)
            {
                await store.UploadAsync(P(file), Bytes(file));
            }
        }

        foreach (int names in (int[])[1, 2, 3, 1000])
        {
            var store = new LocalFileStore(_root) { NamesPerRead = names };
            foreach (string directory in (string[])["/", "/a", "/a/z", "/empty"])
            {
                foreach (bool recursive in (bool[])[false, true])
                {
                    foreach (int pageSize in (int[])[1, 2, 5, 1000])
                    {
                        Assert.Equal(await ListAsync(memory, directory, recursive, pageSize), await ListAsync(store, directory, recursive, pageSize));
                    }
                }
            }
        }
    }

    [Fact]
    public async Task ARepeatedTokenGivesTheSamePageAndParentsAreNotReadAgain()
    {
        foreach (string file in (string[])["/a/1", "/a/2", "/a/3", "/b", "/c", "/d/1", "/d/2", "/d/3"])
        {
            await PutAsync(file, "x");
        }

        var store = new LocalFileStore(_root);
        Assert.Equal(await ListAsync(_store, "/", recursive: true), await ListAsync(store, "/", recursive: true, pageSize: 1));
        Assert.Equal(3, store.DirectoryReads);

        foreach (int names in (int[])[1, 2, 100])
        {
            var small = new LocalFileStore(_root) { NamesPerRead = names };
            List<(string? Token, List<string> Entries)> pages = [];
            string? token = null;
            do
            {
                ListPage page = await small.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true, PageSize = 2, ContinuationToken = token });
                pages.Add((token, [.. page.Entries.Select(e => e.Path.Value)]));
                token = page.ContinuationToken;

                // Every earlier page again, while the listing is still going.
                foreach ((string? earlier, List<string> entries) in pages)
                {
                    ListPage again = await small.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true, PageSize = 2, ContinuationToken = earlier });
                    Assert.Equal(entries, again.Entries.Select(e => e.Path.Value));
                }
            }
            while (token is not null);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PagingReadsOnceAndATokenOutlivesDeletionAndRestart(bool recursive)
    {
        for (int i = 0; i < 50; i++)
        {
            await PutAsync($"/d/f{i:d2}", "x");
        }

        List<string> seen = [];
        string? token = null;
        LocalFileStore store = new(_root);
        int pages = 0;
        do
        {
            ListPage page = await store.ListAsync(P("/d"), new ListRequest { PageSize = 7, ContinuationToken = token, Recursive = recursive });
            seen.AddRange(page.Entries.Select(e => e.Name));
            token = page.ContinuationToken;
            foreach (FileEntry entry in page.Entries)
            {
                await store.DeleteFileAsync(entry.Path);
            }

            // One not yet reached also goes.
            if (++pages == 2)
            {
                await store.DeleteFileAsync(P("/d/f30"));
                Assert.Equal(1, store.DirectoryReads);
                store = new LocalFileStore(_root);
            }
        }
        while (token is not null);

        Assert.Equal(Enumerable.Range(0, 50).Where(i => i != 30).Select(i => $"f{i:d2}"), seen);
        Assert.Equal(1, store.DirectoryReads);
    }

    [Fact]
    public async Task ListingsInProgressDoNotShareWhatWasRead()
    {
        await PutAsync("/d/b", "x");
        await PutAsync("/d/c", "x");
        ListPage first = await _store.ListAsync(P("/d"), new ListRequest { PageSize = 1 });
        await PutAsync("/d/bb", "x");

        // A new listing sees what is there now.
        Assert.Equal(["/d/b 1", "/d/bb 1", "/d/c 1"], await ListAsync(_store, "/d", pageSize: 1));
        ListPage second = await _store.ListAsync(P("/d"), new ListRequest { ContinuationToken = first.ContinuationToken });
        Assert.Equal("c", second.Entries[^1].Name);
    }

    [Fact]
    public async Task AForgedTokenNeverLeavesTheDirectory()
    {
        await PutAsync("/d/e/f", "x");
        await PutAsync("/g", "x");
        foreach (string token in (string[])["..", "../", "d/../../", "d/../../outside/:1", "d/e/../../..:1", "/", "", ":", "d/:999999999999999999999", "\0"])
        {
            foreach (string directory in (string[])["/", "/d"])
            {
                ListPage page = await _store.ListAsync(P(directory), new ListRequest { Recursive = true, ContinuationToken = token });
                Assert.All(page.Entries, e => Assert.True(e.Path.IsWithin(P(directory)) && e.Name is "d" or "e" or "f" or "g", token + " " + e.Path));
            }
        }
    }

    [Fact]
    public async Task PagingAHundredThousandEntriesReadsTheDirectoryOnce()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("ONEFILETRANSFER_LARGE_TESTS") == "1", "Set ONEFILETRANSFER_LARGE_TESTS=1; creates 100 000 files.");
        Directory.CreateDirectory(Path.Join(_root, "big"));
        for (int i = 0; i < 100_000; i++)
        {
            File.Create(Path.Join(_root, "big", "f" + i)).Dispose();
        }

        foreach (bool recursive in (bool[])[false, true])
        {
            var store = new LocalFileStore(_root);
            int pages = 0, entries = 0;
            string? token = null;
            do
            {
                ListPage page = await store.ListAsync(recursive ? VirtualPath.Root : P("/big"), new ListRequest { Recursive = recursive, ContinuationToken = token });
                pages++;
                entries += page.Entries.Count;
                token = page.ContinuationToken;
            }
            while (token is not null);

            TestContext.Current.TestOutputHelper!.WriteLine($"recursive {recursive}: {pages} pages, {entries} entries, {store.DirectoryReads} directory reads");
            Assert.Equal(recursive ? 100_001 : 100_000, entries);
            Assert.Equal(recursive ? 2 : 1, store.DirectoryReads);
            TestContext.Current.TestOutputHelper!.WriteLine($"process working set after: {PeakWorkingSet() / (1024 * 1024)} MiB peak");
        }
    }
}

public sealed partial class LocalFileStoreTests
{
    // What is at a name changes after its directory has been read and before the page that reports it.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WhatChangesBetweenPagesIsReportedAsItNowIsOrNotAtAll(bool recursive)
    {
        foreach (string file in (string[])["/d/a", "/d/b-gone", "/d/c-to-directory", "/d/f-to-link", "/d/g-resized", "/d/h"])
        {
            await PutAsync(file, "x");
        }

        await _store.CreateDirectoryAsync(P("/d/d-to-file"));
        await PutAsync("/d/e-to-link/inside", "x");
        File.WriteAllText(Path.Join(_outside, "inside"), "secret");

        var store = new LocalFileStore(_root);
        ListPage first = await store.ListAsync(P("/d"), new ListRequest { Recursive = recursive, PageSize = 1 });
        Assert.Equal("/d/a", Assert.Single(first.Entries).Path.Value);
        long reads = store.DirectoryReads;

        string At(string name) => Path.Join(_root, "d", name);
        File.Delete(At("b-gone"));
        File.Delete(At("c-to-directory"));
        Directory.CreateDirectory(At("c-to-directory"));
        Directory.Delete(At("d-to-file"));
        File.WriteAllText(At("d-to-file"), "now a file");
        Directory.Delete(At("e-to-link"), recursive: true);
        DirectoryLink(At("e-to-link"), _outside);
        File.Delete(At("f-to-link"));

        // Windows may not allow a link to a file; a link to a directory can always be made.
        if (!TryFileLink(At("f-to-link"), Path.Join(_outside, "secret.txt")))
        {
            DirectoryLink(At("f-to-link"), _outside);
        }

        File.WriteAllText(At("g-resized"), "longer");

        List<string> rest = [];
        string? token = first.ContinuationToken;
        while (token is not null)
        {
            ListPage page = await store.ListAsync(P("/d"), new ListRequest { Recursive = recursive, PageSize = 1, ContinuationToken = token });
            rest.AddRange(page.Entries.Select(e => e.Path.Value + (e.IsDirectory ? "/" : "") + " " + e.Length));
            token = page.ContinuationToken;
        }

        Assert.Equal(["/d/g-resized 6", "/d/h 1"], rest);

        // The names came from the first read, so it was the look at each entry that left the others out.
        Assert.Equal(reads, store.DirectoryReads);
    }
}
