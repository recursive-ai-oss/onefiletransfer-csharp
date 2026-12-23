using System.Diagnostics;
using System.Text;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

public sealed class WebDavLockListingTests
{
    [Fact]
    public async Task ALargeListingWithThousandsOfLocksTakesLittleLongerThanWithoutThem()
    {
        const int Files = 10_000;
        const int Locks = 3_000;
        var store = new MemoryFileStore();
        for (int i = 0; i < Files; i++)
        {
            await store.UploadAsync(VirtualPath.Parse($"shared/d/{i:D5}"), new MemoryStream("x"u8.ToArray()));
        }

        await using var rig = new WebDavRig(store: store);
        TimeSpan without = await ListingAsync(rig);
        for (int i = 0; i < Locks; i++)
        {
            // A thousand a user is the default limit.
            await rig.Lock($"/d/{i:D5}", user: "user" + (i / 1000));
        }

        TimeSpan with = await ListingAsync(rig);
        TestContext.Current.TestOutputHelper?.WriteLine($"{Files} entries: {without.TotalMilliseconds:F0} ms without locks, {with.TotalMilliseconds:F0} ms with {Locks}");

        // Room for a busy machine, and still far below what a scan of every lock for every entry takes.
        Assert.True(with < (without * 3) + TimeSpan.FromSeconds(0.5), $"{without} without locks, {with} with them");
    }

    // The quickest of a few, which other work on the machine disturbs least.
    private static async Task<TimeSpan> ListingAsync(WebDavRig rig)
    {
        TimeSpan best = TimeSpan.MaxValue;
        for (int i = 0; i < 4; i++)
        {
            var clock = Stopwatch.StartNew();
            var reply = await rig.Send("PROPFIND", "/d", headers: ("Depth", "1"));
            clock.Stop();
            Assert.Equal(207, reply.Status);
            best = clock.Elapsed < best ? clock.Elapsed : best;
        }

        return best;
    }
}
