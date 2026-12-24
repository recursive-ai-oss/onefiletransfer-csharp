using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

public class MemoryStoreEntryTests
{
    [Fact]
    public async Task Empty_files_count_against_the_capacity_and_deleting_them_frees_it()
    {
        var store = new MemoryFileStore(64 * 1024);

        async Task<int> FillAsync()
        {
            int count = 0;
            try
            {
                for (; count < 1000; count++)
                {
                    await using IFileUpload upload = await store.BeginWriteAsync(VirtualPath.Parse($"{new string('n', 200)}{count:D4}"), new FileWriteOptions());
                    await upload.CommitAsync();
                }
            }
            catch (QuotaExceededException)
            {
            }

            return count;
        }

        // 300 bytes and two for each of 204 characters.
        Assert.Equal(64 * 1024 / 708, await FillAsync());
        Assert.Equal(0, store.UsedBytes);
        for (int i = 0; i < 64 * 1024 / 708; i++)
        {
            await store.DeleteAsync(VirtualPath.Parse($"{new string('n', 200)}{i:D4}"));
        }

        Assert.Equal(64 * 1024 / 708, await FillAsync());
    }
}
