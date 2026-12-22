using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>Where the S3 client takes the signing region from.</summary>
public class S3RegionTests
{
    [Theory]
    [InlineData("set", "env", "default-env", null, "set")]
    [InlineData(null, "env", "default-env", null, "env")]
    [InlineData(null, null, "default-env", null, "default-env")]
    [InlineData(null, null, null, null, "eu-west-1")]
    [InlineData(null, null, null, "work", "ap-south-1")]
    [InlineData(null, null, null, "absent", "us-east-1")]
    public void TheProfileComesAfterTheSettingAndTheEnvironment(string? setting, string? region, string? defaultRegion, string? profile, string expected)
    {
        string home = Directory.CreateTempSubdirectory("region-").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(home, ".aws"));
            File.WriteAllText(Path.Combine(home, ".aws", "config"), "[default]\nregion = eu-west-1\n[profile work]\nregion = ap-south-1\n");
            var client = new S3Client(new S3ClientSettings
            {
                Region = setting,
                SharedConfiguration = new()
                {
                    HomeDirectory = home,
                    Profile = profile,
                    EnvironmentVariables = name => name == "AWS_REGION" ? region : name == "AWS_DEFAULT_REGION" ? defaultRegion : null,
                },
            });

            Assert.Equal(expected, client.Region);
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }
}
