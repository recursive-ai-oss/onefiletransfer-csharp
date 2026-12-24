using System.Net;
using System.Security.Cryptography;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// Azure Blob Storage: one container, given or made by the run, and a shared access signature: for the container, or for the
/// account's containers and blobs when the run makes its own. An account key and an application's client credentials are used
/// too when they are given, for the checks that need them.
/// </summary>
internal sealed class AzureService : Service
{
    private readonly string _account;
    private readonly string _container;
    private readonly Uri _endpoint;
    private readonly string _sas;
    private readonly string? _key;
    private readonly (string Tenant, string Id, string Secret)? _application;
    private readonly bool _owns;

    public AzureService(string run)
    {
        // An emulator has its one development account.
        _account = Net.Emulator is null ? Env.Required("OFT_GATE_AZURE_ACCOUNT") : "devstoreaccount1";
        _owns = Env.Optional("OFT_GATE_AZURE_CONTAINER") is null;
        _container = Env.Optional("OFT_GATE_AZURE_CONTAINER") ?? run;
        _sas = Env.Secret("OFT_GATE_AZURE_SAS").TrimStart('?');
        Out.Hide(_sas);
        foreach (string part in _sas.Split('&').Where(p => p.StartsWith("sig=", StringComparison.Ordinal)))
        {
            Out.Hide(Uri.UnescapeDataString(part[4..]));
        }

        _key = Env.Optional("OFT_GATE_AZURE_ACCOUNT_KEY") is { } key ? Out.Hide(key) : null;
        if (Env.Optional("OFT_GATE_AZURE_CLIENT_SECRET") is { } secret)
        {
            _application = (Env.Required("OFT_GATE_AZURE_TENANT_ID"), Env.Required("OFT_GATE_AZURE_CLIENT_ID"), Out.Hide(secret));
        }

        // The container is the first part of the path, or with an emulator the second, after the account.
        Net.Within(request => _container.Length > 0
            && request.RequestUri!.AbsolutePath.Split('/').Skip(Net.Emulator is null ? 1 : 2).FirstOrDefault() == Uri.EscapeDataString(_container));
        _endpoint = Net.Emulator is { } emulator ? new Uri(emulator, _account) : new Uri($"https://{_account}.blob.core.windows.net");
        Net.Allow(_application is null ? [$"{_account}.blob.core.windows.net"] : [$"{_account}.blob.core.windows.net", "login.microsoftonline.com"]);
    }

    public override string Noun => "container";

    public override string Name => _container;

    public override bool Owns => _owns;

    // Create Container and Delete Container, which are the check's own: the library does not make or remove containers. With no
    // x-ms-blob-public-access header a container is private. Both need an account SAS.
    public override async Task CreateAsync()
    {
        using HttpRequestMessage request = ContainerRequest(HttpMethod.Put);
        request.Content = new ByteArrayContent([]);
        await SendCreateAsync(request, HttpStatusCode.Created, "OFT_GATE_AZURE_CONTAINER");
    }

    public override async Task RemoveAsync()
    {
        using HttpRequestMessage request = ContainerRequest(HttpMethod.Delete);
        await SendRemoveAsync(request);
    }

    private HttpRequestMessage ContainerRequest(HttpMethod method)
    {
        var request = new HttpRequestMessage(
            method, $"{_endpoint.AbsoluteUri.TrimEnd('/')}/{Uri.EscapeDataString(_container)}?restype=container&{_sas}");
        request.Headers.Add("x-ms-version", "2021-12-02");
        return request;
    }

    private AzureBlobClientSettings Settings(IAzureCredentialProvider credentials, string prefix = "") => new()
    {
        AccountName = _account,
        Endpoint = Net.Emulator is null ? null : _endpoint,
        Credentials = credentials,
        AllowInsecureHttp = Net.Emulator is not null,
        BlockSize = Checks.PartSize,
        StagingPrefix = Staging(prefix),
        HttpHandler = Net.Handler(),
        EnvironmentVariables = _ => null,
    };

    private AzureBlobClient Client(AzureCredential credential, string prefix = "") =>
        new(Settings(AzureCredentialProviders.Static(credential), prefix));

    // List Blobs with include=uncommittedblobs, which the client does not ask for. A blob that only has uploaded blocks is an
    // unfinished upload: it is listed with no length, and it has no properties to get.
    public override async IAsyncEnumerable<(string Key, string? UploadId)> ListAsync(string prefix)
    {
        string? marker = null;
        do
        {
            string url = $"{_endpoint.AbsoluteUri.TrimEnd('/')}/{Uri.EscapeDataString(_container)}?restype=container&comp=list&include=uncommittedblobs"
                + $"&prefix={Uri.EscapeDataString(prefix)}" + (marker is null ? "" : "&marker=" + Uri.EscapeDataString(marker)) + "&" + _sas;
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Add("x-ms-version", "2021-12-02");
            using HttpResponseMessage response = await Net.Client.SendAsync(request);
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                throw new MissingException(_container);
            }

            if (!response.IsSuccessStatusCode)
            {
                response.Headers.TryGetValues("x-ms-error-code", out var code);
                throw new GateException($"List Blobs: HTTP {(int)response.StatusCode} {code?.FirstOrDefault()}");
            }

            XElement page = XElement.Parse(await response.Content.ReadAsStringAsync());
            foreach (XElement blob in page.Elements("Blobs").Elements("Blob"))
            {
                string name = (string)blob.Element("Name")!;
                bool committed = (string?)blob.Element("Properties")?.Element("Content-Length") is not (null or "0")
                    || await Client(AzureCredential.Sas(_sas)).GetPropertiesAsync(_container, name) is not null;
                yield return (name, committed ? null : "uncommitted");
            }

            marker = (string?)page.Element("NextMarker");
        }
        while (!string.IsNullOrEmpty(marker));
    }

    public override async Task DeleteAsync(string key, string? uploadId)
    {
        AzureBlobClient client = Client(AzureCredential.Sas(_sas));
        if (uploadId is not null)
        {
            // Uncommitted blocks cannot be deleted by themselves: writing the blob discards them.
            await client.PutBlobAsync(_container, key, default);
        }

        await client.DeleteBlobAsync(_container, key);
    }

    public override async Task CheckAsync(string prefix, Report report, CancellationToken stop)
    {
        var client = Client(AzureCredential.Sas(_sas), prefix);
        var store = new AzureBlobFileStore(client, _container);
        string root = "/" + prefix;

        await Checks.RunStoreAsync(
            store, report, prefix,
            Net.Emulator is null ? null : "Azurite refuses the small create (409) while blocks of that name are uncommitted");
        await Checks.ThroughFtpServerAsync(
            report,
            Storage.AzureBlob(_container, prefix + "/users/{user}", Settings(AzureCredentialProviders.Static(AzureCredential.Sas(_sas)), prefix)),
            store, prefix);

        await report.CheckAsync("wrong shared access signature is a typed error", () =>
        {
            string forged = string.Join('&', _sas.Split('&').Select(p => p.StartsWith("sig=", StringComparison.Ordinal)
                ? "sig=" + Uri.EscapeDataString(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)))
                : p));
            var wrong = new AzureBlobFileStore(Client(AzureCredential.Sas(forged), prefix), _container);
            return Checks.DeniedAsync(() => Checks.RoundTripAsync(wrong, root + "/wrong.bin"))!;
        });

        if (_key is null)
        {
            report.Skip("shared key and signed URLs", "need OFT_GATE_AZURE_ACCOUNT_KEY");
        }
        else
        {
            AzureBlobClient owner = Client(AzureCredential.SharedKey(_account, _key), prefix);
            await report.CheckAsync("shared key", () =>
                Checks.RoundTripAsync(new AzureBlobFileStore(owner, _container), root + "/shared-key.bin"));
            await Checks.SignedUrlsAsync(
                report, store,
                async (method, blob) => await owner.CreateSasUriAsync(_container, blob, method == HttpMethod.Put ? "cw" : "r", TimeSpan.FromMinutes(10)),
                prefix, putHeader: ("x-ms-blob-type", "BlockBlob"), serviceVerifies: true);
        }

        const string Credentials = "client credentials";
        if (_application is not { } application)
        {
            report.Skip(Credentials, "need OFT_GATE_AZURE_TENANT_ID, CLIENT_ID and CLIENT_SECRET");
        }
        else
        {
            await report.CheckAsync(Credentials, async () =>
            {
                var environment = new Dictionary<string, string>
                {
                    ["AZURE_TENANT_ID"] = application.Tenant,
                    ["AZURE_CLIENT_ID"] = application.Id,
                    ["AZURE_CLIENT_SECRET"] = application.Secret,
                };
                var chain = AzureCredentialProviders.Default(new AzureCredentialChainSettings
                {
                    EnvironmentVariables = environment.GetValueOrDefault,
                    HttpHandler = Net.Handler(),
                });
                await Checks.RoundTripAsync(
                    new AzureBlobFileStore(new AzureBlobClient(Settings(chain, prefix)), _container), root + "/identity.bin");
            });
        }
    }

    public override Task LeaveUnfinishedUploadAsync(string prefix) =>
        UnfinishedAsync(new AzureBlobFileStore(Client(AzureCredential.Sas(_sas), prefix), _container), prefix);
}
