using System.Security.Cryptography;
using System.Text.Json.Nodes;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// Azure Blob Storage: a storage account of its own, so that even its shared key reaches nothing else, one container, and
/// an app registration whose secret lasts three hours and whose one role is on that container.
/// </summary>
internal sealed class AzureService : Service
{
    private const string Arm = "https://management.azure.com";
    private const string Graph = "https://graph.microsoft.com/v1.0";
    private const string StorageVersion = "2023-05-01";
    private const string BlobVersion = "2021-12-02";

    // Storage Blob Data Contributor.
    private const string Role = "ba92f5b4-2d11-453d-a403-e96b0029c9fe";

    private readonly string _tenant = Env.Required("OFT_GATE_AZURE_TENANT_ID");
    private readonly string _clientId = Env.Required("OFT_GATE_AZURE_CLIENT_ID");
    private readonly string _clientSecret = Env.Secret("OFT_GATE_AZURE_CLIENT_SECRET");
    private readonly string _subscription = Env.Required("OFT_GATE_AZURE_SUBSCRIPTION_ID");
    private readonly string _group = Env.Required("OFT_GATE_AZURE_RESOURCE_GROUP");
    private readonly string _location = Env.Optional("OFT_GATE_AZURE_LOCATION") ?? "eastus";
    private readonly Dictionary<string, string> _tokens = [];
    private string _key = "";
    private string _appId = "";
    private string _appSecret = "";

    public override string Pattern => "^oftgate[0-9a-f]{16}$";

    public override string NewName(string random) => "oftgate" + random;

    private static string Container(string name) => "oft-gate-" + name["oftgate".Length..];

    // An emulator has its one development account; the containers there carry the run's name.
    private static string AccountName(string name) => Net.Emulator is null ? name : "devstoreaccount1";

    private static Uri Endpoint(string name) => Net.Emulator is { } emulator
        ? new Uri(emulator, "devstoreaccount1")
        : new Uri($"https://{name}.blob.core.windows.net");

    private string Accounts => $"{Arm}/subscriptions/{_subscription}/resourceGroups/{_group}/providers/Microsoft.Storage/storageAccounts";

    public override IEnumerable<string> Plan(string name) =>
    [
        $"the storage account {name} (Standard_LRS) in resource group {_group}, {_location}",
        $"in it the container {Container(name)}",
        $"the app registration {name} with its service principal, a client secret valid 3 hours, and the role Storage Blob Data Contributor on that container only",
        "shared access signatures for that container, valid at most 1 hour",
    ];

    public override async Task CreateAsync(string name, CancellationToken stop)
    {
        var account = new JsonObject
        {
            ["location"] = _location,
            ["kind"] = "StorageV2",
            ["sku"] = new JsonObject { ["name"] = "Standard_LRS" },
            ["properties"] = new JsonObject
            {
                ["minimumTlsVersion"] = "TLS1_2",
                ["allowBlobPublicAccess"] = false,
                ["allowSharedKeyAccess"] = true,
                ["supportsHttpsTrafficOnly"] = true,
            },
        };
        (await ArmAsync(HttpMethod.Put, $"{Accounts}/{name}?api-version={StorageVersion}", account)).Require("create storage account");
        await Rest.EventuallyAsync(async () =>
        {
            JsonNode state = (await ArmAsync(HttpMethod.Get, $"{Accounts}/{name}?api-version={StorageVersion}")).Require("get storage account").Json;
            return (string?)state["properties"]?["provisioningState"] == "Succeeded" ? true : throw new GateException("The account is not ready.");
        });
        stop.ThrowIfCancellationRequested();
        _key = await AccountKeyAsync(name);
        await Rest.EventuallyAsync(async () => (await ContainerAsync(HttpMethod.Put, name, _key)).Require("create container"));
        stop.ThrowIfCancellationRequested();

        JsonNode app = (await GraphAsync(HttpMethod.Post, "/applications", new JsonObject { ["displayName"] = name })).Require("create application").Json;
        _appId = (string)app["appId"]!;
        var password = new JsonObject
        {
            ["passwordCredential"] = new JsonObject
            {
                ["displayName"] = name,
                ["endDateTime"] = DateTime.UtcNow.AddHours(3).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
            },
        };
        JsonNode secret = (await Rest.EventuallyAsync(async () =>
            (await GraphAsync(HttpMethod.Post, $"/applications/{app["id"]}/addPassword", password.DeepClone())).Require("add client secret"))).Json;
        _appSecret = Out.Hide((string)secret["secretText"]!);
        JsonNode principal = (await Rest.EventuallyAsync(async () =>
            (await GraphAsync(HttpMethod.Post, "/servicePrincipals", new JsonObject { ["appId"] = _appId })).Require("create service principal"))).Json;
        stop.ThrowIfCancellationRequested();

        var assignment = new JsonObject
        {
            ["properties"] = new JsonObject
            {
                ["roleDefinitionId"] = $"/subscriptions/{_subscription}/providers/Microsoft.Authorization/roleDefinitions/{Role}",
                ["principalId"] = (string)principal["id"]!,
                ["principalType"] = "ServicePrincipal",
            },
        };
        await Rest.EventuallyAsync(async () =>
            (await ArmAsync(HttpMethod.Put, Assignment(name), assignment.DeepClone())).Require("assign the role"));
    }

    // The assignment's ID follows from the run's name, so that it can be deleted without searching.
    private string Assignment(string name) =>
        $"{Accounts}/{name}/blobServices/default/containers/{Container(name)}/providers/Microsoft.Authorization/roleAssignments/"
        + $"{new Guid(SHA256.HashData(Encoding.UTF8.GetBytes(name)).AsSpan(0, 16))}?api-version=2022-04-01";

    private async Task<string> TokenAsync(string scope)
    {
        if (!_tokens.TryGetValue(scope, out string? token))
        {
            Answer answer = (await Rest.SendAsync(
                HttpMethod.Post, $"https://login.microsoftonline.com/{_tenant}/oauth2/v2.0/token",
                Rest.Form(("grant_type", "client_credentials"), ("client_id", _clientId), ("client_secret", _clientSecret), ("scope", scope))))
                .Require("sign in as the administrator");
            _tokens[scope] = token = Out.Hide((string)answer.Json["access_token"]!);
        }

        return token;
    }

    private async Task<Answer> ArmAsync(HttpMethod method, string url, JsonNode? body = null) =>
        await Rest.SendAsync(method, url, body is null ? null : Rest.JsonBody(body), await TokenAsync(Arm + "/.default"));

    private async Task<Answer> GraphAsync(HttpMethod method, string path, JsonNode? body = null) =>
        await Rest.SendAsync(
            method, path.StartsWith("https://", StringComparison.Ordinal) ? path : Graph + path,
            body is null ? null : Rest.JsonBody(body), await TokenAsync("https://graph.microsoft.com/.default"));

    private async Task<string> AccountKeyAsync(string name) =>
        Out.Hide((string)(await ArmAsync(HttpMethod.Post, $"{Accounts}/{name}/listKeys?api-version={StorageVersion}"))
            .Require("list the account's keys").Json["keys"]![0]!["value"]!);

    // Create Container, Delete Container and Get Container Properties, signed with Shared Key. The empty lines are the
    // headers these requests do not have.
    private static Task<Answer> ContainerAsync(HttpMethod method, string name, string key)
    {
        var uri = new Uri($"{Endpoint(name).AbsoluteUri.TrimEnd('/')}/{Container(name)}?restype=container");
        string date = DateTime.UtcNow.ToString("R", System.Globalization.CultureInfo.InvariantCulture);
        string toSign = $"{method.Method}{new string('\n', 12)}x-ms-date:{date}\nx-ms-version:{BlobVersion}\n"
            + $"/{AccountName(name)}{uri.AbsolutePath}\nrestype:container";
        string signature = Convert.ToBase64String(HMACSHA256.HashData(Convert.FromBase64String(key), Encoding.UTF8.GetBytes(toSign)));
        return Rest.SendAsync(method, uri.AbsoluteUri, method == HttpMethod.Put ? new ByteArrayContent([]) : null, prepare: request =>
        {
            request.Headers.Add("x-ms-date", date);
            request.Headers.Add("x-ms-version", BlobVersion);
            request.Headers.TryAddWithoutValidation("Authorization", $"SharedKey {AccountName(name)}:{signature}");
        });
    }

    private static AzureBlobClientSettings Settings(string name, IAzureCredentialProvider credentials) => new()
    {
        AccountName = AccountName(name),
        Endpoint = Net.Emulator is null ? null : Endpoint(name),
        Credentials = credentials,
        AllowInsecureHttp = Net.Emulator is not null,
        BlockSize = Checks.PartSize,
        HttpHandler = Net.Handler(),
        EnvironmentVariables = _ => null,
    };

    private static AzureBlobClient Client(string name, AzureCredential credential) =>
        new(Settings(name, AzureCredentialProviders.Static(credential)));

    public override async Task CheckAsync(string name, Report report, CancellationToken stop)
    {
        string container = Container(name);
        AzureBlobClient client = Client(name, AzureCredential.SharedKey(AccountName(name), _key));
        var store = new AzureBlobFileStore(client, container);
        await Checks.RunStoreAsync(
            store, report,
            Net.Emulator is null ? null : "Azurite refuses the small create (409) while blocks of that name are uncommitted");
        await Checks.SignedUrlsAsync(
            report, store,
            async (method, blob) => await client.CreateSasUriAsync(container, blob, method == HttpMethod.Put ? "cw" : "r", TimeSpan.FromMinutes(10)),
            "", putHeader: ("x-ms-blob-type", "BlockBlob"), serviceVerifies: true);
        await Checks.ThroughFtpServerAsync(
            report,
            Storage.AzureBlob(container, "users/{user}", Settings(name, AzureCredentialProviders.Static(AzureCredential.SharedKey(AccountName(name), _key)))),
            store);

        await report.CheckAsync("a container SAS as the only credential", async () =>
        {
            Uri sas = await client.CreateSasUriAsync(container, null, "racwdl", TimeSpan.FromHours(1));
            Out.Hide(sas.Query.TrimStart('?'));
            var limited = new AzureBlobFileStore(Client(name, AzureCredential.Sas(sas.Query)), container);
            byte[] content = RandomNumberGenerator.GetBytes(2 * Checks.PartSize + 1);
            await Checks.WriteAsync(limited, "/sas/large.bin", content);
            await Checks.SameAsync(limited, "/sas/large.bin", content);
            Checks.Expect((await limited.ListAsync(VirtualPath.Parse("/sas"), new ListRequest())).Entries.Count == 1, "the listing is not the one file");
            await limited.DeleteFileAsync(VirtualPath.Parse("/sas/large.bin"));
        });
        await report.CheckAsync("client credentials of the container's own identity", async () =>
        {
            var environment = new Dictionary<string, string>
            {
                ["AZURE_TENANT_ID"] = _tenant,
                ["AZURE_CLIENT_ID"] = _appId,
                ["AZURE_CLIENT_SECRET"] = _appSecret,
            };
            var chain = AzureCredentialProviders.Default(new AzureCredentialChainSettings
            {
                EnvironmentVariables = environment.GetValueOrDefault,
                HttpHandler = Net.Handler(),
            });
            var limited = new AzureBlobFileStore(new AzureBlobClient(Settings(name, chain)), container);

            // A new secret and role assignment take a while to apply.
            await Rest.EventuallyAsync(async () =>
            {
                await Checks.RoundTripAsync(limited, "/identity.bin");
                return true;
            });
        });

        await report.CheckAsync("wrong account key is a typed error", () =>
        {
            var wrong = AzureCredential.SharedKey(AccountName(name), Convert.ToBase64String(RandomNumberGenerator.GetBytes(64)));
            // The emulator answers a wrong key with 400, having gone on to look for a bearer token.
            Func<Func<Task>, Task<string>> refused = Net.Emulator is null ? Checks.DeniedAsync : call => Checks.RefusedAsync(call, FailureKind.RemoteStorage);
            return refused(
                () => Checks.RoundTripAsync(new AzureBlobFileStore(Client(name, wrong), container), "/wrong.bin"))!;
        });
        await report.CheckAsync("missing container is a typed error", async () =>
        {
            var missing = new AzureBlobFileStore(client, container + "-absent");
            string write = await Checks.RefusedAsync(() => Checks.RoundTripAsync(missing, "/missing.bin"));
            string list = await Checks.RefusedAsync(() => missing.ListAsync(VirtualPath.Root, new ListRequest()).AsTask());
            return (string?)$"writing: {write}; listing: {list}";
        });
    }

    public override async Task LeaveUnfinishedUploadAsync(string name) =>
        await UnfinishedAsync(new AzureBlobFileStore(Client(name, AzureCredential.SharedKey(AccountName(name), _key)), Container(name)));

    private async Task<bool> AccountExistsAsync(string name)
    {
        Answer answer = await ArmAsync(HttpMethod.Get, $"{Accounts}/{name}?api-version={StorageVersion}");
        if (answer.Missing)
        {
            return false;
        }

        answer.Require("get storage account");
        return true;
    }

    private async Task<List<(string Id, string Name)>> ApplicationsAsync()
    {
        var apps = new List<(string, string)>();
        string? next = "/applications?$filter=startswith(displayName,'oftgate')&$select=id,displayName&$top=100";
        while (next is not null)
        {
            JsonNode page = (await GraphAsync(HttpMethod.Get, next)).Require("list applications").Json;
            apps.AddRange(page["value"]!.AsArray().Select(a => ((string)a!["id"]!, (string)a["displayName"]!)));
            next = (string?)page["@odata.nextLink"];
        }

        return apps;
    }

    public override async Task<IReadOnlyCollection<string>> DiscoverAsync()
    {
        var names = new List<string>();
        string? next = $"{Accounts}?api-version={StorageVersion}";
        while (next is not null)
        {
            JsonNode page = (await ArmAsync(HttpMethod.Get, next)).Require("list storage accounts").Json;
            names.AddRange(page["value"]!.AsArray().Select(a => (string)a!["name"]!));
            next = (string?)page["nextLink"];
        }

        return [.. names.Concat((await ApplicationsAsync()).Select(a => a.Name)).Where(Matches).Distinct()];
    }

    public override Task DeleteAsync(string name) => EachAsync(
        async () =>
        {
            if (await AccountExistsAsync(name))
            {
                (await ArmAsync(HttpMethod.Delete, Assignment(name))).RequireGone("delete the role assignment");
            }
        },
        async () =>
        {
            foreach ((string id, _) in (await ApplicationsAsync()).Where(a => a.Name == name))
            {
                // Deleting an application keeps it for 30 days; the second request removes it for good.
                (await GraphAsync(HttpMethod.Delete, "/applications/" + id)).RequireGone("delete application");
                await Rest.EventuallyAsync(async () =>
                {
                    Answer purged = await GraphAsync(HttpMethod.Delete, "/directory/deletedItems/" + id);
                    return purged.Require("delete the deleted application for good");
                });
            }
        },
        async () =>
        {
            if (!await AccountExistsAsync(name))
            {
                return;
            }

            // The container goes with the account; deleting it first also empties an emulator.
            string key = _key = await AccountKeyAsync(name);
            await EachAsync(
                async () => (await ContainerAsync(HttpMethod.Delete, name, key)).RequireGone("delete container"),
                async () => (await ArmAsync(HttpMethod.Delete, $"{Accounts}/{name}?api-version={StorageVersion}")).RequireGone("delete storage account"));
        });

    public override async Task<IReadOnlyList<string>> LeftoversAsync(string name)
    {
        var left = new List<string>();
        if (await AccountExistsAsync(name))
        {
            left.Add("the storage account");
            if (!(await ContainerAsync(HttpMethod.Get, name, await AccountKeyAsync(name))).Missing)
            {
                left.Add("the container");
            }
        }
        else if (Net.Emulator is not null && _key.Length > 0 && !(await ContainerAsync(HttpMethod.Get, name, _key)).Missing)
        {
            // On an emulator the account is made up, and the development account's containers outlive it.
            left.Add("the container");
        }

        if ((await ApplicationsAsync()).Any(a => a.Name == name))
        {
            left.Add("the app registration");
        }

        return left;
    }
}
