using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

/// <summary>
/// Stands in, on loopback, for the account management APIs the storage emulators do not have, so that the scripts' set-up,
/// deletion and clean-up run on an emulator. It keeps the names in memory and hands out the emulator's own test keys. It
/// verifies nothing: it shows that the scripts' steps fit together, not that the services accept them.
/// </summary>
internal static class FakeAdmin
{
    private static readonly Dictionary<string, List<string>> Users = [];   // IAM user -> access key IDs
    private static readonly HashSet<string> Policies = [];
    private static readonly List<(string Id, string Name)> Tokens = [];
    private static readonly HashSet<string> R2Buckets = [];
    private static readonly HashSet<string> Accounts = [];
    private static readonly HashSet<string> Assignments = [];
    private static readonly List<(string Id, string Name)> Applications = [];
    private static readonly HashSet<string> DeletedApplications = [];
    private static readonly HashSet<string> ServiceAccounts = [];

    public static async Task RunAsync(int port)
    {
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        Console.WriteLine("listening");
        while (true)
        {
            HttpListenerContext context = await listener.GetContextAsync();
            try
            {
                using var reader = new StreamReader(context.Request.InputStream);
                string body = await reader.ReadToEndAsync();
                (int status, string answer) = await AnswerAsync(context.Request.HttpMethod, context.Request.Url!, body);
                context.Response.StatusCode = status;
                byte[] bytes = Encoding.UTF8.GetBytes(answer);
                context.Response.ContentType = answer.StartsWith('<') ? "application/xml" : "application/json";
                context.Response.ContentLength64 = bytes.Length;
                if (bytes.Length > 0)
                {
                    await context.Response.OutputStream.WriteAsync(bytes);
                }

                Console.WriteLine($"{context.Request.HttpMethod} {context.Request.Url!.AbsolutePath} {status}");
            }
            catch (Exception exception)
            {
                Console.WriteLine($"{context.Request.Url!.AbsolutePath}: {exception.Message}");
                context.Response.StatusCode = 500;
            }

            context.Response.Close();
        }
    }

    private static string Emulated(string name) => Environment.GetEnvironmentVariable(name) ?? throw new GateException(name + " is not set.");

    private static (int, string) Json(JsonNode node) => (200, node.ToJsonString());

    private static (int, string) Result(JsonNode node) => Json(new JsonObject { ["success"] = true, ["result"] = node });

    private static (int, string) Missing => (404, "{\"error\":{\"code\":\"NotFound\"}}");

    private static (int, string) Done => (200, "{}");

    private static async Task<(int, string)> AnswerAsync(string method, Uri url, string body)
    {
        string[] path = url.AbsolutePath.Trim('/').Split('/').Select(Uri.UnescapeDataString).ToArray();
        string last = path[^1];
        if (url.AbsolutePath == "/" && method == "POST")
        {
            return await AwsAsync(body.Split('&').Select(p => p.Split('=', 2))
                .ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1].Replace('+', ' '))));
        }

        JsonNode? json = body.StartsWith('{') ? JsonNode.Parse(body) : null;
        return path switch
        {
            // Cloudflare
            ["client", "v4", "accounts", _, .. var rest] => R2(method, rest, json),

            // Microsoft Entra, Graph and Resource Manager
            [_, "oauth2", "v2.0", "token"] => Json(new JsonObject { ["access_token"] = EntraToken(), ["token_type"] = "Bearer", ["expires_in"] = 3600 }),
            ["v1.0", .. var rest] => Graph(method, rest, json),
            ["subscriptions", ..] => Arm(method, path),

            // Google
            ["token"] => Json(new JsonObject { ["access_token"] = "emulator-access-token", ["token_type"] = "Bearer", ["expires_in"] = 3600 }),
            ["v1", "projects", var project, "serviceAccounts", .. var rest] => Iam(method, project, rest, json),
            ["storage", "v1", "b", _, "iam"] => method == "PUT" ? (200, body) : Json(new JsonObject { ["version"] = 1, ["etag"] = "CAE=" }),

            _ => (400, "{\"error\":{\"code\":\"Unknown\",\"message\":\"" + last + "\"}}"),
        };
    }

    private static async Task<(int, string)> AwsAsync(Dictionary<string, string> form)
    {
        static (int, string) Xml(string inner) => (200, $"<Response>{inner}</Response>");
        static (int, string) No(int status, string code) => (status, $"<ErrorResponse><Error><Code>{code}</Code></Error></ErrorResponse>");
        string user = form.GetValueOrDefault("UserName", "");
        switch (form["Action"])
        {
            case "GetSessionToken":
                // MinIO has temporary credentials through AssumeRole, whose answer has the same elements.
                var signer = new SigV4(Emulated("EMULATOR_ACCESS_KEY"), Emulated("EMULATOR_SECRET_KEY"));
                using (var content = Rest.Form(("Action", "AssumeRole"), ("Version", "2011-06-15"), ("DurationSeconds", "3600")))
                {
                    Answer answer = await signer.SendAsync(
                        "sts", "us-east-1", HttpMethod.Post, Net.Emulator!, await content.ReadAsByteArrayAsync(), "application/x-www-form-urlencoded");
                    return (answer.Status, answer.Body);
                }

            case "CreateUser":
                return Users.TryAdd(user, []) ? Xml("") : No(409, "EntityAlreadyExists");
            case "ListUsers":
                return Xml(string.Concat(Users.Keys.Select(u => $"<UserName>{u}</UserName>")));
            default:
                break;
        }

        if (!Users.TryGetValue(user, out List<string>? keys))
        {
            return No(404, "NoSuchEntity");
        }

        switch (form["Action"])
        {
            case "GetUser":
                return Xml($"<UserName>{user}</UserName>");
            case "PutUserPolicy":
                Policies.Add(user);
                return Xml("");
            case "DeleteUserPolicy":
                return Policies.Remove(user) ? Xml("") : No(404, "NoSuchEntity");
            case "CreateAccessKey":
                keys.Add(Emulated("EMULATOR_ACCESS_KEY"));
                return Xml($"<AccessKeyId>{keys[^1]}</AccessKeyId><SecretAccessKey>{Emulated("EMULATOR_SECRET_KEY")}</SecretAccessKey>");
            case "ListAccessKeys":
                return Xml(string.Concat(keys.Select(k => $"<AccessKeyId>{k}</AccessKeyId>")));
            case "DeleteAccessKey":
                return keys.Remove(form["AccessKeyId"]) ? Xml("") : No(404, "NoSuchEntity");
            case "DeleteUser" when keys.Count > 0 || Policies.Contains(user):
                return No(409, "DeleteConflict");
            case "DeleteUser":
                Users.Remove(user);
                return Xml("");
            default:
                return No(400, "InvalidAction");
        }
    }

    // Bucket records are kept here; the objects and the bucket itself are the emulator's, made and removed through S3.
    private static (int, string) R2(string method, string[] rest, JsonNode? body)
    {
        var emulator = new S3Admin(new SigV4(Emulated("EMULATOR_ACCESS_KEY"), Emulated("EMULATOR_SECRET_KEY")), Net.Emulator!, "us-east-1");
        switch (method, rest)
        {
            case ("POST", ["r2", "buckets"]):
                string created = (string)body!["name"]!;
                emulator.SendAsync(HttpMethod.Put, created).GetAwaiter().GetResult().Require("create bucket");
                R2Buckets.Add(created);
                return Result(new JsonObject { ["name"] = created });
            case ("GET", ["r2", "buckets"]):
                return Json(new JsonObject
                {
                    ["success"] = true,
                    ["result"] = new JsonObject { ["buckets"] = new JsonArray([.. R2Buckets.Select(b => new JsonObject { ["name"] = b })]) },
                    ["result_info"] = new JsonObject(),
                });
            case ("GET", ["r2", "buckets", var name]):
                return R2Buckets.Contains(name) ? Result(new JsonObject { ["name"] = name }) : Missing;
            case ("DELETE", ["r2", "buckets", var name]):
                Answer deleted = emulator.SendAsync(HttpMethod.Delete, name).GetAwaiter().GetResult();
                if (!deleted.Ok && !deleted.Missing)
                {
                    return (deleted.Status, "{\"errors\":[{\"message\":\"the bucket is not empty\"}]}");
                }

                return R2Buckets.Remove(name) ? Done : Missing;
            case ("GET", ["tokens", "permission_groups"]):
                return Result(new JsonArray(new JsonObject { ["id"] = "emulated-group", ["name"] = "Workers R2 Storage Bucket Item Write" }));
            case ("POST", ["tokens"]):
                // Every token is the emulator's one key pair: its secret is the SHA-256 of this value.
                string id = Emulated("EMULATOR_ACCESS_KEY");
                Tokens.Add((id, (string)body!["name"]!));
                return Result(new JsonObject { ["id"] = id, ["value"] = Emulated("EMULATOR_TOKEN_VALUE") });
            case ("GET", ["tokens"]):
                return Result(new JsonArray([.. Tokens.Select(t => new JsonObject { ["id"] = t.Id, ["name"] = t.Name })]));
            case ("DELETE", ["tokens", var token]):
                int at = Tokens.FindLastIndex(t => t.Id == token);
                if (at < 0)
                {
                    return Missing;
                }

                Tokens.RemoveAt(at);
                return Done;
            default:
                return Missing;
        }
    }

    // Azurite reads the claims of a token and does not check its signature.
    private static string EntraToken()
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        static string Part(JsonNode node) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(node.ToJsonString()));
        return Part(new JsonObject { ["alg"] = "RS256", ["typ"] = "JWT" }) + "."
            + Part(new JsonObject
            {
                ["aud"] = "https://storage.azure.com",
                ["iss"] = "https://sts.windows.net/72f988bf-86f1-41af-91ab-2d7cd011db47/",
                ["iat"] = now - 60,
                ["nbf"] = now - 60,
                ["exp"] = now + 3600,
            }) + "." + Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
    }

    private static (int, string) Graph(string method, string[] rest, JsonNode? body)
    {
        switch (method, rest)
        {
            case ("POST", ["applications"]):
                string id = Guid.NewGuid().ToString();
                Applications.Add((id, (string)body!["displayName"]!));
                return Json(new JsonObject { ["id"] = id, ["appId"] = Guid.NewGuid().ToString() });
            case ("GET", ["applications"]):
                return Json(new JsonObject { ["value"] = new JsonArray([.. Applications.Select(a => new JsonObject { ["id"] = a.Id, ["displayName"] = a.Name })]) });
            case ("POST", ["applications", _, "addPassword"]):
                return Json(new JsonObject { ["secretText"] = "emulator-client-secret" });
            case ("POST", ["servicePrincipals"]):
                return Json(new JsonObject { ["id"] = Guid.NewGuid().ToString() });
            case ("DELETE", ["applications", var app]):
                if (Applications.RemoveAll(a => a.Id == app) == 0)
                {
                    return Missing;
                }

                DeletedApplications.Add(app);
                return Done;
            case ("DELETE", ["directory", "deletedItems", var app]):
                return DeletedApplications.Remove(app) ? Done : Missing;
            default:
                return Missing;
        }
    }

    private static (int, string) Arm(string method, string[] path)
    {
        // subscriptions/{s}/resourceGroups/{g}/providers/Microsoft.Storage/storageAccounts[/{name}[/...]]
        if (path.Length == 7)
        {
            return Json(new JsonObject { ["value"] = new JsonArray([.. Accounts.Select(a => new JsonObject { ["name"] = a })]) });
        }

        string account = path[7];
        if (path[^2] == "roleAssignments")
        {
            return method == "PUT" ? (Assignments.Add(path[^1]) ? Done : Done) : Assignments.Remove(path[^1]) ? Done : Missing;
        }

        if (method == "PUT")
        {
            Accounts.Add(account);
            return Done;
        }

        if (!Accounts.Contains(account))
        {
            return Missing;
        }

        if (path[^1] == "listKeys")
        {
            return Json(new JsonObject { ["keys"] = new JsonArray(new JsonObject { ["value"] = Emulated("EMULATOR_SECRET_KEY") }) });
        }

        if (method == "DELETE")
        {
            Accounts.Remove(account);
            return Done;
        }

        return Json(new JsonObject { ["name"] = account, ["properties"] = new JsonObject { ["provisioningState"] = "Succeeded" } });
    }

    private static (int, string) Iam(string method, string project, string[] rest, JsonNode? body)
    {
        switch (method, rest)
        {
            case ("POST", []):
                return ServiceAccounts.Add($"{(string)body!["accountId"]!}@{project}.iam.gserviceaccount.com") ? Done : (409, "{}");
            case ("GET", []):
                return Json(new JsonObject { ["accounts"] = new JsonArray([.. ServiceAccounts.Select(a => new JsonObject { ["email"] = a })]) });
            case ("POST", [var email, "keys"]):
                using (RSA rsa = RSA.Create(2048))
                {
                    var key = new JsonObject
                    {
                        ["type"] = "service_account",
                        ["project_id"] = project,
                        ["client_email"] = email,
                        ["private_key"] = rsa.ExportPkcs8PrivateKeyPem(),
                        ["token_uri"] = "https://oauth2.googleapis.com/token",
                    };
                    return Json(new JsonObject { ["privateKeyData"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(key.ToJsonString())) });
                }

            case ("GET", [var email]):
                return ServiceAccounts.Contains(email) ? Json(new JsonObject { ["email"] = email }) : Missing;
            case ("DELETE", [var email]):
                return ServiceAccounts.Remove(email) ? Done : Missing;
            default:
                return Missing;
        }
    }
}
