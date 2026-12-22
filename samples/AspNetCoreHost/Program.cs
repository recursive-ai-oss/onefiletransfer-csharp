using AspNetCoreHost;
using Microsoft.AspNetCore.Builder;

WebApplication app = SampleHost.Build(args);
app.Run();
