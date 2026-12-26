using AegisIP.Service;
using AegisIP.Service.Ipc;
using AegisIP.Service.Security;
using AegisIP.Core.Platform;
using AegisIP.Storage;

if (!OperatingSystem.IsWindows() ||
    !WindowsBuildSupport.IsSupported(Environment.OSVersion.Version))
{
    throw new PlatformNotSupportedException(WindowsBuildSupport.UnsupportedMessage);
}

PolicyRulesetIntegrity.EnsureDefaultRulesetIntegrity();

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "AegisIPSentinel");

string dataDirectory = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
    "AegisIP");
ServiceDataDirectory.Secure(dataDirectory);
string dbPath = Path.Combine(dataDirectory, "aegisip.sqlite");

builder.Services.AddSingleton(_ => new AtomicLedgerStore(dbPath));
builder.Services.AddSingleton<SentinelWorker>();
builder.Services.AddHostedService(provider => provider.GetRequiredService<SentinelWorker>());
builder.Services.AddHostedService<SentinelPipeServer>();

var host = builder.Build();
host.Run();
