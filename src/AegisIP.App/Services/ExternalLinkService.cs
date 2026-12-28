using System.Diagnostics;
using AegisIP.Core.Networking;

namespace AegisIP.App.Services;

public sealed class ExternalLinkService
{
    public void OpenHttps(string address)
    {
        Uri uri = HttpsUriPolicy.Validate(address);

        if (Process.Start(new ProcessStartInfo(uri.AbsoluteUri)
        {
            UseShellExecute = true
        }) is null)
        {
            throw new InvalidOperationException("Windows did not start the default browser.");
        }
    }
}
