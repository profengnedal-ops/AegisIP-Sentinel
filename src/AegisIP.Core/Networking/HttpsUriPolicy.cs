namespace AegisIP.Core.Networking;

public static class HttpsUriPolicy
{
    public static Uri Validate(string address)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            !string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new ArgumentException(
                "The link must be an absolute HTTPS URL without embedded credentials.",
                nameof(address));
        }

        return uri;
    }
}
