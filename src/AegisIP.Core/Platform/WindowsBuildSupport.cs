namespace AegisIP.Core.Platform;

public static class WindowsBuildSupport
{
    public const string UnsupportedMessage =
        "يتطلب AegisIP Windows 10 الإصدار 21H2 (build 19044) أو أحدث، أو Windows 11 الإصدار 22H2 (build 22621) أو أحدث.";

    public static bool IsSupported(Version version)
    {
        if (version.Major != 10 || version.Minor != 0)
            return false;

        return version.Build >= 19044 && version.Build < 22000 ||
               version.Build >= 22621;
    }
}
