using System.Runtime.InteropServices;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
namespace Kedr.Core;

public enum Verdict { NoMatch, Blocked, Malware, Unavailable }

public interface IProvider
{
    Verdict Inspect(byte[] bytes, int length, string name);
}

// Use a separate context per scanning worker. Never execute the inspected buffer.
public sealed class Amsi : IProvider, IDisposable
{
    private IntPtr context;

    public Amsi()
    {
        try
        {
            if (AmsiInitialize("Kedr Antivirus", out context) < 0)
                context = IntPtr.Zero;
        }
        catch (DllNotFoundException) { context = IntPtr.Zero; }
    }

    public Verdict Inspect(byte[] bytes, int length, string name)
    {
        if ((uint)length > bytes.Length) throw new ArgumentOutOfRangeException(nameof(length));
        if (context == IntPtr.Zero || length == 0) return Verdict.Unavailable;
        int hr = AmsiScanBuffer(context, bytes, (uint)length, name, IntPtr.Zero, out int result);
        return Classify(hr, result);
    }

    public static Verdict Classify(int hr, int value) => (hr, value) switch
    {
        (< 0, _) => Verdict.Unavailable,
        (_, >= 32768) => Verdict.Malware,
        (_, >= 16384 and <= 20479) => Verdict.Blocked,
        _ => Verdict.NoMatch
    };

    public void Dispose()
    {
        var old = Interlocked.Exchange(ref context, IntPtr.Zero);
        if (old != IntPtr.Zero) AmsiUninitialize(old);
    }

    [DllImport("amsi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int AmsiInitialize(string app, out IntPtr context);
    [DllImport("amsi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int AmsiScanBuffer(IntPtr context, [In] byte[] buffer, uint length,
        string name, IntPtr session, out int result);
    [DllImport("amsi.dll")]
    private static extern void AmsiUninitialize(IntPtr context);
}
