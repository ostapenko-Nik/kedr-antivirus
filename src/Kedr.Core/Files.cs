using System.Diagnostics;
using Microsoft.Win32;

namespace Kedr.Core;

public record Run(string Mode, DateTimeOffset Time, int Checked, int Skipped, int Limited,
    int Found, bool Canceled, double Seconds);
public record Status(string Path, int Checked, int Skipped, int Limited, int Found);

public static class Files
{
    public static bool Recoverable(Exception e) => e is IOException or InvalidDataException
        or UnauthorizedAccessException or NotSupportedException or ArgumentException
        or System.Security.SecurityException or System.ComponentModel.Win32Exception;

    public static string Downloads
    {
        get
        {
            const string key = @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
            return Registry.GetValue(key, "{374DE290-123F-4565-9164-39C4925E467B}", null) as string
                ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        }
    }

    public static string[] Quick(string downloads) => new[] { downloads, Path.GetTempPath(),
        Environment.GetFolderPath(Environment.SpecialFolder.Startup),
        Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) }
        .Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    public static string[] Full() => DriveInfo.GetDrives()
        .Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.Name).ToArray();

    public static FileAttributes RequireLocal(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.Length < 3 || !char.IsAsciiLetter(path[0])
            || path[1] != ':' || path.AsSpan(2).Contains(':') ||
            new DriveInfo(path[..3]).DriveType is not (DriveType.Fixed or DriveType.Removable))
            throw new IOException("Поддерживаются только локальные диски.");
        FileAttributes result = 0;
        for (string? part = Path.GetFullPath(path); part != null; part = Path.GetDirectoryName(part))
        {
            var attr = File.GetAttributes(part);
            if ((attr & (FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.Device)) != 0)
                throw new IOException("Ссылка, устройство или облачный файл.");
            if (result == 0) result = attr;
        }
        return result;
    }

    public static Run Scan(string mode, IEnumerable<string> paths, Scanner scanner, CancellationToken token,
        Action<Finding> notify, Action<Status>? progress = null)
    {
        var watch = Stopwatch.StartNew();
        int count = 0, skipped = 0, limited = 0, found = 0;
        long next = 0;
        bool canceled = false;
        void Visit(string path, int depth)
        {
            token.ThrowIfCancellationRequested();
            if (depth > 256) { skipped++; return; }
            if (watch.ElapsedMilliseconds >= next)
            {
                progress?.Invoke(new(path, count, skipped, limited, found));
                next = watch.ElapsedMilliseconds + 125;
            }
            try
            {
                if ((RequireLocal(path) & FileAttributes.Directory) != 0)
                {
                    foreach (var child in Directory.EnumerateFileSystemEntries(path)) Visit(child, depth + 1);
                    return;
                }
                var result = scanner.Inspect(path, token);
                count++;
                if (result.Limited) limited++;
                if (result.Finding is { } hit) { found++; notify(hit); }
            }
            catch (Exception e) when (Recoverable(e)) { skipped++; }
        }

        try
        {
            foreach (var path in paths.Distinct(StringComparer.OrdinalIgnoreCase)) Visit(path, 0);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { canceled = true; }
        return new(mode, DateTimeOffset.Now, count, skipped, limited, found, canceled, watch.Elapsed.TotalSeconds);
    }
}
