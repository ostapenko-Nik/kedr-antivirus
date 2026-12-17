using System.Buffers;
using System.IO.Compression;
using System.Security.Cryptography;

namespace Kedr.Core;

public enum Risk { Test, Signature, Malware, Policy, Suspicious }
public record Finding(string Path, string Hash, Risk Risk, string Reason, DateTimeOffset Time);
public record Inspection(Finding? Finding, bool Limited);

public sealed class Rules
{
    public const string Eicar = "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F";
    private readonly HashSet<string> hashes = new(StringComparer.OrdinalIgnoreCase);
    public int Count => hashes.Count;

    public Rules(IEnumerable<string>? lines = null)
    {
        foreach (var raw in lines ?? [])
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (line.Length != 64 || !line.All(char.IsAsciiHexDigit))
                throw new FormatException("Строка должна содержать один SHA-256 из 64 символов.");
            hashes.Add(line);
            if (Count > 100_000) throw new FormatException("Лимит базы — 100 000 хешей.");
        }
    }

    public bool Matches(string hash) => hashes.Contains(hash);
}

public sealed class Scanner(IProvider provider, Rules rules)
{
    public const int Limit = 16 * 1024 * 1024;
    private const int ZipBudget = 32 * 1024 * 1024;
    private static readonly HashSet<string> Documents = new(StringComparer.OrdinalIgnoreCase)
        { ".pdf", ".jpg", ".png", ".doc", ".docx", ".xlsx", ".txt", ".mp3", ".mp4", ".gif" };
    private static readonly HashSet<string> Programs = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".scr", ".com", ".cmd", ".js", ".vbs", ".bat", ".ps1", ".msi", ".lnk", ".hta" };

    public Inspection Inspect(string path, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        Files.RequireLocal(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            65536, FileOptions.SequentialScan);
        if (file.Length <= Limit)
            return ReadSmall(file, (int)file.Length, path, token, true);

        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = ArrayPool<byte>.Shared.Rent(256 * 1024);
        try
        {
            int size;
            while ((size = file.Read(buffer)) > 0)
            {
                token.ThrowIfCancellationRequested();
                sha.AppendData(buffer, 0, size);
            }
            var hash = Convert.ToHexString(sha.GetHashAndReset());
            return new(Match(path, hash), true);
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, true); }
    }

    private Inspection ReadSmall(Stream input, int length, string path, CancellationToken token, bool zip)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(Math.Max(1, length));
        try
        {
            input.ReadExactly(buffer, 0, length);
            token.ThrowIfCancellationRequested();
            return InspectBytes(buffer, length, path, token, zip);
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, true); }
    }

    private Finding? Match(string path, string hash)
    {
        if (hash == Rules.Eicar)
            return new(path, hash, Risk.Test, "Безопасный тест EICAR", DateTimeOffset.Now);
        if (rules.Matches(hash))
            return new(path, hash, Risk.Signature, "Совпадение с локальной базой SHA-256", DateTimeOffset.Now);
        var name = Path.GetFileName(path);
        if (name.Contains('\u202E') || (Programs.Contains(Path.GetExtension(name)) &&
            Documents.Contains(Path.GetExtension(Path.GetFileNameWithoutExtension(name)))))
            return new(path, hash, Risk.Suspicious, "Возможная маскировка расширения", DateTimeOffset.Now);
        return null;
    }

    public Inspection InspectBytes(byte[] bytes, int size, string path, CancellationToken token = default,
        bool zip = true)
    {
        if ((uint)size > bytes.Length || size > Limit) throw new ArgumentOutOfRangeException(nameof(size));
        var span = bytes.AsSpan(0, size);
        var hash = Convert.ToHexString(SHA256.HashData(span));
        var finding = Match(path, hash);
        if (size == 0) return new(finding, false);
        var result = provider.Inspect(bytes, size, path);
        bool limited = result == Verdict.Unavailable;
        if (finding?.Risk != Risk.Test && result is Verdict.Malware or Verdict.Blocked)
            finding = result == Verdict.Malware
                ? new(path, hash, Risk.Malware, "Обнаружение системного антивируса (AMSI)", DateTimeOffset.Now)
                : new(path, hash, Risk.Policy, "Блокировка политикой Windows", DateTimeOffset.Now);

        if (finding == null && Documents.Contains(Path.GetExtension(path)) && IsPe(span))
            finding = new(path, hash, Risk.Suspicious, "Исполняемый файл с расширением документа", DateTimeOffset.Now);

        if (!span.StartsWith("PK\u0003\u0004"u8))
            return new(finding, limited || (Path.GetExtension(path).Equals(".zip", StringComparison.OrdinalIgnoreCase)
                && !span.StartsWith("PK\u0005\u0006"u8)));
        if (!zip) return new(finding, true);
        try
        {
            using var stream = new MemoryStream(bytes, 0, size, false);
            using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
            int budget = ZipBudget;
            if (archive.Entries.Count > 128) limited = true;
            foreach (var entry in archive.Entries.Take(128))
            {
                token.ThrowIfCancellationRequested();
                if (entry.Length == 0) continue;
                if (entry.Length > Limit || entry.Length > budget) { limited = true; continue; }
                budget -= (int)entry.Length;
                try
                {
                    using var inner = entry.Open();
                    var hit = ReadSmall(inner, (int)entry.Length, entry.Name, token, false);
                    limited |= hit.Limited || inner.ReadByte() != -1;
                    if (hit.Finding is { } f && (finding == null || finding.Risk == Risk.Suspicious))
                        finding = new(path, hash, f.Risk, "В архиве · " + f.Reason, DateTimeOffset.Now);
                }
                catch (Exception e) when (Files.Recoverable(e)) { limited = true; }
            }
        }
        catch (Exception e) when (Files.Recoverable(e)) { limited = true; }
        return new(finding, limited);
    }

    private static bool IsPe(ReadOnlySpan<byte> data)
    {
        if (data.Length < 64 || !data.StartsWith("MZ"u8)) return false;
        int offset = BitConverter.ToInt32(data[60..64]);
        return offset >= 64 && offset <= data.Length - 4 && data.Slice(offset, 4).SequenceEqual("PE\0\0"u8);
    }
}
