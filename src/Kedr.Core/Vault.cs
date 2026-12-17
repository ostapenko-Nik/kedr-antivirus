using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Kedr.Core;

public sealed class Vault(string directory)
{
    public record Item(string Path, string Hash, byte[] Content);
    public IEnumerable<string> List() => Directory.Exists(directory)
        ? Directory.EnumerateFiles(directory, "*.kq").OrderDescending() : [];

    public string Isolate(Finding finding)
    {
        Files.RequireLocal(finding.Path);
        // GENERIC_READ | DELETE, exclusive access, OPEN_EXISTING, OPEN_REPARSE_POINT.
        using var handle = CreateFileW(finding.Path, 0x80010000, 0, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
        if (handle.IsInvalid) throw new Win32Exception();
        using var input = new FileStream(handle, FileAccess.Read);
        if (input.Length > Scanner.Limit) throw new IOException("Лимит карантина — 16 МиБ.");
        var bytes = new byte[input.Length];
        input.ReadExactly(bytes);
        if (Convert.ToHexString(SHA256.HashData(bytes)) != finding.Hash)
            throw new IOException("Файл изменился. Проверьте его ещё раз.");

        Directory.CreateDirectory(directory);
        Files.RequireLocal(directory);
        var id = Path.Combine(directory, $"{DateTime.UtcNow:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}.kq");
        var payload = JsonSerializer.SerializeToUtf8Bytes(new Item(finding.Path, finding.Hash, bytes));
        var encrypted = ProtectedData.Protect(payload, null, DataProtectionScope.CurrentUser);
        using (var output = new FileStream(id, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            output.Write(encrypted);
            output.Flush(true);
        }
        // Verify recovery BEFORE marking the original handle for deletion.
        if (Read(id).Hash != finding.Hash) throw new IOException("Не удалось проверить копию.");
        int remove = 1;
        if (!SetFileInformationByHandle(handle, 4, ref remove, sizeof(int)))
            throw new IOException("Копия сохранена, но исходный файл остался на месте.", new Win32Exception());
        return id;
    }

    public static Item Read(string id)
    {
        Files.RequireLocal(id);
        using var file = File.OpenRead(id);
        if (file.Length > 32 * 1024 * 1024) throw new InvalidDataException("Превышен лимит карантина.");
        var bytes = new byte[file.Length];
        file.ReadExactly(bytes);
        var plain = ProtectedData.Unprotect(bytes, null, DataProtectionScope.CurrentUser);
        var item = JsonSerializer.Deserialize<Item>(plain);
        if (item?.Content == null || item.Path == null || Convert.ToHexString(SHA256.HashData(item.Content)) != item.Hash)
            throw new InvalidDataException("Повреждённый объект карантина.");
        return item;
    }

    public static string Restore(string id, string folder)
    {
        var item = Read(id);
        Files.RequireLocal(folder);
        var name = Path.GetFileName(item.Path);
        if (string.IsNullOrWhiteSpace(name) || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new InvalidDataException();
        var target = Path.Combine(folder, name + ".restored");
        using var stream = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        stream.Write(item.Content);
        stream.Flush(true);
        return target;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int infoClass, ref int info, int length);
}
