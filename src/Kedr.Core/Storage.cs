using System.Text.Json;

namespace Kedr.Core;

public sealed class Settings
{
    public int Theme { get; set; }
    public bool Downloads { get; set; } = true;
    public bool Apps { get; set; } = true;
    public string? Folder { get; set; }
    public bool Tray { get; set; } = true;
    [System.Text.Json.Serialization.JsonIgnore]
    public string DownloadPath => Folder ?? Files.Downloads;
}

public sealed class History
{
    public List<Run> Runs { get; set; } = [];
    public List<Finding> Alerts { get; set; } = [];

    public void Add(Run scan)
    {
        Runs.Insert(0, scan);
        if (Runs.Count > 100) Runs.RemoveRange(100, Runs.Count - 100);
    }

    public void Add(Finding hit)
    {
        Alerts.Insert(0, hit);
        if (Alerts.Count > 500) Alerts.RemoveRange(500, Alerts.Count - 500);
    }
}

public sealed class Storage(string root)
{
    public Vault Vault { get; } = new(Path.Combine(root, "vault"));
    public string RuleFile => Path.Combine(root, "sha256.txt");

    public T Read<T>(string name) where T : new()
    {
        string path = Path.Combine(root, name);
        if (!File.Exists(path)) return new T();
        using var input = File.OpenRead(path);
        if (input.Length > 32 * 1024 * 1024) throw new InvalidDataException("Слишком большой файл.");
        return JsonSerializer.Deserialize<T>(input) ?? throw new InvalidDataException();
    }

    public void Write<T>(string name, T value) => Save(name, JsonSerializer.SerializeToUtf8Bytes(value));

    public void Import(string path)
    {
        Files.RequireLocal(path);
        if (new FileInfo(path).Length > 8 * 1024 * 1024) throw new InvalidDataException("Лимит базы — 8 МиБ.");
        var lines = File.ReadAllLines(path);
        _ = new Rules(lines);
        Save("sha256.txt", System.Text.Encoding.UTF8.GetBytes(string.Join('\n', lines)));
    }

    private void Save(string name, byte[] bytes)
    {
        Directory.CreateDirectory(root);
        Files.RequireLocal(root);
        string tmp = Path.Combine(root, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var file = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(bytes);
                file.Flush(true);
            }
            File.Move(tmp, Path.Combine(root, name), true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }
}
