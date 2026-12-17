using System.IO.Compression;
using System.Security.Cryptography;
using Kedr.Core;

if (args is ["--compare", var exe, var db]) return await Comparison.Run(exe, db);
if (args is ["--audit"])
{
    foreach (var check in Health.Audit()) Console.WriteLine(check);
    return 0;
}

int count = 0;
void Test(bool ok, string name)
{
    if (!ok) throw new Exception(name);
    Console.WriteLine($"PASS {++count}: {name}");
}
void Throws<T>(Action run, string name) where T : Exception
{
    try { run(); }
    catch (T) { Test(true, name); return; }
    throw new Exception(name);
}

byte[] Archive(string entry, byte[] data, int copies = 1)
{
    using var stream = new MemoryStream();
    using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, true))
        for (int i = 0; i < copies; i++)
        {
            using var target = zip.CreateEntry(entry).Open();
            target.Write(data);
        }
    return stream.ToArray();
}

var dir = Directory.CreateTempSubdirectory("kedr-tests-");
try
{
    var marker = "Kedr safe unit test fixture"u8.ToArray();
    string hash = Convert.ToHexString(SHA256.HashData(marker));
    var rules = new Rules(["# Test", hash, hash.ToLowerInvariant()]);
    var scanner = new Scanner(new Fake(Verdict.NoMatch), rules);
    Inspection Inspect(byte[] value, string name = "a.txt") => scanner.InspectBytes(value, value.Length, name);
    Test(rules.Count == 1, "Normalize rules");
    Throws<FormatException>(() => new Rules(["invalid"]), "Reject invalid rules");
    Test(Inspect(marker).Finding?.Risk == Risk.Signature, "Local match");
    Test(Inspect([]).Finding == null, "Empty file");
    Test(Inspect([1,2,3]).Finding == null, "No false alert on plain text");
    Test(Inspect([1], "report.PDF.exe").Finding?.Risk == Risk.Suspicious, "Double extension");
    Test(Inspect([1], "a\u202etxt").Finding?.Risk == Risk.Suspicious, "Direction control");
    Test(Inspect(Archive("../test", marker)).Finding?.Risk == Risk.Signature, "ZIP inspection without extraction");
    Test(Inspect(Archive("abc", [1], 129)).Limited, "Entry limit");
    Test(Inspect(Archive("abc", Archive("abc", marker))).Limited, "Recursion limit");
    Test(Inspect([1], "bad.zip").Limited, "Damaged archive");
    Test(Amsi.Classify(-1, 0) == Verdict.Unavailable, "AMSI failure");
    Test(Amsi.Classify(0, 32768) == Verdict.Malware, "AMSI malware");
    Test(Amsi.Classify(0, 16384) == Verdict.Blocked, "AMSI policy");
    Test(new Scanner(new Fake(Verdict.Unavailable), rules).InspectBytes([1], 1, "x").Limited, "Degraded mode");
    string P(string path) => Path.Combine(dir.FullName, path);
    var path = P("тест.dat");
    File.WriteAllBytes(path, marker);
    var hit = scanner.Inspect(path).Finding!;
    Test(hit.Hash == hash, "Unicode file");
    File.WriteAllText(P("normal.txt"), "document");
    var run = Files.Scan("custom", [dir.FullName, P("missing")], scanner, default, _ => {});
    Test(run is { Checked: 2, Found: 1, Skipped: 1 }, "Recursive scan and missing file");
    Test(Files.Scan("cancel", [path], scanner, new(true), _ => {}).Canceled, "Cancellation");
    using (var large = File.Create(P("big"))) large.SetLength(Scanner.Limit + 1);
    Test(scanner.Inspect(P("big")).Limited, "Large file hash only");
    Throws<IOException>(() => Files.RequireLocal(@"\\server\share\file"), "Reject remote names");
    var store = new Storage(P("config"));
    var log = new History();
    log.Add(run);
    log.Add(hit);
    store.Write("history.json", log);
    Test(store.Read<History>("history.json").Alerts.Single() == hit, "History roundtrip");
    File.WriteAllText(path, "changed");
    Throws<IOException>(() => store.Vault.Isolate(hit), "Reject changed original");
    Test(File.Exists(path), "Preserve changed original");
    File.WriteAllBytes(path, marker);
    var id = store.Vault.Isolate(hit);
    Test(!File.Exists(path) && File.Exists(id), "Isolate only verified file");
    Test(File.ReadAllBytes(id).AsSpan().IndexOf(marker) < 0, "No plaintext in vault");
    var recovered = Vault.Restore(id, dir.FullName);
    Test(File.ReadAllBytes(recovered).SequenceEqual(marker), "Restore exact content");
    Throws<IOException>(() => Vault.Restore(id, dir.FullName), "Never overwrite existing files");
    var done = new TaskCompletionSource<Finding>(TaskCreationOptions.RunContinuationsAsynchronously);
    using var monitor = new Protection(rules, dir.FullName, false, x => done.TrySetResult(x), Console.WriteLine);
    File.WriteAllBytes(path, marker);
    Test((await done.Task.WaitAsync(TimeSpan.FromSeconds(15))).Hash == hash, "Download watcher");
    Test(Files.Full().Length > 0 && Files.Quick(dir.FullName).Contains(dir.FullName), "Scan scopes");
    Console.WriteLine($"{count} tests passed");
    return 0;
}
finally { dir.Delete(true); }

sealed class Fake(Verdict verdict) : IProvider
{
    public Verdict Inspect(byte[] bytes, int length, string name) => verdict;
}
