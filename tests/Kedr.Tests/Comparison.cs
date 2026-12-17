using System.Diagnostics;
using System.Security.Cryptography;
using Kedr.Core;

static class Comparison
{
    public static async Task<int> Run(string exe, string database)
    {
        using var http = new HttpClient { MaxResponseContentBufferSize = 1024 };
        byte[] sample = await http.GetByteArrayAsync("https://secure.eicar.org/eicar.com.txt");
        if (Convert.ToHexString(SHA256.HashData(sample)) != Rules.Eicar)
            throw new InvalidDataException("Unexpected EICAR download. Aborted.");
        using var provider = new Amsi();
        var scanner = new Scanner(provider, new Rules());
        var timer = Stopwatch.StartNew();
        Console.WriteLine($"AMSI EICAR = {provider.Inspect(sample, sample.Length, "eicar.com.txt")} ({timer.ElapsedMilliseconds} ms)");
        timer.Restart();
        Console.WriteLine($"Kedr EICAR = {scanner.InspectBytes(sample, sample.Length, "eicar.com.txt").Finding?.Risk} ({timer.ElapsedMilliseconds} ms)");

        var folder = Directory.CreateTempSubdirectory("kedr-corpus-");
        try
        {
            var random = new Random(701);
            for (int i = 0; i < 100; i++)
            {
                var content = new byte[32 * 1024];
                random.NextBytes(content);
                File.WriteAllBytes(Path.Combine(folder.FullName, $"{i}.bin"), content);
                File.WriteAllText(Path.Combine(folder.FullName, $"{i}.txt"), $"Kedr control document {i}\n" + new string('x', 1024));
            }
            timer.Restart();
            var verdicts = Directory.EnumerateFiles(folder.FullName).Select(path =>
            {
                var bytes = File.ReadAllBytes(path);
                return provider.Inspect(bytes, bytes.Length, path);
            }).ToArray();
            Console.WriteLine($"AMSI controls: no match {verdicts.Count(v => v == Verdict.NoMatch)}/200 ({timer.ElapsedMilliseconds} ms)");
            var run = Files.Scan("controls", [folder.FullName], scanner, default, _ => { });
            Console.WriteLine($"Kedr controls: {run}");
            await Clam(folder.FullName);
        }
        finally { folder.Delete(true); }
        return 0;

        async Task Clam(string path)
        {
            var info = new ProcessStartInfo(Path.GetFullPath(exe))
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
                ArgumentList = { "--database=" + Path.GetFullPath(database), "--infected", path }
            };
            using var process = Process.Start(info)!;
            Console.WriteLine(await process.StandardOutput.ReadToEndAsync());
            await process.WaitForExitAsync();
            if (process.ExitCode is not (0 or 1)) throw new IOException("ClamAV failed.");
        }
    }
}
