using System.Diagnostics;
using System.Threading.Channels;

namespace Kedr.Core;

// Alerts after file creation or process launch. Never intercepts traffic or terminates a process.
public sealed class Protection : IDisposable
{
    private readonly CancellationTokenSource stop = new();
    private readonly Channel<string> queue = Channel.CreateBounded<string>(1024);
    private readonly Action<string> warning;
    private readonly FileSystemWatcher? watcher;
    private int warned;
    public bool DownloadsActive => watcher?.EnableRaisingEvents == true;
    public bool AppsActive { get; private set; }
    public int Checked => Volatile.Read(ref scanned);
    public int Skipped => Volatile.Read(ref skipped);
    public int Limited => Volatile.Read(ref partial);
    private int scanned, skipped, partial;

    public Protection(Rules rules, string? folder, bool apps, Action<Finding> found, Action<string> warning)
    {
        this.warning = warning;
        if (folder != null)
        {
            try
            {
                Files.RequireLocal(folder);
                watcher = new FileSystemWatcher(folder)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 32768
                };
                watcher.Created += OnFile;
                watcher.Changed += OnFile;
                watcher.Renamed += OnFile;
                watcher.Error += (_, _) => Warn("Ошибка наблюдения за загрузками. Повторно включите мониторинг.");
                watcher.EnableRaisingEvents = true;
            }
            catch (Exception ex) when (Files.Recoverable(ex))
            {
                watcher?.Dispose();
                watcher = null;
                Warn("Папка загрузок недоступна. Выберите локальную папку.");
            }
        }
        var token = stop.Token;
        AppsActive = apps;
        if (apps) _ = Task.Run(() => WatchProcesses(token));
        if (apps || DownloadsActive) _ = Task.Run(() => Consume(rules, found, token));
    }

    private void Warn(string message)
    {
        if (Interlocked.Exchange(ref warned, 1) == 0) warning(message);
    }

    private void OnFile(object sender, FileSystemEventArgs e)
    {
        if (Path.GetExtension(e.FullPath).ToLowerInvariant() is ".crdownload" or ".part" or ".tmp") return;
        Enqueue(e.FullPath);
    }

    private void Enqueue(string path)
    {
        if (queue.Writer.TryWrite(path)) return;
        Interlocked.Increment(ref skipped);
        Warn("Очередь заполнена. Запустите проверку вручную.");
    }

    private async Task WatchProcesses(CancellationToken token)
    {
        try
        {
            HashSet<int> known = [];
            bool initial = true;
            while (!token.IsCancellationRequested)
            {
                HashSet<int> current = [];
                using var own = Process.GetCurrentProcess();
                int session = own.SessionId;
                foreach (var p in Process.GetProcesses())
                {
                    using (p)
                    {
                        if (!current.Add(p.Id) || initial || known.Contains(p.Id)) continue;
                        try
                        {
                            if (p.SessionId == session && p.MainModule?.FileName is { } path) Enqueue(path);
                        }
                        catch (Exception e) when (Files.Recoverable(e) || e is InvalidOperationException)
                        { Interlocked.Increment(ref skipped); }
                    }
                }
                initial = false;
                known = current;
                await Task.Delay(2000, token);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception) { AppsActive = false; Warn("Наблюдение за приложениями остановлено."); }
    }

    private async Task Consume(Rules rules, Action<Finding> found, CancellationToken token)
    {
        try
        {
            using var provider = new Amsi();
            var scanner = new Scanner(provider, rules);
            while (await queue.Reader.WaitToReadAsync(token))
            {
                await Task.Delay(750, token);
                HashSet<string> batch = new(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < 1024 && queue.Reader.TryRead(out var path); i++) batch.Add(path);
                foreach (var path in batch)
                {
                    for (int attempt = 0; attempt < 3; attempt++)
                    {
                        token.ThrowIfCancellationRequested();
                        try
                        {
                            var item = scanner.Inspect(path, token);
                            Interlocked.Increment(ref scanned);
                            if (item.Limited) Interlocked.Increment(ref partial);
                            if (item.Finding is { } hit && !token.IsCancellationRequested) found(hit);
                            break;
                        }
                        catch (IOException) when (attempt < 2 && File.Exists(path)) { await Task.Delay(500, token); }
                        catch (Exception e) when (Files.Recoverable(e)) { Interlocked.Increment(ref skipped); break; }
                    }
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception) { Warn("Фоновые проверки прерваны. Перезапустите приложение."); }
    }

    public void Dispose()
    {
        watcher?.Dispose();
        stop.Cancel();
        queue.Writer.TryComplete();
        stop.Dispose();
    }
}
