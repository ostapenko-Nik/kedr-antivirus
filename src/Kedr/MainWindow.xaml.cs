using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Threading;
using Kedr.Core;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace Kedr;

public partial class MainWindow : Window
{
    private readonly Storage storage = new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Kedr"));
    private Settings settings = new();
    private History history = new();
    private Rules rules = new();
    private Protection? protection;
    private Forms.NotifyIcon? tray;
    private bool exiting, runningAudit;
    private bool? providerReady;
    private int page, historyPage;
    private string? problem;
    private List<Check>? audit;
    private CancellationTokenSource? cancel;
    private Status? status;
    private string mode = "";
    private TextBlock? scanStatus, scanPath, backgroundStats;
    private readonly ImageSource emblem = new System.Windows.Media.Imaging.IconBitmapDecoder(
        new Uri("pack://application:,,,/kedr.ico"), System.Windows.Media.Imaging.BitmapCreateOptions.None,
        System.Windows.Media.Imaging.BitmapCacheOption.OnLoad).Frames.Last();
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private static readonly string[] Pages = ["Обзор", "Проверка", "История", "Защита", "Аудит Windows", "Карантин", "Настройки"];
    private static readonly string[] Symbols = ["\uE80F", "\uE721", "\uE81C", "\uEA18", "\uE9D9", "\uE72E", "\uE713"];

    public MainWindow()
    {
        InitializeComponent();
        Width = Math.Min(Width, SystemParameters.WorkArea.Width);
        Height = Math.Min(Height, SystemParameters.WorkArea.Height);
        if (Environment.GetCommandLineArgs().Contains("--self-test"))
        {
            ShowInTaskbar = false;
            Opacity = 0;
            Loaded += (_, _) => SelfTest();
            return;
        }
#if DEBUG
        if (Environment.GetCommandLineArgs().Contains("--preview"))
        {
            Loaded += (_, _) => Preview();
            return;
        }
#endif
        try
        {
            settings = storage.Read<Settings>("settings.json");
            history = storage.Read<History>("history.json");
            if (history.Alerts == null || history.Runs == null || history.Alerts.Any(f => f?.Path == null || f.Hash == null)
                || history.Runs.Any(r => r?.Mode == null)) throw new InvalidDataException();
            if (File.Exists(storage.RuleFile)) rules = new Rules(File.ReadLines(storage.RuleFile));
        }
        catch (Exception e)
        {
            MessageBox.Show("Не удалось прочитать данные Кедра. Проверьте папку %LOCALAPPDATA%\\Kedr.\n" + e.Message, "Кедр");
            Application.Current.Shutdown(1);
            return;
        }
        tray = new Forms.NotifyIcon
        {
            Icon = System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!),
            Text = "Кедр • Антивирус", Visible = true, ContextMenuStrip = new Forms.ContextMenuStrip()
        };
        tray.DoubleClick += (_, _) => ShowApp();
        tray.BalloonTipClicked += (_, _) => { ShowApp(); Navigate(2); };
        tray.ContextMenuStrip.Items.Add("Открыть Кедр", null, (_, _) => ShowApp());
        tray.ContextMenuStrip.Items.Add("Выйти", null, (_, _) => { exiting = true; Close(); });
        Closing += (_, e) =>
        {
            if (!exiting && settings.Tray)
            {
                e.Cancel = true;
                Hide();
                tray.ShowBalloonTip(2500, "Кедр свёрнут", "Чтобы выйти, выберите «Выйти» в меню значка.", Forms.ToolTipIcon.Info);
            }
        };
        Closed += (_, _) =>
        {
            cancel?.Cancel();
            protection?.Dispose();
            timer.Stop();
            tray.Visible = false;
            tray.Dispose();
        };
        timer.Tick += (_, _) => UpdateStats();
        timer.Start();
        Restart();
        Loaded += async (_, _) =>
        {
            providerReady = await Task.Run(() =>
            {
                using var amsi = new Amsi();
                var probe = "Kedr provider availability probe"u8.ToArray();
                return amsi.Inspect(probe, probe.Length, "kedr.txt") == Verdict.NoMatch;
            });
            Render();
        };
    }

    private void SelfTest()
    {
        try
        {
            var fixture = "Kedr self-test"u8.ToArray();
            var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fixture));
            using var provider = new Amsi();
            var check = new Scanner(provider, new Rules([hash])).InspectBytes(fixture, fixture.Length, "sample.txt");
            if (check.Finding?.Hash != hash) throw new InvalidDataException();
            history.Add(check.Finding);
            history.Add(new Run("Самопроверка", DateTimeOffset.Now, 1, 0, 0, 1, false, 0));
            settings.Folder = Path.GetTempPath();
            foreach (int theme in Enumerable.Range(0, Themes.Length))
            {
                settings.Theme = theme;
                for (int i = 0; i < Pages.Length; i++)
                {
                    Navigate(i);
                    Frame.UpdateLayout();
                }
            }
            Application.Current.Shutdown(0);
        }
        catch (Exception) { Application.Current.Shutdown(1); }
    }

    private void ShowApp()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    private void Safe(Action action)
    {
        try { action(); }
        catch (Exception e) { MessageBox.Show(this, e.Message, "Кедр", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private bool Ask(string text) => MessageBox.Show(this, text, "Кедр", MessageBoxButton.YesNo,
        MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;

    private void Restart()
    {
        protection?.Dispose();
        problem = null;
        protection = new Protection(rules, settings.Downloads ? settings.DownloadPath : null, settings.Apps,
            hit => Dispatcher.BeginInvoke(() => Record(hit, true)),
            message => Dispatcher.BeginInvoke(() => { problem = message; Render(); }));
        Render();
    }

    private void Change(Action update, bool restart = false)
    {
        update();
        if (restart) Restart();
        else Render();
        storage.Write("settings.json", settings);
    }

    private void Record(Finding hit, bool background)
    {
        history.Add(hit);
        SaveLog();
        if (background)
        {
            tray?.ShowBalloonTip(6000, "Кедр • Требуется внимание", hit.Reason + ". Посмотрите историю.", Forms.ToolTipIcon.Warning);
            if (page is 0 or 2) Render();
        }
    }

    private void SaveLog()
    {
        try { storage.Write("history.json", history); }
        catch (Exception e) { problem = "Не удалось записать историю. " + e.Message; }
    }

    private void Navigate(int target)
    {
        page = target;
        historyPage = 0;
        Scroll.ScrollToHome();
        Render();
    }

    private void Render()
    {
        Frame.Background = ColorOf(T.Canvas);
        Sidebar.Background = ColorOf(T.Side);
        Brand.Children.Clear();
        Menu.Children.Clear();
        Bottom.Children.Clear();
        Body.Children.Clear();
        backgroundStats = scanPath = scanStatus = null;

        var logo = new Image { Source = emblem, Width = 34, Height = 34, Margin = new Thickness(0, 0, 11, 0) };
        RenderOptions.SetBitmapScalingMode(logo, BitmapScalingMode.HighQuality);
        Brand.Children.Add(logo);
        Brand.Children.Add(Text("Кедр", 23, bold: true));
        for (int i = 0; i < 6; i++) Menu.Children.Add(Nav(i, Symbols[i], Pages[i]));
        Bottom.Children.Add(Nav(6, Symbols[6], Pages[6]));
        var version = Text("Кедр  0.1.0   ·   MIT", 12, T.Sub);
        version.Margin = new Thickness(14, 16, 0, 0);
        Bottom.Children.Add(version);
        var title = Text(Pages[page], 27, bold: true);
        var provider = Text(providerReady switch { true => "AMSI доступен", false => "AMSI недоступен", _ => "Проверка AMSI…" },
            13, providerReady == true ? T.Green : T.Warn, true);
        Add(Pair(title, provider));
        if (problem != null) Add(Text(problem, 14, T.Warn, true, 12));
        if (providerReady == false) Add(Text("Системный провайдер не ответил. Доступны только локальные проверки.", 14, T.Warn, false, 12));
        if (cancel != null)
        {
            scanStatus = Text("", 14, bold: true);
            scanPath = Text("", 12, T.Sub, top: 4);
            scanPath.TextWrapping = TextWrapping.NoWrap;
            scanPath.TextTrimming = TextTrimming.CharacterEllipsis;
            var bar = new ProgressBar { IsIndeterminate = true, Height = 4, Margin = new Thickness(0, 12, 0, 0),
                Foreground = ColorOf(T.Green), Background = ColorOf(T.Edge), BorderThickness = new Thickness(0) };
            Add(Card(Pair(Stack(scanStatus, scanPath, bar), ButtonOf("Остановить", () => cancel?.Cancel()))));
        }
        switch (page)
        {
            case 0: Home(); break;
            case 1: Scans(); break;
            case 2: Log(); break;
            case 3: Guard(); break;
            case 4: Audit(); break;
            case 5: Quarantine(); break;
            case 6: Options(); break;
        }
        UpdateStats();
    }

    private void UpdateStats()
    {
        if (backgroundStats != null && protection != null)
            backgroundStats.Text = $"За сеанс проверено {protection.Checked:N0}   ·   Ограниченно {protection.Limited:N0}   ·   Пропущено {protection.Skipped:N0}";
        if (scanStatus == null || scanPath == null) return;
        scanStatus.Text = $"{mode}   ·   Файлов {status?.Checked ?? 0:N0}   ·   Найдено {status?.Found ?? 0}";
        scanPath.Text = cancel?.IsCancellationRequested == true ? "Остановка…" : Display(status?.Path ?? "Подготовка…");
    }

    private static string Display(string path) => new(path.Select(c =>
        char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format || char.IsControl(c) ? '�' : c).ToArray());

    private static string Summary(Run run) =>
        $"{run.Time.LocalDateTime:dd.MM.yyyy  HH:mm}   ·   Файлов {run.Checked:N0}   ·   Найдено {run.Found}   ·   {run.Seconds:N1} с\n" +
        $"Ограниченно {run.Limited:N0}   ·   Пропущено {run.Skipped:N0}" + (run.Canceled ? "   ·   Остановлено" : "");

    private void Home()
    {
        bool watching = protection?.DownloadsActive == true && protection.AppsActive && problem == null;
        var last = history.Runs.FirstOrDefault();
        var panel = new Grid { MinHeight = 176, ClipToBounds = true };
        panel.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(55, GridUnitType.Star) });
        panel.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(45, GridUnitType.Star) });
        var art = Landscape();
        Grid.SetColumn(art, 1);
        panel.Children.Add(art);
        var hero = Stack(Text(watching ? "Мониторинг включён" : "Настройте мониторинг", 23, bold: true),
            Text(watching ? "Кедр проверяет новые загрузки и запущенные приложения." :
                "Посмотрите, какие фоновые проверки работают.", 14, T.Sub, top: 8));
        var open = ButtonOf("Управление защитой   →", () => Navigate(3), true);
        open.HorizontalAlignment = HorizontalAlignment.Left;
        open.Margin = new Thickness(0, 16, 0, 0);
        hero.Children.Add(open);
        hero.Margin = new Thickness(25, 20, 0, 20);
        hero.VerticalAlignment = VerticalAlignment.Center;
        panel.Children.Add(hero);
        panel.SizeChanged += (_, _) => panel.Clip = new RectangleGeometry(new Rect(panel.RenderSize), 18, 18);
        Add(new Border { Child = panel, CornerRadius = new CornerRadius(18), Background = ColorOf(T.Wash),
            Margin = new Thickness(0, 20, 0, 0) });

        Section("Запустить проверку");
        var modes = new UniformGrid { Columns = 3, Margin = new Thickness(-5, 13, -5, 0) };
        void Mode(string icon, string label, string detail, Action click)
        {
            var content = Stack(Pair(IconText(icon, 23, T.Green), IconText("\uE974", 14, T.Sub)),
                Text(label, 16, bold: true, top: 15), Text(detail, 13, T.Sub, top: 4));
            var button = ButtonOf(content, click, hint: label);
            button.Padding = new Thickness(17, 18, 17, 18);
            button.Margin = new Thickness(5, 0, 5, 0);
            button.HorizontalContentAlignment = HorizontalAlignment.Stretch;
            button.VerticalAlignment = VerticalAlignment.Stretch;
            button.VerticalContentAlignment = VerticalAlignment.Top;
            button.IsEnabled = cancel == null;
            modes.Children.Add(button);
        }
        Mode("\uE945", "Быстрая", "Зоны риска", Quick);
        Mode("\uE770", "Полная", "Все локальные диски", Full);
        Mode("\uE8B7", "Выборочная", "Файлы или папка", () => Navigate(1));
        Add(modes);

        Section("Последняя активность");
        Add(Card(Row("\uE81C", last?.Mode ?? "Проверок пока нет", last == null
            ? "Результаты появятся здесь после первой проверки." : Summary(last),
            ButtonOf("История", () => Navigate(2)))));
        Add(Card(Row("\uEA18", $"Обнаружений в истории — {history.Alerts.Count}",
            history.Alerts.FirstOrDefault() is { } alert ? alert.Reason : "Здесь учитываются и предупреждения о маскировке.",
            ButtonOf("Аудит Windows", () => Navigate(4)), history.Alerts.Count > 0 ? T.Warn : T.Green)));
    }

    private void Quick() => Start("Быстрая проверка", Files.Quick(settings.DownloadPath));
    private void Full() => Start("Полная проверка", Files.Full());

    private void Scans()
    {
        Add(Text("Выберите область проверки", 15, T.Sub, top: 8));
        void Option(string icon, string name, string detail, string label, Action click)
        {
            var button = ButtonOf(label, click);
            button.IsEnabled = cancel == null;
            Add(Card(Row(icon, name, detail, button)));
        }
        Option("\uE945", "Быстрая", "Загрузки, временные файлы и папки автозагрузки.", "Начать", Quick);
        Option("\uE770", "Полная", "Все доступные файлы на фиксированных дисках. Может занять несколько часов.", "Начать", Full);
        Option("\uE8A5", "Выборочная проверка файлов", "Один или несколько локальных файлов.", "Выбрать файлы", () =>
        {
            var picker = new OpenFileDialog { Multiselect = true, DereferenceLinks = false };
            if (picker.ShowDialog(this) == true) Start("Проверка файлов", picker.FileNames);
        });
        Option("\uE8B7", "Выборочная проверка папки", "Включая все вложенные папки.", "Выбрать папку", () =>
        {
            var picker = new OpenFolderDialog();
            if (picker.ShowDialog(this) == true) Start("Проверка папки", [picker.FolderName]);
        });
        Section("Что означают результаты");
        Add(Text("Файлы свыше 16 МиБ проверяются только по SHA-256. Ограничения ZIP и ошибки AMSI также учитываются в числе ограниченных проверок. Недоступные файлы, ссылки и облачные объекты пропускаются.", 14, T.Sub, top: 8));
        if (history.Runs.FirstOrDefault() is { } run) Add(Card(Row("\uE81C", run.Mode, Summary(run), ButtonOf("История", () => Navigate(2)))));
    }

    private async void Start(string label, string[] paths)
    {
        if (cancel != null || paths.Length == 0) return;
        using var source = cancel = new CancellationTokenSource();
        mode = label;
        status = null;
        var currentRules = rules;
        Render();
        Scroll.ScrollToHome();
        try
        {
            var run = await Task.Run(() =>
            {
                using var amsi = new Amsi();
                return Files.Scan(label, paths, new Scanner(amsi, currentRules), source.Token,
                    f => Dispatcher.Invoke(() => Record(f, false)),
                    p => Dispatcher.BeginInvoke(() => { status = p; UpdateStats(); }));
            });
            history.Add(run);
            SaveLog();
            if (run.Found > 0 || !IsVisible) tray?.ShowBalloonTip(4500, label, Summary(run), Forms.ToolTipIcon.Info);
            if (page is 0 or 1) page = 2;
        }
        catch (Exception e) { problem = e.Message; }
        finally { cancel = null; Render(); }
    }
}
