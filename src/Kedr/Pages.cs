using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Kedr.Core;
using Microsoft.Win32;

namespace Kedr;

public partial class MainWindow
{
    private void Log()
    {
        if (history.Runs.FirstOrDefault() is { } last)
        {
            Add(Card(Row("\uE81C", last.Mode + (last.Canceled ? " · Остановлена" :
                last.Checked == 0 ? " · Нет проверенных файлов" : " · Завершена"), Summary(last))));
        }
        Section($"Обнаружения  ·  {history.Alerts.Count}");
        if (history.Alerts.Count == 0)
            Add(Text("Журнал обнаружений пуст.", 14, T.Sub, top: 10));
        foreach (var alert in history.Alerts.Skip(20 * historyPage).Take(20))
        {
            var info = Text(Display(alert.Path), 13, T.Sub, top: 6);
            var hash = Text(alert.Hash, 12, T.Sub, top: 5);
            hash.FontFamily = new FontFamily("Consolas");
            var detail = Stack(Text(alert.Reason, 15, alert.Risk == Risk.Test ? T.Green : T.Warn, true),
                Text($"{alert.Time.LocalDateTime:dd.MM.yyyy  HH:mm:ss}", 12, T.Sub, top: 4), info, hash);
            var isolate = ButtonOf("В карантин", () =>
            {
                if (!Ask("Поместить файл в зашифрованный карантин? Исходный файл будет удалён после сверки копии. Сохраняется только основной поток данных.\n\n" + Display(alert.Path))) return;
                storage.Vault.Isolate(alert);
                Navigate(5);
            });
            Add(Card(Pair(detail, isolate)));
        }
        if (history.Alerts.Count > 20)
        {
            var older = ButtonOf("Ранее", () => { historyPage++; Scroll.ScrollToHome(); Render(); });
            var newer = ButtonOf("Новее", () => { historyPage--; Scroll.ScrollToHome(); Render(); });
            older.IsEnabled = (historyPage + 1) * 20 < history.Alerts.Count;
            newer.IsEnabled = historyPage > 0;
            Add(Pair(newer, older));
        }
        if (history.Runs.Count > 1)
        {
            Section("Предыдущие проверки");
            foreach (var r in history.Runs.Skip(1)) Add(Card(Row("\uE81C", r.Mode, Summary(r))));
        }
        if (history.Runs.Count + history.Alerts.Count == 0) return;
        Add(Card(Row("\uE74D", "Очистить журнал", "Карантин и файлы останутся на месте.",
            ButtonOf("Очистить", () =>
            {
                if (!Ask("Удалить локальные записи всех проверок и обнаружений?")) return;
                storage.Write("history.json", new History());
                history = new();
                Navigate(2);
            }))));
    }

    private void Guard()
    {
        Add(Text("Мониторинг работает, пока Кедр открыт или свёрнут в область уведомлений.", 14, T.Sub, top: 8));
        Section("Защита браузера");
        Add(Card(Row("\uE774", "Загрузки браузеров", "Новые и изменённые файлы в выбранной папке. Адреса сайтов и трафик не анализируются.",
            Switch(settings.Downloads, "Загрузки браузеров", () => Change(() => settings.Downloads = !settings.Downloads, true)))));
        Add(Card(Row("\uE71B", "Расширение Chrome и Edge", "Отдельный фильтр HTTP-загрузок и ваш список заблокированных доменов.",
            ButtonOf("Как установить", () => Launch("https://github.com/ostapenko-Nik/kedr-antivirus/tree/main/browser")))));
        Add(Card(Row("\uE8B7", protection?.DownloadsActive == true ? "Папка под наблюдением" : "Наблюдение неактивно",
            Display(settings.DownloadPath), ButtonOf("Изменить", () =>
            {
                var picker = new OpenFolderDialog();
                if (picker.ShowDialog(this) != true) return;
                Files.RequireLocal(picker.FolderName);
                Change(() => settings.Folder = picker.FolderName, true);
            }))));
        Section("Защита приложений");
        Add(Card(Row("\uECAA", "Запуск программ", "Каждые 2 секунды проверяются новые процессы вашего сеанса. Кедр сканирует файл программы после запуска и сообщает о находках.",
            Switch(settings.Apps, "Приложения", () => Change(() => settings.Apps = !settings.Apps, true)))));
        backgroundStats = Text("", 14, T.Green, true, 18);
        Add(backgroundStats);
        Add(Text("Быстро завершившиеся процессы могут быть пропущены. Оставьте основную антивирусную защиту Windows включённой.", 14, T.Sub, top: 10));
        Add(Card(Row("\uEA18", "Безопасность Windows", "Проверьте SmartScreen, антивирус и брандмауэр.",
            ButtonOf("Открыть", () => Launch("windowsdefender:")))));
    }

    private static void Launch(string uri) => Process.Start(new ProcessStartInfo(uri) { UseShellExecute = true });

    private void Audit()
    {
        Add(Text("Проверка настроек защиты и отсутствующих обновлений безопасности по локальному кэшу Windows. Поиск новых уязвимостей и проверка всех сторонних программ не выполняются.", 14, T.Sub, top: 10));
        var check = ButtonOf(runningAudit ? "Проверяю…" : "Запустить аудит", RunAudit, true);
        check.IsEnabled = !runningAudit;
        check.HorizontalAlignment = HorizontalAlignment.Left;
        check.Margin = new Thickness(0, 18, 0, 6);
        Add(check);
        if (audit != null)
            foreach (var item in audit)
                Add(Card(Row(item.Good == true ? "\uE73E" : "\uE7BA", item.Name, item.Detail,
                    Text(item.Good switch { true => "В порядке", false => "Проверьте", _ => "Нет данных" },
                        13, item.Good == true ? T.Green : T.Warn, true), item.Good == true ? T.Green : T.Warn)));
        Section("Параметры Windows");
        Add(Card(Pair(ButtonOf("Безопасность Windows", () => Launch("windowsdefender:")),
            ButtonOf("Центр обновления", () => Launch("ms-settings:windowsupdate")))));
    }

    private async void RunAudit()
    {
        runningAudit = true;
        audit = null;
        Render();
        try { audit = await Task.Run(Health.Audit); }
        catch (Exception e) { problem = e.Message; }
        finally { runningAudit = false; Render(); }
    }

    private void Quarantine()
    {
        Add(Text("Файлы зашифрованы для текущей учётной записи Windows. Восстанавливайте только проверенные файлы. Копия получает окончание .restored и не перезаписывает существующие файлы.", 14, T.Sub, top: 8));
        string[] items;
        try { items = storage.Vault.List().ToArray(); }
        catch (Exception e) { Add(Text(e.Message, 14, T.Warn, top: 14)); return; }
        if (items.Length == 0) Add(Card(Row("\uE72E", "Карантин пуст", "Поместить найденный файл в карантин можно из истории.")));
        foreach (var id in items)
        {
            var view = ButtonOf("Сведения", () =>
            {
                var item = Vault.Read(id);
                MessageBox.Show(this, Display(item.Path) + "\n\nSHA-256\n" + item.Hash, "Карантин");
            });
            var restore = ButtonOf("Сохранить копию", () =>
            {
                if (!Ask("Файл может быть опасен. Сохранить его копию с расширением .restored?")) return;
                var picker = new OpenFolderDialog();
                if (picker.ShowDialog(this) == true)
                    MessageBox.Show(this, Display(Vault.Restore(id, picker.FolderName)), "Копия сохранена");
            });
            restore.Margin = new Thickness(8, 0, 8, 0);
            var delete = ButtonOf("Удалить", () =>
            {
                if (!Ask("Безвозвратно удалить этот объект из карантина?")) return;
                File.Delete(id);
                Render();
            });
            Add(Card(Stack(Text($"Объект от {File.GetCreationTime(id):dd.MM.yyyy  HH:mm:ss}", 15, bold: true),
                Text(Path.GetFileName(id), 12, T.Sub, top: 6), new Border { Height = 12 }, Line(view, restore, delete))));
        }
    }

    private void Options()
    {
        Section("Оформление");
        var list = Line();
        for (int i = 0; i < Themes.Length; i++)
        {
            int selected = i;
            var theme = Themes[i];
            var b = ButtonOf(theme.Name + (settings.Theme == i ? "   ✓" : ""),
                () => Change(() => settings.Theme = selected));
            b.Background = ColorOf(theme.Canvas);
            b.Foreground = ColorOf(theme.Ink);
            b.BorderBrush = ColorOf(settings.Theme == i ? T.Green : T.Edge);
            b.Margin = new Thickness(0, 0, 10, 0);
            list.Children.Add(b);
        }
        Add(Card(list));
        Add(Card(Row("\uE73F", "Оставаться в области уведомлений", "При закрытии окна фоновые проверки продолжатся. Для завершения выберите «Выйти» в меню значка.",
            Switch(settings.Tray, "Сворачивать в трей", () => Change(() => settings.Tray = !settings.Tray)))));
        Section("Правила обнаружения");
        Add(Card(Row("\uE8F1", $"Локальные хеши SHA-256  ·  {rules.Count:N0}", "Текстовый файл, один хеш на строку. Импорт заменяет базу, источник должен быть доверенным.",
            ButtonOf("Импортировать", () =>
            {
                var pick = new OpenFileDialog { Filter = "База SHA-256|*.txt;*.sha256|Все файлы|*.*" };
                if (pick.ShowDialog(this) != true || !Ask("Заменить текущую базу SHA-256 выбранным файлом?")) return;
                storage.Import(pick.FileName);
                rules = new Rules(File.ReadLines(storage.RuleFile));
                Restart();
            }))));
        Add(Text("Сигнатуры системного антивируса обновляются средствами его поставщика. Содержимое файлов передаётся локальному провайдеру AMSI, у которого могут быть включены облачные функции.", 14, T.Sub, top: 12));
        Section("О проекте");
        Add(Card(Row("\uE943", "Кедр 0.1.0  ·  Windows x64", "Открытый код по лицензии MIT. Журнал, настройки и карантин хранятся в %LOCALAPPDATA%\\Kedr.",
            ButtonOf("GitHub  ↗", () => Launch("https://github.com/ostapenko-Nik/kedr-antivirus")))));
    }

#if DEBUG
    // Render the actual WPF tree for local layout checks without reading any personal history.
    private void Preview()
    {
        providerReady = true;
        var output = Directory.CreateDirectory(Path.Combine(Environment.CurrentDirectory, "artifacts", "preview"));
        using var watcher = protection = new Protection(rules, output.FullName, true, _ => {}, _ => {});
        settings.Folder = output.FullName;
        for (int i = 0; i < 9; i++)
        {
            settings.Theme = Math.Max(0, i - 6);
            Navigate(i < 7 ? i : 0);
            Frame.UpdateLayout();
            var bmp = new System.Windows.Media.Imaging.RenderTargetBitmap(
                (int)Frame.ActualWidth, (int)Frame.ActualHeight, 96, 96, PixelFormats.Pbgra32);
            bmp.Render(Frame);
            var png = new System.Windows.Media.Imaging.PngBitmapEncoder();
            png.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bmp));
            using var stream = File.Create(Path.Combine(output.FullName, $"{i}.png"));
            png.Save(stream);
        }
        Application.Current.Shutdown();
    }
#endif
}
