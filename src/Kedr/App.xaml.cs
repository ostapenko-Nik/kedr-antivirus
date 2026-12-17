using System.Threading;
using System.Windows;

namespace Kedr;

public partial class App : Application
{
    private Mutex? singleton;

    protected override void OnStartup(StartupEventArgs e)
    {
        singleton = new Mutex(true, @"Local\KedrAntivirus-9239cba2-9c48-4eb0-828f-86cd74cd9f87", out var first);
        if (!first)
        {
            MessageBox.Show("Кедр уже запущен. Откройте его из области уведомлений.", "Кедр");
            Shutdown();
            return;
        }
        base.OnStartup(e);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        singleton?.Dispose();
        base.OnExit(e);
    }
}
