namespace Kedr.Core;

public record Check(string Name, bool? Good, string Detail);

public static class Health
{
    private static dynamic Com(string type) => Activator.CreateInstance(Type.GetTypeFromProgID(type, true)!)!;

    public static List<Check> Audit()
    {
        List<Check> results = [];
        try
        {
            dynamic service = Com("WbemScripting.SWbemLocator").ConnectServer(".", @"root\Microsoft\Windows\Defender");
            foreach (dynamic item in service.ExecQuery("SELECT * FROM MSFT_MpComputerStatus"))
            {
                bool enabled = item.AntivirusEnabled && item.RealTimeProtectionEnabled;
                results.Add(new("Microsoft Defender", enabled, enabled
                    ? "Защита в реальном времени включена." : "Проверьте, работает ли другой антивирус."));
                int age = Convert.ToInt32(item.AntivirusSignatureAge);
                results.Add(new("Базы Defender", age is >= 0 and <= 3,
                    $"Версия {item.AntivirusSignatureVersion} · дней с обновления — {age}"));
                break;
            }
        }
        catch (Exception) { /* Missing provider or access denied is distinct from a pass. */ }
        if (results.Count < 2)
            results.Add(new("Состояние Defender", null, "Не удалось получить все данные Defender."));

        try
        {
            dynamic policy = Com("HNetCfg.FwPolicy2");
            int active = policy.CurrentProfileTypes;
            var profiles = new[] { 1, 2, 4 }.Where(x => (active & x) != 0).ToArray();
            if (profiles.Length == 0) throw new InvalidOperationException();
            bool on = profiles.All(p => (bool)policy.FirewallEnabled[p]);
            results.Add(new("Брандмауэр Windows", on, on ? "Включён для всех активных профилей."
                : "Выключен хотя бы для одного активного профиля."));
        }
        catch (Exception) { results.Add(new("Брандмауэр Windows", null, "Состояние неизвестно.")); }

        try
        {
            dynamic searcher = Com("Microsoft.Update.Session").CreateUpdateSearcher();
            searcher.Online = false;
            dynamic result = searcher.Search("IsInstalled=0 and Type='Software'");
            if ((int)result.ResultCode != 2) throw new InvalidOperationException();
            List<string> pending = [];
            foreach (dynamic update in result.Updates)
            {
                bool security = !string.IsNullOrEmpty((string?)update.MsrcSeverity);
                foreach (dynamic category in update.Categories)
                    security |= string.Equals((string)category.CategoryID, "0fa1201d-4330-4fa8-8ae9-b877473b6441",
                        StringComparison.OrdinalIgnoreCase);
                if (security) pending.Add((string)update.Title);
            }
            results.Add(new("Обновления безопасности", pending.Count == 0, pending.Count == 0
                ? "В кэше Windows Update нет ожидающих обновлений безопасности."
                : $"Ожидают установки — {pending.Count}. " + string.Join(" • ", pending.Take(3))));
        }
        catch (Exception) { results.Add(new("Обновления безопасности", null, "Кэш Windows Update недоступен.")); }
        return results;
    }
}
