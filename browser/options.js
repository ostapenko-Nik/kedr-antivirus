import { domainsFrom, replacement } from "./domains.mjs";

const api = chrome.declarativeNetRequest;
const field = document.querySelector("#domains");
const save = document.querySelector("#save");
const status = document.querySelector("#status");
try {
  const rules = await api.getDynamicRules();
  const domains = rules.find(r => r.id === 2)?.condition.requestDomains || [];
  field.value = domains.join("\n");
  field.disabled = save.disabled = false;
} catch {
  status.textContent = "Не удалось прочитать правила браузера.";
}

save.addEventListener("click", async () => {
  save.disabled = true;
  try {
    const domains = domainsFrom(field.value);
    await api.updateDynamicRules(replacement(domains));
    field.value = domains.join("\n");
    status.textContent = "Список сохранён. Доменов — " + domains.length;
  } catch (error) {
    status.textContent = error.message;
  } finally {
    save.disabled = false;
  }
});
