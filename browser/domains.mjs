export function domainsFrom(text) {
  const domains = new Set();
  for (const raw of text.split(/\r?\n/)) {
    const value = raw.trim().toLowerCase();
    if (!value) continue;
    if (!/^[a-z0-9.-]+$/.test(value) || value.length > 253 || !value.includes(".") ||
        value.split(".").some(part => !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) {
      throw new Error("Введите домены латиницей или в Punycode, без протокола и пути.");
    }
    domains.add(value);
    if (domains.size > 1000) throw new Error("Можно добавить до 1000 доменов.");
  }
  return [...domains].sort();
}

export function replacement(domains) {
  const addRules = domains.length ? [{
    id: 2, priority: 1, action: { type: "block" },
    condition: { requestDomains: domains, resourceTypes: ["main_frame", "sub_frame"] }
  }] : [];
  return { removeRuleIds: [2], addRules };
}
