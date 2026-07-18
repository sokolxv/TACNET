export async function findSubdomains(domain: string): Promise<string[]> {
  const url = `https://crt.sh/?q=%.${encodeURIComponent(domain)}&output=json`;
  
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(10000) });
    if (!response.ok) {
      return [];
    }

    const rawData = (await response.json()) as Array<{ common_name: string; name_value: string }>;
    const subdomainsSet = new Set<string>();

    for (const item of rawData) {
      const names = item.name_value.split('\n');
      for (const name of names) {
        const cleanName = name.replace('*.', '').trim().toLowerCase();
        if (cleanName.endsWith(domain) && cleanName !== domain) {
          subdomainsSet.add(cleanName);
        }
      }
    }

    return Array.from(subdomainsSet).sort();
  } catch {
    return [];
  }
}