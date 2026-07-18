import { ReverseIPInfo } from '../types/index.js';

export async function lookupReverseIP(target: string): Promise<ReverseIPInfo> {
  const url = `https://api.hackertarget.com/reverseiplookup/?q=${encodeURIComponent(target)}`;
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(8000) });
    if (!response.ok) {
      return { success: false, domains: [], error: `Server returned status ${response.status}` };
    }

    const text = await response.text();
    if (text.includes('error') || text.includes('API count exceeded') || text.includes('No records found')) {
      return { success: false, domains: [], error: text.trim() };
    }

    const domains = text.split('\n')
      .map(line => line.trim())
      .filter(line => line.length > 0 && !line.includes(' '));

    return {
      success: domains.length > 0,
      domains: domains.slice(0, 30), // Выводим топ-30 результатов в целях читаемости
      totalCount: domains.length,
    };
  } catch (err: any) {
    return { success: false, domains: [], error: err.message };
  }
}