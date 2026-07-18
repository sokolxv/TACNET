import { WaybackInfo } from '../types/index.js';

export async function fetchWaybackHistory(domain: string): Promise<WaybackInfo> {
  const url = `https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`;
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(6000) });
    if (!response.ok) {
      return { available: false };
    }

    const data = (await response.json()) as any;
    const snapshot = data.archived_snapshots?.closest;

    if (snapshot && snapshot.available) {
      const rawTs = snapshot.timestamp;
      let readableDate = 'Unknown Date';
      if (rawTs && rawTs.length >= 8) {
        const year = rawTs.substring(0, 4);
        const month = rawTs.substring(4, 6);
        const day = rawTs.substring(6, 8);
        readableDate = `${day}.${month}.${year}`;
      }

      return {
        available: true,
        snapshotUrl: snapshot.url,
        timestamp: readableDate,
      };
    }
  } catch {}

  return { available: false };
}