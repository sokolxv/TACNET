import dns from 'dns/promises';
import { DNSRecord } from '../types/index.js';

export async function resolveDNS(domain: string): Promise<DNSRecord[]> {
  const records: DNSRecord[] = [];
  const types = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME'] as const;

  for (const type of types) {
    try {
      switch (type) {
        case 'A': {
          const ips = await dns.resolve4(domain);
          ips.forEach(ip => records.push({ type, value: ip }));
          break;
        }
        case 'AAAA': {
          const ips = await dns.resolve6(domain);
          ips.forEach(ip => records.push({ type, value: ip }));
          break;
        }
        case 'MX': {
          const mxs = await dns.resolveMx(domain);
          mxs.forEach(mx => records.push({ type, value: `${mx.exchange} (Priority: ${mx.priority})` }));
          break;
        }
        case 'TXT': {
          const txts = await dns.resolveTxt(domain);
          txts.forEach(txt => records.push({ type, value: txt.join(' ') }));
          break;
        }
        case 'NS': {
          const nss = await dns.resolveNs(domain);
          nss.forEach(ns => records.push({ type, value: ns }));
          break;
        }
        case 'CNAME': {
          const cnames = await dns.resolveCname(domain);
          cnames.forEach(cname => records.push({ type, value: cname }));
          break;
        }
      }
    } catch {
      // Игнорируем отсутствие записей конкретного типа
    }
  }

  return records;
}