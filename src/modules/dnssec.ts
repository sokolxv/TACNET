import dns from 'dns/promises';
import { DNSSECInfo } from '../types/index.js';

export async function verifyDNSSEC(domain: string): Promise<DNSSECInfo> {
  let hasDNSKEY = false;
  let hasDS = false;

  try {
    const dnskey = await dns.resolve(domain, 'DNSKEY');
    if (dnskey && dnskey.length > 0) {
      hasDNSKEY = true;
    }
  } catch {
    // Ошибки отсутствия записей обрабатываются как false
  }

  try {
    const ds = await dns.resolve(domain, 'DS');
    if (ds && ds.length > 0) {
      hasDS = true;
    }
  } catch {
    // Ошибки отсутствия записей обрабатываются как false
  }

  const enabled = hasDNSKEY || hasDS;

  return {
    enabled,
    hasDNSKEY,
    hasDS,
    status: enabled ? 'SECURE' : 'WARNING',
  };
}