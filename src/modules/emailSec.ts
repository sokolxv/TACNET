import dns from 'dns/promises';
import { EmailSecurityInfo } from '../types/index.js';

export async function analyzeEmailSecurity(domain: string): Promise<EmailSecurityInfo> {
  let spf: string | null = null;
  let spfStatus: 'SECURE' | 'WARNING' | 'MISSING' = 'MISSING';
  let dmarc: string | null = null;
  let dmarcStatus: 'SECURE' | 'WARNING' | 'MISSING' = 'MISSING';

  try {
    const txtRecords = await dns.resolveTxt(domain);
    for (const record of txtRecords) {
      const fullRecord = record.join(' ');
      if (fullRecord.toLowerCase().startsWith('v=spf1')) {
        spf = fullRecord;
        if (fullRecord.includes('-all')) {
          spfStatus = 'SECURE';
        } else {
          spfStatus = 'WARNING';
        }
        break;
      }
    }
  } catch {}

  try {
    const dmarcRecords = await dns.resolveTxt(`_dmarc.${domain}`);
    for (const record of dmarcRecords) {
      const fullRecord = record.join(' ');
      if (fullRecord.toLowerCase().startsWith('v=dmarc1')) {
        dmarc = fullRecord;
        if (fullRecord.includes('p=reject') || fullRecord.includes('p=quarantine')) {
          dmarcStatus = 'SECURE';
        } else {
          dmarcStatus = 'WARNING';
        }
        break;
      }
    }
  } catch {}

  return { spf, spfStatus, dmarc, dmarcStatus };
}