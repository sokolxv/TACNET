import dns from 'dns/promises';
import { WAFInfo } from '../types/index.js';

export async function detectWAF(domain: string, headers: { name: string; value: string | null }[] = []): Promise<WAFInfo> {
  let detected = false;
  let wafName = 'None / Undetected';
  const reasons: string[] = [];

  try {
    const nsRecords = await dns.resolveNs(domain);
    for (const ns of nsRecords) {
      const lowerNs = ns.toLowerCase();
      if (lowerNs.includes('cloudflare.com')) {
        detected = true;
        wafName = 'Cloudflare WAF / CDN';
        reasons.push(`DNS points to Cloudflare nameserver: ${ns}`);
        break;
      }
      if (lowerNs.includes('awsdns')) {
        detected = true;
        wafName = 'Amazon Route 53 DNS (potential AWS Shield/WAF)';
        reasons.push('DNS managed by AWS Cloud infrastructure');
      }
    }
  } catch {}

  if (!detected && headers.length > 0) {
    for (const h of headers) {
      const name = h.name.toLowerCase();
      const val = h.value ? h.value.toLowerCase() : '';

      if (name === 'server' && val.includes('cloudflare')) {
        detected = true;
        wafName = 'Cloudflare CDN';
        reasons.push('HTTP response server signature matches Cloudflare');
      } else if (name === 'cf-ray') {
        detected = true;
        wafName = 'Cloudflare Security Proxy';
        reasons.push('Cloudflare CF-Ray tracker header found');
      } else if (name.includes('sucuri') || val.includes('sucuri')) {
        detected = true;
        wafName = 'Sucuri WAF';
        reasons.push('Sucuri firewall signature found in headers');
      } else if (name === 'server' && val.includes('cloudfront')) {
        detected = true;
        wafName = 'Amazon CloudFront CDN';
        reasons.push('AWS CloudFront server signature detected');
      } else if (name === 'x-amz-cf-id') {
        detected = true;
        wafName = 'AWS CloudFront WAF';
        reasons.push('AWS CloudFront request tracking ID detected');
      } else if (name === 'server' && val.includes('akamai')) {
        detected = true;
        wafName = 'Akamai Intelligent Platform';
        reasons.push('Akamai server headers detected');
      }
    }
  }

  return { detected, name: wafName, reasons };
}