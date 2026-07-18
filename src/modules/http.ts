import { SecurityHeader } from '../types/index.js';

export async function analyzeHeaders(domain: string): Promise<SecurityHeader[]> {
  const url = domain.startsWith('http') ? domain : `https://${domain}`;
  const targetHeaders: { name: string; desc: string }[] = [
    { name: 'Strict-Transport-Security', desc: 'Enforces HTTPS connections' },
    { name: 'Content-Security-Policy', desc: 'Prevents XSS/resource injection' },
    { name: 'X-Frame-Options', desc: 'Protects against clickjacking' },
    { name: 'X-Content-Type-Options', desc: 'Prevents MIME-type sniffing' },
    { name: 'Referrer-Policy', desc: 'Controls referrer leak limits' },
    { name: 'Permissions-Policy', desc: 'Blocks browser hardware APIs access' }
  ];

  try {
    const response = await fetch(url, { method: 'HEAD', signal: AbortSignal.timeout(6000) });
    const headers = response.headers;

    return targetHeaders.map(h => {
      const value = headers.get(h.name.toLowerCase());
      let status: 'SECURE' | 'WARNING' | 'MISSING' = 'SECURE';

      if (!value) {
        status = 'MISSING';
      } else if (h.name === 'Strict-Transport-Security' && !value.includes('max-age')) {
        status = 'WARNING';
      }

      return {
        name: h.name,
        value,
        status,
        description: h.desc
      };
    });
  } catch (err: any) {
    if (url.startsWith('https://')) {
      return analyzeHeaders(domain.replace('https://', 'http://'));
    }
    throw new Error(`Connection failed: ${err.message}`);
  }
}