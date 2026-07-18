import { CrawlerInfo } from '../types/index.js';

export async function crawlSensitiveFiles(domain: string): Promise<CrawlerInfo> {
  const baseUrl = domain.startsWith('http') ? domain : `https://${domain}`;
  const result: CrawlerInfo = {
    robotsTxt: { exists: false, disallowRulesCount: 0, interestingPaths: [] },
    securityTxt: { exists: false, contacts: [] },
    sitemapXml: { exists: false }
  };

  try {
    const res = await fetch(`${baseUrl}/robots.txt`, { signal: AbortSignal.timeout(5000) });
    if (res.ok) {
      result.robotsTxt.exists = true;
      const text = await res.text();
      const lines = text.split('\n');
      const criticalKeywords = ['admin', 'backup', 'config', 'wp-admin', 'secret', 'db', 'private', 'api', 'dev', 'sql', 'dump'];

      for (const line of lines) {
        const trimmed = line.trim();
        if (trimmed.toLowerCase().startsWith('disallow:')) {
          result.robotsTxt.disallowRulesCount++;
          const path = trimmed.split(':')[1]?.trim();
          if (path) {
            const hasKeyword = criticalKeywords.some(keyword => path.toLowerCase().includes(keyword));
            if (hasKeyword && result.robotsTxt.interestingPaths.length < 10) {
              result.robotsTxt.interestingPaths.push(path);
            }
          }
        }
      }
    }
  } catch {}

  try {
    let res = await fetch(`${baseUrl}/.well-known/security.txt`, { signal: AbortSignal.timeout(5000) });
    if (!res.ok) {
      res = await fetch(`${baseUrl}/security.txt`, { signal: AbortSignal.timeout(5000) });
    }

    if (res.ok) {
      result.securityTxt.exists = true;
      const text = await res.text();
      const lines = text.split('\n');
      for (const line of lines) {
        const trimmed = line.trim();
        if (trimmed.toLowerCase().startsWith('contact:')) {
          const contactVal = trimmed.split(':')[1]?.trim();
          if (contactVal) result.securityTxt.contacts.push(contactVal);
        }
      }
    }
  } catch {}

  try {
    const res = await fetch(`${baseUrl}/sitemap.xml`, { method: 'HEAD', signal: AbortSignal.timeout(5000) });
    if (res.ok) {
      result.sitemapXml.exists = true;
    }
  } catch {}

  return result;
}