import fs from 'fs/promises';
import path from 'path';
import { ScanResult } from '../types/index.js';

export async function saveReports(results: ScanResult): Promise<{ jsonPath: string; mdPath: string }> {
  const sanitizedTarget = results.target.replace(/[^a-zA-Z0-9]/g, '_');
  const dir = path.join(process.cwd(), 'reports');
  
  await fs.mkdir(dir, { recursive: true });

  const jsonFileName = `report_${sanitizedTarget}.json`;
  const mdFileName = `report_${sanitizedTarget}.md`;

  const jsonPath = path.join(dir, jsonFileName);
  const mdPath = path.join(dir, mdFileName);

  await fs.writeFile(jsonPath, JSON.stringify(results, null, 2), 'utf-8');

  let mdContent = `# TacNet Intel - Tactical Network Intelligence Report\n`;
  mdContent += `**Target System:** \`${results.target}\`  \n`;
  mdContent += `**Observation Timestamp:** ${results.timestamp}  \n\n`;

  if (results.rdap && results.rdap.success) {
    mdContent += `## 📋 Domain Registration Info (RDAP / WHOIS)\n`;
    mdContent += `- **Registrar:** ${results.rdap.registrar}\n`;
    mdContent += `- **Created At:** ${results.rdap.createdDate}\n`;
    mdContent += `- **Expires At:** ${results.rdap.expirationDate}\n`;
    mdContent += `- **Last Updated At:** ${results.rdap.lastUpdatedDate}\n\n`;
  }

  if (results.geoip) {
    mdContent += `## 📍 IP & Geolocation Metadata\n`;
    mdContent += `- **IP Address:** ${results.geoip.query}\n`;
    mdContent += `- **Location:** ${results.geoip.city}, ${results.geoip.regionName}, ${results.geoip.country}\n`;
    mdContent += `- **ISP Provider:** ${results.geoip.isp}\n`;
    mdContent += `- **ASN / Network Group:** ${results.geoip.as}\n\n`;
  }

  if (results.waf) {
    mdContent += `## 🛡️ WAF & CDN Detection\n`;
    mdContent += `- **WAF Active:** ${results.waf.detected ? '🟢 YES' : '🔴 NO (or undetected)'}\n`;
    mdContent += `- **Identified Solution:** ${results.waf.name}\n`;
    if (results.waf.reasons.length > 0) {
      mdContent += `- **Detection Signatures Found:**\n`;
      results.waf.reasons.forEach(r => {
        mdContent += `  - ${r}\n`;
      });
    }
    mdContent += `\n`;
  }

  if (results.dnssec) {
    mdContent += `## 🔒 DNSSEC Security Verification\n`;
    mdContent += `- **DNSSEC Protected:** ${results.dnssec.enabled ? '🟢 YES' : '🔴 NO (Vulnerable to DNS Cache Poisoning)'}\n`;
    mdContent += `- **DNSKEY Record:** ${results.dnssec.hasDNSKEY ? 'Found' : 'Not Found'}\n`;
    mdContent += `- **DS Record:** ${results.dnssec.hasDS ? 'Found' : 'Not Found'}\n\n`;
  }

  if (results.fingerprint && results.fingerprint.detected) {
    mdContent += `## 🛠️ Web Stack Technologies Detected\n`;
    results.fingerprint.technologies.forEach(t => {
      mdContent += `- ${t}\n`;
    });
    mdContent += `\n`;
  }

  if (results.reverseIp && results.reverseIp.success) {
    mdContent += `## 🌐 Neighbors on the same Server (Reverse IP)\n`;
    mdContent += `*Total detected:* **${results.reverseIp.totalCount}** domains.  \n`;
    mdContent += `*Top co-hosted domains:*  \n`;
    results.reverseIp.domains.forEach(d => {
      mdContent += `- \`${d}\`\n`;
    });
    mdContent += `\n`;
  }

  if (results.emailSec) {
    mdContent += `## 📧 Mail Server Security Verification\n`;
    mdContent += `| Policy | Status | Configured Value |\n|---|---|---|\n`;
    const spfStatus = results.emailSec.spfStatus === 'SECURE' ? '🟢 SECURE' : results.emailSec.spfStatus === 'WARNING' ? '🟡 WEAK' : '🔴 MISSING';
    const dmarcStatus = results.emailSec.dmarcStatus === 'SECURE' ? '🟢 SECURE' : results.emailSec.dmarcStatus === 'WARNING' ? '🟡 WEAK' : '🔴 MISSING';
    
    mdContent += `| **SPF** | ${spfStatus} | \`${results.emailSec.spf || 'None'}\` |\n`;
    mdContent += `| **DMARC** | ${dmarcStatus} | \`${results.emailSec.dmarc || 'None'}\` |\n\n`;
  }

  if (results.dns && results.dns.length > 0) {
    mdContent += `## 🌐 DNS Infrastructure\n`;
    mdContent += `| Record Type | Resolved Value |\n|---|---|\n`;
    results.dns.forEach(rec => {
      mdContent += `| ${rec.type} | ${rec.value} |\n`;
    });
    mdContent += `\n`;
  }

  if (results.ssl) {
    mdContent += `## 🔒 SSL/TLS Security Status\n`;
    if (results.ssl.error) {
      mdContent += `⚠️ **Critical SSL Evaluation Error:** ${results.ssl.error}\n\n`;
    } else {
      mdContent += `- **Active / Valid:** ${results.ssl.valid ? 'Yes' : 'No'}\n`;
      mdContent += `- **Trusted Identity:** ${results.ssl.authorized ? 'Yes' : 'No (Untrusted / Self-signed)'}\n`;
      mdContent += `- **Issuer Certificate Authority:** ${results.ssl.issuer}\n`;
      mdContent += `- **Valid From:** ${results.ssl.validFrom}\n`;
      mdContent += `- **Expiration Date:** ${results.ssl.validTo} (${results.ssl.daysRemaining} days left)\n\n`;
    }
  }

  if (results.headers && results.headers.length > 0) {
    mdContent += `## 🛡️ HTTP Security Configuration\n`;
    mdContent += `| HTTP Header Parameter | Assessment Status | Detected Value |\n|---|---|---|\n`;
    results.headers.forEach(h => {
      const statusIcon = h.status === 'SECURE' ? '🟢 SECURE' : h.status === 'WARNING' ? '🟡 WARNING' : '🔴 MISSING';
      mdContent += `| \`${h.name}\` | ${statusIcon} | \`${h.value || 'None'}\` |\n`;
    });
    mdContent += `\n`;
  }

  if (results.crawler) {
    mdContent += `## 🔎 Sensitive Files Crawler\n`;
    mdContent += `- **robots.txt:** ${results.crawler.robotsTxt.exists ? `🟢 Found (${results.crawler.robotsTxt.disallowRulesCount} rules)` : '🔴 Not Found'}\n`;
    if (results.crawler.robotsTxt.interestingPaths.length > 0) {
      mdContent += `  - **Disallowed sensitive paths detected:**\n`;
      results.crawler.robotsTxt.interestingPaths.forEach(p => {
        mdContent += `    - \`${p}\`\n`;
      });
    }
    mdContent += `- **security.txt:** ${results.crawler.securityTxt.exists ? '🟢 Found' : '🔴 Not Found'}\n`;
    if (results.crawler.securityTxt.contacts.length > 0) {
      mdContent += `  - **Listed Security Contacts:**\n`;
      results.crawler.securityTxt.contacts.forEach(c => {
        mdContent += `    - ${c}\n`;
      });
    }
    mdContent += `- **sitemap.xml:** ${results.crawler.sitemapXml.exists ? '🟢 Found' : '🔴 Not Found'}\n\n`;
  }

  if (results.wayback && results.wayback.available) {
    mdContent += `## 🕒 Wayback Machine Archive History\n`;
    mdContent += `- **Oldest Snapshot Date:** ${results.wayback.timestamp}\n`;
    mdContent += `- **Archived Web Link:** [View Web Snapshot](${results.wayback.snapshotUrl})\n\n`;
  }

  if (results.subdomains && results.subdomains.length > 0) {
    mdContent += `## 🔎 Discovered Subdomains (${results.subdomains.length} detected)\n`;
    results.subdomains.forEach(sub => {
      mdContent += `- \`${sub}\`\n`;
    });
    mdContent += `\n`;
  }

  await fs.writeFile(mdPath, mdContent, 'utf-8');

  return { jsonPath, mdPath };
}