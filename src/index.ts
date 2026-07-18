#!/usr/bin/env node
import * as p from '@clack/prompts';
import chalk from 'chalk';
import gradient from 'gradient-string';
import Table from 'cli-table3';

// Модули сбора
import { resolveDNS } from './modules/dns.js';
import { checkSSL } from './modules/ssl.js';
import { analyzeHeaders } from './modules/http.js';
import { fetchGeoIP } from './modules/geoip.js';
import { findSubdomains } from './modules/subdomains.js';
import { analyzeEmailSecurity } from './modules/emailSec.js';
import { detectWAF } from './modules/waf.js';
import { crawlSensitiveFiles } from './modules/crawler.js';
import { fetchWaybackHistory } from './modules/wayback.js';
import { fetchRDAP } from './modules/rdap.js';
import { verifyDNSSEC } from './modules/dnssec.js';
import { lookupReverseIP } from './modules/reverseIp.js';
import { detectTechnologies } from './modules/fingerprint.js';
import { saveReports } from './modules/export.js';
import { ScanResult } from './types/index.js';

const BANNER = `
████████╗ █████╗  ██████╗███╗   ██╗███████╗████████╗
╚══██╔══╝██╔══██╗██╔════╝████╗  ██║██╔════╝╚══██╔══╝
   ██║   ███████║██║     ██╔██╗ ██║█████╗     ██║   
   ██║   ██╔══██║██║     ██║╚██╗██║██╔══╝     ██║   
   ██║   ██║  ██║╚██████╗██║ ╚████║███████╗   ██║   
   ╚═╝   ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═══╝╚══════╝   ╚═╝   
       TACTICAL NETWORK INTELLIGENCE (TACNET INTEL)
`;

function showLogo() {
  console.clear();
  console.log(gradient(['cyan', 'blue'])(BANNER));
  console.log(chalk.blue.dim('═'.repeat(55)));
}

function isValidDomainOrIP(target: string): boolean {
  const domainRegex = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/i;
  const ipRegex = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/;
  return domainRegex.test(target) || ipRegex.test(target);
}

function renderResults(results: ScanResult) {
  console.log('\n' + chalk.cyan.bold('⚡ TACNET INTELLIGENCE RECON REPORT ⚡') + '\n');

  // 1. RDAP / WHOIS
  if (results.rdap) {
    console.log(chalk.bold.yellow('📋 DOMAIN REGISTRATION DATA (RDAP)'));
    if (!results.rdap.success) {
      console.log(chalk.red(`  [!] RDAP Lookup failed: ${results.rdap.error}\n`));
    } else {
      const rdapTable = new Table({
        head: [chalk.cyan('Registration Attribute'), chalk.cyan('Evaluation Value')],
        colWidths: [22, 53],
      });
      rdapTable.push(
        ['Registrar Store', results.rdap.registrar || 'N/A'],
        ['Created Date', results.rdap.createdDate || 'N/A'],
        ['Expiration Date', results.rdap.expirationDate || 'N/A'],
        ['Last Update', results.rdap.lastUpdatedDate || 'N/A']
      );
      console.log(rdapTable.toString() + '\n');
    }
  }

  // 2. GeoIP & Infrastructure
  if (results.geoip) {
    console.log(chalk.bold.yellow('📍 GEOLOCATION & INFRASTRUCTURE'));
    const geoTable = new Table({
      head: [chalk.cyan('Parameter'), chalk.cyan('Evaluation Value')],
      colWidths: [22, 53],
    });
    geoTable.push(
      ['IP Target', results.geoip.query],
      ['Location', `${results.geoip.city}, ${results.geoip.regionName}, ${results.geoip.country}`],
      ['ISP Network', results.geoip.isp],
      ['Organization', results.geoip.org],
      ['Autonomous System', results.geoip.as]
    );
    console.log(geoTable.toString() + '\n');
  }

  // 3. WAF & CDN Detection
  if (results.waf) {
    console.log(chalk.bold.yellow('🛡️ WEB APPLICATION FIREWALL (WAF) STATUS'));
    const wafTable = new Table({
      head: [chalk.cyan('WAF Attribute'), chalk.cyan('Evaluation Value')],
      colWidths: [22, 53],
    });
    wafTable.push(
      ['Detected WAF/CDN', results.waf.detected ? chalk.green(`YES - ${results.waf.name}`) : chalk.yellow('NO / Undetected')],
      ['Signatures Found', results.waf.reasons.join('\n') || 'None']
    );
    console.log(wafTable.toString() + '\n');
  }

  // 4. DNSSEC Verification
  if (results.dnssec) {
    console.log(chalk.bold.yellow('🔒 DNSSEC CRYPTOGRAPHIC PROTECTION'));
    const dnssecTable = new Table({
      head: [chalk.cyan('DNSSEC Attribute'), chalk.cyan('Status Description')],
      colWidths: [22, 53],
    });
    dnssecTable.push(
      ['DNSSEC Active', results.dnssec.enabled ? chalk.green('SECURE (Active)') : chalk.yellow('WARNING (Unprotected)')],
      ['DNSKEY Records', results.dnssec.hasDNSKEY ? chalk.green('Found') : chalk.red('Missing')],
      ['DS Records', results.dnssec.hasDS ? chalk.green('Found') : chalk.red('Missing')]
    );
    console.log(dnssecTable.toString() + '\n');
  }

  // 5. Tech Stack Fingerprint
  if (results.fingerprint) {
    console.log(chalk.bold.yellow('🛠️ DETECTED WEB TECHNOLOGIES (FINGERPRINT)'));
    const techTable = new Table({
      head: [chalk.cyan('Asset Category'), chalk.cyan('Technologies Detected')],
      colWidths: [22, 53],
    });
    techTable.push([
      'Software Stack', 
      results.fingerprint.detected 
        ? results.fingerprint.technologies.join('\n') 
        : chalk.dim('No standard signatures identified')
    ]);
    console.log(techTable.toString() + '\n');
  }

  // 6. Reverse IP Neighbors
  if (results.reverseIp) {
    console.log(chalk.bold.yellow('🌐 CO-HOSTED NEIGHBORS (REVERSE IP)'));
    if (!results.reverseIp.success) {
      console.log(chalk.dim(`  [!] Reverse IP unavailable: ${results.reverseIp.error || 'No neighbors found'}\n`));
    } else {
      const revTable = new Table({
        head: [chalk.cyan('Neighbor domains (Top 30)'), chalk.cyan(`Total co-hosted: ${results.reverseIp.totalCount}`)],
        colWidths: [40, 35],
      });
      const half = Math.ceil(results.reverseIp.domains.length / 2);
      for (let i = 0; i < half; i++) {
        revTable.push([
          results.reverseIp.domains[i] || '',
          results.reverseIp.domains[i + half] || ''
        ]);
      }
      console.log(revTable.toString() + '\n');
    }
  }

  // 7. Email Security (SPF/DMARC)
  if (results.emailSec) {
    console.log(chalk.bold.yellow('📧 EMAIL DEFENSE POLICY (SPOOFING CHECKS)'));
    const emailTable = new Table({
      head: [chalk.cyan('Policy'), chalk.cyan('Status'), chalk.cyan('Value')],
      colWidths: [10, 15, 50],
    });
    
    const formatStatus = (s: 'SECURE' | 'WARNING' | 'MISSING') => {
      if (s === 'SECURE') return chalk.green('SECURE');
      if (s === 'WARNING') return chalk.yellow('WEAK');
      return chalk.red('MISSING');
    };

    emailTable.push(
      ['SPF', formatStatus(results.emailSec.spfStatus), results.emailSec.spf ? results.emailSec.spf.substring(0, 47) + (results.emailSec.spf.length > 47 ? '...' : '') : 'N/A'],
      ['DMARC', formatStatus(results.emailSec.dmarcStatus), results.emailSec.dmarc ? results.emailSec.dmarc.substring(0, 47) + (results.emailSec.dmarc.length > 47 ? '...' : '') : 'N/A']
    );
    console.log(emailTable.toString() + '\n');
  }

  // 8. DNS Records
  if (results.dns && results.dns.length > 0) {
    console.log(chalk.bold.yellow('🌐 RESOLVED DNS RECORDS'));
    const dnsTable = new Table({
      head: [chalk.cyan('Type'), chalk.cyan('Target Resource Value')],
      colWidths: [10, 65],
    });
    results.dns.forEach(rec => {
      dnsTable.push([rec.type, rec.value]);
    });
    console.log(dnsTable.toString() + '\n');
  }

  // 9. SSL/TLS Status
  if (results.ssl) {
    console.log(chalk.bold.yellow('🔒 CRYPTOGRAPHIC TLS/SSL ASSESSMENT'));
    if (results.ssl.error) {
      console.log(chalk.red(`  [!] TLS Handshake Failed: ${results.ssl.error}\n`));
    } else {
      const sslTable = new Table({
        head: [chalk.cyan('Identity Attribute'), chalk.cyan('Status Description')],
        colWidths: [22, 53],
      });
      sslTable.push(
        ['Active / Valid', results.ssl.valid ? chalk.green('✔ Certificate Valid') : chalk.red('✘ Certificate Expired')],
        ['Trusted Root', results.ssl.authorized ? chalk.green('✔ Authorized Issuer') : chalk.yellow('⚠ Untrusted Root Authority')],
        ['Issuer Name', results.ssl.issuer || 'N/A'],
        ['Activation Date', results.ssl.validFrom || 'N/A'],
        ['Expiration Date', results.ssl.validTo || 'N/A'],
        ['Remaining Lifespan', results.ssl.daysRemaining ? `${results.ssl.daysRemaining} Days` : 'N/A']
      );
      console.log(sslTable.toString() + '\n');
    }
  }

  // 10. Security Headers
  if (results.headers && results.headers.length > 0) {
    console.log(chalk.bold.yellow('🛡️ HTTP ENDPOINT DEFENSE ASSESSMENT'));
    const headerTable = new Table({
      head: [chalk.cyan('HTTP Security Header'), chalk.cyan('Defense Status'), chalk.cyan('Configured Value')],
      colWidths: [31, 15, 34],
    });
    results.headers.forEach(h => {
      let statusText = '';
      if (h.status === 'SECURE') statusText = chalk.green('SECURE');
      else if (h.status === 'WARNING') statusText = chalk.yellow('WARNING');
      else statusText = chalk.red('MISSING');

      const truncatedVal = h.value 
        ? (h.value.length > 30 ? h.value.substring(0, 27) + '...' : h.value) 
        : 'N/A';

      headerTable.push([h.name, statusText, truncatedVal]);
    });
    console.log(headerTable.toString() + '\n');
  }

  // 11. File Crawler
  if (results.crawler) {
    console.log(chalk.bold.yellow('🔎 CRAWLER (SENSITIVE SYSTEM FILES)'));
    const crawlerTable = new Table({
      head: [chalk.cyan('System File'), chalk.cyan('Status'), chalk.cyan('Details / Findings')],
      colWidths: [20, 15, 40],
    });
    
    const robotsTxtDetails = results.crawler.robotsTxt.exists 
      ? `Found (${results.crawler.robotsTxt.disallowRulesCount} rules)\nDisallow: ${results.crawler.robotsTxt.interestingPaths.join(', ') || 'none'}` 
      : 'Not Found';

    const securityTxtDetails = results.crawler.securityTxt.exists 
      ? `Found\nContacts: ${results.crawler.securityTxt.contacts.join(', ') || 'none'}` 
      : 'Not Found';

    crawlerTable.push(
      ['robots.txt', results.crawler.robotsTxt.exists ? chalk.green('FOUND') : chalk.red('MISSING'), robotsTxtDetails],
      ['security.txt', results.crawler.securityTxt.exists ? chalk.green('FOUND') : chalk.red('MISSING'), securityTxtDetails],
      ['sitemap.xml', results.crawler.sitemapXml.exists ? chalk.green('FOUND') : chalk.red('MISSING'), 'Used for indexing layout']
    );
    console.log(crawlerTable.toString() + '\n');
  }

  // 12. Wayback Archive
  if (results.wayback) {
    console.log(chalk.bold.yellow('🕒 ARCHIVED RECORD TIMELINE (WAYBACK MACHINE)'));
    if (!results.wayback.available) {
      console.log(chalk.dim('  No historical snapshots found in Archive.org logs.\n'));
    } else {
      const archiveTable = new Table({
        head: [chalk.cyan('Historical Metric'), chalk.cyan('Archived Details')],
        colWidths: [22, 53],
      });
      archiveTable.push(
        ['Oldest Recorded Date', results.wayback.timestamp || 'N/A'],
        ['Wayback Archive URL', results.wayback.snapshotUrl || 'N/A']
      );
      console.log(archiveTable.toString() + '\n');
    }
  }

  // 13. Subdomains
  if (results.subdomains && results.subdomains.length > 0) {
    console.log(chalk.bold.yellow(`🔎 CERTIFICATE TRANSPARENCY SUBDOMAINS (${results.subdomains.length})`));
    const subList = results.subdomains.slice(0, 30);
    subList.forEach(sub => {
      console.log(`  ${chalk.dim('•')} ${chalk.cyan(sub)}`);
    });
    if (results.subdomains.length > 30) {
      console.log(`  ${chalk.dim(`... and ${results.subdomains.length - 30} more (exported to report files)`)}`);
    }
    console.log('');
  }
}

async function main() {
  showLogo();

  p.intro(chalk.bold.cyan('TacNet Intel System Diagnostics Activated'));

  const targetPrompt = await p.text({
    message: 'Enter network target identifier (domain or IP address):',
    placeholder: 'example.com',
    validate(value) {
      if (!value) return 'Operational target is required.';
      if (!isValidDomainOrIP(value)) return 'Enter a valid target format (domain or IP)';
    },
  });

  if (p.isCancel(targetPrompt)) {
    p.cancel('Deployment aborted.');
    process.exit(0);
  }

  const target = targetPrompt.trim();

  const optionsPrompt = await p.multiselect({
    message: 'Select reconnaissance & diagnostic routines to initialize:',
    options: [
      { value: 'rdap', label: 'Domain Registration Audit (RDAP / WHOIS)', hint: 'Owner & Registrar timeline data' },
      { value: 'geoip', label: 'Infrastructure GeoIP & ASN Mapping', hint: 'Evaluates network geographical boundaries' },
      { value: 'waf', label: 'WAF & CDN Security Check', hint: 'Detects defensive reverse proxies (Cloudflare, etc.)' },
      { value: 'emailSec', label: 'Email Security Audit (SPF / DMARC)', hint: 'Scans defensive mail spoofing records' },
      { value: 'dnssec', label: 'DNSSEC Security Verification', hint: 'Checks DNSSEC cryptographic signatures' },
      { value: 'fingerprint', label: 'Technology Fingerprinting (CMS/Server)', hint: 'Identifies software stack, frameworks, CMS' },
      { value: 'reverseIp', label: 'Reverse IP (Server neighbors lookup)', hint: 'Searches for other domains sharing the same IP' },
      { value: 'dns', label: 'DNS Infrastructure Records', hint: 'Passive DNS record lookup' },
      { value: 'ssl', label: 'SSL/TLS Cryptographic Analysis', hint: 'Verifies expiration and certificate integrity' },
      { value: 'headers', label: 'HTTP Defensive Architecture', hint: 'Verifies web-server security headers' },
      { value: 'crawler', label: 'Sensitive Files Crawler', hint: 'Checks robots.txt, security.txt, sitemap.xml' },
      { value: 'wayback', label: 'Wayback History Check (Archive.org)', hint: 'Finds oldest historical snapshot record' },
      { value: 'subdomains', label: 'Passive Subdomain Discovery', hint: 'Parses Certificate Transparency logs' }
    ],
    required: true,
  });

  if (p.isCancel(optionsPrompt)) {
    p.cancel('Deployment aborted.');
    process.exit(0);
  }

  const selected = optionsPrompt as string[];
  const results: ScanResult = {
    target,
    timestamp: new Date().toISOString()
  };

  const s = p.spinner();

  // 1. RDAP WHOIS
  if (selected.includes('rdap')) {
    s.start('Auditing domain registration records (RDAP)...');
    try {
      results.rdap = await fetchRDAP(target);
      s.stop(chalk.green('✔ RDAP record audit finished'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ RDAP retrieval failed: ${err.message}`));
    }
  }

  // 2. GeoIP
  if (selected.includes('geoip')) {
    s.start('Running GeoIP metadata retrieval...');
    try {
      results.geoip = await fetchGeoIP(target);
      s.stop(chalk.green('✔ GeoIP mapping finished'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ GeoIP analysis failed: ${err.message}`));
    }
  }

  // 3. WAF / CDN Detection (DNS + Header Analysis)
  if (selected.includes('waf')) {
    s.start('Inspecting infrastructure for active WAF / CDN presence...');
    try {
      const httpHeaders = selected.includes('headers') ? await analyzeHeaders(target) : [];
      results.waf = await detectWAF(target, httpHeaders);
      s.stop(chalk.green('✔ Defensive barrier check finished'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ WAF inspection failed: ${err.message}`));
    }
  }

  // 4. Email Security (SPF / DMARC)
  if (selected.includes('emailSec')) {
    s.start('Analyzing spoofing defense policies (SPF & DMARC)...');
    try {
      results.emailSec = await analyzeEmailSecurity(target);
      s.stop(chalk.green('✔ Email security policies evaluated'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ Mail security checks failed: ${err.message}`));
    }
  }

  // 5. DNSSEC
  if (selected.includes('dnssec')) {
    s.start('Verifying DNSSEC cryptographic signatures...');
    try {
      results.dnssec = await verifyDNSSEC(target);
      s.stop(chalk.green('✔ DNSSEC verification finished'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ DNSSEC verification failed: ${err.message}`));
    }
  }

  // 6. Technology Fingerprinting
  if (selected.includes('fingerprint')) {
    s.start('Analyzing server technology stack & frameworks...');
    try {
      results.fingerprint = await detectTechnologies(target);
      s.stop(chalk.green('✔ Passive fingerprinting finished'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ Fingerprinting failed: ${err.message}`));
    }
  }

  // 7. Reverse IP Neighbors
  if (selected.includes('reverseIp')) {
    s.start('Scanning for neighboring co-hosted domains (Reverse IP)...');
    try {
      results.reverseIp = await lookupReverseIP(target);
      s.stop(chalk.green('✔ Reverse IP mapping completed'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ Reverse IP lookup failed: ${err.message}`));
    }
  }

  // 8. DNS
  if (selected.includes('dns')) {
    s.start('Resolving authoritative DNS records...');
    try {
      results.dns = await resolveDNS(target);
      s.stop(chalk.green('✔ DNS evaluation completed'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ DNS resolution failed: ${err.message}`));
    }
  }

  // 9. SSL/TLS
  if (selected.includes('ssl')) {
    s.start('Initiating secure TLS handshake scan...');
    try {
      results.ssl = await checkSSL(target);
      s.stop(chalk.green('✔ Cryptographic check completed'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ Cryptographic handshake failed: ${err.message}`));
    }
  }

  // 10. HTTP Headers
  if (selected.includes('headers')) {
    s.start('Analyzing defensive HTTP response policies...');
    try {
      results.headers = await analyzeHeaders(target);
      s.stop(chalk.green('✔ HTTP server configuration evaluated'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ HTTP configuration analysis failed: ${err.message}`));
    }
  }

  // 11. Sensitive Files Crawler
  if (selected.includes('crawler')) {
    s.start('Crawling sensitive endpoints (robots, sitemap, security.txt)...');
    try {
      results.crawler = await crawlSensitiveFiles(target);
      s.stop(chalk.green('✔ Crawler routines finished'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ Directory crawling failed: ${err.message}`));
    }
  }

  // 12. Wayback History
  if (selected.includes('wayback')) {
    s.start('Tracing historical domain records in Web Archive logs...');
    try {
      results.wayback = await fetchWaybackHistory(target);
      s.stop(chalk.green('✔ Historical archives mapped'));
    } catch (err: any) {
      s.stop(chalk.red(`✖ Archive scanning failed: ${err.message}`));
    }
  }

  // 13. Subdomain discovery
  if (selected.includes('subdomains')) {
    s.start('Retrieving public subdomains from Certificate Transparency logs...');
    try {
      results.subdomains = await findSubdomains(target);
      s.stop(chalk.green(`✔ Passive subdomain mapping completed (${results.subdomains.length} found)`));
    } catch (err: any) {
      s.stop(chalk.red(`✖ Certificate parsing failed: ${err.message}`));
    }
  }

  // Отображаем результаты в терминале
  renderResults(results);

  // Спрашиваем про экспорт отчета
  const exportPrompt = await p.confirm({
    message: 'Generate local reports for physical archiving?',
    initialValue: true,
  });

  if (!p.isCancel(exportPrompt) && exportPrompt) {
    s.start('Exporting digital assets...');
    try {
      const paths = await saveReports(results);
      s.stop(chalk.green('✔ Export complete. Digital assets secured.'));
      p.note(
        `${chalk.bold('Markdown Format:')} ${chalk.cyan(paths.mdPath)}\n${chalk.bold('JSON Format:')}     ${chalk.cyan(paths.jsonPath)}`,
        'Archival Paths'
      );
    } catch (err: any) {
      s.stop(chalk.red(`✖ Asset export failed: ${err.message}`));
    }
  }

  p.outro(chalk.bold.cyan('Tactical Network Intelligence evaluation complete. Over and out.'));
}

main().catch(err => {
  console.error(chalk.red(`Critical error: ${err.message}`));
  process.exit(1);
});