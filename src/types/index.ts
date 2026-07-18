export interface DNSRecord {
  type: string;
  value: string;
}

export interface SSLInfo {
  valid: boolean;
  authorized: boolean;
  error?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  subject?: string;
  issuer?: string;
  serialNumber?: string;
}

export interface SecurityHeader {
  name: string;
  value: string | null;
  status: 'SECURE' | 'WARNING' | 'MISSING';
  description: string;
}

export interface GeoIPInfo {
  query: string;
  status: string;
  country: string;
  countryCode: string;
  regionName: string;
  city: string;
  zip: string;
  lat: number;
  lon: number;
  timezone: string;
  isp: string;
  org: string;
  as: string;
}

export interface EmailSecurityInfo {
  spf: string | null;
  spfStatus: 'SECURE' | 'WARNING' | 'MISSING';
  dmarc: string | null;
  dmarcStatus: 'SECURE' | 'WARNING' | 'MISSING';
}

export interface WAFInfo {
  detected: boolean;
  name: string;
  reasons: string[];
}

export interface CrawlerInfo {
  robotsTxt: {
    exists: boolean;
    disallowRulesCount: number;
    interestingPaths: string[];
  };
  securityTxt: {
    exists: boolean;
    contacts: string[];
  };
  sitemapXml: {
    exists: boolean;
  };
}

export interface WaybackInfo {
  available: boolean;
  snapshotUrl?: string;
  timestamp?: string;
}

export interface RDAPInfo {
  success: boolean;
  createdDate?: string;
  expirationDate?: string;
  lastUpdatedDate?: string;
  registrar?: string;
  error?: string;
}

export interface DNSSECInfo {
  enabled: boolean;
  hasDNSKEY: boolean;
  hasDS: boolean;
  status: 'SECURE' | 'WARNING';
}

export interface ReverseIPInfo {
  success: boolean;
  domains: string[];
  totalCount?: number;
  error?: string;
}

export interface FingerprintInfo {
  detected: boolean;
  technologies: string[];
}

export interface ScanResult {
  target: string;
  timestamp: string;
  dns?: DNSRecord[];
  ssl?: SSLInfo;
  headers?: SecurityHeader[];
  geoip?: GeoIPInfo;
  subdomains?: string[];
  emailSec?: EmailSecurityInfo;
  waf?: WAFInfo;
  crawler?: CrawlerInfo;
  wayback?: WaybackInfo;
  rdap?: RDAPInfo;
  dnssec?: DNSSECInfo;
  reverseIp?: ReverseIPInfo;
  fingerprint?: FingerprintInfo;
}