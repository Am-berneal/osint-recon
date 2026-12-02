export type TargetType = 'domain' | 'ip' | 'email' | 'username' | 'unknown';

export interface Target {
  id: string; // stable hash of type+value
  type: TargetType;
  value: string;
  createdAt: number;
}

export interface SourceResult<T = unknown> {
  source: string;
  ok: boolean;
  data?: T;
  error?: string;
  durationMs: number;
}

export interface WhoisResult {
  raw: string;
  registrar?: string;
  organization?: string;
  createdDate?: string;
  expiryDate?: string;
  nameServers?: string[];
  dnssec?: string;
}

export interface DnsRecords {
  A?: { address: string; ttl: number }[];
  AAAA?: { address: string; ttl: number }[];
  MX?: { priority: number; exchange: string }[];
  TXT?: string[][];
  NS?: string[];
  CNAME?: string[];
}

export interface SubdomainResult {
  subdomains: string[];
  count: number;
}

export interface HttpFingerprint {
  statusCode?: number;
  server?: string;
  headers: Record<string, string>;
  poweredBy?: string;
  detectedTech: string[];
  finalUrl?: string;
}

export interface GeoIpResult {
  ip: string;
  country?: string;
  regionName?: string;
  city?: string;
  isp?: string;
  org?: string;
  as?: string;
  lat?: number;
  lon?: number;
}

export interface ShodanResult {
  ip: string;
  org?: string;
  os?: string | null;
  ports: number[];
  hostnames: string[];
  vulns?: string[];
}

export interface VirusTotalResult {
  harmless: number;
  malicious: number;
  suspicious: number;
  undetected: number;
  reputation?: number;
}

export interface HibpBreach {
  name: string;
  breachDate: string;
  dataClasses: string[];
}

export interface InvestigationReport {
  target: Target;
  startedAt: number;
  finishedAt: number;
  results: SourceResult[];
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface RiskFlag {
  severity: Severity;
  message: string;
}

export interface RiskSummary {
  severity: Severity;
  headline: string;
  flags: RiskFlag[];
}
