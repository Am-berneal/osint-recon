import {
  InvestigationReport,
  RiskFlag,
  RiskSummary,
  Severity,
  WhoisResult,
  HttpFingerprint,
  ShodanResult,
  VirusTotalResult,
  SubdomainResult,
  HibpBreach,
} from '../types';

const SEVERITY_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const SENSITIVE_SUBDOMAIN_WORDS = ['admin', 'staging', 'dev', 'test', 'internal', 'vpn', 'backup', 'db', 'jenkins'];

export function whoisFlags(whois: WhoisResult): RiskFlag[] {
  const flags: RiskFlag[] = [];
  if (!whois.dnssec || /unsigned|no\b/i.test(whois.dnssec)) {
    flags.push({ severity: 'low', message: 'DNSSEC is unsigned' });
  }
  if (whois.expiryDate) {
    const days = (new Date(whois.expiryDate).getTime() - Date.now()) / 86_400_000;
    if (!Number.isNaN(days) && days >= 0 && days < 30) {
      flags.push({ severity: 'medium', message: `Registration expires in ${Math.round(days)} days` });
    }
  }
  return flags;
}

export function httpFlags(http: HttpFingerprint): RiskFlag[] {
  const flags: RiskFlag[] = [];
  const headers = Object.fromEntries(Object.entries(http.headers).map(([k, v]) => [k.toLowerCase(), v]));
  if (!headers['content-security-policy']) {
    flags.push({ severity: 'medium', message: 'Missing Content-Security-Policy header' });
  }
  if (!headers['strict-transport-security']) {
    flags.push({ severity: 'medium', message: 'Missing HSTS (Strict-Transport-Security) header' });
  }
  if (headers['server'] && /\d/.test(headers['server'])) {
    flags.push({ severity: 'low', message: `Server header discloses version: "${headers['server']}"` });
  }
  if (headers['x-powered-by']) {
    flags.push({ severity: 'low', message: `X-Powered-By discloses stack: "${headers['x-powered-by']}"` });
  }
  return flags;
}

export function subdomainFlags(subdomains: SubdomainResult): RiskFlag[] {
  const flags: RiskFlag[] = [];
  const sensitive = subdomains.subdomains.filter((s) => SENSITIVE_SUBDOMAIN_WORDS.some((word) => s.includes(word)));
  if (sensitive.length > 0) {
    flags.push({
      severity: 'high',
      message: `${sensitive.length} subdomain(s) look sensitive: ${sensitive.slice(0, 3).join(', ')}${sensitive.length > 3 ? '…' : ''}`,
    });
  }
  if (subdomains.count > 30) {
    flags.push({ severity: 'info', message: `Large attack surface: ${subdomains.count} subdomains discovered` });
  }
  return flags;
}

export function shodanFlags(shodan: ShodanResult): RiskFlag[] {
  const flags: RiskFlag[] = [];
  if (shodan.vulns && shodan.vulns.length > 0) {
    flags.push({ severity: 'critical', message: `${shodan.vulns.length} known CVE(s): ${shodan.vulns.slice(0, 3).join(', ')}` });
  }
  if (shodan.ports.length > 8) {
    flags.push({ severity: 'medium', message: `${shodan.ports.length} open ports observed` });
  }
  return flags;
}

export function virustotalFlags(vt: VirusTotalResult): RiskFlag[] {
  const flags: RiskFlag[] = [];
  if (vt.malicious > 0) {
    flags.push({ severity: 'critical', message: `${vt.malicious} vendor(s) flag this as malicious` });
  } else if (vt.suspicious > 0) {
    flags.push({ severity: 'medium', message: `${vt.suspicious} vendor(s) flag this as suspicious` });
  }
  return flags;
}

export function hibpFlags(hibp: HibpBreach[]): RiskFlag[] {
  if (hibp.length === 0) return [];
  return [{ severity: 'high', message: `Found in ${hibp.length} known breach(es): ${hibp.map((b) => b.name).slice(0, 3).join(', ')}` }];
}

function dataOf<T>(report: InvestigationReport, source: string): T | undefined {
  const r = report.results.find((x) => x.source === source);
  return r?.ok ? (r.data as T) : undefined;
}

/** Returns the flags for a single named source result, for per-card "N flagged" badges. */
export function flagsFor(report: InvestigationReport, source: string): RiskFlag[] {
  switch (source) {
    case 'whois': {
      const d = dataOf<WhoisResult>(report, source);
      return d ? whoisFlags(d) : [];
    }
    case 'http': {
      const d = dataOf<HttpFingerprint>(report, source);
      return d ? httpFlags(d) : [];
    }
    case 'subdomains': {
      const d = dataOf<SubdomainResult>(report, source);
      return d ? subdomainFlags(d) : [];
    }
    case 'shodan': {
      const d = dataOf<ShodanResult>(report, source);
      return d ? shodanFlags(d) : [];
    }
    case 'virustotal': {
      const d = dataOf<VirusTotalResult>(report, source);
      return d ? virustotalFlags(d) : [];
    }
    case 'hibp': {
      const d = dataOf<HibpBreach[]>(report, source);
      return d ? hibpFlags(d) : [];
    }
    default:
      return [];
  }
}

/**
 * Rule-based risk triage — transparent, zero-setup heuristics, not an LLM.
 * An optional AI-generated narrative (BYO API key) is a natural v0.2 addition on top of this.
 */
export function computeRiskSummary(report: InvestigationReport): RiskSummary {
  const sources = ['whois', 'http', 'subdomains', 'shodan', 'virustotal', 'hibp'];
  const flags = sources.flatMap((s) => flagsFor(report, s));

  const failed = report.results.filter((r) => !r.ok);
  if (failed.length > 0) {
    flags.push({ severity: 'info', message: `${failed.length} source(s) failed to return data (${failed.map((f) => f.source).join(', ')})` });
  }

  flags.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);

  const severity: Severity = flags[0]?.severity ?? 'info';
  const headline = flags.length === 0 ? 'No notable issues surfaced by heuristic checks.' : flags[0].message;

  return { severity, headline, flags };
}
