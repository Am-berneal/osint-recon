import * as vscode from 'vscode';
import {
  InvestigationReport,
  SourceResult,
  WhoisResult,
  DnsRecords,
  SubdomainResult,
  HttpFingerprint,
  GeoIpResult,
  ShodanResult,
  VirusTotalResult,
  HibpBreach,
  Severity,
  RiskFlag,
} from '../types';
import { toMarkdown } from '../export/markdown';
import { computeRiskSummary, whoisFlags, httpFlags, subdomainFlags, shodanFlags, virustotalFlags, hibpFlags } from '../services/riskSummary';
import { icon } from './icons';

const panels = new Map<string, vscode.WebviewPanel>();

function esc(s: unknown): string {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function severityLabel(s: Severity): string {
  return { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW', info: 'INFO' }[s];
}

function typeBadgeClass(type: string): string {
  return { domain: 'badge-domain', ip: 'badge-ip', email: 'badge-email', username: 'badge-username' }[type] ?? 'badge-domain';
}

function flagsList(flags: RiskFlag[]): string {
  if (flags.length === 0) return '';
  return `<ul class="flag-list">${flags
    .map((f) => `<li class="flag flag-${f.severity}">${icon('warning', 13)} ${esc(f.message)}</li>`)
    .join('')}</ul>`;
}

function dataOf<T>(results: SourceResult[], source: string): T | undefined {
  const r = results.find((x) => x.source === source);
  return r?.ok ? (r.data as T) : undefined;
}
function errorOf(results: SourceResult[], source: string): string | undefined {
  const r = results.find((x) => x.source === source);
  return r && !r.ok ? r.error : undefined;
}

// ---------- per-source renderers ----------

function renderWhois(data: WhoisResult): string {
  const flags = whoisFlags(data);
  const dnssecFlagged = !data.dnssec || /unsigned|no\b/i.test(data.dnssec);
  return `
    <dl class="kv-grid">
      <dt>Registrar</dt><dd>${esc(data.registrar ?? '—')}</dd>
      <dt>Organization</dt><dd>${esc(data.organization ?? '—')}</dd>
      <dt>Created / Expires</dt><dd>${esc(data.createdDate ?? '—')} / ${esc(data.expiryDate ?? '—')}</dd>
      <dt>DNSSEC</dt><dd class="${dnssecFlagged ? 'val-flagged' : ''}">${esc(data.dnssec ?? 'unsigned')}${dnssecFlagged ? ' (flagged)' : ''}</dd>
      <dt>Name Servers</dt><dd>${(data.nameServers ?? []).map(esc).join(', ') || '—'}</dd>
    </dl>
    ${flagsList(flags)}`;
}

function renderDns(data: DnsRecords): string {
  const rows: string[] = [];
  for (const a of data.A ?? []) rows.push(`<tr><td class="rtype">A</td><td class="rval">${esc(a.address)}</td><td class="rttl">${a.ttl}</td></tr>`);
  for (const a of data.AAAA ?? []) rows.push(`<tr><td class="rtype">AAAA</td><td class="rval">${esc(a.address)}</td><td class="rttl">${a.ttl}</td></tr>`);
  for (const mx of data.MX ?? []) rows.push(`<tr><td class="rtype">MX</td><td class="rval">${esc(mx.exchange)} (pri ${mx.priority})</td><td class="rttl">—</td></tr>`);
  for (const txt of data.TXT ?? []) rows.push(`<tr><td class="rtype">TXT</td><td class="rval">${esc(txt.join(''))}</td><td class="rttl">—</td></tr>`);
  for (const ns of data.NS ?? []) rows.push(`<tr><td class="rtype">NS</td><td class="rval">${esc(ns)}</td><td class="rttl">—</td></tr>`);
  for (const c of data.CNAME ?? []) rows.push(`<tr><td class="rtype">CNAME</td><td class="rval">${esc(c)}</td><td class="rttl">—</td></tr>`);

  if (rows.length === 0) return `<p class="muted">No DNS records resolved.</p>`;
  return `
    <table class="dns-table">
      <thead><tr><th>TYPE</th><th>VALUE</th><th>TTL</th></tr></thead>
      <tbody>${rows.join('')}</tbody>
    </table>`;
}

function renderSubdomains(data: SubdomainResult): string {
  const flags = subdomainFlags(data);
  if (data.count === 0) return `<p class="muted">No subdomains found via certificate transparency.</p>`;
  return `
    <ul class="chip-list">
      ${data.subdomains.slice(0, 50).map((s) => `<li class="chip chip-mono">${esc(s)}</li>`).join('')}
      ${data.count > 50 ? `<li class="chip chip-muted">+${data.count - 50} more</li>` : ''}
    </ul>
    ${flagsList(flags)}`;
}

function renderHttp(data: HttpFingerprint): string {
  const flags = httpFlags(data);
  return `
    <div class="chip-list">
      ${data.server ? `<span class="chip">${esc(data.server)}</span>` : ''}
      ${data.poweredBy ? `<span class="chip">${esc(data.poweredBy)}</span>` : ''}
      ${data.detectedTech.map((t) => `<span class="chip chip-accent">${esc(t)}</span>`).join('')}
      <span class="chip chip-muted">HTTP ${data.statusCode}</span>
    </div>
    ${flagsList(flags)}`;
}

function renderGeoip(data: GeoIpResult): string {
  return `
    <div class="geo-row">
      <div class="geo-map" aria-hidden="true">
        <svg viewBox="0 0 200 110" width="100%" height="90">
          <defs><pattern id="grid" width="14" height="14" patternUnits="userSpaceOnUse"><path d="M14 0H0V14" fill="none" stroke="var(--grid-line)" stroke-width="1"/></pattern></defs>
          <rect width="200" height="110" fill="var(--grid-bg)"/>
          <rect width="200" height="110" fill="url(#grid)"/>
          <circle cx="100" cy="55" r="5" fill="none" stroke="var(--accent-teal)" stroke-width="1.5"/>
          <circle cx="100" cy="55" r="2" fill="var(--accent-teal)"/>
        </svg>
      </div>
      <dl class="kv-grid">
        <dt>Location</dt><dd>${esc(data.city)}, ${esc(data.regionName)}, ${esc(data.country)}</dd>
        <dt>ISP / Org</dt><dd>${esc(data.isp ?? data.org ?? '—')}</dd>
        <dt>ASN</dt><dd>${esc(data.as ?? '—')}</dd>
      </dl>
    </div>`;
}

function gaugeSvg(score: number, max: number, color: string): string {
  const pct = Math.max(0, Math.min(1, score / max));
  const circumference = 2 * Math.PI * 26;
  const dash = circumference * pct;
  return `
    <svg viewBox="0 0 64 64" width="64" height="64" class="gauge">
      <circle cx="32" cy="32" r="26" fill="none" stroke="var(--gauge-track)" stroke-width="6"/>
      <circle cx="32" cy="32" r="26" fill="none" stroke="${color}" stroke-width="6" stroke-linecap="round"
        stroke-dasharray="${dash} ${circumference}" transform="rotate(-90 32 32)"/>
    </svg>`;
}

function renderReputation(shodan?: ShodanResult, virustotal?: VirusTotalResult): string {
  const blocks: string[] = [];
  if (shodan) {
    const flags = shodanFlags(shodan);
    const score = Math.max(0, 100 - shodan.ports.length * 8 - (shodan.vulns?.length ?? 0) * 20);
    blocks.push(`
      <div class="rep-block">
        ${gaugeSvg(score, 100, score < 50 ? 'var(--sev-high)' : 'var(--accent-teal)')}
        <div class="rep-meta">
          <div class="rep-score">${score}<span class="rep-max">/100</span></div>
          <div class="rep-label">SHODAN</div>
          <div class="rep-sub">${shodan.ports.length} open ports</div>
        </div>
      </div>
      ${flagsList(flags)}`);
  }
  if (virustotal) {
    const flags = virustotalFlags(virustotal);
    const total = virustotal.harmless + virustotal.malicious + virustotal.suspicious + virustotal.undetected;
    blocks.push(`
      <div class="rep-block">
        ${gaugeSvg(virustotal.malicious + virustotal.suspicious, Math.max(total, 1), virustotal.malicious > 0 ? 'var(--sev-critical)' : 'var(--accent-teal)')}
        <div class="rep-meta">
          <div class="rep-score">${virustotal.malicious + virustotal.suspicious}<span class="rep-max">/${total}</span></div>
          <div class="rep-label">VIRUSTOTAL</div>
          <div class="rep-sub">${virustotal.malicious} flagged</div>
        </div>
      </div>
      ${flagsList(flags)}`);
  }
  if (blocks.length === 0) return `<p class="muted">Enable Shodan/VirusTotal in settings for reputation data.</p>`;
  return `<div class="rep-grid">${blocks.join('')}</div>`;
}

function renderHibp(data: HibpBreach[]): string {
  const flags = hibpFlags(data);
  if (data.length === 0) return `<p class="muted ok">✓ No breaches found.</p>`;
  return `
    <ul class="breach-list">
      ${data.map((b) => `<li><strong>${esc(b.name)}</strong> — ${esc(b.breachDate)}<br/><span class="muted">${b.dataClasses.map(esc).join(', ')}</span></li>`).join('')}
    </ul>
    ${flagsList(flags)}`;
}

function renderError(message: string): string {
  return `<p class="error-text">${icon('warning', 14)} ${esc(message)}</p>`;
}

// ---------- section assembly ----------

interface Section {
  id: string;
  title: string;
  iconName: Parameters<typeof icon>[0];
  flagCount: number;
  body: string;
}

function buildSections(report: InvestigationReport): Section[] {
  const { results } = report;
  const sections: Section[] = [];

  const whois = dataOf<WhoisResult>(results, 'whois');
  const whoisErr = errorOf(results, 'whois');
  if (whois || whoisErr) {
    sections.push({
      id: 'whois', title: 'WHOIS', iconName: 'shield',
      flagCount: whois ? whoisFlags(whois).length : 0,
      body: whois ? renderWhois(whois) : renderError(whoisErr!),
    });
  }

  const dns = dataOf<DnsRecords>(results, 'dns');
  const dnsErr = errorOf(results, 'dns');
  if (dns || dnsErr) {
    sections.push({
      id: 'dns', title: 'DNS Records', iconName: 'server', flagCount: 0,
      body: dns ? renderDns(dns) : renderError(dnsErr!),
    });
  }

  const sub = dataOf<SubdomainResult>(results, 'subdomains');
  const subErr = errorOf(results, 'subdomains');
  if (sub || subErr) {
    sections.push({
      id: 'subdomains', title: `Subdomains${sub ? ` (${sub.count})` : ''}`, iconName: 'link',
      flagCount: sub ? subdomainFlags(sub).length : 0,
      body: sub ? renderSubdomains(sub) : renderError(subErr!),
    });
  }

  const http = dataOf<HttpFingerprint>(results, 'http');
  const httpErr = errorOf(results, 'http');
  if (http || httpErr) {
    sections.push({
      id: 'http', title: 'HTTP Headers & Tech Stack', iconName: 'globe',
      flagCount: http ? httpFlags(http).length : 0,
      body: http ? renderHttp(http) : renderError(httpErr!),
    });
  }

  const geo = dataOf<GeoIpResult>(results, 'geoip');
  const geoErr = errorOf(results, 'geoip');
  if (geo || geoErr) {
    sections.push({
      id: 'geoip', title: 'IP Geolocation', iconName: 'pin', flagCount: 0,
      body: geo ? renderGeoip(geo) : renderError(geoErr!),
    });
  }

  const shodan = dataOf<ShodanResult>(results, 'shodan');
  const virustotal = dataOf<VirusTotalResult>(results, 'virustotal');
  const shodanErr = errorOf(results, 'shodan');
  const vtErr = errorOf(results, 'virustotal');
  if (shodan || virustotal || shodanErr || vtErr) {
    const flagCount = (shodan ? shodanFlags(shodan).length : 0) + (virustotal ? virustotalFlags(virustotal).length : 0);
    sections.push({
      id: 'reputation', title: 'Reputation', iconName: 'gauge', flagCount,
      body: shodan || virustotal
        ? renderReputation(shodan, virustotal)
        : [shodanErr, vtErr].filter(Boolean).map((e) => renderError(e!)).join(''),
    });
  }

  const hibp = dataOf<HibpBreach[]>(results, 'hibp');
  const hibpErr = errorOf(results, 'hibp');
  if (hibp || hibpErr) {
    sections.push({
      id: 'hibp', title: 'Breach Check (HIBP)', iconName: 'mail',
      flagCount: hibp ? hibpFlags(hibp).length : 0,
      body: hibp ? renderHibp(hibp) : renderError(hibpErr!),
    });
  }

  return sections;
}

function renderHtml(report: InvestigationReport): string {
  const { target } = report;
  const risk = computeRiskSummary(report);
  const sections = buildSections(report);

  return /* html */ `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<style>
${CSS}
</style>
</head>
<body>
  <div class="page">
    <div class="eyebrow-row">
      <span class="eyebrow">${icon('shield', 13)} OSINT RECON REPORT</span>
      <div class="actions">
        <button class="icon-btn" id="refresh" title="Re-run">${icon('refresh', 15)}</button>
        <button class="icon-btn" id="export-md" title="Export Markdown">${icon('download', 15)}</button>
      </div>
    </div>

    <div class="target-row">
      <h1>${esc(target.value)}</h1>
      <span class="badge ${typeBadgeClass(target.type)}">${target.type.toUpperCase()}</span>
    </div>
    <div class="timestamp">${esc(new Date(report.finishedAt).toISOString().replace('T', ' ').slice(0, 19))} UTC</div>

    <div class="risk-card risk-${risk.severity}">
      <div class="risk-head">
        <span class="badge badge-sev-${risk.severity}">${severityLabel(risk.severity)}</span>
        <span class="risk-label">Risk Summary <span class="muted small">(heuristic, not AI)</span></span>
      </div>
      <div class="risk-headline">${esc(risk.headline)}</div>
    </div>

    ${sections
      .map(
        (s) => `
      <details class="card" open>
        <summary>
          ${icon(s.iconName, 16)}
          <span class="card-title">${esc(s.title)}</span>
          ${s.flagCount > 0 ? `<span class="count-badge count-badge-warn">${s.flagCount} flagged</span>` : ''}
          <span class="chevron">${icon('chevron', 14)}</span>
        </summary>
        <div class="card-body">${s.body}</div>
      </details>`,
      )
      .join('')}

    <div class="footer-note">Generated locally by OSINT Recon · no data leaves your machine except direct calls to the sources above.</div>
  </div>
  <script>
    const vscode = acquireVsCodeApi();
    document.getElementById('export-md').addEventListener('click', () => vscode.postMessage({ type: 'export', format: 'markdown' }));
    document.getElementById('refresh').addEventListener('click', () => vscode.postMessage({ type: 'refresh' }));
  </script>
</body>
</html>`;
}

const CSS = `
  :root {
    --bg: #0b0c0f;
    --card-bg: #15161b;
    --card-border: #24262e;
    --muted: #8b8f9a;
    --accent-teal: #4ec9b0;
    --accent-blue: #569cd6;
    --sev-critical: #ff5a6a;
    --sev-high: #ff8a5c;
    --sev-medium: #f4b860;
    --sev-low: #7aa2c9;
    --sev-info: #8b8f9a;
    --grid-bg: #101217;
    --grid-line: #22242c;
    --gauge-track: #262832;
  }
  * { box-sizing: border-box; }
  body {
    font-family: var(--vscode-font-family, -apple-system, sans-serif);
    background: var(--bg);
    color: #e3e4e8;
    margin: 0;
    padding: 20px 22px 40px;
  }
  .page { max-width: 640px; margin: 0 auto; }
  .eyebrow-row { display: flex; align-items: center; justify-content: space-between; margin-bottom: 14px; }
  .eyebrow { display: flex; align-items: center; gap: 6px; font-size: 11px; letter-spacing: 1px; color: var(--muted); font-weight: 600; }
  .actions { display: flex; gap: 6px; }
  .icon-btn { background: var(--card-bg); border: 1px solid var(--card-border); color: var(--muted); border-radius: 6px; padding: 5px 7px; cursor: pointer; display: flex; }
  .icon-btn:hover { color: #e3e4e8; border-color: #3a3c46; }
  .target-row { display: flex; align-items: baseline; gap: 10px; }
  h1 { font-size: 1.25em; font-family: var(--vscode-editor-font-family, monospace); margin: 0; word-break: break-all; }
  .badge { font-size: 10px; font-weight: 700; letter-spacing: 0.5px; padding: 3px 8px; border-radius: 20px; white-space: nowrap; }
  .badge-domain { background: rgba(86,156,214,0.15); color: var(--accent-blue); }
  .badge-ip { background: rgba(197,134,192,0.15); color: #c586c0; }
  .badge-email { background: rgba(78,201,176,0.15); color: var(--accent-teal); }
  .badge-username { background: rgba(244,184,96,0.15); color: var(--sev-medium); }
  .timestamp { color: var(--muted); font-size: 11.5px; margin-top: 4px; font-family: var(--vscode-editor-font-family, monospace); }

  .risk-card { margin: 16px 0 18px; border-radius: 10px; background: var(--card-bg); border: 1px solid var(--card-border); border-left: 4px solid var(--sev-info); padding: 12px 14px; }
  .risk-critical { border-left-color: var(--sev-critical); }
  .risk-high { border-left-color: var(--sev-high); }
  .risk-medium { border-left-color: var(--sev-medium); }
  .risk-low { border-left-color: var(--sev-low); }
  .risk-head { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
  .badge-sev-critical { background: rgba(255,90,106,0.15); color: var(--sev-critical); }
  .badge-sev-high { background: rgba(255,138,92,0.15); color: var(--sev-high); }
  .badge-sev-medium { background: rgba(244,184,96,0.15); color: var(--sev-medium); }
  .badge-sev-low { background: rgba(122,162,201,0.15); color: var(--sev-low); }
  .badge-sev-info { background: rgba(139,143,154,0.15); color: var(--sev-info); }
  .risk-label { font-size: 12px; color: var(--muted); font-weight: 600; }
  .risk-headline { font-size: 13px; line-height: 1.5; }

  .card { background: var(--card-bg); border: 1px solid var(--card-border); border-radius: 10px; margin-bottom: 10px; overflow: hidden; }
  .card summary { list-style: none; cursor: pointer; display: flex; align-items: center; gap: 8px; padding: 11px 14px; user-select: none; }
  .card summary::-webkit-details-marker { display: none; }
  .card-title { font-size: 12.5px; font-weight: 600; letter-spacing: 0.3px; }
  .count-badge { font-size: 10px; font-weight: 700; padding: 2px 7px; border-radius: 10px; }
  .count-badge-warn { background: rgba(244,184,96,0.15); color: var(--sev-medium); margin-left: auto; }
  .chevron { margin-left: auto; display: flex; color: var(--muted); transition: transform 0.15s ease; }
  .count-badge-warn + .chevron { margin-left: 8px; }
  details[open] summary .chevron { transform: rotate(90deg); }
  .card-body { padding: 2px 14px 14px; font-size: 12.5px; }

  .kv-grid { display: grid; grid-template-columns: 120px 1fr; row-gap: 7px; column-gap: 10px; margin: 6px 0; }
  .kv-grid dt { color: var(--muted); font-size: 11.5px; }
  .kv-grid dd { margin: 0; font-family: var(--vscode-editor-font-family, monospace); font-size: 12px; }
  .val-flagged { color: var(--sev-medium); }

  .dns-table { width: 100%; border-collapse: collapse; margin: 6px 0; }
  .dns-table th { text-align: left; color: var(--muted); font-size: 10.5px; font-weight: 600; padding: 4px 8px; border-bottom: 1px solid var(--card-border); }
  .dns-table td { padding: 5px 8px; font-size: 12px; font-family: var(--vscode-editor-font-family, monospace); border-bottom: 1px solid var(--card-border); }
  .rtype { color: var(--accent-blue); font-weight: 600; }
  .rttl { color: var(--muted); }

  .chip-list { display: flex; flex-wrap: wrap; gap: 6px; list-style: none; margin: 6px 0; padding: 0; }
  .chip { background: #1d1f26; border: 1px solid var(--card-border); padding: 4px 9px; border-radius: 6px; font-size: 11.5px; }
  .chip-mono { font-family: var(--vscode-editor-font-family, monospace); }
  .chip-accent { color: var(--accent-teal); border-color: rgba(78,201,176,0.3); }
  .chip-muted { color: var(--muted); }

  .flag-list { list-style: none; margin: 10px 0 0; padding: 0; display: flex; flex-direction: column; gap: 5px; }
  .flag { display: flex; align-items: center; gap: 6px; font-size: 11.5px; padding: 5px 8px; border-radius: 6px; }
  .flag-critical, .flag-high { color: var(--sev-high); background: rgba(255,138,92,0.08); }
  .flag-medium { color: var(--sev-medium); background: rgba(244,184,96,0.08); }
  .flag-low, .flag-info { color: var(--muted); background: rgba(139,143,154,0.08); }

  .geo-row { display: flex; flex-direction: column; gap: 10px; }
  .geo-map { border-radius: 8px; overflow: hidden; border: 1px solid var(--card-border); }

  .rep-grid { display: flex; gap: 20px; flex-wrap: wrap; }
  .rep-block { display: flex; align-items: center; gap: 10px; flex: 1; min-width: 140px; }
  .rep-meta { display: flex; flex-direction: column; }
  .rep-score { font-size: 17px; font-weight: 700; }
  .rep-max { font-size: 11px; color: var(--muted); font-weight: 400; }
  .rep-label { font-size: 10px; color: var(--muted); letter-spacing: 0.5px; }
  .rep-sub { font-size: 11px; color: var(--muted); }

  .breach-list { list-style: none; margin: 4px 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
  .muted { color: var(--muted); }
  .muted.ok { color: var(--accent-teal); }
  .small { font-size: 10.5px; }
  .error-text { color: var(--sev-high); display: flex; align-items: center; gap: 6px; margin: 6px 0; }
  .icon { flex-shrink: 0; }
  .footer-note { text-align: center; color: var(--muted); font-size: 10.5px; margin-top: 18px; }
`;

export function showReportPanel(
  report: InvestigationReport,
  onRefresh: () => Promise<void>,
): void {
  const key = report.target.id;
  let panel = panels.get(key);

  if (panel) {
    panel.reveal(vscode.ViewColumn.Active);
  } else {
    panel = vscode.window.createWebviewPanel(
      'osintRecon.report',
      `OSINT: ${report.target.value}`,
      vscode.ViewColumn.Active,
      { enableScripts: true, retainContextWhenHidden: true },
    );
    panels.set(key, panel);
    panel.onDidDispose(() => panels.delete(key));

    panel.webview.onDidReceiveMessage(async (message) => {
      if (message.type === 'refresh') {
        await onRefresh();
      } else if (message.type === 'export') {
        await exportReport(report, message.format);
      }
    });
  }

  panel.webview.html = renderHtml(report);
}

export function updateReportPanel(report: InvestigationReport): void {
  const panel = panels.get(report.target.id);
  if (panel) {
    panel.webview.html = renderHtml(report);
  }
}

async function exportReport(report: InvestigationReport, format: 'markdown' | 'json'): Promise<void> {
  const ext = format === 'markdown' ? 'md' : 'json';
  const content = format === 'markdown' ? toMarkdown(report) : JSON.stringify(report, null, 2);

  const uri = await vscode.window.showSaveDialog({
    defaultUri: vscode.Uri.file(`osint-recon-${report.target.value}.${ext}`),
    filters: format === 'markdown' ? { Markdown: ['md'] } : { JSON: ['json'] },
  });
  if (!uri) return;

  await vscode.workspace.fs.writeFile(uri, Buffer.from(content, 'utf8'));
  vscode.window.showInformationMessage(`OSINT Recon report exported to ${uri.fsPath}`);
}
