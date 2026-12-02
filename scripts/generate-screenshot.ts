/**
 * Renders the actual report template (src/views/reportTemplate.ts) with realistic
 * sample data and screenshots it headlessly. This is NOT a mockup — it's the real
 * HTML/CSS this extension produces, just fed sample data instead of a live lookup,
 * so the README screenshot can never drift from what the extension actually renders.
 */
import { chromium } from 'playwright';
import * as path from 'path';
import { renderHtml } from '../src/views/reportTemplate';
import { InvestigationReport } from '../src/types';

const sampleReport: InvestigationReport = {
  target: { id: 'sample1', type: 'domain', value: 'apt.meridian-sec.io', createdAt: Date.now() },
  startedAt: Date.now() - 2200,
  finishedAt: Date.now(),
  results: [
    {
      source: 'whois',
      ok: true,
      durationMs: 410,
      data: {
        raw: '',
        registrar: 'Cloudflare, Inc.',
        organization: 'Meridian Cloud Systems',
        createdDate: '2021-03-14T00:00:00Z',
        expiryDate: '2027-03-14T00:00:00Z',
        nameServers: ['ns1.meridian-sec.io', 'ns2.meridian-sec.io'],
        dnssec: 'unsigned',
      },
    },
    {
      source: 'dns',
      ok: true,
      durationMs: 180,
      data: {
        A: [{ address: '104.21.48.192', ttl: 300 }],
        AAAA: [{ address: '2606:4700:3811::6815:30c0', ttl: 300 }],
        MX: [{ priority: 10, exchange: 'mail.meridian-sec.io' }],
        TXT: [['v=spf1 include:_spf.google.com ~all']],
        NS: ['ns1.meridian-sec.io', 'ns2.meridian-sec.io'],
      },
    },
    {
      source: 'subdomains',
      ok: true,
      durationMs: 960,
      data: {
        subdomains: [
          'apt.meridian-sec.io',
          'admin-dev.meridian-sec.io',
          'auth.meridian-sec.io',
          'cdn.meridian-sec.io',
          'api.meridian-sec.io',
          'id.meridian-sec.io',
        ],
        count: 6,
      },
    },
    {
      source: 'http',
      ok: true,
      durationMs: 320,
      data: {
        statusCode: 200,
        server: 'nginx/1.24.0',
        headers: { server: 'nginx/1.24.0', 'strict-transport-security': 'max-age=31536000' },
        detectedTech: ['Cloudflare', 'Node.js / Express'],
        finalUrl: 'https://apt.meridian-sec.io',
      },
    },
    {
      source: 'geoip',
      ok: true,
      durationMs: 140,
      data: {
        ip: '104.21.48.192',
        country: 'US',
        regionName: 'Virginia',
        city: 'Ashburn',
        isp: 'Cloudflare, Inc.',
        as: 'AS13335 Cloudflare, Inc.',
        lat: 39.04,
        lon: -77.49,
      },
    },
    {
      source: 'shodan',
      ok: true,
      durationMs: 540,
      data: {
        ip: '104.21.48.192',
        org: 'Cloudflare',
        os: null,
        ports: [80, 443, 8443, 22],
        hostnames: ['apt.meridian-sec.io'],
        vulns: [],
      },
    },
    {
      source: 'virustotal',
      ok: true,
      durationMs: 610,
      data: { harmless: 72, malicious: 0, suspicious: 2, undetected: 20, reputation: 1 },
    },
  ],
};

async function main() {
  const html = renderHtml(sampleReport);

  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 480, height: 800 } });
  await page.addInitScript(() => {
    // @ts-expect-error - stub the VS Code webview bridge for a page rendered outside the extension host
    window.acquireVsCodeApi = () => ({ postMessage: () => {} });
  });
  await page.setContent(html, { waitUntil: 'load' });

  const outPath = path.join(__dirname, '..', 'media', 'screenshots', 'report-panel.png');
  await page.screenshot({ path: outPath, fullPage: true });

  await browser.close();
  console.log('Screenshot written to', outPath);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
