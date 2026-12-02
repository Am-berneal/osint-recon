import { fetchUrl } from '../utils/http';
import { ShodanResult } from '../types';

export async function lookupShodan(ip: string, apiKey: string, timeoutMs = 10000): Promise<ShodanResult> {
  const url = `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${encodeURIComponent(apiKey)}`;
  const res = await fetchUrl(url, { timeoutMs });

  if (res.statusCode === 401 || res.statusCode === 403) {
    throw new Error('Shodan rejected the API key (401/403). Check your key in OSINT Recon settings.');
  }
  if (res.statusCode === 404) {
    throw new Error('Shodan has no data for this IP.');
  }
  if (res.statusCode !== 200) {
    throw new Error(`Shodan returned HTTP ${res.statusCode}`);
  }

  const data = JSON.parse(res.body);
  return {
    ip,
    org: data.org,
    os: data.os ?? null,
    ports: Array.isArray(data.ports) ? data.ports : [],
    hostnames: Array.isArray(data.hostnames) ? data.hostnames : [],
    vulns: Array.isArray(data.vulns) ? data.vulns : undefined,
  };
}
