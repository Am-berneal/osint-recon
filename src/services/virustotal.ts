import { fetchUrl } from '../utils/http';
import { VirusTotalResult, TargetType } from '../types';

function endpointFor(type: TargetType, value: string): string {
  if (type === 'domain') return `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(value)}`;
  if (type === 'ip') return `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(value)}`;
  throw new Error(`VirusTotal lookups are only supported for domain/ip targets, got "${type}"`);
}

export async function lookupVirusTotal(
  type: TargetType,
  value: string,
  apiKey: string,
  timeoutMs = 10000,
): Promise<VirusTotalResult> {
  const url = endpointFor(type, value);
  const res = await fetchUrl(url, { timeoutMs, headers: { 'x-apikey': apiKey } });

  if (res.statusCode === 401) {
    throw new Error('VirusTotal rejected the API key. Check your key in OSINT Recon settings.');
  }
  if (res.statusCode === 429) {
    throw new Error('VirusTotal rate limit exceeded (free tier: 4 req/min).');
  }
  if (res.statusCode !== 200) {
    throw new Error(`VirusTotal returned HTTP ${res.statusCode}`);
  }

  const data = JSON.parse(res.body);
  const stats = data?.data?.attributes?.last_analysis_stats ?? {};
  const reputation = data?.data?.attributes?.reputation;

  return {
    harmless: stats.harmless ?? 0,
    malicious: stats.malicious ?? 0,
    suspicious: stats.suspicious ?? 0,
    undetected: stats.undetected ?? 0,
    reputation,
  };
}
