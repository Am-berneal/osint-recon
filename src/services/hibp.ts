import { fetchUrl } from '../utils/http';
import { HibpBreach } from '../types';

export async function lookupHibp(email: string, apiKey: string, timeoutMs = 10000): Promise<HibpBreach[]> {
  const url = `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`;
  const res = await fetchUrl(url, {
    timeoutMs,
    headers: { 'hibp-api-key': apiKey, 'user-agent': 'osint-recon-vscode-extension' },
  });

  if (res.statusCode === 404) {
    return []; // No breaches found — not an error.
  }
  if (res.statusCode === 401) {
    throw new Error('HIBP rejected the API key. Check your key in OSINT Recon settings.');
  }
  if (res.statusCode === 429) {
    throw new Error('HIBP rate limit exceeded. Wait a moment and try again.');
  }
  if (res.statusCode !== 200) {
    throw new Error(`HIBP returned HTTP ${res.statusCode}`);
  }

  const data = JSON.parse(res.body);
  return (data as any[]).map((b) => ({
    name: b.Name,
    breachDate: b.BreachDate,
    dataClasses: b.DataClasses ?? [],
  }));
}
