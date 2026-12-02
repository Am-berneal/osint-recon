import { fetchUrl } from '../utils/http';
import { SubdomainResult } from '../types';

interface CrtShEntry {
  name_value: string;
}

/**
 * Certificate-transparency-log based subdomain discovery via crt.sh.
 * No API key required; this is the free, zero-setup source that ships by default.
 */
export async function discoverSubdomains(domain: string, timeoutMs = 15000): Promise<SubdomainResult> {
  const url = `https://crt.sh/?q=${encodeURIComponent('%.' + domain)}&output=json`;
  const res = await fetchUrl(url, { timeoutMs });

  if (res.statusCode !== 200) {
    throw new Error(`crt.sh returned HTTP ${res.statusCode}`);
  }

  let entries: CrtShEntry[];
  try {
    entries = JSON.parse(res.body);
  } catch {
    // crt.sh occasionally returns empty body / HTML under load; treat as no results
    // rather than a hard failure so the rest of the investigation still completes.
    return { subdomains: [], count: 0 };
  }

  const names = new Set<string>();
  for (const entry of entries) {
    for (const line of entry.name_value.split('\n')) {
      const cleaned = line.trim().toLowerCase().replace(/^\*\./, '');
      if (cleaned.endsWith(domain.toLowerCase())) {
        names.add(cleaned);
      }
    }
  }

  const subdomains = [...names].sort();
  return { subdomains, count: subdomains.length };
}
