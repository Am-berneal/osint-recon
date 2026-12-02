import { promises as dns } from 'dns';
import { DnsRecords } from '../types';

async function safe<T>(fn: () => Promise<T>): Promise<T | undefined> {
  try {
    return await fn();
  } catch {
    return undefined;
  }
}

export async function lookupDnsRecords(domain: string): Promise<DnsRecords> {
  const [A, AAAA, MX, TXT, NS, CNAME] = await Promise.all([
    safe(() => dns.resolve4(domain, { ttl: true })),
    safe(() => dns.resolve6(domain, { ttl: true })),
    safe(() => dns.resolveMx(domain)),
    safe(() => dns.resolveTxt(domain)),
    safe(() => dns.resolveNs(domain)),
    safe(() => dns.resolveCname(domain)),
  ]);

  return { A, AAAA, MX, TXT, NS, CNAME };
}

export async function reverseLookup(ip: string): Promise<string[] | undefined> {
  return safe(() => dns.reverse(ip));
}

export async function resolveToIps(domain: string): Promise<string[]> {
  const records = await lookupDnsRecords(domain);
  return [...(records.A ?? []), ...(records.AAAA ?? [])].map((r) => r.address);
}
