import * as net from 'net';
import { WhoisResult } from '../types';

const IANA_WHOIS = 'whois.iana.org';

function queryWhois(server: string, query: string, timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: server, port: 43 });
    let data = '';
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`WHOIS query to ${server} timed out`));
    }, timeoutMs);

    socket.on('connect', () => {
      socket.write(query + '\r\n');
    });
    socket.on('data', (chunk) => {
      data += chunk.toString('utf8');
    });
    socket.on('end', () => {
      clearTimeout(timer);
      resolve(data);
    });
    socket.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function findReferralServer(iannaResponse: string): string | undefined {
  const match = iannaResponse.match(/refer:\s*([a-zA-Z0-9.-]+)/i) ?? iannaResponse.match(/whois:\s*([a-zA-Z0-9.-]+)/i);
  return match?.[1]?.trim();
}

function parseField(raw: string, labels: string[]): string | undefined {
  for (const label of labels) {
    const re = new RegExp(`^${label}\\s*:\\s*(.+)$`, 'im');
    const match = raw.match(re);
    if (match) return match[1].trim();
  }
  return undefined;
}

function parseNameServers(raw: string): string[] {
  const matches = [...raw.matchAll(/^Name Server:\s*(.+)$/gim)];
  return [...new Set(matches.map((m) => m[1].trim().toLowerCase()))];
}

export async function lookupWhois(domain: string, timeoutMs = 10000): Promise<WhoisResult> {
  // Step 1: ask IANA which registry WHOIS server is authoritative for this TLD.
  const ianaResponse = await queryWhois(IANA_WHOIS, domain, timeoutMs);
  const referralServer = findReferralServer(ianaResponse);
  const server = referralServer ?? IANA_WHOIS;

  const raw = server === IANA_WHOIS ? ianaResponse : await queryWhois(server, domain, timeoutMs);

  return {
    raw,
    registrar: parseField(raw, ['Registrar', 'registrar']),
    organization: parseField(raw, ['Registrant Organization', 'org', 'Organisation']),
    createdDate: parseField(raw, ['Creation Date', 'created', 'Registered on']),
    expiryDate: parseField(raw, ['Registry Expiry Date', 'Expiry Date', 'paid-till']),
    nameServers: parseNameServers(raw),
    dnssec: parseField(raw, ['DNSSEC']),
  };
}
