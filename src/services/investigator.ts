import * as vscode from 'vscode';
import { InvestigationReport, SourceResult, Target } from '../types';
import { lookupWhois } from './whois';
import { lookupDnsRecords, resolveToIps } from './dns';
import { discoverSubdomains } from './subdomains';
import { fingerprintHttp } from './httpFingerprint';
import { lookupGeoIp } from './geoip';
import { lookupShodan } from './shodan';
import { lookupVirusTotal } from './virustotal';
import { lookupHibp } from './hibp';

type SourceTask = () => Promise<SourceResult>;

async function timed(source: string, fn: () => Promise<unknown>): Promise<SourceResult> {
  const start = Date.now();
  try {
    const data = await fn();
    return { source, ok: true, data, durationMs: Date.now() - start };
  } catch (err) {
    return {
      source,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
      durationMs: Date.now() - start,
    };
  }
}

/** Runs tasks with a concurrency cap so we don't fan out unbounded parallel requests. */
async function runPool(tasks: SourceTask[], concurrency: number): Promise<SourceResult[]> {
  const results: SourceResult[] = new Array(tasks.length);
  let cursor = 0;

  async function worker() {
    while (cursor < tasks.length) {
      const i = cursor++;
      results[i] = await tasks[i]();
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, tasks.length) }, () => worker());
  await Promise.all(workers);
  return results;
}

function getConfig() {
  const cfg = vscode.workspace.getConfiguration('osintRecon');
  return {
    crtsh: cfg.get<boolean>('sources.crtsh', true),
    shodan: cfg.get<boolean>('sources.shodan', false),
    virustotal: cfg.get<boolean>('sources.virustotal', false),
    hibp: cfg.get<boolean>('sources.hibp', false),
    timeoutMs: cfg.get<number>('network.timeoutMs', 10000),
    concurrency: cfg.get<number>('network.concurrency', 4),
  };
}

export async function investigateTarget(
  target: Target,
  secrets: vscode.SecretStorage,
  onProgress?: (message: string) => void,
): Promise<InvestigationReport> {
  const cfg = getConfig();
  const tasks: SourceTask[] = [];
  const startedAt = Date.now();

  const report = (msg: string) => onProgress?.(msg);

  if (target.type === 'domain') {
    tasks.push(() => {
      report('Running WHOIS...');
      return timed('whois', () => lookupWhois(target.value, cfg.timeoutMs));
    });
    tasks.push(() => {
      report('Resolving DNS records...');
      return timed('dns', () => lookupDnsRecords(target.value));
    });
    tasks.push(() => {
      report('Fingerprinting HTTP...');
      return timed('http', () => fingerprintHttp(target.value, cfg.timeoutMs));
    });
    if (cfg.crtsh) {
      tasks.push(() => {
        report('Enumerating subdomains via crt.sh...');
        return timed('subdomains', () => discoverSubdomains(target.value, cfg.timeoutMs));
      });
    }
    tasks.push(() => {
      report('Resolving IP + geolocation...');
      return timed('geoip', async () => {
        const ips = await resolveToIps(target.value);
        if (ips.length === 0) throw new Error('Could not resolve any A/AAAA record for geolocation.');
        return lookupGeoIp(ips[0], cfg.timeoutMs);
      });
    });
  } else if (target.type === 'ip') {
    tasks.push(() => {
      report('Looking up geolocation...');
      return timed('geoip', () => lookupGeoIp(target.value, cfg.timeoutMs));
    });
    tasks.push(() => {
      report('Fingerprinting HTTP...');
      return timed('http', () => fingerprintHttp(target.value, cfg.timeoutMs));
    });
  }

  if (cfg.shodan && (target.type === 'ip' || target.type === 'domain')) {
    tasks.push(() => {
      report('Querying Shodan...');
      return timed('shodan', async () => {
        const key = await secrets.get('osintRecon.shodanApiKey');
        if (!key) throw new Error('Shodan is enabled but no API key is configured.');
        const ip =
          target.type === 'ip' ? target.value : (await resolveToIps(target.value))[0];
        if (!ip) throw new Error('No IP available to query Shodan with.');
        return lookupShodan(ip, key, cfg.timeoutMs);
      });
    });
  }

  if (cfg.virustotal && (target.type === 'ip' || target.type === 'domain')) {
    tasks.push(() => {
      report('Querying VirusTotal...');
      return timed('virustotal', async () => {
        const key = await secrets.get('osintRecon.virustotalApiKey');
        if (!key) throw new Error('VirusTotal is enabled but no API key is configured.');
        return lookupVirusTotal(target.type, target.value, key, cfg.timeoutMs);
      });
    });
  }

  if (cfg.hibp && target.type === 'email') {
    tasks.push(() => {
      report('Checking Have I Been Pwned...');
      return timed('hibp', async () => {
        const key = await secrets.get('osintRecon.hibpApiKey');
        if (!key) throw new Error('HIBP is enabled but no API key is configured.');
        return lookupHibp(target.value, key, cfg.timeoutMs);
      });
    });
  }

  if (tasks.length === 0) {
    tasks.push(() =>
      timed('info', async () => {
        throw new Error(
          `No recon sources apply to target type "${target.type}". Try a domain, IP, or email.`,
        );
      }),
    );
  }

  const results = await runPool(tasks, cfg.concurrency);

  return { target, startedAt, finishedAt: Date.now(), results };
}
