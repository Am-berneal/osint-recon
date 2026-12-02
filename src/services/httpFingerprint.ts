import { fetchUrl } from '../utils/http';
import { HttpFingerprint } from '../types';

const TECH_SIGNATURES: { name: string; test: (headers: Record<string, string>, body: string) => boolean }[] = [
  { name: 'WordPress', test: (_, body) => /wp-content|wp-includes/i.test(body) },
  { name: 'Nginx', test: (h) => /nginx/i.test(h['server'] ?? '') },
  { name: 'Apache', test: (h) => /apache/i.test(h['server'] ?? '') },
  { name: 'Cloudflare', test: (h) => !!h['cf-ray'] || /cloudflare/i.test(h['server'] ?? '') },
  { name: 'React', test: (_, body) => /__next_data__|react-root|data-reactroot/i.test(body) },
  { name: 'Next.js', test: (_, body) => /__NEXT_DATA__/i.test(body) },
  { name: 'Express', test: (h) => /express/i.test(h['x-powered-by'] ?? '') },
  { name: 'PHP', test: (h) => /php/i.test(h['x-powered-by'] ?? '') },
  { name: 'ASP.NET', test: (h) => !!h['x-aspnet-version'] || /asp\.net/i.test(h['x-powered-by'] ?? '') },
  { name: 'IIS', test: (h) => /iis/i.test(h['server'] ?? '') },
];

export async function fingerprintHttp(hostOrUrl: string, timeoutMs = 10000): Promise<HttpFingerprint> {
  const url = /^https?:\/\//i.test(hostOrUrl) ? hostOrUrl : `https://${hostOrUrl}`;

  let res;
  try {
    res = await fetchUrl(url, { method: 'GET', timeoutMs });
  } catch (httpsErr) {
    // Fall back to plain HTTP if HTTPS fails outright (self-signed cert, no TLS, etc.)
    const httpUrl = url.replace(/^https:/i, 'http:');
    res = await fetchUrl(httpUrl, { method: 'GET', timeoutMs });
  }

  const detectedTech = TECH_SIGNATURES.filter((sig) => sig.test(res.headers, res.body)).map((s) => s.name);

  return {
    statusCode: res.statusCode,
    server: res.headers['server'],
    headers: res.headers,
    poweredBy: res.headers['x-powered-by'],
    detectedTech,
    finalUrl: res.finalUrl,
  };
}
