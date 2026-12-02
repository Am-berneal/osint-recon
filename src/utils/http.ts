import * as https from 'https';
import * as http from 'http';
import { URL } from 'url';

export interface FetchOptions {
  method?: 'GET' | 'HEAD' | 'POST';
  headers?: Record<string, string>;
  timeoutMs?: number;
  body?: string;
  maxRedirects?: number;
}

export interface FetchResponse {
  statusCode: number;
  headers: Record<string, string>;
  body: string;
  finalUrl: string;
}

/**
 * Minimal dependency-free HTTP(S) client with timeout and redirect support,
 * used for all recon lookups so the extension has zero runtime npm dependencies.
 */
export function fetchUrl(targetUrl: string, options: FetchOptions = {}): Promise<FetchResponse> {
  const {
    method = 'GET',
    headers = {},
    timeoutMs = 10000,
    body,
    maxRedirects = 5,
  } = options;

  return new Promise((resolve, reject) => {
    const attempt = (urlStr: string, redirectsLeft: number) => {
      let parsed: URL;
      try {
        parsed = new URL(urlStr);
      } catch (e) {
        reject(new Error(`Invalid URL: ${urlStr}`));
        return;
      }

      const lib = parsed.protocol === 'http:' ? http : https;
      const req = lib.request(
        parsed,
        {
          method,
          headers: {
            'User-Agent': 'osint-recon-vscode-extension/0.1.0',
            ...headers,
          },
          timeout: timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];

          if (
            res.statusCode &&
            res.statusCode >= 300 &&
            res.statusCode < 400 &&
            res.headers.location &&
            redirectsLeft > 0
          ) {
            res.resume();
            const nextUrl = new URL(res.headers.location, parsed).toString();
            attempt(nextUrl, redirectsLeft - 1);
            return;
          }

          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const flatHeaders: Record<string, string> = {};
            for (const [k, v] of Object.entries(res.headers)) {
              flatHeaders[k] = Array.isArray(v) ? v.join(', ') : (v ?? '');
            }
            resolve({
              statusCode: res.statusCode ?? 0,
              headers: flatHeaders,
              body: Buffer.concat(chunks).toString('utf8'),
              finalUrl: urlStr,
            });
          });
        },
      );

      req.on('timeout', () => {
        req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
      });
      req.on('error', (err) => reject(err));

      if (body) req.write(body);
      req.end();
    };

    attempt(targetUrl, maxRedirects);
  });
}
