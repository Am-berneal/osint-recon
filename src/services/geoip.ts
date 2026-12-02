import { fetchUrl } from '../utils/http';
import { GeoIpResult } from '../types';

/**
 * Free, keyless IP geolocation/ASN lookup via ip-api.com.
 * Note: ip-api.com's free tier is HTTP-only and rate-limited (45 req/min).
 */
export async function lookupGeoIp(ip: string, timeoutMs = 10000): Promise<GeoIpResult> {
  const url = `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,message,country,regionName,city,isp,org,as,lat,lon,query`;
  const res = await fetchUrl(url, { timeoutMs });

  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(res.body);
  } catch {
    throw new Error('ip-api.com returned an unparseable response');
  }

  if (parsed.status === 'fail') {
    throw new Error(`ip-api.com: ${parsed.message ?? 'lookup failed'}`);
  }

  return {
    ip,
    country: parsed.country as string | undefined,
    regionName: parsed.regionName as string | undefined,
    city: parsed.city as string | undefined,
    isp: parsed.isp as string | undefined,
    org: parsed.org as string | undefined,
    as: parsed.as as string | undefined,
    lat: parsed.lat as number | undefined,
    lon: parsed.lon as number | undefined,
  };
}
