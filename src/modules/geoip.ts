import { GeoIPInfo } from '../types/index.js';

export async function fetchGeoIP(target: string): Promise<GeoIPInfo> {
  const url = `http://ip-api.com/json/${target}`;
  const response = await fetch(url, { signal: AbortSignal.timeout(6000) });

  if (!response.ok) {
    throw new Error(`GeoIP service returned status ${response.status}`);
  }

  const data = (await response.json()) as any;

  if (data.status !== 'success') {
    throw new Error(data.message || 'Entity analysis failed');
  }

  return {
    query: data.query,
    status: data.status,
    country: data.country,
    countryCode: data.countryCode,
    regionName: data.regionName,
    city: data.city,
    zip: data.zip,
    lat: data.lat,
    lon: data.lon,
    timezone: data.timezone,
    isp: data.isp,
    org: data.org,
    as: data.as
  };
}