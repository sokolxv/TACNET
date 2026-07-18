import { RDAPInfo } from '../types/index.js';

export async function fetchRDAP(domain: string): Promise<RDAPInfo> {
  const url = `https://rdap.org/domain/${encodeURIComponent(domain)}`;
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(8000) });
    if (!response.ok) {
      return { success: false, error: `RDAP Server response status ${response.status}` };
    }

    const data = (await response.json()) as any;

    let createdDate: string | undefined;
    let expirationDate: string | undefined;
    let lastUpdatedDate: string | undefined;
    let registrarName: string | undefined;

    if (Array.isArray(data.events)) {
      for (const event of data.events) {
        if (event.eventAction === 'registration') {
          createdDate = event.eventDate;
        } else if (event.eventAction === 'expiration') {
          expirationDate = event.eventDate;
        } else if (event.eventAction === 'last update') {
          lastUpdatedDate = event.eventDate;
        }
      }
    }

    if (Array.isArray(data.entities)) {
      for (const entity of data.entities) {
        if (Array.isArray(entity.roles) && entity.roles.includes('registrar')) {
          if (Array.isArray(entity.vcardArray) && entity.vcardArray[1]) {
            const fnField = entity.vcardArray[1].find((field: any) => field[0] === 'fn');
            if (fnField && fnField[3]) {
              registrarName = fnField[3];
            }
          }
        }
      }
    }

    return {
      success: true,
      createdDate: createdDate ? new Date(createdDate).toLocaleDateString() : 'Unknown',
      expirationDate: expirationDate ? new Date(expirationDate).toLocaleDateString() : 'Unknown',
      lastUpdatedDate: lastUpdatedDate ? new Date(lastUpdatedDate).toLocaleDateString() : 'Unknown',
      registrar: registrarName || 'Unknown Registrar'
    };
  } catch (err: any) {
    return { success: false, error: err.message };
  }
}