import tls from 'tls';
import { SSLInfo } from '../types/index.js';

export function checkSSL(domain: string): Promise<SSLInfo> {
  return new Promise((resolve) => {
    const options = {
      servername: domain,
      rejectUnauthorized: false,
    };

    const socket = tls.connect(443, domain, options, () => {
      const cert = socket.getPeerCertificate(true);
      if (!cert || Object.keys(cert).length === 0) {
        resolve({ valid: false, authorized: false, error: 'No certificate payload received' });
        socket.destroy();
        return;
      }

      const validFrom = cert.valid_from;
      const validTo = cert.valid_to;
      const validToDate = new Date(validTo);
      const now = new Date();
      const daysRemaining = Math.ceil((validToDate.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));

      resolve({
        valid: daysRemaining > 0,
        authorized: socket.authorized,
        error: socket.authorizationError ? String(socket.authorizationError) : undefined,
        validFrom,
        validTo,
        daysRemaining,
        subject: typeof cert.subject === 'string' ? cert.subject : cert.subject.CN,
        issuer: typeof cert.issuer === 'string' ? cert.issuer : cert.issuer.CN,
        serialNumber: cert.serialNumber,
      });

      socket.destroy();
    });

    socket.on('error', (err) => {
      resolve({ valid: false, authorized: false, error: err.message });
      socket.destroy();
    });

    socket.setTimeout(6000);
    socket.on('timeout', () => {
      resolve({ valid: false, authorized: false, error: 'Connection timed out' });
      socket.destroy();
    });
  });
}