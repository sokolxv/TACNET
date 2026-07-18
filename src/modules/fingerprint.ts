import { FingerprintInfo } from '../types/index.js';

export async function detectTechnologies(domain: string): Promise<FingerprintInfo> {
  const url = domain.startsWith('http') ? domain : `https://${domain}`;
  const techList: string[] = [];

  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(8000) });
    const headers = response.headers;
    const html = await response.text();

    // 1. Анализируем HTTP-заголовки
    const serverHeader = headers.get('server')?.toLowerCase() || '';
    const poweredBy = headers.get('x-powered-by')?.toLowerCase() || '';

    if (serverHeader.includes('nginx')) techList.push('Nginx Web Server');
    if (serverHeader.includes('apache')) techList.push('Apache HTTP Server');
    if (serverHeader.includes('cloudflare')) techList.push('Cloudflare CDN');
    if (serverHeader.includes('litespeed')) techList.push('LiteSpeed Web Server');
    if (serverHeader.includes('microsoft-iis')) techList.push('Microsoft IIS');

    if (poweredBy.includes('php')) {
      const match = poweredBy.match(/php\/?([0-9.]+)?/);
      techList.push(`PHP ${match && match[1] ? `v${match[1]}` : ''}`.trim());
    }
    if (poweredBy.includes('asp.net')) techList.push('ASP.NET');
    if (poweredBy.includes('express')) techList.push('Express.js Framework');

    // 2. Пассивный анализ HTML тела (Поиск CMS и JS библиотек)
    const lowerHtml = html.toLowerCase();

    // Детекция CMS
    if (lowerHtml.includes('wp-content') || lowerHtml.includes('wp-includes')) {
      techList.push('WordPress CMS');
    }
    if (lowerHtml.includes('drupal')) techList.push('Drupal CMS');
    if (lowerHtml.includes('joomla')) techList.push('Joomla CMS');
    if (lowerHtml.includes('bitrix')) techList.push('1C-Bitrix CMS');
    if (lowerHtml.includes('shopify')) techList.push('Shopify Platform');

    // Детекция JS Библиотек и CSS Фреймворков
    if (lowerHtml.includes('react') || lowerHtml.includes('react-dom')) techList.push('ReactJS (Client)');
    if (lowerHtml.includes('vue')) techList.push('Vue.js (Client)');
    if (lowerHtml.includes('jquery')) techList.push('jQuery Library');
    if (lowerHtml.includes('bootstrap')) techList.push('Bootstrap CSS Framework');
    if (lowerHtml.includes('tailwind')) techList.push('Tailwind CSS Framework');
    if (lowerHtml.includes('next.js') || lowerHtml.includes('/_next/')) techList.push('Next.js Framework');

    // Детекция систем аналитики
    if (lowerHtml.includes('googletagmanager.com') || lowerHtml.includes('gtm.js')) techList.push('Google Tag Manager');
    if (lowerHtml.includes('google-analytics') || lowerHtml.includes('gtag')) techList.push('Google Analytics');
    if (lowerHtml.includes('mc.yandex.ru') || lowerHtml.includes('ym(')) techList.push('Yandex Metrica');

  } catch {
    // В случае ошибок соединения пытаемся выдать технологии, основанные только на DNS/сервере
  }

  const uniqueTechs = Array.from(new Set(techList));

  return {
    detected: uniqueTechs.length > 0,
    technologies: uniqueTechs,
  };
}