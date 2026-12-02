import { parseHTML } from 'linkedom';
import type { DiscoveryReference } from './types';
import { classifyEndpoint, extractParams } from './classify-endpoint';

export type FormInfo = { action: string; method: string; fields: { name: string; type: string }[]; hasPassword: boolean; hasFile: boolean; hasCsrfToken: boolean; page: string };
export type HtmlExtract = { links: string[]; scripts: string[]; inlineScripts: string[]; forms: FormInfo[]; related: string[]; references: DiscoveryReference[]; meta: Record<string, string>; title: string | null };
const SKIP = /^(?:mailto:|tel:|javascript:|data:|blob:|#|sms:|whatsapp:)/i;
const ASSET = /\.(?:png|jpe?g|gif|svg|webp|avif|ico|css|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf|zip)(?:[?#]|$)/i;
function abs(v: string | null | undefined, base: string): string | null {
  if (!v) return null; const s = v.trim(); if (!s || SKIP.test(s)) return null;
  try { const u = new URL(s, base); if (!/^https?:$/.test(u.protocol)) return null; u.hash = ''; return u.toString(); } catch { return null; }
}
export function extractHtml(html: string, pageUrl: string): HtmlExtract {
  const { document } = parseHTML(html);
  const base = abs(document.querySelector('base[href]')?.getAttribute('href'), pageUrl) ?? pageUrl;
  const links = new Set<string>(), scripts = new Set<string>(), related = new Set<string>(), refs: DiscoveryReference[] = [], forms: FormInfo[] = [], inline: string[] = [], meta: Record<string, string> = {};
  const origin = new URL(pageUrl).origin;
  const ref = (url: string, source: string, method = 'GET', extra: Partial<DiscoveryReference> = {}) => {
    const { parameters, dynamic } = extractParams(url);
    refs.push({ url, method, source, locations:[pageUrl], kind: classifyEndpoint(url), parameters, fields: [], expectedHeaders: [], dynamic, external: new URL(url).origin !== origin, ...extra });
  };
  for (const a of document.querySelectorAll('a[href], area[href]')) { const u = abs(a.getAttribute('href'), base); if (u && !ASSET.test(u)) { links.add(u); } }
  for (const el of document.querySelectorAll('iframe[src], frame[src]')) { const u = abs(el.getAttribute('src'), base); if (u) links.add(u); }
  for (const s of document.querySelectorAll('script')) {
    const src = abs(s.getAttribute('src'), base);
    if (src) scripts.add(src); else { const t = s.textContent ?? ''; if (t.trim().length > 20 && !/json|ld\+json/.test(s.getAttribute('type') ?? '')) inline.push(t); else if (/application\/json/.test(s.getAttribute('type') ?? '')) inline.push(t); }
  }
  for (const l of document.querySelectorAll('link[href]')) {
    const rel = (l.getAttribute('rel') ?? '').toLowerCase(); const u = abs(l.getAttribute('href'), base); if (!u) continue;
    if (/modulepreload|preload/.test(rel) && /\.m?js(?:\?|$)/.test(u)) scripts.add(u);
    else if (/manifest/.test(rel) || /alternate|service|search|api|openid|pingback|https:\/\/api\.w\.org/.test(rel)) { related.add(u); if (/alternate|api\.w\.org|pingback|service/.test(rel)) ref(u, `html:link[rel=${rel}]`); }
  }
  for (const el of document.querySelectorAll('meta')) { const n = el.getAttribute('name') ?? el.getAttribute('property') ?? el.getAttribute('http-equiv'); const c = el.getAttribute('content'); if (n && c) meta[n.toLowerCase()] = c.slice(0, 300); }
  const refresh = meta['refresh']?.match(/url=(.+)$/i)?.[1]; if (refresh) { const u = abs(refresh, base); if (u) links.add(u); }
  for (const f of document.querySelectorAll('form')) {
    const action = abs(f.getAttribute('action') || pageUrl, base) ?? pageUrl; const method = (f.getAttribute('method') || 'GET').toUpperCase();
    const fields: { name: string; type: string }[] = [];
    for (const i of f.querySelectorAll('input[name], select[name], textarea[name]')) fields.push({ name: (i.getAttribute('name') ?? ''), type: (i.getAttribute('type') ?? i.tagName.toLowerCase()).toLowerCase() });
    const info: FormInfo = { action, method, fields, hasPassword: fields.some(x => x.type === 'password'), hasFile: fields.some(x => x.type === 'file') || /multipart/i.test(f.getAttribute('enctype') ?? ''), hasCsrfToken: fields.some(x => /csrf|xsrf|_token|authenticity|nonce|__requestverificationtoken/i.test(x.name)), page: pageUrl };
    forms.push(info);
    ref(action, 'html:form', method, { fields: fields.map(x => x.name), kind: info.hasFile ? 'upload' : info.hasPassword ? 'auth' : classifyEndpoint(action), requestSchema: Object.fromEntries(fields.map(x => [x.name, x.type])) });
  }
  for (const el of document.querySelectorAll('[data-url],[data-href],[data-endpoint],[data-api],[data-action],[hx-get],[hx-post],[hx-put],[hx-delete],[ng-href],[formaction]')) {
    for (const a of ['data-url', 'data-href', 'data-endpoint', 'data-api', 'data-action', 'hx-get', 'hx-post', 'hx-put', 'hx-delete', 'formaction']) { const u = abs(el.getAttribute(a), base); if (u) ref(u, `html:${a}`, a.startsWith('hx-') ? a.slice(3).toUpperCase() : 'GET'); }
  }
  const json = [...inline].find(s => /^\s*\{/.test(s) && /__NEXT_DATA__|buildId|"props"/.test(s));
  if (json) { const b = json.match(/"buildId"\s*:\s*"([^"]+)"/)?.[1]; if (b) { related.add(`${origin}/_next/static/${b}/_buildManifest.js`); related.add(`${origin}/_next/static/${b}/_ssgManifest.js`); } }
  return { links: [...links], scripts: [...scripts], inlineScripts: inline, forms, related: [...related], references: refs, meta, title: document.querySelector('title')?.textContent?.trim().slice(0, 200) ?? null };
}
