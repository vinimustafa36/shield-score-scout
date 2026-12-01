import type { TechHit } from '../scanner-types';
import type { HttpDocument } from './types';

type Sig = { name: string; category: string; headers?: Record<string, RegExp>; body?: RegExp[]; cookies?: RegExp[]; assets?: RegExp[]; version?: (h: Record<string, string>, b: string, assets: string) => string | null };
const SIGS: Sig[] = [
  { name: 'WordPress', category: 'cms', body: [/wp-content\//, /wp-includes\//, /<meta name="generator" content="WordPress/i], headers: { link: /api\.w\.org/i }, assets: [/wp-(?:content|includes)\//], version: (_h, b) => b.match(/<meta name="generator" content="WordPress ([\d.]+)/i)?.[1] ?? null },
  { name: 'Next.js', category: 'framework', headers: { 'x-powered-by': /Next\.js/i, 'x-nextjs-cache': /./ }, body: [/_next\/static/, /__NEXT_DATA__/], assets: [/_next\/static/] },
  { name: 'Nuxt', category: 'framework', body: [/__NUXT__/, /<div id="__nuxt"/i], assets: [/_nuxt\//] },
  { name: 'Remix', category: 'framework', body: [/__remixContext/] },
  { name: 'TanStack Start', category: 'framework', body: [/\$_TSR|__TSR__|tanstack/i] },
  { name: 'Astro', category: 'framework', body: [/astro-island/, /<meta name="generator" content="Astro/i] },
  { name: 'SvelteKit', category: 'framework', body: [/__sveltekit/], assets: [/_app\/immutable/] },
  { name: 'React', category: 'framework', body: [/data-reactroot|react-dom|__REACT/], assets: [/react(?:-dom)?[.\-]/i] },
  { name: 'Vue', category: 'framework', body: [/data-v-app|__VUE__|vue(?:\.runtime)?[.\-@]/] },
  { name: 'Angular', category: 'framework', body: [/ng-version=|_nghost-|_ngcontent-/], version: (_h, b) => b.match(/ng-version="([\d.]+)"/)?.[1] ?? null },
  { name: 'Vite', category: 'build', body: [/\/@vite\/client|type="module"[^>]+crossorigin/], assets: [/\/assets\/[\w-]+-[A-Za-z0-9_-]{8}\.(?:m?js|css)/] },
  { name: 'Webpack', category: 'build', body: [/webpackChunk|__webpack_require__/], assets: [/(?:main|runtime|vendors?)\.[0-9a-f]{8,}\.(?:chunk\.)?js/] },
  { name: 'jQuery', category: 'library', assets: [/jquery[.\-][\d.]*(?:min\.)?js/i], body: [/jquery[.\-][\d.]*(?:min\.)?js/i], version: (_h, b, a) => (a + b).match(/jquery[.\-]([\d.]+?)(?:\.min)?\.js/i)?.[1] ?? null },
  { name: 'Bootstrap', category: 'library', assets: [/bootstrap(?:\.bundle)?(?:\.min)?\.(?:js|css)/i] },
  { name: 'Laravel', category: 'backend', cookies: [/laravel_session|XSRF-TOKEN/] },
  { name: 'Django', category: 'backend', cookies: [/csrftoken|sessionid/], body: [/csrfmiddlewaretoken/] },
  { name: 'Rails', category: 'backend', cookies: [/_rails|_session_id/], body: [/csrf-param/] },
  { name: 'Express', category: 'backend', headers: { 'x-powered-by': /Express/i } },
  { name: 'ASP.NET', category: 'backend', headers: { 'x-powered-by': /ASP\.NET/i, 'x-aspnet-version': /./ }, cookies: [/ASP\.NET_SessionId|\.AspNetCore/] },
  { name: 'PHP', category: 'backend', headers: { 'x-powered-by': /PHP/i }, version: h => h['x-powered-by']?.match(/PHP\/([\d.]+)/i)?.[1] ?? null },
  { name: 'Nginx', category: 'server', headers: { server: /nginx/i }, version: h => h['server']?.match(/nginx\/([\d.]+)/i)?.[1] ?? null },
  { name: 'Apache', category: 'server', headers: { server: /apache/i }, version: h => h['server']?.match(/Apache\/([\d.]+)/i)?.[1] ?? null },
  { name: 'Vercel', category: 'hosting', headers: { 'x-vercel-id': /./, server: /Vercel/i } },
  { name: 'Netlify', category: 'hosting', headers: { 'x-nf-request-id': /./, server: /Netlify/i } },
  { name: 'Cloudflare', category: 'edge', headers: { 'cf-ray': /./, server: /cloudflare/i } },
  { name: 'AWS CloudFront', category: 'cdn', headers: { 'x-amz-cf-id': /./, via: /CloudFront/i } },
  { name: 'Firebase', category: 'baas', body: [/firebaseapp\.com|firestore\.googleapis\.com|firebaseio\.com/] },
  { name: 'Supabase', category: 'baas', body: [/\.supabase\.co\b|@supabase\/supabase-js/] },
  { name: 'GraphQL', category: 'api', body: [/\/graphql["'\s]|__typename/] },
  { name: 'Socket.IO', category: 'api', body: [/socket\.io/] },
];
export function detectTechnologies(root: HttpDocument, extra: { scripts: string[]; code: string[]; generators: string[]; cookies: string[] }): TechHit[] {
  const hits = new Map<string, TechHit>(); const h = root.headers;
  const blob = root.body + '\n' + extra.code.join('\n').slice(0, 600000); const assets = extra.scripts.join('\n'); const cookies = [...root.cookies, ...extra.cookies].join(' ');
  for (const s of SIGS) {
    const ev: string[] = [];
    for (const [k, re] of Object.entries(s.headers ?? {})) if (h[k] && re.test((h[k] ?? ""))) ev.push(`cabeçalho ${k}`);
    for (const re of s.body ?? []) if (re.test(blob)) ev.push(`conteúdo ~ ${re.source.slice(0, 36)}`);
    for (const re of s.cookies ?? []) if (re.test(cookies)) ev.push(`cookie ~ ${re.source.slice(0, 24)}`);
    for (const re of s.assets ?? []) if (re.test(assets)) ev.push(`asset ~ ${re.source.slice(0, 30)}`);
    if (ev.length) hits.set(s.name, { name: s.name, category: s.category, confidence: Math.min(99, 35 + ev.length * 22), evidence: [...new Set(ev)].slice(0, 6), version: s.version?.(h, root.body, assets) ?? null });
  }
  for (const g of extra.generators) { const wp = g.match(/WordPress\s+([\d.]+)/i); if (wp) { const x = hits.get('WordPress'); if (x) { x.version = (wp[1] ?? ""); x.confidence = Math.max(x.confidence, 95); } } }
  return [...hits.values()].sort((a, b) => b.confidence - a.confidence);
}
