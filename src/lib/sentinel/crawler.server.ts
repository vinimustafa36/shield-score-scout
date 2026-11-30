import type { HttpEngine } from './http-engine.server';
import type { CrawlResult, DiscoveryReference, HttpDocument, Profile } from './types';
import { extractHtml, type FormInfo } from './html-extractor';
import { classify, isHtml, similarity } from './false-positive.server';
import { normalizePathTemplate } from './classify-endpoint';

const ASSET = /\.(?:png|jpe?g|gif|svg|webp|avif|ico|css|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf|zip|gz|map|js|mjs)(?:[?#]|$)/i;
const NOISE_PARAM = /^(?:utm_\w+|fbclid|gclid|ref|_ga|replytocom|share)$/i;
export function normalizeUrl(u: string): string {
  const url = new URL(u); url.hash = '';
  const keep = [...url.searchParams].filter(([k]) => !NOISE_PARAM.test(k)).sort(([a], [b]) => a.localeCompare(b));
  url.search = ''; for (const [k, v] of keep) url.searchParams.append(k, v);
  if (url.pathname.length > 1) url.pathname = url.pathname.replace(/\/+$/, '') || '/';
  return url.toString();
}
export type CrawlOutput = CrawlResult & { forms: FormInfo[]; disallowed: string[]; sitemapUrls: string[]; htmlBodies: Map<string, string>; metaGenerators: string[] };
export async function crawl(http: HttpEngine, origin: string, profile: Profile): Promise<CrawlOutput> {
  const cfg = http.config; const docs: HttpDocument[] = []; const scripts = new Map<string, string | null>(); const inline: { url: string; body: string }[] = [];
  const refs: DiscoveryReference[] = []; const related: HttpDocument[] = []; const forms: FormInfo[] = []; const htmlBodies = new Map<string, string>(); const gens: string[] = [];
  const seen = new Set<string>(), templates = new Map<string, number>(), hashes = new Set<string>(); let duplicates = 0, truncated = false;
  const queue: { url: string; depth: number; pri: number }[] = [];
  const enqueue = (u: string, depth: number, pri = 5) => {
    let n: string; try { n = normalizeUrl(u); } catch { return; }
    if (depth > cfg.maxDepth) { truncated = true; return; }
    if (new URL(n).origin !== origin || seen.has(n) || ASSET.test(new URL(n).pathname)) return;
    const tpl = normalizePathTemplate(new URL(n).pathname) + '?' + [...new URL(n).searchParams.keys()].join(',');
    const c = templates.get(tpl) ?? 0; if (c >= 3) { duplicates++; return; } templates.set(tpl, c + 1);
    seen.add(n); queue.push({ url: n, depth, pri });
  };
  const disallowed: string[] = [], sitemapUrls: string[] = [];
  // Seeds: robots, sitemap(s), security.txt, well-known — fetched in parallel, low request cost.
  const [robots, sm, sec] = await Promise.all([http.request(origin + '/robots.txt'), http.request(origin + '/sitemap.xml'), http.request(origin + '/.well-known/security.txt')]);
  for (const d of [robots, sm, sec]) if (d.ok) related.push(d);
  const sitemaps = new Set<string>(['sitemap.xml']);
  if (robots.ok && robots.status === 200 && !isHtml(robots)) {
    for (const m of robots.body.matchAll(/^\s*disallow:\s*(\S+)/gim)) disallowed.push((m[1] ?? ""));
    for (const m of robots.body.matchAll(/^\s*sitemap:\s*(\S+)/gim)) sitemaps.add((m[1] ?? ""));
    for (const m of robots.body.matchAll(/^\s*(?:allow|disallow):\s*(\/[\w\-/.]+)/gim)) if (!/[*$]/.test((m[1] ?? "")) && (m[1] ?? "").length > 1 && !ASSET.test((m[1] ?? ""))) enqueue(origin + m[1], 1, 8);
  }
  const smDocs: HttpDocument[] = sm.ok && sm.status === 200 && /<urlset|<sitemapindex/i.test(sm.body) ? [sm] : [];
  for (const s of sitemaps) { if (s === 'sitemap.xml') continue; try { if (new URL(s, origin).origin === origin && http.canAfford(1)) { const d = await http.request(new URL(s, origin).toString()); if (d.ok && /<urlset|<sitemapindex/i.test(d.body)) { smDocs.push(d); related.push(d); } } } catch { /* ignore */ } }
  const childMaps: string[] = [];
  for (const d of smDocs) for (const m of d.body.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) { if (/\.xml(?:\.gz)?$/i.test((m[1] ?? ""))) childMaps.push((m[1] ?? "")); else sitemapUrls.push((m[1] ?? "")); }
  for (const c of childMaps.slice(0, 3)) { try { if (new URL(c).origin === origin && http.canAfford(1)) { const d = await http.request(c); if (d.ok) { related.push(d); for (const m of d.body.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) sitemapUrls.push((m[1] ?? "")); } } } catch { /* ignore */ } }
  for (const u of sitemapUrls.slice(0, 200)) enqueue(u, 1, 6);

  const processDoc = (d: HttpDocument, depth: number) => {
    const ex = extractHtml(d.body, d.finalUrl);
    if (ex.meta['generator']) gens.push(ex.meta['generator']);
    forms.push(...ex.forms); refs.push(...ex.references);
    for (const l of ex.links) { enqueue(l, depth + 1, /login|admin|api|account|user|checkout|search|wp-json/i.test(l) ? 2 : 5); }
    for (const s of ex.scripts) { try { if (new URL(s).origin === origin && !scripts.has(s)) scripts.set(s, null); } catch { /* ignore */ } }
    ex.inlineScripts.forEach((body, i) => inline.push({ url: `${d.finalUrl}#inline-${i + 1}`, body }));
    return ex;
  };
  // Root first (already fetched by profiler).
  seen.add(normalizeUrl(origin + '/')); hashes.add(profile.root.bodyHash);
  if (isHtml(profile.root)) { docs.push(profile.root); htmlBodies.set(profile.root.finalUrl, profile.root.body); const ex = processDoc(profile.root, 0); for (const r of ex.related) { if (new URL(r).origin === origin && http.canAfford(1)) { const d = await http.request(r); if (d.ok) related.push(d); } } }
  queue.sort((a, b) => a.pri - b.pri);
  while (queue.length && docs.length < cfg.maxPages && http.canAfford()) {
    queue.sort((a, b) => a.pri - b.pri || a.depth - b.depth);
    const batch = queue.splice(0, Math.min(cfg.concurrency, cfg.maxPages - docs.length));
    const res = await Promise.all(batch.map(async b => ({ b, d: await http.request(b.url) })));
    for (const { b, d } of res) {
      if (!d.ok || docs.length >= cfg.maxPages) continue;
      // Final URL after redirects may leave the scope; ignore it.
      try { if (new URL(d.finalUrl).origin !== origin) continue; } catch { continue; }
      if (hashes.has(d.bodyHash)) { duplicates++; continue; }
      hashes.add(d.bodyHash);
      const cl = classify(d, profile, new URL(d.finalUrl).pathname);
      if (cl.kind === 'spa-fallback' || cl.kind === 'soft-404') { duplicates++; continue; }
      if (d.status >= 200 && d.status < 400 && isHtml(d)) {
        if (docs.some(x => isHtml(x) && similarity(x.body, d.body) > 0.97)) { duplicates++; continue; }
        docs.push(d); htmlBodies.set(d.finalUrl, d.body); processDoc(d, b.depth);
      } else if (d.status >= 200 && d.status < 400) { related.push(d); if (/json|xml|text/.test(d.contentType)) docs.push(d); }
      else docs.push(d);
    }
    if (b0(queue, cfg.maxDepth)) truncated = true;
  }
  if (queue.length) truncated = true;
  return { documents: docs, scripts, inlineScripts: inline, references: refs, related, duplicates, truncated, forms, disallowed, sitemapUrls, htmlBodies, metaGenerators: gens };
}
function b0(q: { depth: number }[], maxDepth: number) { let removed=false; for (let i = q.length - 1; i >= 0; i--) if ((q[i]?.depth ?? 0) > maxDepth) { q.splice(i, 1); removed=true; } return removed; }
