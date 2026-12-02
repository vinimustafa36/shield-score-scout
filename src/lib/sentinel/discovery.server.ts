import type { HttpEngine } from './http-engine.server';
import type { DiscoveryReference, Endpoint, Profile, SensitiveSample } from './types';
import type { CrawlOutput } from './crawler.server';
import { analyzeJs, AstBudget, type JsAnalysis } from './js-analyzer.server';
import { classify } from './false-positive.server';
import { classifyEndpoint, extractParams, normalizePathTemplate, serverlessEvidence } from './classify-endpoint';
import { detectSensitive } from './sensitive-data';

export type SourceMapInfo = { url: string; sources: number; sampleSources: string[]; analyzedBytes: number };
export type Discovery = {
  endpoints: Endpoint[]; scripts: string[]; scriptBodies: Map<string, string>; secrets: SensitiveSample[]; sourceMaps: SourceMapInfo[];
  graphql: { name: string; type: string; fields: string[] }[]; websockets: string[]; manifests: string[]; openapi: { url: string; paths: number }[];
  clientRoutes: string[]; parserStats: { ast: number; regexOnly: number }; chunksFound: number; chunksFetched: number; externalHosts: string[];
};
const isJsLike = (ct: string, body: string) => /javascript|ecmascript/i.test(ct) || (/^(?:text\/plain|application\/octet-stream|)$/i.test((ct.split(';')[0] ?? '').trim()) && /(?:function|=>|var |const |import )/.test(body.slice(0, 2000)));

export function toEndpoint(r: DiscoveryReference, origin: string): Endpoint {
  let path = r.url; try { const u = new URL(r.url.replace(/[{}]/g, m => (m === '{' ? '%7B' : '%7D'))); path = u.origin === origin ? decodeURIComponent(u.pathname + u.search) : r.url; } catch { /* keep */ }
  return { ...r, path, status: 0, contentType: '', bytes: 0, methodsAllowed: [], auth: 'unknown', corsAllowOrigin: null, corsAllowCredentials: null, corsReflectsOrigin: false, dataHints: [], tested: false, technology: serverlessEvidence(r.url) ? [(serverlessEvidence(r.url) ?? "")] : [] };
}
export function mergeRefs(list: DiscoveryReference[], origin: string): Endpoint[] {
  const map = new Map<string, Endpoint>();
  for (const r of list) {
    let key: string; try { const u = new URL(r.url.replace(/[{}]/g, m => (m === '{' ? '%7B' : '%7D'))); key = `${r.method.toUpperCase()} ${u.origin}${normalizePathTemplate(decodeURIComponent(u.pathname))}${u.search ? '?' + [...u.searchParams.keys()].sort().join(',') : ''}`; } catch { continue; }
    const ex = map.get(key);
    if (!ex) { map.set(key, toEndpoint(r, origin)); continue; }
    ex.source = [...new Set([...ex.source.split(' + '), r.source])].slice(0, 5).join(' + ');
    ex.locations=[...new Set([...(ex.locations??[]),...(r.locations??[])])].slice(0,10);
    ex.parameters = [...new Set([...ex.parameters, ...r.parameters])]; ex.fields = [...new Set([...ex.fields, ...r.fields])];
    ex.expectedHeaders = [...new Set([...ex.expectedHeaders, ...r.expectedHeaders])]; ex.requestSchema = { ...ex.requestSchema, ...r.requestSchema };
    if (ex.kind === 'route' || ex.kind === 'api') ex.kind = r.kind !== 'route' ? r.kind : ex.kind;
  }
  return [...map.values()];
}
function schemaOf(v: unknown, depth = 0): Record<string, string> {
  const out: Record<string, string> = {}; if (!v || typeof v !== 'object' || depth > 1) return out;
  const o = Array.isArray(v) ? (v[0] as Record<string, unknown> | undefined) ?? {} : (v as Record<string, unknown>);
  for (const [k, x] of Object.entries(o).slice(0, 40)) out[k] = Array.isArray(x) ? 'array' : x === null ? 'null' : typeof x;
  return out;
}
const OAS_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];
function parseOpenApi(url: string, spec: Record<string, any>, origin: string): DiscoveryReference[] {
  const refs: DiscoveryReference[] = []; const servers: string[] = Array.isArray(spec['servers']) ? spec['servers'].map((s: any) => String(s.url ?? '')) : spec['host'] ? [`${(spec['schemes']?.[0] ?? 'https')}://${spec['host']}${spec['basePath'] ?? ''}`] : [''];
  let base = servers[0] ?? ''; try { base = new URL(base || '/', url).toString().replace(/\/$/, ''); } catch { base = origin; }
  for (const [p, item] of Object.entries<any>(spec['paths'] ?? {}).slice(0, 300)) for (const m of OAS_METHODS) {
    const op = item?.[m]; if (!op) continue;
    const params = [...(item.parameters ?? []), ...(op.parameters ?? [])];
    const headers = params.filter((x: any) => x?.in === 'header').map((x: any) => x.name);
    const body = op.requestBody?.content?.['application/json']?.schema?.properties ?? params.find((x: any) => x?.in === 'body')?.schema?.properties ?? {};
    const secured = Array.isArray(op.security) ? op.security.length > 0 : Boolean(spec['security']?.length);
    const u = base + p.replace(/\{([^}]+)\}/g, '{$1}');
    refs.push({ url: u, method: m.toUpperCase(), locations:[url], source: `openapi${secured ? ':auth' : ':sem-security'}`, kind: classifyEndpoint(u), parameters: params.filter((x: any) => x?.name).map((x: any) => x.name), fields: Object.keys(body), expectedHeaders: headers, requestSchema: Object.fromEntries(Object.entries<any>(body).map(([k, v]) => [k, String(v?.type ?? 'unknown')])), dynamic: /\{/.test(p), external: new URL(u.replace(/[{}]/g,'_')).origin !== origin });
  }
  return refs;
}
export async function discover(http: HttpEngine, origin: string, profile: Profile, c: CrawlOutput, seedRefs: DiscoveryReference[] = []): Promise<Discovery> {
  const cfg = http.config; const budget = new AstBudget(); const refs: DiscoveryReference[] = [...c.references, ...seedRefs]; const bodies = new Map<string, string>();
  const secrets: SensitiveSample[] = []; const graphql: Discovery['graphql'] = []; const ws = new Set<string>(); const sourceMaps: SourceMapInfo[] = []; const manifests = new Set<string>(); const openapi: Discovery['openapi'] = []; const routes = new Set<string>();
  const stats = { ast: 0, regexOnly: 0 }; let chunksFound = 0, chunksFetched = 0; const analyzed = new Set<string>(); const maps: { url: string; from: string }[] = [];
  const absorb = (a: JsAnalysis, url: string) => {
    refs.push(...a.references); a.graphql.forEach(g => graphql.push(g)); a.websockets.forEach(w => ws.add(w)); secrets.push(...a.secrets.map(s => ({ ...s, location: url })));
    for (const r of a.references) if (r.source === 'js:route-table' || r.source === 'js:route-config') routes.add(r.url);
    a.parser === 'ast' ? stats.ast++ : stats.regexOnly++;
  };
  // 1) inline scripts
  for (const s of c.inlineScripts.slice(0, 30)) { absorb(await analyzeJs(s.url, s.body, budget), s.url); }
  // 2) external scripts + lazy chunks (two waves)
  let wave = [...c.scripts.keys()]; const maxScripts = cfg.maxScripts;
  for (let round = 0; round < 3 && wave.length; round++) {
    const next: string[] = [];
    const batch = wave.filter(u => !analyzed.has(u)).slice(0, Math.max(0, maxScripts - analyzed.size));
    for (let i = 0; i < batch.length; i += cfg.concurrency) {
      const part = batch.slice(i, i + cfg.concurrency);
      const docs = await Promise.all(part.map(u => http.request(u)));
      for (let j = 0; j < part.length; j++) {
        const u = part[j], d = docs[j]; if (!u || !d) continue; analyzed.add(u); if (!d.ok || d.status !== 200 || !isJsLike(d.contentType, d.body)) continue;
        const cl = classify(d, profile, new URL(u).pathname); if (cl.kind === 'spa-fallback' || cl.kind === 'soft-404') continue;
        bodies.set(u, d.body); if (round > 0) chunksFetched++;
        const a = await analyzeJs(u, d.body, budget); absorb(a, u);
        if (a.sourceMap && !a.sourceMap.startsWith('data:')) { try { maps.push({ url: new URL(a.sourceMap, u).toString(), from: u }); } catch { /* ignore */ } }
        for (const ch of a.chunks) { try { const full = new URL(ch, u).toString(); if (new URL(full).origin === origin && !analyzed.has(full) && !c.scripts.has(full)) { next.push(full); chunksFound++; } } catch { /* ignore */ } }
      }
    }
    wave = [...new Set(next)];
  }
  // 3) manifests and service workers (fixed, small candidate list; accepted only if classified as a real resource)
  const mcands = ['/manifest.json', '/site.webmanifest', '/asset-manifest.json', '/.vite/manifest.json', '/manifest.webmanifest', '/sw.js', '/service-worker.js', '/ngsw.json'];
  
  for (const p of mcands) {
    if (!http.canAfford() ) break;
    const d = await http.request(origin + p); if (!d.ok || d.status !== 200) continue;
    const cl = classify(d, profile, p); if (cl.kind !== 'resource') continue;
    if (/\.js$/.test(p) && isJsLike(d.contentType,d.body)) { manifests.add(origin+p); bodies.set(origin+p,d.body); const a = await analyzeJs(origin + p, d.body, budget); absorb(a, origin + p); continue; }
    try {
      const j = JSON.parse(d.body); if (!j || typeof j!=='object') continue; manifests.add(origin+p); const urls = new Set<string>();
      for (const k of ['start_url', 'scope']) if (typeof j[k] === 'string') urls.add(j[k]);
      for (const sc of j.shortcuts ?? []) if (sc?.url) urls.add(sc.url);
      for (const v of Object.values<any>(j.files ?? j)) if (typeof v === 'string' && /\.m?js$/.test(v)) urls.add(v); else if (v?.file && /\.m?js$/.test(v.file)) urls.add(v.file);
      for (const u of urls) { try { const full = new URL(u, origin + p).toString(); if (new URL(full).origin !== origin) continue; if (/\.m?js$/.test(full)) { if (!analyzed.has(full) && analyzed.size < maxScripts) { const dd = await http.request(full); if (dd.ok && dd.status === 200 && isJsLike(dd.contentType, dd.body)) { analyzed.add(full); bodies.set(full, dd.body); const a = await analyzeJs(full, dd.body, budget); absorb(a, full); chunksFetched++; } } } else routes.add(full); } catch { /* ignore */ } }
    } catch { /* not JSON */ }
  }
  for (const r of c.related) {
    if (r.status !== 200) continue; const p = new URL(r.finalUrl).pathname;
    if (/_buildManifest\.js$/.test(p)) { const a = await analyzeJs(r.finalUrl, r.body, budget); for (const m of r.body.matchAll(/["'](\/[\w\-/\[\].]+)["']\s*:/g)) routes.add(origin + m[1]); void a; manifests.add(r.finalUrl); }
  }
  // 4) source maps (only advertised ones + a bounded guess for the main bundle)
  if (!maps.length) { const first = [...bodies.keys()].find(u => /\.m?js$/.test(u)); if (first && http.canAfford()) maps.push({ url: first + '.map', from: first }); }
  for (const m of maps.slice(0, 4)) {
    if (!http.canAfford()) break; const d = await http.request(m.url); if (!d.ok || d.status !== 200) continue;
    const cl = classify(d, profile, new URL(m.url).pathname); if (cl.kind !== 'resource') continue;
    try {
      const j = JSON.parse(d.body); if (j.version !== 3 || !Array.isArray(j.sources)) continue;
      const own = (j.sources as string[]).filter(s => !/node_modules/.test(s));
      let analyzedBytes = 0; const contents: string[] = Array.isArray(j.sourcesContent) ? j.sourcesContent : [];
      for (let i = 0; i < j.sources.length && analyzedBytes < 400_000; i++) { const s = j.sources[i]; if (/node_modules/.test(s) || typeof contents[i] !== 'string') continue; analyzedBytes += (contents[i] ?? "").length; absorb(await analyzeJs(`${m.url}::${s}`, (contents[i] ?? ""), budget), `${m.url}::${s}`); }
      sourceMaps.push({ url: m.url, sources: j.sources.length, sampleSources: own.slice(0, 12), analyzedBytes });
    } catch { /* invalid map */ }
  }
  // 5) API documentation (OpenAPI/Swagger)
  for (const p of ['/openapi.json', '/swagger.json', '/v3/api-docs', '/api-docs', '/api/openapi.json', '/swagger/v1/swagger.json', '/api/swagger.json']) {
    if (!http.canAfford() || openapi.length >= 2) break; const d = await http.request(origin + p); if (!d.ok || d.status !== 200) continue;
    if (classify(d, profile, p).kind !== 'resource') continue;
    try { const j = JSON.parse(d.body); if (!j.openapi && !j.swagger) continue; const r = parseOpenApi(origin + p, j, origin); refs.push(...r); openapi.push({ url: origin + p, paths: Object.keys(j.paths ?? {}).length }); } catch { /* not a spec */ }
  }
  // 6) external hosts (inventory only — never probed)
  const endpoints = mergeRefs(refs, origin).filter(e => { try { const u = new URL(e.url.replace(/[{}]/g, '_')); return !(u.hostname.endsWith('w3.org') || u.hostname.endsWith('schema.org') || u.hostname.endsWith('xmlns.com') || u.hostname.endsWith('reactjs.org') || u.hostname.endsWith('github.com') && e.source.startsWith('js:string')); } catch { return false; } });
  const external = [...new Set(endpoints.filter(e => e.external).map(e => { try { return new URL(e.url.replace(/[{}]/g, '_')).host; } catch { return ''; } }).filter(Boolean))].slice(0, 30);
  void extractParams; void schemaOf; void detectSensitive;
  return { endpoints, scripts: [...bodies.keys()], scriptBodies: bodies, secrets, sourceMaps, graphql, websockets: [...ws], manifests: [...manifests], openapi, clientRoutes: [...routes].slice(0, 100), parserStats: stats, chunksFound, chunksFetched, externalHosts: external };
}
export { schemaOf };
