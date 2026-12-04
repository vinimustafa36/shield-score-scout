import type { HttpDocument, HttpMethod, ScanConfig } from './types';
import { assertPublicUrl, validatePublicDns } from './scope';
import { detectSensitive } from './sensitive-data';

const UA = 'SentinelaSecScanner/3.0 (+authorized security assessment)';
export type RequestInitSafe = { method?: HttpMethod; headers?: Record<string, string>; body?: string; safePost?: boolean; cache?: boolean; allowExternalRedirect?: boolean; followRedirects?: boolean; anonymous?: boolean };
export type EngineStats = { requests: number; cacheHits: number; deduped: number; retries: number; blocked: number; budgetExhausted: boolean; timeouts: number };

export async function sha256(text: string): Promise<string> {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(b)).slice(0, 12).map(v => v.toString(16).padStart(2, '0')).join('');
}
const LOGIN_PATH = /\/(login|signin|sign-in|auth|account\/login|admin\/login|entrar|acesso|wp-login\.php)\b/i;
export function detectLoginPage(url: string, body: string, contentType: string): boolean {
  if (!contentType.includes('html')) return false;
  const lower = body.toLowerCase();
  const password = /<input[^>]+type=["']?password/i.test(body);
  let score = (password ? 3 : 0) + (password && /<form/i.test(body) ? 2 : 0) + (LOGIN_PATH.test(url) ? 2 : 0);
  for (const s of ['forgot password', 'esqueci minha senha', 'sign in', 'log in', 'fazer login', 'senha', 'password']) if (lower.includes(s)) score++;
  return score >= 4;
}
export class CookieJar {
  private cookies = new Map<string, {name:string; value:string; host:string; path:string; secure:boolean; expires:number}>();
  update(values: string[], target: string) {
    const u = new URL(target);
    for (const raw of values) {
      const [pair = '', ...attrs] = raw.split(';'); const i = pair.indexOf('='); if (i < 1) continue;
      const name = pair.slice(0, i).trim(); const value = pair.slice(i + 1);
      const options = Object.fromEntries(attrs.map(a => { const [k = '', ...v] = a.trim().split('='); return [k.toLowerCase(), v.join('=')]; }));
      // Host-only isolation is intentional: cookies never cross a scan origin.
      if (options['domain'] && options['domain'].replace(/^\./, '').toLowerCase() !== u.hostname) continue;
      const path = options['path']?.startsWith('/') ? options['path'] : u.pathname.slice(0, u.pathname.lastIndexOf('/') + 1) || '/';
      const expires = options['max-age'] !== undefined ? Date.now() + Number(options['max-age']) * 1000 : options['expires'] ? Date.parse(options['expires']) : Infinity;
      const key = `${u.origin} ${path} ${name}`;
      if (expires <= Date.now()) this.cookies.delete(key);
      else this.cookies.set(key, {name, value, host:u.origin, path, secure:'secure' in options, expires});
    }
  }
  header(target:string): string | null {
    const u = new URL(target); const matches = [...this.cookies.values()].filter(c => c.host === u.origin && c.expires > Date.now() && (!c.secure || u.protocol === 'https:') && (u.pathname === c.path || u.pathname.startsWith(c.path.endsWith('/') ? c.path : c.path + '/')));
    return matches.length ? matches.sort((a,b)=>b.path.length-a.path.length).map(c=>`${c.name}=${c.value}`).join('; ') : null;
  }
}
async function readBounded(res: Response, limit: number, encoding = 'utf-8'): Promise<{ text: string; truncated: boolean }> {
  if (!res.body) return { text: '', truncated: false };
  const reader = res.body.getReader(); const chunks: Uint8Array[] = []; let n = 0, truncated = false;
  for (;;) {
    const { done, value } = await reader.read(); if (done) break;
    if (n + value.length > limit) { chunks.push(value.slice(0, limit - n)); truncated = true; await reader.cancel(); break; }
    chunks.push(value); n += value.length;
  }
  const all = new Uint8Array(chunks.reduce((a, c) => a + c.length, 0)); let off = 0; for (const c of chunks) { all.set(c, off); off += c.length; }
  return { text: new TextDecoder(encoding).decode(all), truncated };
}
function emptyDoc(url: string, final: string, chain: HttpDocument['redirectChain'], started: number, error: string): HttpDocument {
  return { requestedUrl: url, finalUrl: final, status: 0, redirectChain: chain, headers: {}, contentType: '', contentLength: null, receivedBytes: 0, cookies: [], server: null, technology: [], bodyHash: '', bodyPreview: '', htmlTitle: null, isLoginPage: false, elapsedMs: Date.now() - started, body: '', ok: false, truncated: false, networkError: error };
}
export class HttpEngine {
  stats: EngineStats = { requests: 0, cacheHits: 0, deduped: 0, retries: 0, blocked: 0, budgetExhausted: false, timeouts: 0 };
  private sensitiveResources = new Set<string>();
  markSensitive(url:string) { const u=new URL(url); this.sensitiveResources.add(u.origin+u.pathname); for(const [k,d] of this.cache) if(new URL(d.requestedUrl).origin+new URL(d.requestedUrl).pathname === u.origin+u.pathname) this.cache.delete(k); }
  private jar = new CookieJar(); private cache = new Map<string, HttpDocument>(); private inflight = new Map<string, Promise<HttpDocument>>();
  cap: number | null = null; private active = 0; private waiters: (() => void)[] = []; private nextAt = 0; private dnsChecked = new Set<string>(); private deadline: number;
  constructor(readonly config: ScanConfig, private fetcher: typeof fetch = fetch, readonly targetOrigin: string) {
    // Workers fetch requires its global receiver, even when injected and called as an engine method.
    // Reuse the bound transport for both DNS validation and target requests.
    this.fetcher = fetcher.bind(globalThis);
    this.deadline = Date.now() + config.maxDurationMs;
  }
  canAfford(n = 1) { const lim = this.cap === null ? this.config.requestBudget : Math.min(this.cap, this.config.requestBudget); return this.stats.requests + n <= lim && Date.now() < this.deadline; }
  /** Limits how many requests a phase may spend so later phases keep a reserve. */
  async capped<T>(max: number, fn: () => Promise<T>): Promise<T> { const prev = this.cap; this.cap = Math.min(this.stats.requests + max, prev ?? Infinity); try { return await fn(); } finally { this.cap = prev; } }
  remaining() { const lim = this.cap === null ? this.config.requestBudget : Math.min(this.cap, this.config.requestBudget); return Math.max(0, lim - this.stats.requests); }
  private async slot<T>(fn: () => Promise<T>): Promise<T> {
    while (this.active >= this.config.concurrency) await new Promise<void>(r => this.waiters.push(r));
    this.active++;
    try { const wait = Math.max(0, this.nextAt - Date.now()); this.nextAt = Math.max(Date.now(), this.nextAt) + this.config.intervalMs; if (wait) await new Promise(r => setTimeout(r, wait)); return await fn(); }
    finally { this.active--; this.waiters.shift()?.(); }
  }
  async request(url: string, init: RequestInitSafe = {}): Promise<HttpDocument> {
    const method = init.method ?? 'GET';
    let u:URL;
    try { u = assertPublicUrl(url); const t = new URL(this.targetOrigin); if (u.hostname.replace(/^www\./, '') !== t.hostname.replace(/^www\./, '')) throw new Error('Alvo fora do escopo autorizado.'); }
    catch (e) { this.stats.blocked++; return emptyDoc(url,url,[],Date.now(),e instanceof Error ? e.message : 'Escopo inválido'); }
    if (this.sensitiveResources.has(u.origin+u.pathname) && method !== 'OPTIONS' && method !== 'HEAD') { this.stats.blocked++; return emptyDoc(url,url,[],Date.now(),'Coleta adicional interrompida: possível dado sensível.'); }
    if (/\/(?:logout|signout|delete|destroy|remove|execute|exec|purge|truncate|unsubscribe)(?:[/.]|$)/i.test(u.pathname) || [...u.searchParams].some(([k,v])=>/^(?:action|do|cmd|task)$/i.test(k)&&/delete|drop|remove|exec|logout|update|purge/i.test(v))) { this.stats.blocked++; return emptyDoc(url,url,[],Date.now(),'Ação potencialmente mutável bloqueada.'); }
    if (!['GET','HEAD','OPTIONS','POST'].includes(method)) { this.stats.blocked++; return emptyDoc(url,url,[],Date.now(),'Método não permitido.'); }
    if (method === 'POST' && (!init.safePost || init.body !== JSON.stringify({query:'query Sentinela { __typename }'}))) { this.stats.blocked++; return emptyDoc(url, url, [], Date.now(), 'POST bloqueado: somente consulta GraphQL __typename inofensiva é permitida.'); }
    const key = `${method} ${url} ${JSON.stringify(init.headers ?? {})} ${init.body ?? ''} ${init.followRedirects !== false} ${Boolean(init.anonymous)}`;
    const cached = init.cache !== false ? this.cache.get(key) : undefined; if (cached) { this.stats.cacheHits++; return cached; }
    const running = this.inflight.get(key); if (running) { this.stats.deduped++; return running; }
    if (!this.canAfford()) { this.stats.budgetExhausted = true; return emptyDoc(url, url, [], Date.now(), 'orçamento ou tempo de varredura esgotado'); }
    const p = this.slot(() => this.run(url, method, init)).then(d => { if (init.cache !== false && !this.sensitiveResources.has(new URL(d.finalUrl).origin+new URL(d.finalUrl).pathname)) this.cache.set(key, d); return d; }).finally(() => this.inflight.delete(key));
    this.inflight.set(key, p); return p;
  }
  async many(urls: string[], init?: RequestInitSafe): Promise<HttpDocument[]> { return Promise.all(urls.map(u => this.request(u, init))); }
  private async run(url: string, method: HttpMethod, init: RequestInitSafe): Promise<HttpDocument> {
    const started = Date.now(); const chain: HttpDocument['redirectChain'] = []; let current = url; let origin = '';
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        for (let hop = 0; hop <= 5; hop++) {
          const u = assertPublicUrl(current); origin ||= u.origin;
          if(u.hostname.replace(/^www\./,'')!==new URL(this.targetOrigin).hostname.replace(/^www\./,''))throw new Error('Redirect fora do escopo bloqueado.');
          if (/\/(?:logout|signout|delete|destroy|remove|execute|exec|purge|truncate|unsubscribe)(?:[/.]|$)/i.test(u.pathname) || [...u.searchParams].some(([k,v])=>/^(?:action|do|cmd|task)$/i.test(k)&&/delete|drop|remove|exec|logout|update|purge/i.test(v))) throw new Error('Redirect para ação mutável bloqueado.');
          if(this.sensitiveResources.has(u.origin+u.pathname)&&method!=='OPTIONS'&&method!=='HEAD')throw new Error('Coleta adicional de dados sensíveis bloqueada.');
          if (!this.dnsChecked.has(u.hostname)) { await validatePublicDns(u.hostname, this.fetcher); this.dnsChecked.add(u.hostname); }
          if (!this.canAfford()) { this.stats.budgetExhausted = true; return emptyDoc(url, current, chain, started, 'orçamento esgotado'); }
          this.stats.requests++;
          const headers: Record<string, string> = { 'user-agent': UA, accept: '*/*', ...(init.headers ?? {}) };
          const cookie = !init.anonymous ? this.jar.header(current) : null; if (cookie) headers['cookie'] = cookie;
          if (init.anonymous) { delete headers['cookie']; delete headers['authorization']; }
          const res = await this.fetcher(current, { method: hop === 0 ? method : 'GET', headers, body: hop === 0 ? init.body ?? null : null, redirect: 'manual', signal: AbortSignal.timeout(this.config.timeoutMs) });
          const sc = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie?.() ?? (res.headers.get('set-cookie') ? [res.headers.get('set-cookie') ?? ''] : []);
          if (!init.anonymous) this.jar.update(sc, current);
          const loc = res.headers.get('location');
          if (res.status >= 300 && res.status < 400 && loc && hop < 5 && init.followRedirects !== false) {
            const next = new URL(loc, current).toString(); chain.push({ status: res.status, location: loc });
            if (new URL(next).hostname.replace(/^www\./, '') !== new URL(this.targetOrigin).hostname.replace(/^www\./, '')) { return await this.finish(res, url, current, chain, started, sc, method === 'HEAD'); }
            current = next; await res.body?.cancel(); continue;
          }
          return await this.finish(res, url, current, chain, started, sc, method === 'HEAD');
        }
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        if (/timeout|aborted/i.test(msg)) this.stats.timeouts++;
        if (attempt === 0 && method !== 'POST' && this.canAfford() && !/bloquead|reservad|privad|permitid|DNS/i.test(msg)) { this.stats.retries++; await new Promise(r => setTimeout(r, 250)); continue; }
        return emptyDoc(url, current, chain, started, msg);
      }
    }
    return emptyDoc(url, current, chain, started, 'falha inesperada');
  }
  private async finish(res: Response, url: string, finalUrl: string, chain: HttpDocument['redirectChain'], started: number, cookies: string[], head: boolean): Promise<HttpDocument> {
    const headers: Record<string, string> = {}; res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    const ct = headers['content-type'] ?? '';
    const metadata = /\.map(?:\?|$)|openapi|swagger|api-docs|manifest|\/wp-json\/?$/i.test(finalUrl);
    const limit = /json/.test(ct)&&!metadata ? Math.min(this.config.maxBodyBytes,16384):this.config.maxBodyBytes; const binary = /image|font|video|audio|zip|octet-stream|pdf/i.test(ct) && !/json|xml|text/i.test(ct);
    const { text, truncated } = head ? { text: '', truncated: false } : binary ? await readBounded(res, 2048, 'latin1') : await readBounded(res, limit);
    if (head) await res.body?.cancel();
    // Stop same-resource pagination immediately, before later discovery/test phases.
    if (!head && !metadata && /json/i.test(ct) && (await detectSensitive(text,finalUrl)).length) this.markSensitive(finalUrl);
    const title = text.match(/<title[^>]*>([\s\S]{0,200}?)<\/title>/i)?.[1]?.trim() ?? null;
    return { requestedUrl: url, finalUrl, status: res.status, redirectChain: chain, headers, contentType: ct, contentLength: headers['content-length'] ? Number(headers['content-length']) : null, receivedBytes: text.length, cookies, server: headers['server'] ?? null, technology: [], bodyHash: await sha256(text), bodyPreview: text.slice(0, 300), htmlTitle: title, isLoginPage: detectLoginPage(finalUrl, text, ct), elapsedMs: Date.now() - started, body: text, ok: true, truncated };
  }
}
