import type { HttpDocument, HttpMethod, ScanConfig } from './types';
import { assertPublicUrl, validatePublicDns } from './scope';

const UA = 'SentinelaSecScanner/3.0 (+authorized security assessment)';
export type RequestInitSafe = { method?: HttpMethod; headers?: Record<string, string>; body?: string; safePost?: boolean; cache?: boolean; allowExternalRedirect?: boolean; followRedirects?: boolean };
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
class CookieJar {
  private cookies = new Map<string, string>();
  update(setCookies: string[]) { for (const c of setCookies) { const [pair = ''] = c.split(';'); const i = pair.indexOf('='); if (i > 0) this.cookies.set(pair.slice(0, i).trim(), pair.slice(i + 1)); } }
  header(): string | null { return this.cookies.size ? [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ') : null; }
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
  private jar = new CookieJar(); private cache = new Map<string, HttpDocument>(); private inflight = new Map<string, Promise<HttpDocument>>();
  cap: number | null = null; private active = 0; private waiters: (() => void)[] = []; private nextAt = 0; private dnsChecked = new Set<string>(); private deadline: number;
  constructor(readonly config: ScanConfig, private fetcher: typeof fetch = fetch) { this.deadline = Date.now() + config.maxDurationMs; }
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
    if (method === 'POST' && !init.safePost) { this.stats.blocked++; return emptyDoc(url, url, [], Date.now(), 'POST bloqueado: marque explicitamente como seguro.'); }
    const key = `${method} ${url} ${JSON.stringify(init.headers ?? {})} ${init.body ?? ''}`;
    if (init.cache !== false && this.cache.has(key)) { this.stats.cacheHits++; return this.cache.get(key)!; }
    const running = this.inflight.get(key); if (running) { this.stats.deduped++; return running; }
    if (!this.canAfford()) { this.stats.budgetExhausted = true; return emptyDoc(url, url, [], Date.now(), 'orçamento ou tempo de varredura esgotado'); }
    const p = this.slot(() => this.run(url, method, init)).then(d => { if (init.cache !== false) this.cache.set(key, d); return d; }).finally(() => this.inflight.delete(key));
    this.inflight.set(key, p); return p;
  }
  async many(urls: string[], init?: RequestInitSafe): Promise<HttpDocument[]> { return Promise.all(urls.map(u => this.request(u, init))); }
  private async run(url: string, method: HttpMethod, init: RequestInitSafe): Promise<HttpDocument> {
    const started = Date.now(); const chain: HttpDocument['redirectChain'] = []; let current = url; let origin = '';
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        for (let hop = 0; hop <= 5; hop++) {
          const u = assertPublicUrl(current); origin ||= u.origin;
          if (!this.dnsChecked.has(u.hostname)) { await validatePublicDns(u.hostname, this.fetcher); this.dnsChecked.add(u.hostname); }
          if (!this.canAfford()) { this.stats.budgetExhausted = true; return emptyDoc(url, current, chain, started, 'orçamento esgotado'); }
          this.stats.requests++;
          const headers: Record<string, string> = { 'user-agent': UA, accept: '*/*', ...(init.headers ?? {}) };
          const cookie = u.origin === origin ? this.jar.header() : null; if (cookie) headers.cookie = cookie;
          const res = await this.fetcher(current, { method: hop === 0 ? method : 'GET', headers, body: hop === 0 ? init.body ?? null : null, redirect: 'manual', signal: AbortSignal.timeout(this.config.timeoutMs) });
          const sc = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie?.() ?? [];
          if (u.origin === origin) this.jar.update(sc);
          const loc = res.headers.get('location');
          if (res.status >= 300 && res.status < 400 && loc && hop < 5 && init.followRedirects !== false) {
            const next = new URL(loc, current).toString(); chain.push({ status: res.status, location: loc });
            if (!init.allowExternalRedirect && new URL(next).origin !== origin && new URL(next).hostname.replace(/^www\./, '') !== u.hostname.replace(/^www\./, '')) { return await this.finish(res, url, current, chain, started, sc, method === 'HEAD'); }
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
    const ct = headers['content-type'] ?? ''; const binary = /image|font|video|audio|zip|octet-stream|pdf/i.test(ct) && !/json|xml|text/i.test(ct);
    const { text, truncated } = head ? { text: '', truncated: false } : binary ? await readBounded(res, 2048, 'latin1') : await readBounded(res, this.config.maxBodyBytes);
    if (head) await res.body?.cancel();
    const title = text.match(/<title[^>]*>([\s\S]{0,200}?)<\/title>/i)?.[1]?.trim() ?? null;
    return { requestedUrl: url, finalUrl, status: res.status, redirectChain: chain, headers, contentType: ct, contentLength: headers['content-length'] ? Number(headers['content-length']) : null, receivedBytes: text.length, cookies, server: headers.server ?? null, technology: [], bodyHash: await sha256(text), bodyPreview: text.slice(0, 300), htmlTitle: title, isLoginPage: detectLoginPage(finalUrl, text, ct), elapsedMs: Date.now() - started, body: text, ok: true, truncated };
  }
}
