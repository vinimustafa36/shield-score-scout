import type { HttpDocument, Profile, ResponseKind } from './types';

export function normalizeBody(body: string): string {
  return body.replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/nonce="[^"]*"/g, '').replace(/\b[0-9a-f]{16,}\b/gi, 'H').replace(/\d+/g, '0').replace(/\s+/g, ' ').trim().toLowerCase();
}
export function shingles(text: string, k = 5): Set<string> {
  const t = text.split(' '); const out = new Set<string>();
  if (t.length < k) { out.add(text); return out; }
  for (let i = 0; i <= t.length - k && out.size < 4000; i++) out.add(t.slice(i, i + k).join(' '));
  return out;
}
export function similarity(a: string, b: string): number {
  if (a === b) return 1; if (!a || !b) return 0;
  const A = shingles(normalizeBody(a)), B = shingles(normalizeBody(b)); let inter = 0;
  for (const s of A) if (B.has(s)) inter++;
  return inter / Math.max(1, A.size + B.size - inter);
}
export function isHtml(d: HttpDocument) { return /html|xhtml/i.test(d.contentType) || /^\s*<(?:!doctype|html)/i.test(d.body); }
const ERR_RE = /(?:internal server error|something went wrong|application error|bad gateway|service unavailable|erro interno|página não encontrada|page not found|not found|404)/i;
const CHALLENGE = /just a moment|cf-challenge|attention required|access denied|request blocked|captcha/i;

/** Global response fingerprint: HTTP 200 alone is never evidence of exposure. */
export function classify(d: HttpDocument, p: Profile, expectedPath?: string): { kind: ResponseKind; reason: string; similarityToFallback: number } {
  if (!d.ok) return { kind: 'error', reason: d.networkError ?? 'sem resposta', similarityToFallback: 0 };
  if (d.headers['cf-mitigated'] || (CHALLENGE.test(d.body.slice(0, 5000)) && [403, 429, 503, 200].includes(d.status) && isHtml(d))) return { kind: 'challenge', reason: 'desafio de proteção de borda', similarityToFallback: 0 };
  if (d.status === 401) return { kind: 'unauthorized', reason: 'HTTP 401', similarityToFallback: 0 };
  if (d.status === 403) return { kind: 'forbidden', reason: 'HTTP 403', similarityToFallback: 0 };
  if (d.status === 404 || d.status === 410) return { kind: 'not-found', reason: `HTTP ${d.status}`, similarityToFallback: 0 };
  if (d.status >= 500) return { kind: 'error', reason: `HTTP ${d.status}`, similarityToFallback: 0 };
  if (d.status >= 300 && d.status < 400) return { kind: 'app-redirect', reason: 'redirect HTTP', similarityToFallback: 0 };
  if (d.isLoginPage || (p.login && isHtml(d) && similarity(d.body, p.login.body) > 0.82)) return { kind: 'login', reason: 'formulário/URL de autenticação', similarityToFallback: 0 };
  if (/<meta[^>]+http-equiv=["']refresh/i.test(d.body) || /^\s*(?:window\.)?location(?:\.href)?\s*=\s*["'][^"']+["'];?\s*$/m.test(d.body.slice(0, 1000))) return { kind: 'app-redirect', reason: 'redirect em nível de aplicação', similarityToFallback: 0 };
  let best = 0;
  for (const m of p.misses) if (m.ok) best = Math.max(best, d.bodyHash === m.bodyHash ? 1 : (isHtml(d) === isHtml(m) ? similarity(d.body, m.body) : 0));
  const rootSim = isHtml(d) && p.root.ok ? similarity(d.body, p.root.body) : 0;
  const expectsAsset = expectedPath && /\.(?:env|git|sql|zip|json|log|bak|lock|xml|php|txt)(?:$|\/|\?)|\/\.(?:git|env|svn)/i.test(expectedPath);
  if (p.misses.some(m => m.status === 200 && isHtml(m)) && isHtml(d) && (best >= 0.88 || (expectsAsset && rootSim >= 0.88))) return { kind: 'spa-fallback', reason: 'idêntico/similar ao fallback da SPA', similarityToFallback: Math.max(best, rootSim) };
  if (isHtml(d) && ERR_RE.test(d.htmlTitle ?? '') && d.body.length < 20000) return { kind: 'soft-404', reason: 'HTTP 200 com página de erro/não encontrado', similarityToFallback: best };
  if (isHtml(d) && /(<h1[^>]*>\s*(?:404|not found|error|erro)|something went wrong|stack trace)/i.test(d.body.slice(0, 8000)) && d.body.length < 30000) return { kind: 'soft-404', reason: 'página de erro genérica com HTTP 200', similarityToFallback: best };
  if (p.misses.some(m=>m.status===200) && best>=0.94 && !isHtml(d)) return {kind:'soft-404', reason:'réplica do erro JSON/texto global', similarityToFallback:best};
  return { kind: 'resource', reason: 'resposta distinta de fallback, login, erro e redirect', similarityToFallback: best };
}
export function protectedKind(k: ResponseKind): boolean { return k === 'login' || k === 'unauthorized' || k === 'forbidden' || k === 'challenge'; }
export function falsePositiveKind(k: ResponseKind): boolean { return ['spa-fallback', 'soft-404', 'login', 'error', 'app-redirect', 'not-found', 'forbidden', 'unauthorized', 'challenge'].includes(k); }
