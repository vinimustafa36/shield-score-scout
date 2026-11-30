import type { Finding } from '../../scanner-types';
import type { HttpDocument } from '../types';
import type { InjectionPoint, SecurityContext } from '../security-types';
import { classify, similarity } from '../false-positive.server';

export const rid = () => Math.random().toString(36).slice(2, 8);
export function withParam(url: string, param: string, value: string, extra: Record<string, string> = {}): string {
  const u = new URL(url); u.searchParams.set(param, value); for (const [k, v] of Object.entries(extra)) u.searchParams.set(k, v); return u.toString();
}
/** Raw query override (keeps payload encoding exactly as given). */
export function withRawParam(url: string, param: string, rawValue: string): string {
  const u = new URL(url); const keep = [...u.searchParams].filter(([k]) => k !== param).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
  u.search = ''; return `${u.toString()}?${[...keep, `${encodeURIComponent(param)}=${rawValue}`].join('&')}`;
}
export function collectPoints(ctx: Pick<SecurityContext, 'crawl' | 'endpoints' | 'origin'>, max = 10): InjectionPoint[] {
  const out = new Map<string, InjectionPoint>(); const origin = ctx.origin;
  const add = (url: string, param: string, value: string, source: string, kind: string) => {
    try { const u = new URL(url); if (u.origin !== origin || /^(?:_|utm_|fbclid|gclid|nonce|csrf|token|_wpnonce)/i.test(param) || /\.(?:js|css|png|jpe?g|svg|woff2?)$/i.test(u.pathname)) return; const key = `${u.pathname}?${param}`; if (!out.has(key)) out.set(key, { url: u.toString(), param, value: value || '1', source, kind }); } catch { /* ignore */ }
  };
  for (const d of ctx.crawl.documents) { try { const u = new URL(d.finalUrl); for (const [k, v] of u.searchParams) add(d.finalUrl, k, v, 'página rastreada', 'query'); } catch { /* ignore */ } }
  for (const l of ctx.crawl.sitemapUrls) { try { const u = new URL(l); for (const [k, v] of u.searchParams) add(l, k, v, 'sitemap', 'query'); } catch { /* ignore */ } }
  for (const f of ctx.crawl.forms) if (f.method === 'GET') for (const x of f.fields) if (!['hidden', 'submit', 'button', 'password', 'file', 'checkbox', 'radio'].includes(x.type)) add(f.action, x.name, 'teste', 'formulário GET', 'form');
  for (const e of ctx.endpoints) if (!e.external && !e.dynamic && e.method === 'GET') { try { const u = new URL(e.url); for (const [k, v] of u.searchParams) add(e.url, k, v, e.source, 'endpoint'); for (const p of e.parameters) if (/^[\w-]{1,30}$/.test(p)) add(e.url, p, '1', `${e.source} (parâmetro)`, 'endpoint'); } catch { /* ignore */ } }
  return [...out.values()].sort((a, b) => Number(/search|q|query|id|page|file|url|redirect|next/i.test(b.param)) - Number(/search|q|query|id|page|file|url|redirect|next/i.test(a.param))).slice(0, max);
}
export type Ctx = Pick<SecurityContext, 'http' | 'profile'>;
export async function stableBaseline(ctx: Ctx, url: string): Promise<{ a: HttpDocument; b: HttpDocument; stable: boolean; noise: number } | null> {
  const a = await ctx.http.request(url); if (!a.ok || a.status >= 500 || a.status === 0) return null;
  const b = await ctx.http.request(url, { cache: false }); if (!b.ok) return null;
  const sim = a.bodyHash === b.bodyHash ? 1 : similarity(a.body, b.body);
  return { a, b, stable: sim > 0.97 && a.status === b.status, noise: 1 - sim };
}
export function snap(d: HttpDocument) { return { status: d.status, bytes: d.receivedBytes, hash: d.bodyHash, content_type: d.contentType, title: d.htmlTitle, elapsed_ms: d.elapsedMs }; }
export function kindOf(d: HttpDocument, ctx: Ctx, url: string) { return classify(d, ctx.profile, new URL(url).pathname).kind; }
export function ok(f: Finding | null | undefined): f is Finding { return f !== null && f !== undefined && f.status !== 'NOT_VULNERABLE'; }
export const SQL_ERRORS: { db: string; re: RegExp }[] = [
  { db: 'MySQL/MariaDB', re: /You have an error in your SQL syntax|check the manual that corresponds to your (?:MySQL|MariaDB)|mysqli?_(?:query|fetch)|SQLSTATE\[(?:42000|HY000)\]/i },
  { db: 'PostgreSQL', re: /PG::SyntaxError|unterminated quoted string at or near|syntax error at or near|pg_query\(\)|org\.postgresql\.util\.PSQLException/i },
  { db: 'SQL Server', re: /Unclosed quotation mark after the character string|Microsoft OLE DB Provider for SQL Server|\[Microsoft\]\[ODBC SQL Server Driver\]|System\.Data\.SqlClient\.SqlException/i },
  { db: 'Oracle', re: /ORA-0(?:1756|0933|0921)|quoted string not properly terminated|oracle\.jdbc/i },
  { db: 'SQLite', re: /SQLite(?:3)?::|SQLITE_ERROR|unrecognized token: |near ".*": syntax error|sqlite3\.OperationalError/i },
];
