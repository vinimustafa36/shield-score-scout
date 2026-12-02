import * as acorn from 'acorn-loose';
import * as walk from 'acorn-walk';
import type { DiscoveryReference } from './types';
import { classifyEndpoint, extractParams } from './classify-endpoint';
import { detectSensitive } from './sensitive-data';

type Node = { type: string; start: number; end: number; value?: any; name?: any; quasis?: any; expressions?: any; operator?: any; left?: any; right?: any; property?: any; callee?: any; arguments?: any; properties?: any; key?: any; object?: any; id?: any; init?: any };
export type JsAnalysis = { references: DiscoveryReference[]; chunks: string[]; sourceMap: string | null; graphql: { name: string; type: string; fields: string[] }[]; websockets: string[]; secrets: Awaited<ReturnType<typeof detectSensitive>>; parser: 'ast' | 'regex-only' };
const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request'];
const CLIENT_NAME = /axios|http|api|client|request|fetcher|ky|instance|service|\$|superagent|got|ofetch|\$fetch|xhr|ajax|trpc|supabase/i;
const MAX_AST_BYTES = 240_000;
export class AstBudget { used = 0; constructor(public limit = 1_400_000, public deadline = Date.now() + 9000) {} take(n: number) { if (this.used + n > this.limit || Date.now() > this.deadline) return false; this.used += n; return true; } }

function str(n: Node | undefined | null, depth = 0): string | null {
  if (!n || depth > 8) return null;
  switch (n.type) {
    case 'Literal': return typeof n.value === 'string' ? n.value : typeof n.value === 'number' ? String(n.value) : null;
    case 'TemplateLiteral': { let s = ''; n.quasis.forEach((q: Node, i: number) => { s += q.value.cooked ?? ''; if (n.expressions[i]) s += `{${name(n.expressions[i])}}`; }); return s; }
    case 'BinaryExpression': if (n.operator !== '+') return null; { const l = str(n.left, depth + 1), r = str(n.right, depth + 1); if (l == null && r == null) return null; return (l ?? `{${name(n.left)}}`) + (r ?? `{${name(n.right)}}`); }
    case 'Identifier': return `{${n.name}}`;
    case 'MemberExpression': return `{${name(n)}}`;
    case 'CallExpression': return null;
    default: return null;
  }
}
function name(n: Node | undefined): string {
  if (!n) return 'x';
  if (n.type === 'Identifier') return n.name;
  if (n.type === 'MemberExpression') return n.property?.name ?? (typeof n.property?.value === 'string' ? n.property.value : 'x');
  if (n.type === 'CallExpression') return name(n.callee);
  return 'x';
}
function objectKeys(n: Node | undefined): string[] { return n?.type === 'ObjectExpression' ? n.properties.map((p: Node) => p.key?.name ?? (typeof p.key?.value === 'string' ? p.key.value : '')).filter(Boolean) : []; }
function prop(n: Node | undefined, key: string): Node | undefined { return n?.type === 'ObjectExpression' ? n.properties.find((p: Node) => (p.key?.name ?? p.key?.value) === key)?.value : undefined; }
function bodyFields(n: Node | undefined): { fields: string[]; schema: Record<string, string> } {
  const schema: Record<string, string> = {};
  let obj = n;
  if (n?.type === 'CallExpression' && /stringify/.test(name(n.callee))) obj = n.arguments[0];
  if (obj?.type === 'ObjectExpression') for (const p of obj.properties as Node[]) { const k = p.key?.name ?? p.key?.value; if (k) schema[k] = p.value?.type === 'Literal' ? typeof p.value.value : p.value?.type === 'ObjectExpression' ? 'object' : p.value?.type === 'ArrayExpression' ? 'array' : 'unknown'; }
  return { fields: Object.keys(schema), schema };
}
function cleanUrl(raw: string, base: string): { url: string; external: boolean } | null {
  let s = raw.trim().replace(/^\{[\w.]+\}(?=\/)/, '');
  if (!s || s.length > 400 || /[\s<>"'`\\]/.test(s.replace(/\{[^}]*\}/g, ''))) return null;
  if (/^(?:data:|blob:|javascript:|mailto:|tel:|#)/i.test(s)) return null;
  if (!/^(?:https?:|wss?:)?\/\//i.test(s) && !s.startsWith('/') && !/^(?:api|rest|graphql|v\d+|auth|trpc|functions)\b/i.test(s)) return null;
  try { const u = new URL(s.startsWith('//') ? 'https:' + s : s, base); const keep = s.includes('{') ? s : null; return { url: keep && !/^(?:https?:|wss?:)/i.test(keep) ? new URL(base).origin + (keep.startsWith('/') ? keep : '/' + keep) : u.toString().replace(/%7B/gi, '{').replace(/%7D/gi, '}'), external: u.origin !== new URL(base).origin }; } catch { return null; }
}
const STATIC_EXT = /\.(?:png|jpe?g|gif|svg|webp|avif|ico|css|woff2?|ttf|otf|eot|mp4|webm|mp3|map|js|mjs)(?:[?#]|$)/i;
const ROUTE_LIKE = /^\/(?:api|rest|graphql|gql|v\d+|auth|oauth2?|trpc|rpc|_next\/data|admin|wp-json|wp-admin|users?|accounts?|upload|files?|download|payments?|checkout|webhooks?|login|logout|register|signup|reset-password|forgot-password|me|session|\.netlify\/functions|functions\/v\d+)\b[\w\-/.{}:$?=&%\[\]]{0,160}$/i;

export async function analyzeJs(url: string, code: string, budget = new AstBudget()): Promise<JsAnalysis> {
  const refs = new Map<string, DiscoveryReference>();
  const chunks = new Set<string>(); const websockets = new Set<string>(); const gql: JsAnalysis['graphql'] = [];
  const add = (raw: string | null, p: Partial<DiscoveryReference> & { source: string }) => {
    if (!raw) return; const c = cleanUrl(raw, url); if (!c) return;
    if (STATIC_EXT.test(c.url) && !/\.(?:json)$/i.test(new URL(c.url.replace(/[{}]/g, '_')).pathname)) return;
    if(p.source==='js:string'&&[...refs.values()].some(r=>r.url===c.url))return;
    const method = (p.method ?? (p.source==='js:string'?'UNKNOWN':'GET')).toUpperCase(); const key = `${method} ${c.url}`;
    const ex = refs.get(key); const { parameters, dynamic } = extractParams(c.url);
    const merged: DiscoveryReference = { url: c.url, method, source: ex?.source ?? p.source, kind: p.kind ?? classifyEndpoint(c.url), parameters: [...new Set([...(ex?.parameters ?? []), ...parameters, ...(p.parameters ?? [])])], fields: [...new Set([...(ex?.fields ?? []), ...(p.fields ?? [])])], expectedHeaders: [...new Set([...(ex?.expectedHeaders ?? []), ...(p.expectedHeaders ?? [])])], requestSchema: { ...(ex?.requestSchema ?? {}), ...(p.requestSchema ?? {}) }, dynamic, external: c.external };
    refs.set(key, merged);
  };
  let parser: JsAnalysis['parser'] = 'regex-only';
  const slice = code.length > MAX_AST_BYTES ? code.slice(0, MAX_AST_BYTES) : code;
  if (budget.take(slice.length)) {
    try {
      const ast = acorn.parse(slice, { ecmaVersion: 'latest', sourceType: 'module' } as never) as unknown as Node; parser = 'ast';
      const bindings=new Map<string,string>(), bases=new Map<string,string>();
      const val=(n:Node|undefined):string|null=>{const v=str(n);return v===null?null:v.replace(/\{([^}]+)\}/g,(m,k:string)=>bindings.get(k)??m);};
      for(let pass=0;pass<3;pass++) walk.simple(ast as never,{
        VariableDeclarator:(raw:unknown)=>{const n=raw as Node;if(n.id?.type!=='Identifier')return;const v=val(n.init);if(v!==null&&!v.includes('{'))bindings.set(n.id.name,v);
          if(n.init?.type==='CallExpression'&&n.init.callee?.property?.name==='create') {const base=val(prop(n.init.arguments?.[0],'baseURL'));if(base&&!base.includes('{'))bases.set(n.id.name,base);}
        }
      } as never);
      const visit = (node: Node) => {
        const callee = node.callee as Node; const args = node.arguments as Node[];
        if (!callee || !args) return;
        const calleeName = callee.type === 'Identifier' ? callee.name : callee.type === 'MemberExpression' ? callee.property?.name ?? '' : '';
        const objName = callee.type === 'MemberExpression' ? name(callee.object) : '';
        if (callee.type === 'Identifier' && /^(?:fetch|\$fetch|ofetch|ky)$/.test(callee.name) || (callee.type === 'MemberExpression' && /^(?:fetch)$/.test(callee.property?.name) && /window|self|globalThis/.test(objName))) {
          const opt = args[1]; const m = val(prop(opt, 'method')) ?? 'GET'; const h = prop(opt, 'headers'); const b = bodyFields(prop(opt, 'body') ?? prop(opt, 'json'));
          add(val(args[0]), { source: 'js:fetch', method: m, expectedHeaders: objectKeys(h), fields: b.fields, requestSchema: b.schema });
        } else if (callee.type === 'MemberExpression' && HTTP_METHODS.includes(calleeName) && CLIENT_NAME.test(objName) && args[0]) {
          let urlArg = val(args[0]); const base=bases.get(objName); if(urlArg&&base&&!/^(?:https?:)?\/\//.test(urlArg))urlArg=base.replace(/\/$/,'')+'/'+urlArg.replace(/^\//,'');
          if (urlArg && /axios|\$|http|api|client|ky|request/i.test(objName + calleeName)) {
            const cfg = calleeName === 'get' || calleeName === 'delete' || calleeName === 'head' ? args[1] : args[2];
            const b = calleeName === 'get' || calleeName === 'delete' || calleeName === 'head' ? { fields: objectKeys(prop(cfg, 'params')), schema: {} } : bodyFields(args[1]);
            add(urlArg, { source: /axios/i.test(objName) ? 'js:axios' : 'js:http-client', method: calleeName === 'request' ? val(prop(args[1], 'method')) ?? 'GET' : calleeName, expectedHeaders: objectKeys(prop(cfg, 'headers')), fields: b.fields, parameters: objectKeys(prop(cfg, 'params')), requestSchema: b.schema });
          }
        } else if (callee.type === 'Identifier' && /^axios$/.test(callee.name) && args[0]) {
          if (args[0].type === 'ObjectExpression') add(val(prop(args[0], 'url')), { source: 'js:axios', method: val(prop(args[0], 'method')) ?? 'GET', expectedHeaders: objectKeys(prop(args[0], 'headers')), fields: bodyFields(prop(args[0], 'data')).fields });
          else add(val(args[0]), { source: 'js:axios', method: val(prop(args[1], 'method')) ?? 'GET' });
        } else if (callee.type === 'MemberExpression' && calleeName === 'open' && args.length >= 2) {
          const m = val(args[0]); if (m && /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i.test(m)) add(val(args[1]), { source: 'js:xhr', method: m });
        } else if (callee.type === 'MemberExpression' && calleeName === 'ajax' && /\$|jQuery/.test(objName) && args[0]) {
          const o = args[0]; if (o.type === 'ObjectExpression') add(val(prop(o, 'url')), { source: 'js:jquery-ajax', method: val(prop(o, 'type')) ?? val(prop(o, 'method')) ?? 'GET', fields: objectKeys(prop(o, 'data')) });
        }
      };
      walk.simple(ast as never, {
        CallExpression: (n: unknown) => visit(n as Node),
        NewExpression: (n: unknown) => {
          const node = n as Node; const cname = node.callee?.name;
          if (cname === 'WebSocket' || cname === 'EventSource') { const v = val(node.arguments[0]); if (v) { websockets.add(v); add(v, { source: `js:${cname}`, kind: 'websocket', method: 'GET' }); } }
          if (cname === 'URL' && node.arguments[0]) add(val(node.arguments[0]), { source: 'js:url' });
          if (cname === 'Request' && node.arguments[0]) add(val(node.arguments[0]), { source: 'js:request', method: val(prop(node.arguments[1], 'method')) ?? 'GET' });
        },
      } as never);
    } catch { parser = 'regex-only'; }
  }

  // Regex complements: strings that look like routes (works for truncated/minified code too).
  for (const m of code.matchAll(/(["'`])((?:https?:\/\/|wss?:\/\/)[^"'`\s<>\\]{6,240}|\/[A-Za-z0-9_\-/.{}:$?=&%\[\]]{2,200})\1/g)) {
    const v = (m[2] ?? ""); const isAbs = /^(?:https?|wss?):/i.test(v);
    if (isAbs) { if (/\/(?:api|graphql|rest|v\d+|auth|oauth|trpc|rpc|webhook|ws|socket)\b/i.test(v) || /^wss?:/i.test(v)) add(v, { source: 'js:string', method: 'GET' }); if (/^wss?:/i.test(v)) websockets.add(v); }
    else if (ROUTE_LIKE.test(v)) add(v, { source: 'js:string' });
  }
  // API-ish relative strings without leading slash after a base URL variable are handled by AST concat; also capture route tables.
  for (const m of code.matchAll(/\bpath\s*:\s*(["'])(\/[\w\-/:.*\[\]]{1,120})\1/g)) add((m[2] ?? ""), { source: 'js:route-table', kind: 'route' });
  for (const m of code.matchAll(/\b(?:href|to|route|url|endpoint|action)\s*:\s*(["'`])(\/[\w\-/.{}:?=&]{2,160})\1/g)) if (!STATIC_EXT.test((m[2] ?? ""))) add((m[2] ?? ""), { source: 'js:route-config' });

  // GraphQL operations
  for (const m of code.matchAll(/\b(query|mutation|subscription)\s+([A-Za-z_]\w*)?\s*(?:\([^)]*\))?\s*\{([^`"']{5,800}?)\}\s*(?:["'`]|\})/g)) {
    const fields = [...(m[3] ?? "").matchAll(/\b([a-zA-Z_]\w*)\b(?=\s*[({\n,}]|\s+[a-zA-Z_])/g)].map(x => (x[1] ?? "")).filter(x => !['on', 'fragment'].includes(x)).slice(0, 25);
    gql.push({ type: (m[1] ?? ""), name: m[2] ?? '(anônima)', fields: [...new Set(fields)] });
    if (gql.length > 40) break;
  }
  // A GraphQL operation is not evidence of the endpoint location; never invent /graphql.

  // Lazy chunks / manifests
  for (const m of code.matchAll(/["'`]((?:\.{0,2}\/)?(?:static\/(?:js|chunks)|_next\/static\/[\w\-/]+|assets|chunks|build|dist|js)\/[\w\-./]+\.(?:m?js))["'`]/g)) chunks.add((m[1] ?? ""));
  for (const m of code.matchAll(/__vite__mapDeps\(\[([^\]]+)\]/g)) for (const x of (m[1] ?? "").matchAll(/["']([^"']+\.(?:m?js))["']/g)) chunks.add((x[1] ?? ""));
  for (const m of code.matchAll(/import\(\s*["']([^"']+\.(?:m?js))["']\s*\)/g)) chunks.add((m[1] ?? ""));
  const wp = code.match(/\.u\s*=\s*\w+\s*=>\s*["']([^"']*)["']\s*\+\s*\w+\s*\+\s*["']([^"']*)["']\s*\+\s*(?:\{([^}]{0,6000})\})?/);
  if (wp) { const hashes = wp[3] ? [...wp[3].matchAll(/(["']?[\w-]+["']?)\s*:\s*["']([\w]+)["']/g)] : []; for (const [, id, h] of hashes) chunks.add(`${wp[1]}${String(id).replace(/["']/g, '')}${wp[2]?.replace(/\..*$/, '.')}${h}.js`.replace(/\.\./g, '.')); }
  const sm = code.slice(-600).match(/\/\/[#@]\s*sourceMappingURL=([^\s]+)/);
  return { references: [...refs.values()].map(r=>({...r,locations:[url]})), chunks: [...chunks].slice(0, 80), sourceMap: sm?.[1] ?? null, graphql: gql, websockets: [...websockets], secrets: await detectSensitive(code, url), parser };
}
