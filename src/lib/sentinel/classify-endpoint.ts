const RULES: [string, RegExp][] = [
  ['webhook', /webhook|callback|hooks?\b|stripe\/events|ipn\b/i],
  ['password-reset', /(?:forgot|reset|recover)[-_/]?(?:password|senha)|password[-_/]?(?:reset|recovery)|recuperar[-_]?senha|esqueci/i],
  ['auth', /\/(?:auth|oauth2?|login|logout|signin|sign-in|signup|sign-up|register|token|session|sso|saml|openid|mfa|2fa|jwt|refresh)\b|\/\.well-known\/openid/i],
  ['admin', /\/(?:admin|administrator|wp-admin|manage|management|backoffice|internal|console|superuser|staff)\b/i],
  ['upload', /upload|attachment|import|multipart|\/media\b|avatar/i],
  ['file', /\/(?:files?|download|export|documents?|assets|storage|bucket|static|public)\b|\.(?:pdf|csv|xlsx?|zip|docx?)\b/i],
  ['payment', /payment|checkout|billing|invoice|subscription|stripe|paypal|mercadopago|pix\b|charge|order|cart|wallet/i],
  ['user', /\/(?:users?|accounts?|profiles?|customers?|members?|me|clients?|people|employees?)\b/i],
  ['debug', /debug|actuator|phpinfo|__debug__|_profiler|telescope|swagger|openapi|api-docs|trace|metrics|health|status\b|\/_next\/data|\.env|server-info/i],
  ['graphql', /graphql|\/gql\b/i],
  ['websocket', /^wss?:|socket\.io|\/ws\b|\/websocket/i],
];
export function classifyEndpoint(url: string): string {
  for (const [kind, re] of RULES) if (re.test(url)) return kind;
  if (/\/(?:api|rest|v\d+|rpc|trpc|functions|\.netlify\/functions|_vercel|api-routes)\b|\/functions\/v\d/i.test(url)) return 'api';
  return 'route';
}
export function serverlessEvidence(url: string): string | null {
  if (/\/\.netlify\/functions\//i.test(url)) return 'Netlify Functions';
  if (/\/_next\/data\//i.test(url)) return 'Next.js data route';
  if (/\/api\/[^/]+/i.test(url) && /vercel|_next/i.test(url)) return 'Vercel/Next API route';
  if (/\/functions\/v\d+\//i.test(url)) return 'Edge/Supabase Functions';
  if (/\.cloudfunctions\.net|execute-api\.[\w-]+\.amazonaws\.com|\.workers\.dev|\.lambda-url\./i.test(url)) return 'Função serverless (host)';
  if (/\/trpc\b/i.test(url)) return 'tRPC';
  return null;
}
export function extractParams(url: string): { path: string; parameters: string[]; dynamic: boolean } {
  let path = url, query = '';
  const qi = url.indexOf('?'); if (qi >= 0) { path = url.slice(0, qi); query = url.slice(qi + 1); }
  const params = new Set<string>();
  for (const part of query.split('&')) { const k = part.split('=')[0]; if (k && /^[\w.\[\]-]{1,40}$/.test(k) && !/[{}]/.test(k)) params.add(k); }
  for (const m of path.matchAll(/\{([\w.-]+)\}|:([a-zA-Z_]\w*)|\[([\w.-]+)\]/g)) params.add(m[1] ?? m[2] ?? m[3] ?? '');
  return { path, parameters: [...params].filter(Boolean), dynamic: /\{|:\w+|\[\w+\]/.test(path) };
}
export function normalizePathTemplate(p: string): string {
  return p.replace(/\/\d{2,}(?=\/|$)/g, '/{id}').replace(/\/[0-9a-f]{8}-[0-9a-f-]{27}(?=\/|$)/gi, '/{uuid}').replace(/\/[0-9a-f]{24,}(?=\/|$)/gi, '/{hash}');
}
