import type {
  Coverage,
  EndpointInfo,
  Finding,
  FindingStatus,
  Fingerprints,
  HttpSnapshot,
  PageInfo,
  ScanReport,
  SecretHit,
  Severity,
  TechHit,
} from "./scanner-types";

/* ================================================================== */
/* CONSTANTES                                                          */
/* ================================================================== */

const MAX_REDIRECTS = 5;
const TIMEOUT_MS = 9000;
const MAX_BODY = 220_000;
const UA = "SentinelaSecScanner/2.0 (+authorized security assessment)";
const REQUEST_BUDGET = 90;

/* ================================================================== */
/* UTIL                                                                */
/* ================================================================== */

async function hash(text: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf))
    .slice(0, 12)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function mask(secret: string): string {
  if (secret.length <= 8) return "••••••••";
  return secret.slice(0, 4) + "••••••" + secret.slice(-4);
}

const LOGIN_PATH_RE = /\/(login|signin|sign-in|auth|account\/login|admin\/login|entrar|acesso)\b/i;
const LOGIN_CONTENT_SIGNALS = [
  "forgot password",
  "esqueci minha senha",
  "esqueceu sua senha",
  "criar conta",
  "sign in",
  "sign-in",
  "log in",
  "fazer login",
  "senha",
  "password",
];

export function detectLoginPage(finalUrl: string, body: string, contentType: string): boolean {
  if (!contentType.includes("html")) return false;
  const lower = body.toLowerCase();
  const hasPasswordInput = /<input[^>]+type=["']?password/i.test(body);
  const hasAuthForm = /<form[^>]*>/i.test(body) && hasPasswordInput;
  let score = 0;
  if (hasPasswordInput) score += 3;
  if (hasAuthForm) score += 2;
  if (LOGIN_PATH_RE.test(finalUrl)) score += 2;
  for (const sig of LOGIN_CONTENT_SIGNALS) if (lower.includes(sig)) score += 1;
  return score >= 4;
}

/* ================================================================== */
/* 3. HTTP ENGINE                                                      */
/* ================================================================== */

export type Probe = HttpSnapshot & { body: string; ok: boolean; networkError?: string };

export async function rawProbe(
  url: string,
  init: { method?: string; headers?: Record<string, string>; body?: string } = {},
): Promise<Probe> {
  const started = Date.now();
  const redirectChain: { status: number; location: string }[] = [];
  let current = url;
  let response: Response | null = null;

  try {
    for (let i = 0; i <= MAX_REDIRECTS; i++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
      try {
        response = await fetch(current, {
          method: init.method ?? "GET",
          headers: { "user-agent": UA, accept: "*/*", ...(init.headers ?? {}) },
          body: init.body ?? null,
          redirect: "manual",
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timer);
      }
      const loc = response.headers.get("location");
      if (response.status >= 300 && response.status < 400 && loc && i < MAX_REDIRECTS) {
        redirectChain.push({ status: response.status, location: loc });
        current = new URL(loc, current).toString();
        continue;
      }
      break;
    }
  } catch (e) {
    return emptyProbe(url, current, redirectChain, started, e);
  }

  const res = response!;
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => {
    headers[k.toLowerCase()] = v;
  });
  const cookies: string[] = [];
  const getSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof getSetCookie === "function") cookies.push(...getSetCookie.call(res.headers));
  else if (headers["set-cookie"]) cookies.push(headers["set-cookie"]);

  let body = "";
  try {
    body = (await res.text()).slice(0, MAX_BODY);
  } catch {
    body = "";
  }

  const contentType = headers["content-type"] ?? "";
  const titleMatch = body.match(/<title[^>]*>([\s\S]{0,200}?)<\/title>/i);

  return {
    requestedUrl: url,
    finalUrl: current,
    status: res.status,
    redirectChain,
    headers,
    contentType,
    contentLength: headers["content-length"] ? Number(headers["content-length"]) : null,
    receivedBytes: body.length,
    cookies,
    server: headers["server"] ?? null,
    technology: [],
    bodyHash: await hash(body),
    bodyPreview: body.slice(0, 300),
    htmlTitle: titleMatch ? titleMatch[1]!.trim() : null,
    isLoginPage: detectLoginPage(current, body, contentType),
    elapsedMs: Date.now() - started,
    body,
    ok: true,
  };
}

function emptyProbe(
  url: string,
  current: string,
  redirectChain: { status: number; location: string }[],
  started: number,
  e: unknown,
): Probe {
  return {
    requestedUrl: url,
    finalUrl: current,
    status: 0,
    redirectChain,
    headers: {},
    contentType: "",
    contentLength: null,
    receivedBytes: 0,
    cookies: [],
    server: null,
    technology: [],
    bodyHash: "",
    bodyPreview: "",
    htmlTitle: null,
    isLoginPage: false,
    elapsedMs: Date.now() - started,
    body: "",
    ok: false,
    networkError: e instanceof Error ? e.message : String(e),
  };
}

/* ================================================================== */
/* 4. SITE PROFILER / 7. TECHNOLOGY DETECTOR                           */
/* ================================================================== */

type Sig = {
  name: string;
  category: string;
  headers?: Record<string, RegExp>;
  body?: RegExp[];
  cookies?: RegExp[];
  paths?: string[];
  versionFrom?: (headers: Record<string, string>, body: string) => string | null;
};

const SIGNATURES: Sig[] = [
  { name: "WordPress", category: "cms", body: [/wp-content\//, /wp-includes\//, /<meta name="generator" content="WordPress/i], paths: ["/wp-login.php"], versionFrom: (_h, b) => b.match(/<meta name="generator" content="WordPress ([\d.]+)/i)?.[1] ?? null },
  { name: "Next.js", category: "framework", headers: { "x-powered-by": /Next\.js/i }, body: [/_next\/static/, /__NEXT_DATA__/] },
  { name: "Nuxt", category: "framework", body: [/__NUXT__/, /<div id="__nuxt"/i] },
  { name: "Remix", category: "framework", body: [/__remixContext/, /<meta name="remix-run"/] },
  { name: "Astro", category: "framework", body: [/astro-island/, /<meta name="generator" content="Astro/i] },
  { name: "SvelteKit", category: "framework", body: [/__sveltekit/, /<div id="svelte"/] },
  { name: "React", category: "framework", body: [/data-reactroot|__REACT_DEVTOOLS|react-dom/] },
  { name: "Vue", category: "framework", body: [/vue@|__VUE__|data-v-app/] },
  { name: "Angular", category: "framework", body: [/ng-version=|_nghost-|_ngcontent-/] },
  { name: "Svelte", category: "framework", body: [/svelte-[0-9a-z]{6}/] },
  { name: "Vite", category: "build", body: [/\/@vite\/client|type="module"\s+src="\/src\//] },
  { name: "Laravel", category: "backend", cookies: [/laravel_session|XSRF-TOKEN/], body: [/csrf-token/i] },
  { name: "Django", category: "backend", cookies: [/csrftoken|sessionid/], body: [/csrfmiddlewaretoken/] },
  { name: "Flask", category: "backend", cookies: [/session=\.ey/] },
  { name: "Rails", category: "backend", cookies: [/_rails|_session_id/], headers: { "x-powered-by": /Phusion Passenger/i } },
  { name: "Express", category: "backend", headers: { "x-powered-by": /Express/i } },
  { name: "ASP.NET", category: "backend", headers: { "x-powered-by": /ASP\.NET/i, "x-aspnet-version": /./ } },
  { name: "Spring", category: "backend", headers: { "x-application-context": /./ } },
  { name: "PHP", category: "backend", headers: { "x-powered-by": /PHP/i } },
  { name: "Vercel", category: "hosting", headers: { "x-vercel-id": /./, "x-vercel-cache": /./, server: /Vercel/i } },
  { name: "Netlify", category: "hosting", headers: { "x-nf-request-id": /./, server: /Netlify/i } },
  { name: "Cloudflare", category: "edge", headers: { "cf-ray": /./, server: /cloudflare/i } },
  { name: "AWS CloudFront", category: "cdn", headers: { "x-amz-cf-id": /./, via: /CloudFront/i } },
  { name: "Firebase", category: "baas", headers: { "x-firebase-id": /./ }, body: [/firebaseapp\.com|firestore\.googleapis\.com/] },
  { name: "Supabase", category: "baas", body: [/supabase\.co\/|@supabase\/supabase-js/] },
  { name: "GraphQL", category: "api", paths: ["/graphql"], body: [/\/graphql["'\s]/] },
];

async function detectTechnologies(
  budget: Budget,
  origin: string,
  root: Probe,
): Promise<TechHit[]> {
  const hits = new Map<string, TechHit>();
  const headers = root.headers;
  const body = root.body;
  const cookieBlob = root.cookies.join(" ");

  for (const sig of SIGNATURES) {
    const evidence: string[] = [];
    if (sig.headers) {
      for (const [k, re] of Object.entries(sig.headers)) {
        const v = headers[k];
        if (v && re.test(v)) evidence.push(`header ${k}=${v.slice(0, 60)}`);
      }
    }
    if (sig.body) for (const re of sig.body) if (re.test(body)) evidence.push(`body ~ ${re.source.slice(0, 40)}`);
    if (sig.cookies) for (const re of sig.cookies) if (re.test(cookieBlob)) evidence.push(`cookie ~ ${re.source}`);
    if (evidence.length) {
      hits.set(sig.name, {
        name: sig.name,
        category: sig.category,
        confidence: Math.min(99, 40 + evidence.length * 25),
        evidence,
        version: sig.versionFrom?.(headers, body) ?? null,
      });
    }
  }

  // Confirmações por caminho (apenas uma por tecnologia ausente, com orçamento).
  for (const sig of SIGNATURES) {
    if (hits.has(sig.name) || !sig.paths) continue;
    for (const path of sig.paths) {
      if (!budget.canAfford(1)) break;
      const p = await budget.probe(origin + path);
      if (p.ok && (p.status === 200 || p.status === 401 || p.status === 403)) {
        hits.set(sig.name, {
          name: sig.name,
          category: sig.category,
          confidence: 70,
          evidence: [`path ${path} → ${p.status}`],
          version: null,
        });
        break;
      }
    }
  }

  return [...hits.values()];
}

/* ================================================================== */
/* 2. HTTP ENGINE — BUDGET + CACHE + FINGERPRINTS                      */
/* ================================================================== */

class Budget {
  used = 0;
  dedup = 0;
  cache = new Map<string, Probe>();
  constructor(public limit: number) {}
  canAfford(n: number): boolean {
    return this.used + n <= this.limit;
  }
  async probe(
    url: string,
    init: { method?: string; headers?: Record<string, string>; body?: string } = {},
  ): Promise<Probe> {
    const key = (init.method ?? "GET") + " " + url + " " + (init.headers ? JSON.stringify(init.headers) : "");
    const cached = this.cache.get(key);
    if (cached) {
      this.dedup++;
      return cached;
    }
    if (this.used >= this.limit) {
      return emptyProbe(url, url, [], Date.now(), new Error("request budget exceeded"));
    }
    this.used++;
    const p = await rawProbe(url, init);
    this.cache.set(key, p);
    return p;
  }
}

function fingerprintEdgeChallenge(p: Probe): string | null {
  const b = p.body.toLowerCase();
  if (p.headers["cf-mitigated"]) return "Cloudflare mitigated";
  if (/just a moment|cf-challenge-form|cloudflare/i.test(b) && /challenge/i.test(b)) return "Cloudflare challenge";
  if (b.includes("vercel") && p.status === 404) return "Vercel 404";
  if (b.includes("netlify") && p.status === 404) return "Netlify 404";
  return null;
}

type Baseline = { status: number; bodyHash: string; receivedBytes: number; isHtml: boolean };

function looksLikeBaseline(p: Probe, baseline: Baseline | null): boolean {
  if (!baseline) return false;
  if (p.bodyHash && p.bodyHash === baseline.bodyHash) return true;
  if (!baseline.isHtml) return false;
  if (!p.contentType.includes("html")) return false;
  const a = p.receivedBytes;
  const b = baseline.receivedBytes;
  if (b === 0) return a === 0;
  return Math.abs(a - b) / b < 0.08;
}

function f(partial: Finding): Finding {
  return partial;
}

/* ================================================================== */
/* 5. CRAWLER (leve, sem browser)                                      */
/* ================================================================== */

async function crawl(
  budget: Budget,
  origin: string,
  root: Probe,
): Promise<{ pages: PageInfo[]; sitemapUrls: string[]; disallowed: string[] }> {
  const pages: PageInfo[] = [
    {
      url: root.finalUrl,
      status: root.status,
      title: root.htmlTitle,
      bytes: root.receivedBytes,
      contentType: root.contentType,
    },
  ];

  const links = new Set<string>();
  for (const m of root.body.matchAll(/<a[^>]+href=["']([^"']+)["']/gi)) {
    try {
      const u = new URL(m[1]!, origin);
      if (u.origin === origin && !u.pathname.match(/\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|mp4)$/i)) {
        links.add(u.toString().split("#")[0]!);
      }
    } catch {
      /* ignore */
    }
    if (links.size >= 10) break;
  }

  for (const url of [...links].slice(0, 10)) {
    if (!budget.canAfford(1)) break;
    const p = await budget.probe(url);
    if (p.ok) {
      pages.push({
        url: p.finalUrl,
        status: p.status,
        title: p.htmlTitle,
        bytes: p.receivedBytes,
        contentType: p.contentType,
      });
    }
  }

  // sitemap.xml
  const sitemapUrls: string[] = [];
  if (budget.canAfford(1)) {
    const sm = await budget.probe(origin + "/sitemap.xml");
    if (sm.ok && sm.status === 200 && /<urlset|<sitemapindex/i.test(sm.body)) {
      for (const m of sm.body.matchAll(/<loc>([^<]+)<\/loc>/gi)) sitemapUrls.push(m[1]!);
    }
  }

  // robots.txt
  const disallowed: string[] = [];
  if (budget.canAfford(1)) {
    const r = await budget.probe(origin + "/robots.txt");
    if (r.ok && r.status === 200) {
      for (const m of r.body.matchAll(/^\s*disallow:\s*(\S+)/gim)) disallowed.push(m[1]!);
    }
  }

  return { pages, sitemapUrls: sitemapUrls.slice(0, 30), disallowed };
}

/* ================================================================== */
/* 6. JAVASCRIPT ANALYZER                                              */
/* ================================================================== */

function extractScripts(origin: string, html: string): string[] {
  const out = new Set<string>();
  for (const m of html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)) {
    try {
      const u = new URL(m[1]!, origin);
      if (u.origin === origin && /\.(m?js)(\?|$)/i.test(u.pathname)) out.add(u.toString());
    } catch {
      /* ignore */
    }
  }
  return [...out].slice(0, 15);
}

const ENDPOINT_PATTERNS = [
  /["'`](\/(?:api|v\d+|rest|graphql|auth|_next\/data|trpc|rpc)[a-zA-Z0-9_\-/.{}$:?=&]{0,100})["'`]/g,
  /["'`](\/(?:admin|dashboard|users|upload|files|download|payment|webhook|oauth|login|logout|register|reset-password|forgot-password)[a-zA-Z0-9_\-/.]{0,80})["'`]/g,
];

function extractEndpointsFromText(text: string): string[] {
  const found = new Set<string>();
  for (const re of ENDPOINT_PATTERNS) for (const m of text.matchAll(re)) found.add(m[1]!);
  return [...found];
}

/* 18. SECRETS DETECTION */
const SECRET_PATTERNS: { type: string; re: RegExp }[] = [
  { type: "AWS Access Key", re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { type: "Google API Key", re: /\bAIza[0-9A-Za-z_\-]{35}\b/g },
  { type: "Stripe Live Key", re: /\bsk_live_[0-9a-zA-Z]{24,}\b/g },
  { type: "Stripe Publishable", re: /\bpk_live_[0-9a-zA-Z]{24,}\b/g },
  { type: "GitHub Token", re: /\bghp_[0-9a-zA-Z]{36}\b/g },
  { type: "Slack Token", re: /\bxox[baprs]-[0-9a-zA-Z-]{10,}\b/g },
  { type: "JWT", re: /\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/g },
  { type: "Private Key", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { type: "DB URL", re: /\b(?:postgres|mysql|mongodb)(?:\+srv)?:\/\/[^\s:'"]+:[^\s@'"]+@[^\s/'"]+/g },
];

function scanSecrets(location: string, text: string): SecretHit[] {
  const out: SecretHit[] = [];
  for (const { type, re } of SECRET_PATTERNS) {
    for (const m of text.matchAll(re)) {
      const value = m[0];
      // JWT comum em bibliotecas — mantém mas marca.
      out.push({
        type,
        masked: mask(value),
        location,
        context: text.slice(Math.max(0, m.index! - 20), m.index! + value.length + 20).replace(/\s+/g, " "),
      });
      if (out.length > 20) return out;
    }
  }
  return out;
}

async function analyzeScripts(
  budget: Budget,
  scripts: string[],
): Promise<{ endpoints: string[]; secrets: SecretHit[] }> {
  const endpoints = new Set<string>();
  const secrets: SecretHit[] = [];
  for (const src of scripts) {
    if (!budget.canAfford(1)) break;
    const p = await budget.probe(src);
    if (!p.ok || p.status !== 200) continue;
    for (const e of extractEndpointsFromText(p.body)) endpoints.add(e);
    secrets.push(...scanSecrets(src, p.body));
    if (endpoints.size > 80) break;
  }
  return { endpoints: [...endpoints].sort().slice(0, 80), secrets };
}

/* ================================================================== */
/* 8. API DISCOVERY ENGINE                                             */
/* ================================================================== */

async function discoverApis(
  budget: Budget,
  origin: string,
  endpointPaths: string[],
): Promise<{ endpoints: EndpointInfo[]; findings: Finding[] }> {
  const out: EndpointInfo[] = [];
  const findings: Finding[] = [];
  const evil = "https://evil-sentinela-test.example";
  // Prioriza rotas de API; limita a 10 pelo orçamento.
  const prioritized = endpointPaths
    .filter((e) => !e.includes("{") && !e.includes("$"))
    .filter((e) => /^\/(api|v\d|graphql|rest|auth|_next\/data|trpc|rpc)\//.test(e))
    .slice(0, 10);

  for (const path of prioritized) {
    if (!budget.canAfford(2)) break;
    const url = origin + path.split("?")[0]!;
    const p = await budget.probe(url, { headers: { origin: evil } });
    const opt = await budget.probe(url, { method: "OPTIONS", headers: { origin: evil, "access-control-request-method": "GET" } });

    const auth =
      !p.ok ? "error" :
      p.status === 401 || p.status === 403 ? "auth-required" :
      p.status === 404 ? "not-found" :
      p.status === 200 ? "public" : "unknown";

    const allow = (opt.headers["allow"] ?? opt.headers["access-control-allow-methods"] ?? "")
      .split(",").map((s) => s.trim()).filter(Boolean);

    const corsOrigin = p.headers["access-control-allow-origin"] ?? null;
    const corsCreds = p.headers["access-control-allow-credentials"] ?? null;
    const reflects = corsOrigin === evil;

    const dataHints: string[] = [];
    if (p.ok && /application\/json/i.test(p.contentType)) {
      if (/"email"|"password"|"token"|"api_key"|"ssn"|"cpf"/i.test(p.body)) dataHints.push("campos sensíveis (nome)");
      if (/"id"\s*:\s*\d+/.test(p.body)) dataHints.push("ids numéricos sequenciais");
    }

    out.push({
      url, path, source: "crawl/js",
      status: p.status, contentType: p.contentType, bytes: p.receivedBytes,
      methodsAllowed: allow,
      auth: auth as EndpointInfo["auth"],
      corsAllowOrigin: corsOrigin, corsAllowCredentials: corsCreds, corsReflectsOrigin: reflects,
      dataHints, tested: true,
    });

    if (reflects && corsCreds === "true") {
      findings.push(f({
        test: `cors_reflects_${path}`,
        title: `CORS reflete Origin arbitrária com credenciais: ${path}`,
        category: "API",
        severity: "high",
        status: "CONFIRMED",
        confidence: 97,
        description: "Endpoint reflete Origin arbitrária e permite credenciais — qualquer site pode ler respostas autenticadas.",
        reproduction: `GET ${url} com Origin: ${evil}`,
        recommendation: "Use allowlist explícita de origens. Nunca combine Access-Control-Allow-Origin dinâmico com Allow-Credentials: true.",
        evidence: { url, allow_origin: corsOrigin, allow_credentials: corsCreds },
        url, method: "GET", authRequired: false,
        impact: "Vazamento de dados autenticados cross-origin.",
      }));
    }
  }
  return { endpoints: out, findings };
}

/* ================================================================== */
/* 9/12. ARQUIVOS EXPOSTOS                                             */
/* ================================================================== */

const SENSITIVE_FILES: { path: string; test: string; title: string; severity: Severity; confirm: RegExp; rec: string }[] = [
  { path: "/.git/config", test: "exposed_git_config", title: "Repositório Git exposto (.git/config)", severity: "critical", confirm: /\[core\][\s\S]*repositoryformatversion/i, rec: "Bloqueie o acesso ao diretório .git no servidor web." },
  { path: "/.git/HEAD", test: "exposed_git_head", title: ".git/HEAD exposto", severity: "critical", confirm: /^ref:\s*refs\/heads\//, rec: "Bloqueie .git/." },
  { path: "/.env", test: "exposed_env_file", title: ".env exposto", severity: "critical", confirm: /^[A-Z][A-Z0-9_]{2,}=.+$/m, rec: "Remova o .env do deploy e rotacione todas as credenciais." },
  { path: "/.env.local", test: "exposed_env_local", title: ".env.local exposto", severity: "critical", confirm: /^[A-Z][A-Z0-9_]{2,}=.+$/m, rec: "Remova e rotacione." },
  { path: "/.env.production", test: "exposed_env_prod", title: ".env.production exposto", severity: "critical", confirm: /^[A-Z][A-Z0-9_]{2,}=.+$/m, rec: "Remova e rotacione." },
  { path: "/.DS_Store", test: "exposed_ds_store", title: ".DS_Store exposto", severity: "low", confirm: /^\x00\x00\x00\x01Bud1/, rec: "Remova .DS_Store do deploy." },
  { path: "/wp-config.php.bak", test: "exposed_wp_config_backup", title: "Backup do wp-config.php exposto", severity: "critical", confirm: /DB_PASSWORD|DB_NAME/, rec: "Remova backups do diretório público." },
  { path: "/backup.zip", test: "exposed_backup_archive", title: "backup.zip exposto", severity: "high", confirm: /^PK\x03\x04/, rec: "Não mantenha backups acessíveis por HTTP." },
  { path: "/backup.sql", test: "exposed_sql_dump", title: "Dump SQL exposto", severity: "critical", confirm: /CREATE TABLE|INSERT INTO/i, rec: "Remova dumps SQL do diretório público." },
  { path: "/.svn/entries", test: "exposed_svn", title: "Metadados SVN expostos", severity: "high", confirm: /^\d+\s*$|dir\s*$/m, rec: "Bloqueie o diretório .svn." },
  { path: "/server-status", test: "apache_server_status", title: "Apache server-status exposto", severity: "medium", confirm: /Apache Server Status|Server Version:/i, rec: "Restrinja mod_status a redes internas." },
  { path: "/phpinfo.php", test: "exposed_phpinfo", title: "phpinfo() exposto", severity: "high", confirm: /PHP Version|phpinfo\(\)/i, rec: "Remova phpinfo.php do deploy." },
  { path: "/composer.lock", test: "exposed_composer_lock", title: "composer.lock exposto", severity: "info", confirm: /"packages"\s*:/, rec: "Impedir servir arquivos de dependências não é obrigatório, mas facilita identificar versões vulneráveis." },
  { path: "/package.json", test: "exposed_package_json", title: "package.json exposto", severity: "info", confirm: /"dependencies"|"scripts"/, rec: "Nem sempre é um problema — avalie se expõe nomes/versões internos." },
  { path: "/.vscode/settings.json", test: "exposed_vscode", title: ".vscode/ exposto", severity: "low", confirm: /\{[\s\S]*\}/, rec: "Remova diretórios de IDE do deploy." },
  { path: "/.idea/workspace.xml", test: "exposed_idea", title: ".idea/ exposto", severity: "low", confirm: /<project|<component/i, rec: "Remova diretórios de IDE do deploy." },
];

async function testSensitiveFiles(budget: Budget, ctx: Ctx): Promise<Finding[]> {
  const out: Finding[] = [];
  for (const spec of SENSITIVE_FILES) {
    if (!budget.canAfford(1)) {
      out.push(skipped(spec.test, spec.title, "Exposição de arquivos", spec.severity, "Orçamento de requisições esgotado."));
      continue;
    }
    const url = ctx.origin + spec.path;
    const p = await budget.probe(url);
    const base = {
      test: spec.test, title: spec.title, category: "Exposição de arquivos",
      severity: spec.severity,
      description: `Verifica se ${spec.path} é servido publicamente com conteúdo real.`,
      reproduction: `GET ${url}`,
      recommendation: spec.rec,
      url, method: "GET", authRequired: false,
    };
    if (!p.ok) { out.push(f({ ...base, status: "ERROR", confidence: 0, evidence: { network_error: p.networkError } })); continue; }
    const ev: Record<string, unknown> = {
      http_status: p.status, content_type: p.contentType, bytes: p.receivedBytes,
      final_url: p.finalUrl, redirects: p.redirectChain,
    };
    if (p.status >= 300 && p.status < 400) out.push({ ...base, status: "PROTECTED", confidence: 95, evidence: ev });
    else if (p.isLoginPage) out.push({ ...base, status: "PROTECTED", confidence: 92, evidence: { ...ev, reason: "Resposta é página de autenticação, não o recurso." } });
    else if (p.status === 401 || p.status === 403) out.push({ ...base, status: "PROTECTED", confidence: 97, evidence: ev });
    else if (p.status === 404 || p.status === 410) out.push({ ...base, status: "NOT_FOUND", confidence: 96, evidence: ev });
    else if (looksLikeBaseline(p, ctx.baseline)) out.push({ ...base, status: "NOT_VULNERABLE", confidence: 90, evidence: { ...ev, reason: "Resposta idêntica ao fallback do SPA (soft-404)." } });
    else if (p.status === 200 && spec.confirm.test(p.body)) out.push({
      ...base, status: "CONFIRMED", confidence: 98,
      evidence: { ...ev, matched_signature: spec.confirm.source, preview: p.bodyPreview },
      impact: spec.severity === "critical" ? "Vazamento de credenciais/código-fonte." : "Divulgação de informação sensível.",
    });
    else if (p.status === 200 && !p.contentType.includes("html") && p.receivedBytes > 0)
      out.push({ ...base, status: "SUSPICIOUS", confidence: 45, evidence: { ...ev, reason: "200 com conteúdo não-HTML, sem assinatura.", preview: p.bodyPreview } });
    else out.push({ ...base, status: "NOT_VULNERABLE", confidence: 80, evidence: { ...ev, reason: "200 sem assinatura (HTML genérico)." } });
  }
  return out;
}

function skipped(test: string, title: string, category: string, severity: Severity, reason: string): Finding {
  return f({
    test, title, category, severity,
    status: "NOT_TESTED", confidence: 0,
    description: "Teste não executado nesta varredura.",
    reproduction: "—", recommendation: "Execute uma nova varredura com orçamento maior.",
    evidence: { reason },
  });
}

/* ================================================================== */
/* 12. HEADERS, COOKIES, CORS, HTTPS                                   */
/* ================================================================== */

const HEADER_SPECS: { header: string; test: string; title: string; severity: Severity; rec: string }[] = [
  { header: "strict-transport-security", test: "missing_hsts", title: "HSTS ausente", severity: "medium", rec: "Adicione Strict-Transport-Security: max-age=31536000; includeSubDomains." },
  { header: "content-security-policy", test: "missing_csp", title: "Content-Security-Policy ausente", severity: "medium", rec: "Defina uma CSP restritiva." },
  { header: "x-frame-options", test: "missing_x_frame_options", title: "Proteção contra clickjacking ausente", severity: "medium", rec: "Use X-Frame-Options: DENY ou CSP frame-ancestors 'none'." },
  { header: "x-content-type-options", test: "missing_x_content_type_options", title: "X-Content-Type-Options ausente", severity: "low", rec: "Adicione X-Content-Type-Options: nosniff." },
  { header: "referrer-policy", test: "missing_referrer_policy", title: "Referrer-Policy ausente", severity: "low", rec: "Adicione Referrer-Policy: strict-origin-when-cross-origin." },
  { header: "permissions-policy", test: "missing_permissions_policy", title: "Permissions-Policy ausente", severity: "info", rec: "Restrinja APIs do navegador com Permissions-Policy." },
  { header: "cross-origin-opener-policy", test: "missing_coop", title: "COOP ausente", severity: "low", rec: "Adicione Cross-Origin-Opener-Policy: same-origin." },
  { header: "cross-origin-embedder-policy", test: "missing_coep", title: "COEP ausente", severity: "info", rec: "Adicione Cross-Origin-Embedder-Policy: require-corp quando aplicável." },
  { header: "cross-origin-resource-policy", test: "missing_corp", title: "CORP ausente", severity: "info", rec: "Adicione Cross-Origin-Resource-Policy: same-origin." },
];

function testSecurityHeaders(ctx: Ctx): Finding[] {
  const h = ctx.root.headers;
  const csp = h["content-security-policy"];
  const out: Finding[] = HEADER_SPECS.map((spec) => {
    const value = h[spec.header];
    const hasFrameAncestors = spec.header === "x-frame-options" && /frame-ancestors/i.test(csp ?? "");
    const present = Boolean(value) || hasFrameAncestors;
    return f({
      test: spec.test, title: spec.title, category: "Cabeçalhos de segurança",
      severity: spec.severity,
      status: present ? "NOT_VULNERABLE" : "CONFIRMED",
      confidence: 99,
      description: `Presença do cabeçalho ${spec.header} na resposta principal.`,
      reproduction: `GET ${ctx.root.finalUrl} → inspeção de cabeçalhos`,
      recommendation: spec.rec,
      evidence: { header: spec.header, value: value ?? (hasFrameAncestors ? "CSP frame-ancestors" : null), http_status: ctx.root.status },
      url: ctx.root.finalUrl, method: "GET", authRequired: false,
    });
  });
  // Análise de CSP
  if (csp) {
    const issues: string[] = [];
    if (/'unsafe-inline'/.test(csp)) issues.push("'unsafe-inline'");
    if (/'unsafe-eval'/.test(csp)) issues.push("'unsafe-eval'");
    if (/(^|\s)\*(\s|;|$)/.test(csp)) issues.push("* como fonte");
    if (!/frame-ancestors/i.test(csp)) issues.push("sem frame-ancestors");
    out.push(f({
      test: "csp_weakness",
      title: "CSP presente, mas fraca",
      category: "Cabeçalhos de segurança",
      severity: issues.length > 1 ? "medium" : "low",
      status: issues.length > 0 ? "LIKELY" : "NOT_VULNERABLE",
      confidence: 85,
      description: "Diretivas inseguras tornam a CSP pouco efetiva contra XSS/clickjacking.",
      reproduction: `GET ${ctx.root.finalUrl} → Content-Security-Policy`,
      recommendation: "Remova 'unsafe-inline' e 'unsafe-eval', liste origens explícitas e inclua frame-ancestors.",
      evidence: { issues, csp },
    }));
  }
  return out;
}

function testCookies(ctx: Ctx): Finding[] {
  const cookies = ctx.root.cookies;
  if (cookies.length === 0) return [f({
    test: "cookie_flags", title: "Flags de cookies", category: "Sessão",
    severity: "medium", status: "NOT_TESTED", confidence: 0,
    description: "Nenhum cookie foi definido na resposta principal.",
    reproduction: `GET ${ctx.root.finalUrl} → Set-Cookie`,
    recommendation: "Sem cookies para avaliar nesta resposta.",
    evidence: { cookies: [] },
  })];
  const analysis = cookies.map((c) => ({
    name: c.split("=")[0],
    secure: /;\s*secure/i.test(c),
    httpOnly: /;\s*httponly/i.test(c),
    sameSite: /;\s*samesite=(\w+)/i.exec(c)?.[1] ?? null,
  }));
  const bad = analysis.filter((a) => !a.secure || !a.httpOnly || !a.sameSite);
  return [f({
    test: "cookie_flags", title: "Cookies sem flags de segurança",
    category: "Sessão", severity: "medium",
    status: bad.length > 0 ? "CONFIRMED" : "NOT_VULNERABLE",
    confidence: 95,
    description: "Cookies devem usar Secure, HttpOnly e SameSite.",
    reproduction: `GET ${ctx.root.finalUrl} → Set-Cookie`,
    recommendation: "Defina Secure; HttpOnly; SameSite=Lax (ou Strict) nos cookies de sessão.",
    evidence: { total_cookies: cookies.length, insecure: bad, analysis },
  })];
}

async function testHttpsRedirect(budget: Budget, ctx: Ctx): Promise<Finding> {
  const host = new URL(ctx.origin).host;
  const base = {
    test: "https_enforcement", title: "Sem redirecionamento HTTP → HTTPS",
    category: "Transporte", severity: "high" as Severity,
    description: "Tráfego em texto claro deve ser redirecionado para HTTPS.",
    reproduction: `GET http://${host}/`,
    recommendation: "Force o redirecionamento 301 para HTTPS em todas as rotas.",
  };
  if (!budget.canAfford(1)) return skipped(base.test, base.title, base.category, base.severity, "Sem orçamento.");
  const p = await budget.probe(`http://${host}/`);
  if (!p.ok) return f({ ...base, status: "NOT_VULNERABLE", confidence: 70, evidence: { reason: "Porta 80 não respondeu", network_error: p.networkError } });
  const redirectedToHttps = p.finalUrl.startsWith("https://") || p.redirectChain.some((r) => r.location.startsWith("https"));
  return f({
    ...base, status: redirectedToHttps ? "NOT_VULNERABLE" : "CONFIRMED",
    confidence: 93,
    evidence: { http_status: p.status, redirects: p.redirectChain, final_url: p.finalUrl },
  });
}

async function testCors(budget: Budget, ctx: Ctx): Promise<Finding> {
  const evil = "https://evil-sentinela-test.example";
  if (!budget.canAfford(1)) return skipped("cors_misconfiguration", "CORS permissivo", "Configuração", "high", "Sem orçamento.");
  const p = await budget.probe(ctx.origin + "/", { headers: { origin: evil } });
  const acao = p.headers["access-control-allow-origin"];
  const acac = p.headers["access-control-allow-credentials"];
  const base = {
    test: "cors_misconfiguration", title: "CORS permissivo",
    category: "Configuração", severity: "high" as Severity,
    description: "Reflete a origem do atacante com credenciais habilitadas.",
    reproduction: `GET ${ctx.origin}/ com Origin: ${evil}`,
    recommendation: "Use allowlist explícita de origens; nunca reflita Origin com credenciais.",
  };
  if (!p.ok) return f({ ...base, status: "ERROR", confidence: 0, evidence: { error: p.networkError } });
  if (acao === evil && acac === "true") return f({ ...base, status: "CONFIRMED", confidence: 97, evidence: { acao, acac } });
  if (acao === evil) return f({ ...base, status: "LIKELY", confidence: 70, evidence: { acao, note: "Origin refletida sem credenciais." } });
  if (acao === "*" && acac === "true") return f({ ...base, status: "CONFIRMED", confidence: 90, evidence: { acao, acac } });
  return f({ ...base, status: "NOT_VULNERABLE", confidence: 92, evidence: { acao: acao ?? null } });
}

function testBannerDisclosure(ctx: Ctx): Finding {
  const h = ctx.root.headers;
  const banners = [h["server"], h["x-powered-by"], h["x-aspnet-version"]].filter(Boolean) as string[];
  const versioned = banners.filter((b) => /\d+\.\d+/.test(b));
  return f({
    test: "version_disclosure", title: "Divulgação de versão de software",
    category: "Information disclosure", severity: "low",
    status: versioned.length > 0 ? "CONFIRMED" : "NOT_VULNERABLE",
    confidence: 96,
    description: "Cabeçalhos revelam o software e sua versão.",
    reproduction: `GET ${ctx.root.finalUrl} → cabeçalhos Server/X-Powered-By`,
    recommendation: "Oculte ou genericize os banners.",
    evidence: { banners, versioned },
  });
}

async function testDirectoryListing(budget: Budget, ctx: Ctx): Promise<Finding> {
  const paths = ["/assets/", "/uploads/", "/images/", "/static/"];
  const hits: Record<string, unknown>[] = [];
  for (const path of paths) {
    if (!budget.canAfford(1)) break;
    const p = await budget.probe(ctx.origin + path);
    if (p.ok && p.status === 200 && /<title>Index of \/|Directory listing for/i.test(p.body)) {
      hits.push({ path, http_status: p.status, title: p.htmlTitle });
    }
  }
  return f({
    test: "directory_listing", title: "Listagem de diretórios habilitada",
    category: "Configuração", severity: "medium",
    status: hits.length > 0 ? "CONFIRMED" : "NOT_VULNERABLE",
    confidence: hits.length > 0 ? 97 : 85,
    description: "Diretórios retornam índice navegável.",
    reproduction: `GET ${ctx.origin}{/assets/,/uploads/,/images/,/static/}`,
    recommendation: "Desative autoindex no servidor web.",
    evidence: { tested: paths, hits },
  });
}

async function testHttpMethods(budget: Budget, ctx: Ctx): Promise<Finding> {
  if (!budget.canAfford(1)) return skipped("http_methods", "Métodos HTTP perigosos", "Configuração", "low", "Sem orçamento.");
  const p = await budget.probe(ctx.origin + "/", { method: "OPTIONS" });
  const allow = p.headers["allow"] ?? p.headers["access-control-allow-methods"] ?? "";
  const risky = ["PUT", "DELETE", "TRACE", "PATCH", "CONNECT"].filter((m) => allow.toUpperCase().includes(m));
  return f({
    test: "http_methods", title: "Métodos HTTP perigosos permitidos",
    category: "Configuração", severity: risky.includes("TRACE") ? "medium" : "low",
    status: risky.length > 0 ? "LIKELY" : allow ? "NOT_VULNERABLE" : "NOT_TESTED",
    confidence: risky.length > 0 ? 65 : 80,
    description: "Servidor anuncia métodos de escrita/depuração.",
    reproduction: `OPTIONS ${ctx.origin}/`,
    recommendation: "Permita apenas os métodos realmente usados.",
    evidence: { allow, risky, http_status: p.status },
  });
}

async function testGraphqlIntrospection(budget: Budget, ctx: Ctx): Promise<Finding> {
  const url = ctx.origin + "/graphql";
  const base = {
    test: "graphql_introspection", title: "Introspecção GraphQL habilitada",
    category: "API", severity: "medium" as Severity,
    description: "Endpoint GraphQL revela todo o schema publicamente.",
    reproduction: `POST ${url} com query de introspecção`,
    recommendation: "Desative introspecção em produção.",
  };
  if (!budget.canAfford(1)) return skipped(base.test, base.title, base.category, base.severity, "Sem orçamento.");
  const p = await budget.probe(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query: "{__schema{types{name}}}" }) });
  if (!p.ok) return f({ ...base, status: "ERROR", confidence: 0, evidence: { error: p.networkError } });
  if (p.status === 404 || looksLikeBaseline(p, ctx.baseline)) return f({ ...base, status: "NOT_FOUND", confidence: 93, evidence: { http_status: p.status } });
  if (p.status === 200 && /"__schema"\s*:/.test(p.body) && /"types"\s*:/.test(p.body))
    return f({ ...base, status: "CONFIRMED", confidence: 98, evidence: { http_status: p.status, preview: p.bodyPreview } });
  if (/"errors"/.test(p.body) && /introspection/i.test(p.body))
    return f({ ...base, status: "PROTECTED", confidence: 95, evidence: { http_status: p.status, preview: p.bodyPreview } });
  return f({ ...base, status: "NOT_VULNERABLE", confidence: 70, evidence: { http_status: p.status, content_type: p.contentType } });
}

async function testAdminPanels(budget: Budget, ctx: Ctx): Promise<Finding> {
  const paths = ["/admin", "/administrator", "/wp-admin/", "/dashboard", "/phpmyadmin/"];
  const open: Record<string, unknown>[] = [];
  const protectedOnes: Record<string, unknown>[] = [];
  for (const path of paths) {
    if (!budget.canAfford(1)) break;
    const p = await budget.probe(ctx.origin + path);
    if (!p.ok) continue;
    const row = { path, http_status: p.status, final_url: p.finalUrl, title: p.htmlTitle };
    if (p.status === 401 || p.status === 403 || p.isLoginPage || p.redirectChain.length > 0)
      protectedOnes.push({ ...row, reason: p.isLoginPage ? "página de login" : "redirect/401/403" });
    else if (p.status === 200 && !looksLikeBaseline(p, ctx.baseline)) open.push(row);
  }
  return f({
    test: "exposed_admin_panels", title: "Painel administrativo acessível sem autenticação",
    category: "Controle de acesso", severity: "high",
    status: open.length > 0 ? "SUSPICIOUS" : protectedOnes.length > 0 ? "PROTECTED" : "NOT_FOUND",
    confidence: open.length > 0 ? 50 : 90,
    description: "Painéis admin que respondem 200 sem login precisam de verificação manual.",
    reproduction: `GET ${ctx.origin}{${paths.join(",")}}`,
    recommendation: "Exija autenticação e restrinja por IP quando possível.",
    evidence: { open, protected: protectedOnes },
  });
}

async function testSourceMaps(budget: Budget, scripts: string[]): Promise<Finding> {
  const exposed: Record<string, unknown>[] = [];
  for (const src of scripts.slice(0, 4)) {
    if (!budget.canAfford(1)) break;
    const p = await budget.probe(src + ".map");
    if (p.ok && p.status === 200 && /"sources"\s*:\s*\[/.test(p.body) && /"version"\s*:\s*3/.test(p.body)) {
      exposed.push({ url: src + ".map", bytes: p.receivedBytes });
    }
  }
  return f({
    test: "exposed_source_maps", title: "Source maps expostos em produção",
    category: "Information disclosure", severity: "low",
    status: exposed.length > 0 ? "CONFIRMED" : scripts.length === 0 ? "NOT_TESTED" : "NOT_FOUND",
    confidence: exposed.length > 0 ? 97 : 85,
    description: "Arquivos .map revelam o código-fonte original.",
    reproduction: "GET <bundle>.js.map",
    recommendation: "Desative source maps públicos no build de produção.",
    evidence: { checked: scripts.slice(0, 4), exposed },
  });
}

function testRobotsFindings(disallowed: string[]): Finding {
  const juicy = disallowed.filter((d) => /admin|backup|config|private|secret|api|\.sql|\.env/i.test(d));
  return f({
    test: "robots_sensitive_paths", title: "robots.txt revela caminhos sensíveis",
    category: "Information disclosure", severity: "info",
    status: juicy.length > 0 ? "LIKELY" : disallowed.length > 0 ? "NOT_VULNERABLE" : "NOT_FOUND",
    confidence: 90,
    description: "Entradas Disallow podem indicar áreas sensíveis.",
    reproduction: "GET /robots.txt",
    recommendation: "Não use robots.txt para esconder recursos; proteja-os com autenticação.",
    evidence: { disallow: disallowed, sensitive: juicy },
  });
}

/* ================================================================== */
/* 6. WORDPRESS ENGINE                                                 */
/* ================================================================== */

async function testWordpress(budget: Budget, ctx: Ctx, tech: TechHit[]): Promise<Finding[]> {
  const isWp = tech.some((t) => t.name === "WordPress");
  if (!isWp) return [];
  const out: Finding[] = [];

  // xmlrpc
  if (budget.canAfford(1)) {
    const p = await budget.probe(ctx.origin + "/xmlrpc.php");
    const open = p.ok && (p.status === 200 || p.status === 405) && /XML-RPC server accepts POST/i.test(p.body);
    out.push(f({
      test: "wp_xmlrpc", title: "WordPress XML-RPC habilitado",
      category: "WordPress", severity: "medium",
      status: open ? "CONFIRMED" : p.status === 404 ? "NOT_FOUND" : "NOT_VULNERABLE",
      confidence: open ? 95 : 85,
      description: "XML-RPC facilita brute force e amplificação de ataques.",
      reproduction: `GET ${ctx.origin}/xmlrpc.php`,
      recommendation: "Desative xmlrpc.php a menos que seja estritamente necessário.",
      evidence: { http_status: p.status, preview: p.bodyPreview },
    }));
  }

  // enumeração de usuários via REST
  if (budget.canAfford(1)) {
    const p = await budget.probe(ctx.origin + "/wp-json/wp/v2/users");
    const list = p.ok && p.status === 200 && /"slug"/.test(p.body) && /"name"/.test(p.body);
    out.push(f({
      test: "wp_users_enum", title: "Enumeração de usuários via /wp-json/wp/v2/users",
      category: "WordPress", severity: "medium",
      status: list ? "CONFIRMED" : p.status === 401 || p.status === 403 ? "PROTECTED" : "NOT_VULNERABLE",
      confidence: list ? 97 : 85,
      description: "API REST expõe nomes de usuários, facilitando ataques direcionados.",
      reproduction: `GET ${ctx.origin}/wp-json/wp/v2/users`,
      recommendation: "Restrinja /wp-json/wp/v2/users com plugin de hardening ou autenticação.",
      evidence: { http_status: p.status, preview: p.bodyPreview.slice(0, 200) },
    }));
  }

  // debug.log
  if (budget.canAfford(1)) {
    const p = await budget.probe(ctx.origin + "/wp-content/debug.log");
    const open = p.ok && p.status === 200 && p.receivedBytes > 0 && /PHP (Warning|Fatal|Notice|Deprecated)/i.test(p.body);
    out.push(f({
      test: "wp_debug_log", title: "WordPress debug.log exposto",
      category: "WordPress", severity: "high",
      status: open ? "CONFIRMED" : "NOT_FOUND",
      confidence: open ? 96 : 85,
      description: "debug.log pode revelar caminhos, queries e credenciais.",
      reproduction: `GET ${ctx.origin}/wp-content/debug.log`,
      recommendation: "Desative WP_DEBUG_LOG em produção e remova o arquivo.",
      evidence: { http_status: p.status, bytes: p.receivedBytes },
    }));
  }

  // readme.html → versão
  if (budget.canAfford(1)) {
    const p = await budget.probe(ctx.origin + "/readme.html");
    const version = /Version\s+([\d.]+)/i.exec(p.body)?.[1];
    out.push(f({
      test: "wp_readme", title: "WordPress readme.html exposto",
      category: "WordPress", severity: "low",
      status: version ? "CONFIRMED" : "NOT_FOUND",
      confidence: version ? 95 : 80,
      description: "readme.html revela a versão exata do WordPress.",
      reproduction: `GET ${ctx.origin}/readme.html`,
      recommendation: "Remova readme.html do deploy.",
      evidence: { http_status: p.status, version: version ?? null },
    }));
  }
  return out;
}

/* ================================================================== */
/* 19. ERROR / DEBUG DISCLOSURE                                        */
/* ================================================================== */

const ERROR_PATTERNS: { name: string; re: RegExp }[] = [
  { name: "Laravel debug (Whoops)", re: /Whoops\\|whoops_container/i },
  { name: "Symfony profiler", re: /sf-toolbar|sf-dump/i },
  { name: "Django debug (DEBUG=True)", re: /DJANGO_SETTINGS_MODULE|Traceback \(most recent call last\)[\s\S]*django/i },
  { name: "Rails trace", re: /ActionController::|activerecord/i },
  { name: "Node stack trace", re: /at\s+\w+\s+\([^)]+:\d+:\d+\)/ },
  { name: "SQL error", re: /SQLSTATE\[|ORA-\d{5}|PG::|mysqli_|You have an error in your SQL syntax/i },
  { name: "Absolute path", re: /(?:\/home\/[a-z0-9_-]+\/|\/var\/www\/|C:\\\\[Ww]indows\\\\|C:\\\\[Uu]sers\\\\)[^\s"']{3,}/ },
];

function testErrorDisclosure(pages: PageInfo[], bodiesByUrl: Map<string, string>): Finding {
  const hits: { url: string; kind: string; sample: string }[] = [];
  for (const page of pages) {
    const body = bodiesByUrl.get(page.url);
    if (!body) continue;
    for (const pat of ERROR_PATTERNS) {
      const m = pat.re.exec(body);
      if (m) hits.push({ url: page.url, kind: pat.name, sample: m[0].slice(0, 120) });
    }
  }
  return f({
    test: "error_disclosure", title: "Mensagens de erro/debug expostas",
    category: "Information disclosure",
    severity: hits.length > 0 ? "medium" : "low",
    status: hits.length > 0 ? "CONFIRMED" : "NOT_VULNERABLE",
    confidence: hits.length > 0 ? 94 : 85,
    description: "Páginas públicas revelam stack traces, erros de SQL ou caminhos absolutos.",
    reproduction: "Varredura das páginas rastreadas.",
    recommendation: "Desative debug em produção e exiba páginas de erro genéricas.",
    evidence: { hits: hits.slice(0, 10) },
  });
}

/* ================================================================== */
/* ORQUESTRAÇÃO                                                        */
/* ================================================================== */

type Ctx = { origin: string; root: Probe; baseline: Baseline | null };

const SEVERITY_WEIGHT: Record<Severity, number> = { critical: 30, high: 18, medium: 9, low: 4, info: 1 };

export async function runScan(rawTarget: string, options: import('./sentinel/types').ScanOptions = {}): Promise<ScanReport> {
  const { orchestrate } = await import('./sentinel/orchestrator.server');
  return orchestrate(rawTarget, options);
}

async function legacyScan(rawTarget: string): Promise<ScanReport> {
  const started = Date.now();
  const budget = new Budget(REQUEST_BUDGET);
  let origin: string;
  try {
    const u = new URL(rawTarget.includes("://") ? rawTarget : `https://${rawTarget}`);
    if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error("protocolo inválido");
    origin = u.origin;
  } catch {
    return emptyReport(rawTarget, started, "URL inválida. Use algo como https://exemplo.com");
  }

  const root = await budget.probe(origin + "/");
  if (!root.ok) return emptyReport(origin, started, `Não foi possível conectar: ${root.networkError}`);

  // Baseline 404 + fingerprints
  const notFound = await budget.probe(`${origin}/sentinela-probe-${Math.random().toString(36).slice(2)}`);
  const baseline: Baseline | null = notFound.ok
    ? { status: notFound.status, bodyHash: notFound.bodyHash, receivedBytes: notFound.receivedBytes, isHtml: notFound.contentType.includes("html") }
    : null;
  const spaFallbackDetected = Boolean(baseline && baseline.status === 200 && baseline.isHtml);
  const edgeChallenge = fingerprintEdgeChallenge(root);
  const fingerprints: Fingerprints = {
    notFound: baseline ? { status: baseline.status, bodyHash: baseline.bodyHash, bytes: baseline.receivedBytes, isHtml: baseline.isHtml } : null,
    spaFallback: spaFallbackDetected,
    loginFingerprint: root.isLoginPage ? root.bodyHash : null,
    edgeChallenge,
  };

  const ctx: Ctx = { origin, root, baseline };

  // Profiler + Crawler + Scripts
  const technologies = await detectTechnologies(budget, origin, root);
  const { pages, disallowed } = await crawl(budget, origin, root);
  const scripts = extractScripts(origin, root.body);

  const bodiesByUrl = new Map<string, string>();
  bodiesByUrl.set(root.finalUrl, root.body);
  for (const page of pages) {
    const cached = budget.cache.get("GET " + page.url + " ");
    if (cached?.body) bodiesByUrl.set(page.url, cached.body);
  }

  const { endpoints: jsEndpoints, secrets: jsSecrets } = await analyzeScripts(budget, scripts);
  const htmlEndpoints = extractEndpointsFromText(root.body);
  const allEndpointPaths = [...new Set([...jsEndpoints, ...htmlEndpoints])].sort().slice(0, 100);

  const htmlSecrets = scanSecrets(root.finalUrl, root.body);
  const allSecrets = [...jsSecrets, ...htmlSecrets];

  // API discovery (consome orçamento)
  const { endpoints: apiEndpoints, findings: apiFindings } = await discoverApis(budget, origin, allEndpointPaths);

  // Testes de segurança
  const findings: Finding[] = [];
  findings.push(...await testSensitiveFiles(budget, ctx));
  findings.push(...testSecurityHeaders(ctx));
  findings.push(...testCookies(ctx));
  findings.push(await testHttpsRedirect(budget, ctx));
  findings.push(await testCors(budget, ctx));
  findings.push(await testDirectoryListing(budget, ctx));
  findings.push(await testHttpMethods(budget, ctx));
  findings.push(await testGraphqlIntrospection(budget, ctx));
  findings.push(await testAdminPanels(budget, ctx));
  findings.push(await testSourceMaps(budget, scripts));
  findings.push(testRobotsFindings(disallowed));
  findings.push(testBannerDisclosure(ctx));
  findings.push(...await testWordpress(budget, ctx, technologies));
  findings.push(testErrorDisclosure(pages, bodiesByUrl));

  // Secrets como finding
  if (allSecrets.length > 0) {
    findings.push(f({
      test: "secrets_in_public_assets",
      title: `${allSecrets.length} segredo(s) suspeito(s) em código público`,
      category: "Information disclosure",
      severity: "high",
      status: "CONFIRMED",
      confidence: 85,
      description: "Padrões de chave/credencial encontrados em HTML/JS servidos publicamente. Valores exibidos mascarados.",
      reproduction: "Baixar os arquivos listados e procurar os padrões.",
      recommendation: "Rotacione imediatamente qualquer segredo real; mantenha chaves apenas em código de servidor.",
      evidence: { secrets: allSecrets.slice(0, 10) },
      impact: "Comprometimento de contas em serviços externos.",
    }));
  }

  findings.push(...apiFindings);

  // False positive: nunca CONFIRMED se o corpo é página de login/SPA fallback.
  const fpDiscarded = { n: 0 };
  for (const item of findings) {
    const bodyIsLogin = ctx.root.isLoginPage && item.status === "CONFIRMED" && !/missing_|csp_|cookie_|https_|version_|cors_|secrets_|wp_|graphql_|error_disclosure/.test(item.test);
    if (bodyIsLogin) {
      item.status = "SUSPICIOUS";
      item.confidence = Math.min(item.confidence, 40);
      item.evidence["fp_reason"] = "corpo da raiz parece página de login";
      fpDiscarded.n++;
    }
  }

  // Scoring
  const counts = findings.reduce((acc, item) => { acc[item.status] = (acc[item.status] ?? 0) + 1; return acc; }, {
    CONFIRMED: 0, LIKELY: 0, SUSPICIOUS: 0, PROTECTED: 0, NOT_FOUND: 0, NOT_VULNERABLE: 0, ERROR: 0, NOT_TESTED: 0,
  } as Record<FindingStatus, number>);

  let penalty = 0;
  for (const item of findings) {
    const w = SEVERITY_WEIGHT[item.severity];
    if (item.status === "CONFIRMED") penalty += w;
    else if (item.status === "LIKELY") penalty += w * 0.5;
    else if (item.status === "SUSPICIOUS") penalty += w * 0.2;
  }
  const score = Math.max(0, Math.round(100 - penalty));

  // Coverage
  const testsExecuted = findings.filter((f) => f.status !== "NOT_TESTED").length;
  const testsSkipped = counts.NOT_TESTED;
  const coverageSignals = [
    pages.length >= 5 ? 1 : pages.length / 5,
    scripts.length >= 5 ? 1 : scripts.length / 5,
    allEndpointPaths.length >= 10 ? 1 : allEndpointPaths.length / 10,
    apiEndpoints.length >= 5 ? 1 : apiEndpoints.length / 5,
    testsExecuted / Math.max(1, testsExecuted + testsSkipped),
  ];
  const coverageScore = Math.round((coverageSignals.reduce((a, b) => a + b, 0) / coverageSignals.length) * 100);

  const coverage: Coverage = {
    pagesCrawled: pages.length,
    scriptsAnalyzed: scripts.length,
    endpointsFound: allEndpointPaths.length,
    endpointsTested: apiEndpoints.length,
    requestsMade: budget.used,
    requestBudget: budget.limit,
    testsExecuted,
    testsSkipped,
    falsePositivesDiscarded: fpDiscarded.n,
    coverageScore,
    notes: [
      "Varredura sem navegador headless: SPA interativa e DOM XSS não observados.",
      "Testes autenticados (IDOR/BOLA, sessão) não suportados nesta versão.",
      "Injeções (SQL/XSS/SSRF) analisadas de forma passiva.",
    ],
  };

  const { body: _b, ok: _o, ...snapshot } = root;
  snapshot.technology = technologies.map((t) => t.name);

  return {
    target: origin,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    baseline: snapshot,
    notFoundBaseline: baseline ? { status: baseline.status, bodyHash: baseline.bodyHash, receivedBytes: baseline.receivedBytes } : null,
    spaFallbackDetected,
    discoveredEndpoints: allEndpointPaths,
    findings: findings.sort((a, b) => statusRank(a) - statusRank(b) || SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity]),
    score,
    counts,
    technologies,
    pages,
    scripts,
    endpoints: [],
    secrets: allSecrets,
    coverage,
    fingerprints,
  };
}

function statusRank(item: Finding): number {
  const order: Record<FindingStatus, number> = {
    CONFIRMED: 0, LIKELY: 1, SUSPICIOUS: 2, ERROR: 3, PROTECTED: 4, NOT_VULNERABLE: 5, NOT_FOUND: 6, NOT_TESTED: 7,
  };
  return order[item.status];
}

function emptyReport(target: string, started: number, error: string): ScanReport {
  return {
    target, scannedAt: new Date().toISOString(), durationMs: Date.now() - started,
    baseline: null, notFoundBaseline: null, spaFallbackDetected: false,
    discoveredEndpoints: [], findings: [],
    score: 0,
    counts: { CONFIRMED: 0, LIKELY: 0, SUSPICIOUS: 0, PROTECTED: 0, NOT_FOUND: 0, NOT_VULNERABLE: 0, ERROR: 0, NOT_TESTED: 0 },
    error,
    technologies: [], pages: [], scripts: [], endpoints: [], secrets: [],
    coverage: {
      pagesCrawled: 0, scriptsAnalyzed: 0, endpointsFound: 0, endpointsTested: 0,
      requestsMade: 0, requestBudget: REQUEST_BUDGET, testsExecuted: 0, testsSkipped: 0,
      falsePositivesDiscarded: 0, coverageScore: 0, notes: [],
    },
    fingerprints: { notFound: null, spaFallback: false, loginFingerprint: null, edgeChallenge: null },
  };
}
