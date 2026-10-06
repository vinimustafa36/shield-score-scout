import type {
  Finding,
  FindingStatus,
  HttpSnapshot,
  ScanReport,
  Severity,
} from "./scanner-types";

const MAX_REDIRECTS = 5;
const TIMEOUT_MS = 9000;
const MAX_BODY = 220_000;
const UA = "LovableSecScanner/1.0 (+passive web security checker)";

/* ------------------------------------------------------------------ */
/* 3. MOTOR DE NORMALIZAÇÃO HTTP                                       */
/* ------------------------------------------------------------------ */

async function hash(text: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf))
    .slice(0, 12)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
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

/* 4. DETECÇÃO DE PÁGINA DE LOGIN */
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

function detectTechnology(headers: Record<string, string>, body: string): string[] {
  const tech = new Set<string>();
  const add = (t: string) => tech.add(t);
  const h = headers;
  if (h["x-powered-by"]) add(h["x-powered-by"]);
  if (h["server"]) add(h["server"]);
  if (h["x-vercel-id"] || h["x-vercel-cache"]) add("Vercel");
  if (h["cf-ray"]) add("Cloudflare");
  if (h["x-amz-cf-id"]) add("AWS CloudFront");
  if (h["x-nf-request-id"]) add("Netlify");
  if (/_next\/static/.test(body)) add("Next.js");
  if (/\/@vite\/client|type="module"\s+src="\/src\//.test(body)) add("Vite");
  if (/wp-content|wp-includes/.test(body)) add("WordPress");
  if (/__NUXT__/.test(body)) add("Nuxt");
  if (/ng-version=/.test(body)) add("Angular");
  if (/data-reactroot|__REACT_DEVTOOLS/.test(body)) add("React");
  if (/csrf-token|laravel_session/i.test(body + JSON.stringify(h))) add("Laravel");
  return [...tech];
}

export type Probe = HttpSnapshot & { body: string; ok: boolean; networkError?: string };

export async function probe(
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
    technology: detectTechnology(headers, body),
    bodyHash: await hash(body),
    bodyPreview: body.slice(0, 300),
    htmlTitle: titleMatch ? titleMatch[1]!.trim() : null,
    isLoginPage: detectLoginPage(current, body, contentType),
    elapsedMs: Date.now() - started,
    body,
    ok: true,
  };
}

/* ------------------------------------------------------------------ */
/* FILTRO DE FALSO POSITIVO: SPA fallback / soft-404                   */
/* ------------------------------------------------------------------ */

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

/* ------------------------------------------------------------------ */
/* TESTES                                                              */
/* ------------------------------------------------------------------ */

type Ctx = {
  origin: string;
  root: Probe;
  baseline: Baseline | null;
};

const SENSITIVE_FILES: {
  path: string;
  test: string;
  title: string;
  severity: Severity;
  confirm: RegExp;
  rec: string;
}[] = [
  {
    path: "/.git/config",
    test: "exposed_git_config",
    title: "Repositório Git exposto (.git/config)",
    severity: "critical",
    confirm: /\[core\][\s\S]*repositoryformatversion/i,
    rec: "Bloqueie o acesso ao diretório .git no servidor web e nunca publique-o no deploy.",
  },
  {
    path: "/.env",
    test: "exposed_env_file",
    title: "Arquivo .env exposto",
    severity: "critical",
    confirm: /^[A-Z][A-Z0-9_]{2,}=.+$/m,
    rec: "Remova o .env do diretório público e rotacione imediatamente todas as credenciais.",
  },
  {
    path: "/.DS_Store",
    test: "exposed_ds_store",
    title: "Arquivo .DS_Store exposto",
    severity: "low",
    confirm: /^\x00\x00\x00\x01Bud1/,
    rec: "Remova arquivos .DS_Store do deploy e adicione ao .gitignore.",
  },
  {
    path: "/wp-config.php.bak",
    test: "exposed_wp_config_backup",
    title: "Backup do wp-config.php exposto",
    severity: "critical",
    confirm: /DB_PASSWORD|DB_NAME/,
    rec: "Remova arquivos de backup do diretório público.",
  },
  {
    path: "/backup.zip",
    test: "exposed_backup_archive",
    title: "Arquivo de backup exposto",
    severity: "high",
    confirm: /^PK\x03\x04/,
    rec: "Nunca mantenha backups acessíveis por HTTP.",
  },
  {
    path: "/.svn/entries",
    test: "exposed_svn",
    title: "Metadados SVN expostos",
    severity: "high",
    confirm: /^\d+\s*$|dir\s*$/m,
    rec: "Bloqueie o diretório .svn.",
  },
  {
    path: "/server-status",
    test: "apache_server_status",
    title: "Apache server-status exposto",
    severity: "medium",
    confirm: /Apache Server Status|Server Version:/i,
    rec: "Restrinja mod_status a redes internas.",
  },
];

async function testSensitiveFiles(ctx: Ctx): Promise<Finding[]> {
  const out: Finding[] = [];
  for (const spec of SENSITIVE_FILES) {
    const url = ctx.origin + spec.path;
    const p = await probe(url);
    const base = {
      test: spec.test,
      title: spec.title,
      category: "Exposição de arquivos",
      severity: spec.severity,
      description: `Verifica se ${spec.path} é servido publicamente com conteúdo real.`,
      reproduction: `GET ${url}`,
      recommendation: spec.rec,
    };

    if (!p.ok) {
      out.push(
        f({
          ...base,
          status: "ERROR",
          confidence: 0,
          evidence: { network_error: p.networkError },
        }),
      );
      continue;
    }

    const ev: Record<string, unknown> = {
      http_status: p.status,
      content_type: p.contentType,
      bytes: p.receivedBytes,
      final_url: p.finalUrl,
      redirects: p.redirectChain,
    };

    if (p.status >= 300 && p.status < 400) {
      out.push({ ...base, status: "PROTECTED", confidence: 95, evidence: ev });
    } else if (p.isLoginPage) {
      out.push({
        ...base,
        status: "PROTECTED",
        confidence: 92,
        evidence: { ...ev, reason: "Resposta é uma página de autenticação, não o recurso." },
      });
    } else if (p.status === 401 || p.status === 403) {
      out.push({ ...base, status: "PROTECTED", confidence: 97, evidence: ev });
    } else if (p.status === 404 || p.status === 410) {
      out.push({ ...base, status: "NOT_FOUND", confidence: 96, evidence: ev });
    } else if (looksLikeBaseline(p, ctx.baseline)) {
      out.push({
        ...base,
        status: "NOT_VULNERABLE",
        confidence: 90,
        evidence: { ...ev, reason: "Resposta idêntica ao fallback do SPA (soft-404)." },
      });
    } else if (p.status === 200 && spec.confirm.test(p.body)) {
      out.push({
        ...base,
        status: "CONFIRMED",
        confidence: 98,
        evidence: { ...ev, matched_signature: spec.confirm.source, preview: p.bodyPreview },
      });
    } else if (p.status === 200 && !p.contentType.includes("html") && p.receivedBytes > 0) {
      out.push({
        ...base,
        status: "SUSPICIOUS",
        confidence: 45,
        evidence: {
          ...ev,
          reason: "200 com conteúdo não-HTML, mas sem assinatura do formato esperado.",
          preview: p.bodyPreview,
        },
      });
    } else {
      out.push({
        ...base,
        status: "NOT_VULNERABLE",
        confidence: 80,
        evidence: { ...ev, reason: "200 sem assinatura do arquivo real (provável HTML genérico)." },
      });
    }
  }
  return out;
}

const HEADER_SPECS: {
  header: string;
  test: string;
  title: string;
  severity: Severity;
  rec: string;
}[] = [
  {
    header: "strict-transport-security",
    test: "missing_hsts",
    title: "HSTS ausente",
    severity: "medium",
    rec: "Adicione Strict-Transport-Security: max-age=31536000; includeSubDomains.",
  },
  {
    header: "content-security-policy",
    test: "missing_csp",
    title: "Content-Security-Policy ausente",
    severity: "medium",
    rec: "Defina uma CSP restritiva para mitigar XSS e injeção de conteúdo.",
  },
  {
    header: "x-frame-options",
    test: "missing_x_frame_options",
    title: "Proteção contra clickjacking ausente",
    severity: "medium",
    rec: "Use X-Frame-Options: DENY ou CSP frame-ancestors 'none'.",
  },
  {
    header: "x-content-type-options",
    test: "missing_x_content_type_options",
    title: "X-Content-Type-Options ausente",
    severity: "low",
    rec: "Adicione X-Content-Type-Options: nosniff.",
  },
  {
    header: "referrer-policy",
    test: "missing_referrer_policy",
    title: "Referrer-Policy ausente",
    severity: "low",
    rec: "Adicione Referrer-Policy: strict-origin-when-cross-origin.",
  },
  {
    header: "permissions-policy",
    test: "missing_permissions_policy",
    title: "Permissions-Policy ausente",
    severity: "info",
    rec: "Restrinja APIs do navegador com Permissions-Policy.",
  },
];

function testSecurityHeaders(ctx: Ctx): Finding[] {
  const h = ctx.root.headers;
  const csp = h["content-security-policy"];
  return HEADER_SPECS.map((spec) => {
    const value = h[spec.header];
    const hasFrameAncestors = spec.header === "x-frame-options" && /frame-ancestors/i.test(csp ?? "");
    const present = Boolean(value) || hasFrameAncestors;
    return f({
      test: spec.test,
      title: spec.title,
      category: "Cabeçalhos de segurança",
      severity: spec.severity,
      status: present ? "NOT_VULNERABLE" : "CONFIRMED",
      confidence: 99,
      description: `Presença do cabeçalho ${spec.header} na resposta principal.`,
      reproduction: `GET ${ctx.root.finalUrl} → inspeção de cabeçalhos`,
      recommendation: spec.rec,
      evidence: {
        header: spec.header,
        value: value ?? (hasFrameAncestors ? "CSP frame-ancestors" : null),
        http_status: ctx.root.status,
      },
    });
  });
}

function testCookies(ctx: Ctx): Finding[] {
  const cookies = ctx.root.cookies;
  if (cookies.length === 0) {
    return [
      f({
        test: "cookie_flags",
        title: "Flags de cookies",
        category: "Sessão",
        severity: "medium",
        status: "NOT_TESTED",
        confidence: 0,
        description: "Nenhum cookie foi definido na resposta principal.",
        reproduction: `GET ${ctx.root.finalUrl} → Set-Cookie`,
        recommendation: "Sem cookies para avaliar nesta resposta.",
        evidence: { cookies: [] },
      }),
    ];
  }
  const bad = cookies.filter(
    (c) => !/;\s*httponly/i.test(c) || !/;\s*secure/i.test(c) || !/;\s*samesite/i.test(c),
  );
  return [
    f({
      test: "cookie_flags",
      title: "Cookies sem flags de segurança",
      category: "Sessão",
      severity: "medium",
      status: bad.length > 0 ? "CONFIRMED" : "NOT_VULNERABLE",
      confidence: 95,
      description: "Cookies devem usar Secure, HttpOnly e SameSite.",
      reproduction: `GET ${ctx.root.finalUrl} → cabeçalhos Set-Cookie`,
      recommendation: "Defina Secure; HttpOnly; SameSite=Lax (ou Strict) nos cookies de sessão.",
      evidence: {
        total_cookies: cookies.length,
        insecure: bad.map((c) => c.split(";")[0]),
        raw: bad.slice(0, 3),
      },
    }),
  ];
}

async function testHttpsRedirect(ctx: Ctx): Promise<Finding> {
  const host = new URL(ctx.origin).host;
  const p = await probe(`http://${host}/`);
  const base = {
    test: "https_enforcement",
    title: "Sem redirecionamento HTTP → HTTPS",
    category: "Transporte",
    severity: "high" as Severity,
    description: "Tráfego em texto claro deve ser redirecionado para HTTPS.",
    reproduction: `GET http://${host}/`,
    recommendation: "Force o redirecionamento 301 para HTTPS em todas as rotas.",
  };
  if (!p.ok) {
    return f({
      ...base,
      status: "NOT_VULNERABLE",
      confidence: 70,
      evidence: { reason: "Porta 80 não respondeu", network_error: p.networkError },
    });
  }
  const redirectedToHttps =
    p.finalUrl.startsWith("https://") || p.redirectChain.some((r) => r.location.startsWith("https"));
  return f({
    ...base,
    status: redirectedToHttps ? "NOT_VULNERABLE" : "CONFIRMED",
    confidence: 93,
    evidence: {
      http_status: p.status,
      redirects: p.redirectChain,
      final_url: p.finalUrl,
    },
  });
}

async function testCors(ctx: Ctx): Promise<Finding> {
  const evil = "https://evil-scanner-test.example";
  const p = await probe(ctx.origin + "/", { headers: { origin: evil } });
  const acao = p.headers["access-control-allow-origin"];
  const acac = p.headers["access-control-allow-credentials"];
  const base = {
    test: "cors_misconfiguration",
    title: "CORS permissivo",
    category: "Configuração",
    severity: "high" as Severity,
    description: "Reflete a origem do atacante com credenciais habilitadas.",
    reproduction: `GET ${ctx.origin}/ com Origin: ${evil}`,
    recommendation: "Use uma allowlist explícita de origens e nunca reflita Origin com credenciais.",
  };
  if (!p.ok) return f({ ...base, status: "ERROR", confidence: 0, evidence: { error: p.networkError } });
  if (acao === evil && acac === "true")
    return f({
      ...base,
      status: "CONFIRMED",
      confidence: 97,
      evidence: { access_control_allow_origin: acao, access_control_allow_credentials: acac },
    });
  if (acao === evil)
    return f({
      ...base,
      status: "LIKELY",
      confidence: 70,
      evidence: { access_control_allow_origin: acao, note: "Origin refletida sem credenciais." },
    });
  if (acao === "*" && acac === "true")
    return f({
      ...base,
      status: "CONFIRMED",
      confidence: 90,
      evidence: { access_control_allow_origin: acao, access_control_allow_credentials: acac },
    });
  return f({
    ...base,
    status: "NOT_VULNERABLE",
    confidence: 92,
    evidence: { access_control_allow_origin: acao ?? null },
  });
}

function testBannerDisclosure(ctx: Ctx): Finding {
  const h = ctx.root.headers;
  const banners = [h["server"], h["x-powered-by"], h["x-aspnet-version"]].filter(Boolean) as string[];
  const versioned = banners.filter((b) => /\d+\.\d+/.test(b));
  return f({
    test: "version_disclosure",
    title: "Divulgação de versão de software",
    category: "Information disclosure",
    severity: "low",
    status: versioned.length > 0 ? "CONFIRMED" : "NOT_VULNERABLE",
    confidence: 96,
    description: "Cabeçalhos revelam o software e sua versão exata.",
    reproduction: `GET ${ctx.root.finalUrl} → cabeçalhos Server / X-Powered-By`,
    recommendation: "Oculte ou genericize os banners de servidor.",
    evidence: { banners, versioned },
  });
}

async function testDirectoryListing(ctx: Ctx): Promise<Finding> {
  const paths = ["/assets/", "/uploads/", "/images/", "/static/"];
  const hits: Record<string, unknown>[] = [];
  for (const path of paths) {
    const p = await probe(ctx.origin + path);
    if (p.ok && p.status === 200 && /<title>Index of \/|Directory listing for/i.test(p.body)) {
      hits.push({ path, http_status: p.status, title: p.htmlTitle });
    }
  }
  return f({
    test: "directory_listing",
    title: "Listagem de diretórios habilitada",
    category: "Configuração",
    severity: "medium",
    status: hits.length > 0 ? "CONFIRMED" : "NOT_VULNERABLE",
    confidence: hits.length > 0 ? 97 : 85,
    description: "Diretórios retornam índice navegável de arquivos.",
    reproduction: `GET ${ctx.origin}{/assets/,/uploads/,/images/,/static/}`,
    recommendation: "Desative autoindex/directory listing no servidor web.",
    evidence: { tested: paths, hits },
  });
}

async function testHttpMethods(ctx: Ctx): Promise<Finding> {
  const p = await probe(ctx.origin + "/", { method: "OPTIONS" });
  const allow = p.headers["allow"] ?? p.headers["access-control-allow-methods"] ?? "";
  const risky = ["PUT", "DELETE", "TRACE", "PATCH", "CONNECT"].filter((m) =>
    allow.toUpperCase().includes(m),
  );
  return f({
    test: "http_methods",
    title: "Métodos HTTP perigosos permitidos",
    category: "Configuração",
    severity: risky.includes("TRACE") ? "medium" : "low",
    status: risky.length > 0 ? "LIKELY" : allow ? "NOT_VULNERABLE" : "NOT_TESTED",
    confidence: risky.length > 0 ? 65 : 80,
    description: "O servidor anuncia métodos de escrita/depuração.",
    reproduction: `OPTIONS ${ctx.origin}/`,
    recommendation: "Permita apenas GET, HEAD, POST (e os métodos realmente usados pela API).",
    evidence: { allow, risky, http_status: p.status },
  });
}

async function testGraphqlIntrospection(ctx: Ctx): Promise<Finding> {
  const url = ctx.origin + "/graphql";
  const p = await probe(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ query: "{__schema{types{name}}}" }),
  });
  const base = {
    test: "graphql_introspection",
    title: "Introspecção GraphQL habilitada",
    category: "API",
    severity: "medium" as Severity,
    description: "O endpoint GraphQL revela todo o schema publicamente.",
    reproduction: `POST ${url} com query de introspecção`,
    recommendation: "Desative a introspecção em produção.",
  };
  if (!p.ok) return f({ ...base, status: "ERROR", confidence: 0, evidence: { error: p.networkError } });
  if (p.status === 404 || looksLikeBaseline(p, ctx.baseline))
    return f({ ...base, status: "NOT_FOUND", confidence: 93, evidence: { http_status: p.status } });
  if (p.status === 200 && /"__schema"\s*:/.test(p.body) && /"types"\s*:/.test(p.body))
    return f({
      ...base,
      status: "CONFIRMED",
      confidence: 98,
      evidence: { http_status: p.status, preview: p.bodyPreview },
    });
  if (/"errors"/.test(p.body) && /introspection/i.test(p.body))
    return f({
      ...base,
      status: "PROTECTED",
      confidence: 95,
      evidence: { http_status: p.status, preview: p.bodyPreview },
    });
  return f({
    ...base,
    status: "NOT_VULNERABLE",
    confidence: 70,
    evidence: { http_status: p.status, content_type: p.contentType },
  });
}

async function testAdminPanels(ctx: Ctx): Promise<Finding> {
  const paths = ["/admin", "/administrator", "/wp-admin/", "/dashboard", "/phpmyadmin/"];
  const open: Record<string, unknown>[] = [];
  const protectedOnes: Record<string, unknown>[] = [];
  for (const path of paths) {
    const p = await probe(ctx.origin + path);
    if (!p.ok) continue;
    const row = { path, http_status: p.status, final_url: p.finalUrl, title: p.htmlTitle };
    if (p.status === 401 || p.status === 403 || p.isLoginPage || p.redirectChain.length > 0) {
      protectedOnes.push({ ...row, reason: p.isLoginPage ? "página de login" : "redirect/401/403" });
    } else if (p.status === 200 && !looksLikeBaseline(p, ctx.baseline)) {
      open.push(row);
    }
  }
  return f({
    test: "exposed_admin_panels",
    title: "Painel administrativo acessível sem autenticação",
    category: "Controle de acesso",
    severity: "high",
    status: open.length > 0 ? "SUSPICIOUS" : protectedOnes.length > 0 ? "PROTECTED" : "NOT_FOUND",
    confidence: open.length > 0 ? 50 : 90,
    description:
      "Painéis admin que respondem 200 sem página de login precisam de verificação manual.",
    reproduction: `GET ${ctx.origin}{${paths.join(",")}}`,
    recommendation: "Exija autenticação e restrinja o acesso por IP quando possível.",
    evidence: { open, protected: protectedOnes },
  });
}

async function testSourceMaps(ctx: Ctx, scripts: string[]): Promise<Finding> {
  const exposed: Record<string, unknown>[] = [];
  for (const src of scripts.slice(0, 4)) {
    const p = await probe(src + ".map");
    if (p.ok && p.status === 200 && /"sources"\s*:\s*\[/.test(p.body) && /"version"\s*:\s*3/.test(p.body)) {
      exposed.push({ url: src + ".map", bytes: p.receivedBytes });
    }
  }
  return f({
    test: "exposed_source_maps",
    title: "Source maps expostos em produção",
    category: "Information disclosure",
    severity: "low",
    status: exposed.length > 0 ? "CONFIRMED" : scripts.length === 0 ? "NOT_TESTED" : "NOT_FOUND",
    confidence: exposed.length > 0 ? 97 : 85,
    description: "Arquivos .map revelam o código-fonte original da aplicação.",
    reproduction: "GET <bundle>.js.map em cada script encontrado no HTML",
    recommendation: "Desative a geração de source maps públicos no build de produção.",
    evidence: { checked: scripts.slice(0, 4), exposed },
  });
}

async function testRobotsAndSitemap(ctx: Ctx): Promise<Finding> {
  const p = await probe(ctx.origin + "/robots.txt");
  const isRobots = p.ok && p.status === 200 && /^\s*(user-agent|disallow|sitemap)/im.test(p.body);
  const disallowed = isRobots
    ? [...p.body.matchAll(/^\s*disallow:\s*(\S+)/gim)].map((m) => m[1]!).slice(0, 25)
    : [];
  const juicy = disallowed.filter((d) => /admin|backup|config|private|secret|api|\.sql|\.env/i.test(d));
  return f({
    test: "robots_sensitive_paths",
    title: "robots.txt revela caminhos sensíveis",
    category: "Information disclosure",
    severity: "info",
    status: juicy.length > 0 ? "LIKELY" : isRobots ? "NOT_VULNERABLE" : "NOT_FOUND",
    confidence: isRobots ? 90 : 85,
    description: "Entradas Disallow podem indicar áreas sensíveis da aplicação.",
    reproduction: `GET ${ctx.origin}/robots.txt`,
    recommendation: "Não use robots.txt para esconder recursos; proteja-os com autenticação.",
    evidence: { found: isRobots, disallow: disallowed, sensitive: juicy },
  });
}

/* ------------------------------------------------------------------ */
/* DESCOBERTA: links + JavaScript público                              */
/* ------------------------------------------------------------------ */

function extractScripts(origin: string, html: string): string[] {
  const out = new Set<string>();
  for (const m of html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)) {
    try {
      const u = new URL(m[1]!, origin);
      if (u.origin === origin && u.pathname.endsWith(".js")) out.add(u.toString());
    } catch {
      /* ignore */
    }
  }
  return [...out];
}

const ENDPOINT_RE = /["'`](\/(?:api|v\d|rest|graphql|auth|_next\/data)[a-zA-Z0-9_\-/.{}$:]{0,80})["'`]/g;

async function discoverEndpoints(origin: string, html: string, scripts: string[]): Promise<string[]> {
  const found = new Set<string>();
  const collect = (text: string) => {
    for (const m of text.matchAll(ENDPOINT_RE)) found.add(m[1]!);
  };
  collect(html);
  for (const s of scripts.slice(0, 5)) {
    const p = await probe(s);
    if (p.ok && p.status === 200) collect(p.body);
    if (found.size > 60) break;
  }
  return [...found].sort().slice(0, 60);
}

/* ------------------------------------------------------------------ */
/* ORQUESTRAÇÃO                                                        */
/* ------------------------------------------------------------------ */

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 30,
  high: 18,
  medium: 9,
  low: 4,
  info: 1,
};

export async function runScan(rawTarget: string): Promise<ScanReport> {
  const started = Date.now();
  let origin: string;
  try {
    const u = new URL(rawTarget.includes("://") ? rawTarget : `https://${rawTarget}`);
    if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error("protocolo inválido");
    origin = u.origin;
  } catch {
    return emptyReport(rawTarget, started, "URL inválida. Use algo como https://exemplo.com");
  }

  const root = await probe(origin + "/");
  if (!root.ok) {
    return emptyReport(origin, started, `Não foi possível conectar: ${root.networkError}`);
  }

  const notFound = await probe(`${origin}/lovable-scan-probe-${Math.random().toString(36).slice(2)}`);
  const baseline: Baseline | null = notFound.ok
    ? {
        status: notFound.status,
        bodyHash: notFound.bodyHash,
        receivedBytes: notFound.receivedBytes,
        isHtml: notFound.contentType.includes("html"),
      }
    : null;
  const spaFallbackDetected = Boolean(baseline && baseline.status === 200 && baseline.isHtml);

  const ctx: Ctx = { origin, root, baseline };
  const scripts = extractScripts(origin, root.body);

  const [files, https, cors, dirs, methods, graphql, admin, maps, robots, endpoints] =
    await Promise.all([
      testSensitiveFiles(ctx),
      testHttpsRedirect(ctx),
      testCors(ctx),
      testDirectoryListing(ctx),
      testHttpMethods(ctx),
      testGraphqlIntrospection(ctx),
      testAdminPanels(ctx),
      testSourceMaps(ctx, scripts),
      testRobotsAndSitemap(ctx),
      discoverEndpoints(origin, root.body, scripts),
    ]);

  const findings: Finding[] = [
    ...files,
    ...testSecurityHeaders(ctx),
    ...testCookies(ctx),
    https,
    cors,
    dirs,
    methods,
    graphql,
    admin,
    maps,
    robots,
    testBannerDisclosure(ctx),
  ];

  const counts = findings.reduce(
    (acc, item) => {
      acc[item.status] = (acc[item.status] ?? 0) + 1;
      return acc;
    },
    {
      CONFIRMED: 0,
      LIKELY: 0,
      SUSPICIOUS: 0,
      PROTECTED: 0,
      NOT_FOUND: 0,
      NOT_VULNERABLE: 0,
      ERROR: 0,
      NOT_TESTED: 0,
    } as Record<FindingStatus, number>,
  );

  let penalty = 0;
  for (const item of findings) {
    const w = SEVERITY_WEIGHT[item.severity];
    if (item.status === "CONFIRMED") penalty += w;
    else if (item.status === "LIKELY") penalty += w * 0.5;
    else if (item.status === "SUSPICIOUS") penalty += w * 0.2;
  }
  const score = Math.max(0, Math.round(100 - penalty));

  const { body: _b, ok: _o, ...snapshot } = root;

  return {
    target: origin,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    baseline: snapshot,
    notFoundBaseline: baseline
      ? { status: baseline.status, bodyHash: baseline.bodyHash, receivedBytes: baseline.receivedBytes }
      : null,
    spaFallbackDetected,
    discoveredEndpoints: endpoints,
    findings: findings.sort(
      (a, b) => statusRank(a) - statusRank(b) || SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity],
    ),
    score,
    counts,
  };
}

function statusRank(item: Finding): number {
  const order: Record<FindingStatus, number> = {
    CONFIRMED: 0,
    LIKELY: 1,
    SUSPICIOUS: 2,
    ERROR: 3,
    PROTECTED: 4,
    NOT_VULNERABLE: 5,
    NOT_FOUND: 6,
    NOT_TESTED: 7,
  };
  return order[item.status];
}

function emptyReport(target: string, started: number, error: string): ScanReport {
  return {
    target,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    baseline: null,
    notFoundBaseline: null,
    spaFallbackDetected: false,
    discoveredEndpoints: [],
    findings: [],
    score: 0,
    counts: {
      CONFIRMED: 0,
      LIKELY: 0,
      SUSPICIOUS: 0,
      PROTECTED: 0,
      NOT_FOUND: 0,
      NOT_VULNERABLE: 0,
      ERROR: 0,
      NOT_TESTED: 0,
    },
    error,
  };
}
