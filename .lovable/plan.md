# Sentinela → plataforma de DAST/análise de superfície

Spec enviada tem 28 seções. Dá para elevar bem o Sentinela mantendo o runtime atual (Cloudflare Workers via server function), mas **algumas partes da spec são incompatíveis** com o ambiente e precisam de decisão sua antes de eu começar.

## O que não dá para fazer no runtime atual

- **Browser Engine (headless)**: Cloudflare Workers não roda Playwright/Chromium. Sem navegador real, não observo `fetch`/XHR/WebSocket vivos, nem DOM XSS executado, nem SPA interativa.
- **XSS/SQLi/SSRF/upload "ativos"**: injeção real exigiria callback server próprio, fuzzing com concorrência alta e tempo de execução longo (Workers = ~30s por request). Dá para fazer **detecção passiva** (reflection, parâmetros suspeitos, mensagens de erro), não exploração.
- **Testes autenticados (BOLA/IDOR, sessão, logout, MFA)**: exigem UI para cadastrar 2 contas de teste, cofre de credenciais, orquestração multi-request. Fora do escopo de 1 iteração.
- **Persistência de resultados**: hoje o relatório vive só na página. Guardar histórico exige Lovable Cloud (banco).

Posso tratar essas limitações como "NOT_TESTED" com explicação no relatório, ou podemos ativar Lovable Cloud + mover o motor para um worker separado com mais tempo depois. Decida.

## O que entrego nesta iteração (fica tudo em server function + UI)

Mantendo arquitetura atual (`scanner.server.ts` + `scanner.functions.ts` + UI em `/`), com **crawl controlado, deduplicação, concorrência e orçamento de requisições**.

### 1. Site Profiler ampliado
Detecção multi-sinal (headers + body + cookies + paths) para: WordPress, Next.js, Nuxt, Remix, Astro, SvelteKit, Vue, Angular, Vite, Laravel, Django, Rails, Express, ASP.NET, Vercel, Netlify, Cloudflare, Firebase, Supabase, GraphQL, REST. Cada tecnologia com **lista de evidências** (não um header só).

### 2. HTTP Engine com fingerprints globais
Além do baseline atual, criar fingerprints para: página de login, SPA fallback, 404 real, 403, 401, Vercel/Netlify/Cloudflare error pages, Cloudflare challenge. Usados em **todos** os testes, não só exposição de arquivos.

### 3. Crawler leve (sem browser)
- Parse de HTML da raiz + sitemap.xml + robots.txt.
- Segue até N links internos (orçamento configurável, padrão 25).
- Deduplicação por URL normalizada + hash de resposta.

### 4. JavaScript Analyzer
Baixa até N scripts internos (padrão 15), extrai:
- URLs absolutas e caminhos relativos,
- chamadas `fetch(...)`, `axios.{get,post,...}`, `XMLHttpRequest`, `new WebSocket`,
- queries GraphQL,
- rotas que casem com `/api/`, `/graphql`, `/auth`, `/admin`, etc.
Resultado alimenta inventário de endpoints.

### 5. WordPress Engine (quando detectado)
- `/wp-login.php`, `/wp-admin/`, `/xmlrpc.php`, `/wp-json/wp/v2/users`, `/wp-content/debug.log`, `/readme.html`.
- Enumeração de usuários via `?author=1` e `/wp-json/wp/v2/users` (passivo).
- Versão do WP via `<meta generator>` e `/readme.html` (correlação CVE **fica fora** desta iteração — exige base de dados).

### 6. API Discovery
Para cada endpoint descoberto, GET + OPTIONS:
- autenticação observada (401/403 vs 200),
- CORS (Allow-Origin, credentials, reflection de Origin arbitrário),
- métodos aceitos,
- content-type/schema,
- detecção de dados sensíveis no body (padrões, não valores).

### 7. Exposição de arquivos expandida
Lista atual + `.env.local`, `.env.production`, `/config.json`, `/composer.lock`, `/package-lock.json`, `/yarn.lock`, `/vendor/`, `/node_modules/.package-lock.json`, source maps (`.js.map`) dos scripts descobertos, `/debug`, `/phpinfo.php`, `/.vscode/`, `/.idea/`.

### 8. Secrets Detection (passiva, mascarada)
Padrões em HTML/JS baixados: AWS AKIA/ASIA, Google API keys, Stripe `sk_live_`, GitHub `ghp_`, JWT, URLs de banco com senha, chaves privadas PEM. **Sempre mascarado** (`AKIA••••••AB12`), nunca o segredo inteiro, nunca armazenado além do hash.

### 9. Error/Debug Disclosure
Varredura por: stack traces (Laravel/Django/Rails/Node), caminhos absolutos (`/home/`, `C:\\`), erros de SQL, páginas de debug (`DEBUG=True`, Whoops, Symfony profiler).

### 10. Cabeçalhos, CORS, cookies — mais rigoroso
- CORS testado em endpoints descobertos (não só raiz), com Origin arbitrário.
- CSP analisada: `unsafe-inline`, `unsafe-eval`, `*`, ausência de `frame-ancestors`.
- Headers extra: COOP, COEP, CORP.
- Cookies: analisa cada atributo, não só "faltou flag X".

### 11. Estados + severidade + confiança (OBRIGATÓRIO)
Os 8 estados da spec já existem. Vou garantir que **nunca** um 200 em página de login/SPA fallback vire CONFIRMED. Severidade recalculada: cabeçalho ausente ≠ critical.

### 12. Relatório + dashboard
- **Security score** e **Coverage score** separados (páginas rastreadas, scripts analisados, endpoints testados, testes pulados).
- Relatório TXT atualizado com todas as novas seções + inventário completo + tecnologias + endpoints + segredos mascarados.
- UI com abas: Visão geral · Achados · Superfície (endpoints/scripts/tecnologias) · Cobertura · Relatório.

## O que fica fora desta iteração (preciso de resposta)

1. **Headless browser** — fora, por limitação do runtime. OK?
2. **Testes autenticados (IDOR/BOLA, sessão)** — exige UI de credenciais + Lovable Cloud. Fazer depois?
3. **Injeção ativa (XSS/SQLi/SSRF/upload)** — faço apenas detecção passiva agora. OK?
4. **Base de CVEs para WordPress/plugins** — exige dataset + atualização. Fazer depois com Lovable Cloud?
5. **Histórico de scans** — exige Lovable Cloud. Ativar?

## Arquivos tocados

- `src/lib/scanner-types.ts` — novos campos (profiler, inventário, cobertura, coverageScore).
- `src/lib/scanner.server.ts` — reorganizado em módulos lógicos (profiler, crawler, js-analyzer, wordpress, api-discovery, secrets, errors, headers, files). Fica grande; se preferir, quebro em `src/lib/scanner/*.server.ts`.
- `src/lib/scanner.functions.ts` — inalterado (continua devolvendo JSON string).
- `src/lib/report-txt.ts` — novas seções.
- `src/routes/index.tsx` — abas e novos cards.

Me diga as respostas das 5 perguntas acima (ou "tudo OK, segue") e eu começo.
