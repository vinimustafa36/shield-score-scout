# Sentinela v2 — Infraestrutura modular de scan

## Objetivo
Reconstruir o motor do Sentinela em módulos desacoplados, com descoberta profunda, validação rigorosa e preparo para um Browser Adapter opcional no futuro. Foco em achados reais com baixo índice de falsos positivos.

## O que o usuário verá
- Mesma tela de hoje, com dois placares: **Security Score** e **Coverage**.
- Novos painéis: Inventário (endpoints, páginas, JS, APIs, tecnologias), Módulos (executados / não executados / motivo), Achados por estado (CONFIRMED / LIKELY / SUSPICIOUS).
- Dados sensíveis sempre mascarados; secrets apenas localizados, nunca usados.
- Relatório .txt expandido com o inventário completo e o estado de cada módulo.

## Arquitetura (server, src/lib/sentinel/)
Cada engine é um módulo independente, com `run(ctx)` e metadados (`id`, `requires`, `produces`, `enabled`).

```text
SiteProfiler → HttpEngine (core) ↔ BrowserAdapter (interface, sem impl.)
                       ↓
                   Crawler ──► JavaScriptAnalyzer ──► ApiDiscovery
                       ↓                                   ↓
              TechnologyDetector                      AuthEngine
                       ↓                                   ↓
                WordPressEngine                   AuthorizationEngine
                       ↓                                   ↓
                 SecurityTestEngine  ◄── EvidenceValidator ──► FalsePositiveEngine
                                       ↓
                                   RiskEngine → ReportEngine
```

### Núcleo
- **HttpEngine**: pool com concorrência, timeout, retry com backoff, jar de cookies por host, dedupe por hash, cache in-memory, budget de requisições, rate-limit por host, suporte GET/HEAD/OPTIONS/POST seguro, follow-redirects controlado, normalização de URL.
- **BrowserAdapter**: interface `{ fetchRendered(url): Promise<RenderedDoc> }`. Implementação default = `null`; HttpEngine funciona sem ela. Pontos de extensão para Browserless/Browserbase/Playwright futuros.
- **SiteProfiler**: baseline do alvo (home, 404 forçado, path aleatório, login típico, SPA fallback) para fingerprints usados por todo o resto.

### Discovery
- **Crawler**: BFS com budget (páginas, profundidade, mesma origem), extrai links, forms (action/method/campos), scripts, manifests, robots.txt, sitemap.xml, security.txt.
- **JavaScriptAnalyzer**: baixa e analisa scripts públicos — regex + AST leve para `fetch`, `axios`, `XMLHttpRequest`, `WebSocket`, strings de rota, GraphQL queries, chaves de API, source maps (`//# sourceMappingURL`).
- **ApiDiscovery**: consolida endpoints com `{url, method, params, headers, auth?, contentType, sample}`; classifica (admin/auth/upload/file/payment/webhook/user/password-reset).
- **TechnologyDetector**: headers, cookies, assets, meta, padrões JS → stack.
- **WordPressEngine**: ativa se WP detectado. Core/versão, enum de plugins/themes via assets, REST (`/wp-json`), XML-RPC, arquivos conhecidos, debug.log, backups, source maps. Correlaciona versões com lista local de advisories conhecidos (tabela estática pequena, atualizável).

### Testes de segurança
Módulos independentes, cada um com `prerequisites`, `requestsAllowed`, `evidenceSpec`, `validation`, `severity`, `confidence`:
Security Headers, TLS, CORS, Cookies, CSRF, Auth, Authorization/IDOR (apenas passivo nesta versão), XSS refletido (marcadores inofensivos), SQLi diferencial, NoSQLi, SSTI, LDAPi, Command injection (indicadores passivos), SSRF (desativado por default — exige callback controlado), Open Redirect, Path Traversal (arquivos benignos), XXE (apenas detecção passiva), Upload (apenas descoberta), CRLF, HPP, Error/Debug disclosure, Secret detection, Source maps, Directory listing, Backups, Sensitive files, GraphQL (introspection), WebSockets (handshake).

### Validação
- **EvidenceValidator**: cada teste produz baseline + variante + comparação (status, length, hash, DOM diffs, timing). Estados: `CONFIRMED` (evidência direta reproduzível), `LIKELY` (vários indicadores concordantes), `SUSPICIOUS` (sinal único/fraco), `FALSE_POSITIVE`.
- **FalsePositiveEngine**: fingerprints de SPA fallback, soft-404, login walls, páginas de erro genéricas, redirect app-level. Nenhum "200 = vulnerável".
- **Dados sensíveis**: detector com classificação (email, CPF, telefone, token, JWT, chave) + máscara + amostra mínima + fingerprint; coleta interrompida após amostra.
- **Secrets**: nunca usar, nunca testar em terceiros; só localização + tipo + máscara.

### Scores
- **Security Score**: ponderado por severidade dos findings CONFIRMED/LIKELY.
- **Coverage**: % de módulos efetivamente executados sobre total aplicável, mais inventário atingido.

## Contas de teste
Interface e tabela de modelo existem (campos para alvo, label "conta de teste", escopo, data), **mas o recurso fica desligado** nesta versão; nenhuma senha é aceita. Flag `enableTestAccounts=false` no config.

## Arquivos
Novo diretório `src/lib/sentinel/`:
- `types.ts`, `http-engine.server.ts`, `browser-adapter.ts` (interface + no-op), `site-profiler.server.ts`, `crawler.server.ts`, `js-analyzer.server.ts`, `tech-detector.server.ts`, `api-discovery.server.ts`, `wordpress.server.ts`, `evidence-validator.server.ts`, `false-positive.server.ts`, `sensitive-data.ts`, `secrets.ts`, `risk.ts`, `report.ts`, `orchestrator.server.ts`, e `tests/` com um arquivo por módulo de teste de segurança.

`scanner.server.ts` passa a delegar ao orchestrator; `scanner.functions.ts` mantém a assinatura atual (retorna JSON string). `report-txt.ts` ganha seções de Inventário, Módulos e Cobertura. `src/routes/index.tsx` ganha os painéis novos.

## Fora de escopo nesta etapa
- Qualquer navegador real (interface pronta, implementação nenhuma).
- Armazenamento de credenciais de clientes.
- SSRF ativo com callback.
- Base CVE grande/atualizada em tempo real (apenas tabela local inicial).
- Histórico persistente de scans.

## Entrega
Faço tudo em uma única leva de edits, mantendo o scan atual funcionando enquanto os novos módulos entram. Depois rodo um scan de ponta a ponta contra `example.com` e `wordpress.org` para validar que inventário, cobertura e estados aparecem corretos.
