import type { Finding, ScanReport } from "./scanner-types";
import { GROUP_ORDER, groupFindings } from "./finding-groups";
import { sanitizeReport } from './sentinel/sensitive-data';

const LINE = "=".repeat(78);
const SUB = "-".repeat(78);

function block(f: Finding, i: number): string {
  return [
    `[${i}] ${f.title}`,
    SUB,
    `Teste:        ${f.test}`,
    `Categoria:    ${f.category}`,
    `Estado:       ${f.status}`,
    `Severidade:   ${f.severity.toUpperCase()}`,
    `Confiança:    ${f.confidence}%`,
    f.url ? `URL:          ${f.url}` : null,
    f.method ? `Método:       ${f.method}` : null,
    f.authRequired !== undefined ? `Autenticação: ${f.authRequired ? "necessária" : "não necessária"}` : null,
    "",
    "Explicação:",
    `  ${f.description}`,
    f.impact ? "" : null,
    f.impact ? "Impacto:" : null,
    f.impact ? `  ${f.impact}` : null,
    "",
    "Como reproduzir com segurança:",
    `  ${f.reproduction}`,
    "",
    "Correção:",
    `  ${f.recommendation}`,
    f.reference ? `Referência:   ${f.reference}` : null,
    "",
    "Evidência mínima:",
    JSON.stringify({ test: f.test, status: f.status, confidence: f.confidence, evidence: f.evidence }, null, 2)
      .split("\n")
      .map((l) => "  " + l)
      .join("\n"),
    "",
  ]
    .filter((l) => l !== null)
    .join("\n");
}

export function buildReportTxt(r: ScanReport): string {
  r = sanitizeReport(r);
  const b = r.baseline;
  const c = r.coverage;
  const out: string[] = [
    LINE,
    "SENTINELA — RELATÓRIO DE SEGURANÇA (DAST + SUPERFÍCIE DE ATAQUE)",
    LINE,
    `Alvo:            ${r.target}`,
    `Data:            ${new Date(r.scannedAt).toLocaleString("pt-BR")}`,
    `Duração:         ${(r.durationMs / 1000).toFixed(1)}s`,
    `Security score:  ${r.score}/100`,
    `Coverage score:  ${c?.coverageScore ?? 0}% (módulos, não todo o site)`,
    "",
    "Os dois scores são independentes: um security score alto NÃO significa que todo o site foi auditado.",
    "PRIVACIDADE: valores sensíveis integralmente omitidos; sem prefixos, sufixos ou domínios de emails.",
    "Provas incluem localização, categorias, condição de acesso e identificadores aleatórios; não contêm dados privados.",
    "O responsável deve confirmar a política de acesso e reproduzir com dados de teste no próprio ambiente.",
    "",
    "Resumo por estado:",
    ...Object.entries(r.counts).map(([k, v]) => `  ${k.padEnd(16)} ${v}`),
    "",
  ];

  if (c) {
    out.push(
      LINE, "COBERTURA", LINE,
      `Páginas rastreadas:         ${c.pagesCrawled}`,
      `Scripts analisados:         ${c.scriptsAnalyzed}`,
      `Endpoints encontrados:      ${c.endpointsFound}`,
      `Endpoints testados (API):   ${c.endpointsTested}`,
      `Requisições:                ${c.requestsMade}/${c.requestBudget}`,
      `Testes executados:          ${c.testsExecuted}`,
      `Testes não executados:      ${c.testsSkipped}`,
      `Falsos positivos descartados: ${c.falsePositivesDiscarded}`,
      "",
      "Limitações:",
      ...c.notes.map((n) => `  - ${n}`),
      "",
    );
  }

  if (r.technologies?.length) {
    out.push(LINE, `TECNOLOGIAS DETECTADAS (${r.technologies.length})`, LINE);
    for (const t of r.technologies) {
      out.push(`  ${t.name}${t.version ? " " + t.version : ""}  [${t.category}]  confiança ${t.confidence}%`);
      for (const e of t.evidence) out.push(`      · ${e}`);
    }
    out.push("");
  }

  if (b) {
    out.push(
      LINE, "NORMALIZAÇÃO HTTP / FINGERPRINTS", LINE,
      `URL solicitada: ${b.requestedUrl}`,
      `URL final:      ${b.finalUrl}`,
      `Status:         ${b.status}`,
      `Content-Type:   ${b.contentType}`,
      `Bytes recebidos:${b.receivedBytes}`,
      `Servidor:       ${b.server ?? "—"}`,
      `Título HTML:    ${b.htmlTitle ?? "—"}`,
      `Hash conteúdo:  ${b.bodyHash}`,
      `Página login:   ${b.isLoginPage ? "sim" : "não"}`,
      `SPA fallback:   ${r.spaFallbackDetected ? "sim (soft-404)" : "não"}`,
      `Edge challenge: ${r.fingerprints?.edgeChallenge ?? "não"}`,
      `Redirects:      ${b.redirectChain.length ? b.redirectChain.map((x) => `${x.status} → ${x.location}`).join(" | ") : "nenhum"}`,
      "",
      "Cabeçalhos:",
      ...Object.entries(b.headers).map(([k, v]) => `  ${k}: ${v}`),
      "",
    );
  }

  const groups = groupFindings(r.findings);
  for (const g of GROUP_ORDER) {
    const list = groups[g];
    out.push(LINE, `${g} (${list.length})`, LINE, "");
    if (!list.length) out.push("  nenhum", "");
    list.forEach((f, i) => out.push(block(f, i + 1)));
  }

  if (r.pages?.length) {
    out.push(LINE, `PÁGINAS RASTREADAS (${r.pages.length})`, LINE);
    for (const p of r.pages) out.push(`  [${p.status}] ${p.url}  ${p.title ?? ""}`);
    out.push("");
  }
  if (r.scripts?.length) {
    out.push(LINE, `SCRIPTS ANALISADOS (${r.scripts.length})`, LINE, ...r.scripts.map((s) => `  ${s}`), "");
  }
  if (r.endpoints?.length) {
    out.push(LINE, `INVENTÁRIO DE ENDPOINTS (${r.endpoints.length})`, LINE);
    for (const e of r.endpoints) {
      out.push(
        `  ${e.method} ${e.path}`,
        `      localização=${e.locations?.join(" | ")||"—"}`,
        `      origem=${e.source} categoria=${e.kind} externo=${e.external} dinâmico=${e.dynamic} testado=${e.tested}`,
        `      parâmetros=${e.parameters.join(', ')||'—'} campos=${e.fields.join(', ')||'—'}`,
        `      headers_esperados=${e.expectedHeaders.join(', ')||'—'} tecnologia=${e.technology?.join(', ')||'—'}`,
        `      fingerprint=${e.responseKind??'não testado'}`,
        `      request_schema=${JSON.stringify(e.requestSchema??null)} response_schema=${JSON.stringify(e.responseSchema??null)}`,
        `      status=${e.status} auth=${e.auth} type=${e.contentType || "—"} métodos=${e.methodsAllowed.join(",") || "—"}`,
        `      cors_origin=${e.corsAllowOrigin ?? "—"} credentials=${e.corsAllowCredentials ?? "—"} reflete=${e.corsReflectsOrigin ? "sim" : "não"}`,
        e.dataHints.length ? `      dados: ${e.dataHints.join(", ")}` : "",
      );
    }
    out.push("");
  }
  out.push(LINE, `ENDPOINTS DESCOBERTOS NO HTML/JS (${r.discoveredEndpoints.length})`, LINE);
  out.push(...(r.discoveredEndpoints.length ? r.discoveredEndpoints.map((e) => `  ${e}`) : ["  nenhum"]));
  out.push("");
  if (r.secrets?.length) {
    out.push(LINE, `INDICADORES SENSÍVEIS — VALORES OMITIDOS (${r.secrets.length})`, LINE);
    for (const s of r.secrets) out.push(`  ${s.type}: ${s.masked}  em ${s.location}`, `      campos para verificar: ${s.fields?.join(', ') || 'não identificados; revise o esquema da resposta'}`);
    out.push("");
  }
  for(const [title,list] of [["MÓDULOS DE SEGURANÇA",r.modules],["ENGINES",r.engines]] as const) {
    if(!list?.length)continue;
    out.push(LINE,title,LINE);
    for(const m of list)out.push(`${m.id}: ${m.state} — ${m.reason}`,`  requisições=${m.requests}; confiança dos achados=${m.confidence}%`,`  pré-requisitos: ${m.prerequisites.join('; ')||'—'}`,`  métodos permitidos: ${m.requestsAllowed.join(', ')||'análise passiva'}`,`  evidência: ${m.evidence}`,`  validação: ${m.validation}`,`  confirmação: ${m.confirmation}`,`  severidade: ${m.severity}`,"");
  }
  if(r.wordpress)out.push(LINE,"WORDPRESS / ADVISORIES LOCAIS",LINE,JSON.stringify(r.wordpress,null,2),"");
  if(r.discovery)out.push(LINE,"DISCOVERY / MANIFESTS / SOURCE MAPS / GRAPHQL / WEBSOCKETS",LINE,JSON.stringify(r.discovery,null,2),"");
  if(r.transport)out.push(LINE,"LIMITES / CACHE / RETRIES",LINE,JSON.stringify(r.transport,null,2),"");
  out.push("Nenhum comando, shell, extração de banco, brute force ou uso de segredo descoberto foi executado.","Fim do relatório.");
  return out.join("\n");
}

export function downloadReportTxt(r: ScanReport) {
  const blob = new Blob([buildReportTxt(r)], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  const host = r.target.replace(/^https?:\/\//, "").replace(/[^a-z0-9.-]/gi, "_");
  a.href = url;
  a.download = `relatorio-${host}-${r.scannedAt.slice(0, 10)}.txt`;
  a.click();
  URL.revokeObjectURL(url);
}
