import type { Finding, ScanReport } from "./scanner-types";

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
    "",
    "Explicação:",
    `  ${f.description}`,
    "",
    "Como foi reproduzido:",
    `  ${f.reproduction}`,
    "",
    "Recomendação:",
    `  ${f.recommendation}`,
    "",
    "Evidência técnica:",
    JSON.stringify(
      { test: f.test, status: f.status, confidence: f.confidence, evidence: f.evidence },
      null,
      2,
    )
      .split("\n")
      .map((l) => "  " + l)
      .join("\n"),
    "",
  ].join("\n");
}

export function buildReportTxt(r: ScanReport): string {
  const bad = ["CONFIRMED", "LIKELY", "SUSPICIOUS", "ERROR"];
  const issues = r.findings.filter((f) => bad.includes(f.status));
  const safe = r.findings.filter((f) => !bad.includes(f.status));
  const b = r.baseline;
  const out: string[] = [
    LINE,
    "SENTINELA — RELATÓRIO DE VARREDURA DE SEGURANÇA",
    LINE,
    `Alvo:          ${r.target}`,
    `Data:          ${new Date(r.scannedAt).toLocaleString("pt-BR")}`,
    `Duração:       ${(r.durationMs / 1000).toFixed(1)}s`,
    `Score:         ${r.score}/100`,
    "",
    "Resumo por estado:",
    ...Object.entries(r.counts).map(([k, v]) => `  ${k.padEnd(16)} ${v}`),
    "",
  ];
  if (b) {
    out.push(
      LINE,
      "NORMALIZAÇÃO HTTP",
      LINE,
      `URL solicitada: ${b.requestedUrl}`,
      `URL final:      ${b.finalUrl}`,
      `Status:         ${b.status}`,
      `Content-Type:   ${b.contentType}`,
      `Content-Length: ${b.contentLength ?? "—"}`,
      `Bytes recebidos:${b.receivedBytes}`,
      `Servidor:       ${b.server ?? "—"}`,
      `Título HTML:    ${b.htmlTitle ?? "—"}`,
      `Hash conteúdo:  ${b.bodyHash}`,
      `Tecnologias:    ${b.technology.join(", ") || "—"}`,
      `Página login:   ${b.isLoginPage ? "sim" : "não"}`,
      `SPA fallback:   ${r.spaFallbackDetected ? "sim (soft-404)" : "não"}`,
      `Redirects:      ${b.redirectChain.length ? b.redirectChain.map((x) => `${x.status} → ${x.location}`).join(" | ") : "nenhum"}`,
      `Cookies:        ${b.cookies.length ? "" : "nenhum"}`,
      ...b.cookies.map((c) => `  ${c}`),
      "",
      "Cabeçalhos:",
      ...Object.entries(b.headers).map(([k, v]) => `  ${k}: ${v}`),
      "",
      "Primeiros bytes do conteúdo:",
      ...b.bodyPreview.split("\n").map((l) => `  ${l}`),
      "",
    );
  }
  out.push(LINE, `ACHADOS (${issues.length})`, LINE, "");
  if (!issues.length) out.push("Nenhum problema confirmado ou suspeito.", "");
  issues.forEach((f, i) => out.push(block(f, i + 1)));
  out.push(LINE, `VERIFICAÇÕES SEM PROBLEMA (${safe.length})`, LINE, "");
  safe.forEach((f, i) => out.push(block(f, i + 1)));
  out.push(LINE, `ENDPOINTS DESCOBERTOS NO HTML/JS (${r.discoveredEndpoints.length})`, LINE);
  out.push(...(r.discoveredEndpoints.length ? r.discoveredEndpoints.map((e) => `  ${e}`) : ["  nenhum"]));
  out.push("", "Fim do relatório.");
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
