import type { Finding, FindingGroup } from "./scanner-types";

const CONFIG_CATS = ["Cabeçalhos de segurança", "Configuração", "Transporte", "Sessão", "Security headers", "TLS", "Cookies", "CORS", "Host Header"];
const INFO_CATS = ["Information disclosure", "Exposição de arquivos", "Source maps", "Secret detection", "Sensitive files", "Error disclosure", "Debug"];

export function groupOf(f: Finding): FindingGroup {
  if (f.status === "NOT_TESTED" || f.status === "ERROR") return "TESTES NÃO REALIZADOS";
  if (f.status === "PROTECTED" || f.status === "NOT_FOUND" || f.status === "NOT_VULNERABLE")
    return "RECURSOS PROTEGIDOS";
  if (f.status === "LIKELY") return "ACHADOS PROVÁVEIS";
  if (f.status === "SUSPICIOUS") return "ACHADOS SUSPEITOS";
  if (f.severity === "info") return "INFORMAÇÕES EXPOSTAS";
  if (CONFIG_CATS.includes(f.category)) return "CONFIGURAÇÕES DE SEGURANÇA";
  if (INFO_CATS.includes(f.category)) return "INFORMAÇÕES EXPOSTAS";
  return "VULNERABILIDADES CONFIRMADAS";
}

export const GROUP_ORDER: FindingGroup[] = [
  "VULNERABILIDADES CONFIRMADAS",
  "INFORMAÇÕES EXPOSTAS",
  "CONFIGURAÇÕES DE SEGURANÇA",
  "ACHADOS PROVÁVEIS",
  "ACHADOS SUSPEITOS",
  "RECURSOS PROTEGIDOS",
  "TESTES NÃO REALIZADOS",
];

export function groupFindings(findings: Finding[]): Record<FindingGroup, Finding[]> {
  const out = Object.fromEntries(GROUP_ORDER.map((g) => [g, [] as Finding[]])) as Record<
    FindingGroup,
    Finding[]
  >;
  for (const f of findings) out[groupOf(f)].push(f);
  return out;
}
