import type { Finding, FindingStatus, Severity } from '../scanner-types';
import type { ResponseKind } from './types';
import { falsePositiveKind } from './false-positive.server';
import { sanitizeReport } from './sensitive-data';

export type Signal = { name: string; weight: number; observed: boolean; strong?: boolean | undefined; detail?: string };
export type Candidate = {
  test: string; title: string; category: string; severity: Severity; description: string; reproduction: string; recommendation: string;
  url?: string | undefined; method?: string | undefined; authRequired?: boolean | undefined; impact?: string | undefined; reference?: string | undefined;
  discovery: string; testDescription: string; baseline?: Record<string, unknown> | undefined; variant?: Record<string, unknown> | undefined; comparison?: Record<string, unknown> | undefined;
  signals: Signal[]; responseKind?: ResponseKind; reproduced?: boolean | undefined; maxState?: Extract<FindingStatus, 'CONFIRMED' | 'LIKELY' | 'SUSPICIOUS'> | undefined;
  protectedBy?: boolean | undefined; extra?: Record<string, unknown> | undefined;
};
export type Validated = { finding: Finding; falsePositive: boolean };
const ORDER: FindingStatus[] = ['SUSPICIOUS', 'LIKELY', 'CONFIRMED'];
/** DISCOVERY → TEST → EVIDENCE → VALIDATION → FALSE POSITIVE CHECK → FINAL STATE. */
export function validate(c: Candidate): Validated {
  const observed = c.signals.filter(s => s.observed);
  const strong = observed.some(s => s.strong);
  const fp = c.responseKind ? falsePositiveKind(c.responseKind) : false;
  const raw = Math.min(99, observed.reduce((a, s) => a + s.weight, 0));
  let state: FindingStatus; let reason: string;
  if (c.protectedBy) { state = 'PROTECTED'; reason = 'recurso protegido por autenticação ou bloqueio'; }
  else if (fp) { state = 'NOT_VULNERABLE'; reason = `descartado como falso positivo: ${c.responseKind}`; }
  else if (!observed.length) { state = 'NOT_VULNERABLE'; reason = 'nenhum indicador observado'; }
  else if (strong && c.reproduced === true && raw >= 85) { state = 'CONFIRMED'; reason = 'evidência direta, específica e reproduzida'; }
  else if (observed.length >= 2 || strong) { state = 'LIKELY'; reason = strong ? 'evidência direta sem reprodução/margem suficiente' : 'múltiplos indicadores concordantes sem prova direta'; }
  else { state = 'SUSPICIOUS'; reason = 'indicador único ou fraco'; }
  if (c.maxState && ORDER.includes(state) && ORDER.indexOf(state) > ORDER.indexOf(c.maxState)) { state = c.maxState; reason += `; limitado a ${c.maxState} por este módulo`; }
  const confidence = state === 'NOT_VULNERABLE' || state === 'PROTECTED' ? Math.max(70, 100 - raw / 4 | 0) : state === 'CONFIRMED' ? Math.max(90, raw) : state === 'LIKELY' ? Math.min(84, Math.max(60, raw)) : Math.min(59, Math.max(25, raw));
  const finding: Finding = {
    test: c.test, title: c.title, category: c.category, severity: c.severity, status: state, confidence, description: c.description,
    reproduction: c.reproduction, recommendation: c.recommendation, url: c.url, method: c.method, authRequired: c.authRequired, impact: c.impact, reference: c.reference,
    evidence: sanitizeReport({ pipeline: { discovery: c.discovery, test: c.testDescription, evidence: observed.map(s => ({ sinal: s.name, detalhe: s.detail ?? null, forte: Boolean(s.strong) })), validation: reason, false_positive_check: c.responseKind ? { tipo_de_resposta: c.responseKind, descartado: fp } : 'sem resposta HTTP comparável', final_state: state }, baseline: c.baseline ?? null, variant: c.variant ?? null, comparison: c.comparison ?? null, reproduced: c.reproduced ?? null, ...c.extra }),
  };
  return { finding, falsePositive: fp && observed.length > 0 };
}
export function notRun(test: string, title: string, category: string, severity: Severity, reason: string): Finding {
  return { test, title, category, severity, status: 'NOT_TESTED', confidence: 0, description: 'Teste não executado nesta varredura.', reproduction: '—', recommendation: 'Veja o motivo na evidência.', evidence: { reason } };
}
