import type { HttpDocument, SensitiveSample } from './types';
import { redact } from './sensitive-data';

/** Value-free evidence only. It proves an observation, not the owner's access policy. */
export function privacyProof(document: HttpDocument, samples: SensitiveSample[]) {
  return {
    location: redact(document.finalUrl),
    method: 'GET',
    authentication: 'sem Cookie ou Authorization',
    status: document.status,
    content_type: document.contentType,
    categories: [...new Set(samples.map(sample => sample.type))],
    fields: [...new Set(samples.flatMap(sample => sample.fields ?? []))],
    evidence_ids: samples.map(sample => sample.fingerprint),
    values: '[omitido]',
    collection: 'somente primeira resposta limitada; sem paginação, enumeração ou uso de segredos',
    truncated: document.truncated,
    limitation: 'Indicadores não comprovam titularidade, dados reais ou política de acesso. O responsável deve validar no próprio ambiente com dados de teste.',
  };
}