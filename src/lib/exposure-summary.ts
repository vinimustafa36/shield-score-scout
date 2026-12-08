import type { FindingStatus, ScanReport } from './scanner-types';
import { redact } from './sentinel/sensitive-data';

export const EXPOSURE_GROUPS = [
  { id: 'users', title: 'Usuários e dados pessoais', empty: 'Nenhum indicador de dados pessoais registrado.', limitation: 'Contatos públicos e dados fictícios podem aparecer nesta categoria; a política de acesso precisa ser confirmada pelo responsável.' },
  { id: 'credentials', title: 'Senhas, tokens e chaves', empty: 'Nenhum indicador de credencial registrado.', limitation: 'Valores omitidos. Credenciais não foram utilizadas; validade e permissões não foram testadas.' },
  { id: 'database', title: 'Banco de dados', empty: 'Nenhuma referência técnica a banco registrada.', limitation: 'Configurações e mensagens de erro não comprovam acesso ao banco. Nenhuma conexão, consulta ou extração de banco foi executada.' },
  { id: 'integrations', title: 'Outros apps e integrações', empty: 'Nenhuma referência externa registrada.', limitation: 'Referências externas são inventário, não acesso: nenhum outro app foi acessado ou autenticado com chaves encontradas.' },
] as const;
export type ExposureGroupId = typeof EXPOSURE_GROUPS[number]['id'];
export type ExposureItem = {
  id: string; group: ExposureGroupId; kind: 'indicator' | 'reference';
  title: string; location: string; status: FindingStatus | null; confidence: number | null;
  categories: string[]; fields: string[]; method: string; authentication: string; evidenceIds: string[];
  recommendation: string; validation: string;
};
const PERSONAL = new Set(['email', 'CPF', 'telefone', 'endereço', 'dados financeiros', 'dados médicos', 'dados de usuários']);
const CREDENTIAL = new Set(['credencial', 'token', 'JWT', 'API key', 'chave privada']);
const VALID = new Set<FindingStatus>(['CONFIRMED', 'LIKELY', 'SUSPICIOUS']);
function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
}
function strings(value: unknown): string[] { return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string').map(redact) : []; }
function safeLocation(value: unknown, target: string): string { return typeof value === 'string' ? redact(value) : redact(target); }

/** Presentation only: never fetch, expose sample values or infer access from a reference. */
export function summarizeExposure(report: ScanReport): ExposureItem[] {
  const items = new Map<string, ExposureItem>();
  const add = (item: ExposureItem) => {
    const key = item.group+' '+item.location+' '+item.kind;
    const previous = items.get(key);
    if (!previous) { items.set(key, item); return; }
    previous.categories = [...new Set([...previous.categories, ...item.categories])];
    previous.fields = [...new Set([...previous.fields, ...item.fields])];
    previous.evidenceIds = [...new Set([...previous.evidenceIds, ...item.evidenceIds])];
    if ((item.confidence ?? 0) > (previous.confidence ?? 0)) {
      previous.confidence = item.confidence; previous.status = item.status;
      previous.validation = item.validation; previous.recommendation = item.recommendation;
    }
  };
  for (const finding of report.findings) {
    if (!VALID.has(finding.status)) continue;
    const proof = record(finding.evidence['privacy_proof']);
    const sample = record(finding.evidence['amostra']);
    const samples = Array.isArray(finding.evidence['amostras']) ? finding.evidence['amostras'].map(record) : [];
    const categories = [...new Set([...strings(proof?.['categories']), ...(typeof sample?.['type'] === 'string' ? [sample['type']] : []), ...samples.flatMap(s => typeof s?.['type'] === 'string' ? [s['type']] : [])])];
    const fields = [...new Set([...strings(proof?.['fields']), ...strings(sample?.['fields']), ...samples.flatMap(s => strings(s?.['fields']))])];
    const location = safeLocation(proof?.['location'] ?? finding.url ?? sample?.['location'], report.target);
    const base = {
      location, fields, status: finding.status, confidence: finding.confidence,
      method: typeof proof?.['method'] === 'string' ? redact(proof['method']) : finding.method ?? 'Não registrado',
      authentication: typeof proof?.['authentication'] === 'string' ? redact(proof['authentication']) : 'Não determinada',
      evidenceIds: strings(proof?.['evidence_ids']).filter(id => /^[a-f0-9]{64}$/.test(id)),
      recommendation: redact(finding.recommendation),
      validation: redact(typeof proof?.['limitation'] === 'string' ? proof['limitation'] : finding.description),
    };
    for (const [group, types] of [['users', PERSONAL], ['credentials', CREDENTIAL]] as const) {
      const relevant = categories.filter(type => types.has(type));
      if (relevant.length) add({ ...base, id: finding.test+' '+group, group, kind: 'indicator', title: group === 'users' ? 'Indicadores de dados pessoais' : 'Possíveis credenciais expostas', categories: relevant });
    }
    // A SQL error or config artifact is only a technical reference, not database access.
    if (finding.category === 'SQLi' || /\bSQLSTATE\b|\bbanco de dados\b|\bdatabase\b|backup (?:PHP|WordPress)|arquivo \.env/i.test(finding.title)) {
      add({ ...base, id: finding.test+' database', group: 'database', kind: 'reference', title: 'Referência técnica ou configuração', categories: [redact(finding.category)] });
    }
  }
  for (const sample of report.secrets) {
    const group = PERSONAL.has(sample.type) ? 'users' : CREDENTIAL.has(sample.type) ? 'credentials' : null;
    if (!group) continue;
    const location = redact(sample.location);
    add({ id: 'sample '+group+' '+location, group, kind: 'indicator', title: group === 'users' ? 'Indicadores de dados pessoais' : 'Possíveis credenciais expostas', location,
      status: 'SUSPICIOUS', confidence: null, categories: [sample.type], fields: (sample.fields ?? []).map(redact), method: 'Não registrado', authentication: 'Não determinada', evidenceIds: [],
      recommendation: 'Valide no próprio ambiente com dados de teste; restrinja campos privados e remova segredos do conteúdo público.',
      validation: 'Padrão classificado; valores omitidos. Pode ser exemplo ou dado publicável. Nenhum uso ou validação de credenciais foi realizado.' });
  }
  for (const endpoint of report.endpoints) {
    if (endpoint.external) {
      add({ id: 'external '+endpoint.url, group: 'integrations', kind: 'reference', title: 'Referência a app ou serviço externo', location: redact(endpoint.url), status: null, confidence: null,
        categories: [redact(endpoint.kind)], fields: endpoint.fields.map(redact), method: endpoint.method, authentication: 'Não testada', evidenceIds: [],
        recommendation: 'Revise as integrações e permissões no próprio serviço; não publique chaves privadas.', validation: 'URL encontrada no conteúdo público; o destino externo não foi requisitado pelo scanner.' });
    }
  }
  return [...items.values()];
}