import type { Finding } from '../scanner-types';
import type { HttpEngine } from './http-engine.server';
import type { Endpoint, Profile, SensitiveSample } from './types';
import { classify, isHtml } from './false-positive.server';
import { schemaOf } from './discovery.server';
import { detectSensitive } from './sensitive-data';
import { validate } from './evidence-validator.server';
import { privacyProof } from './privacy-proof';

const EVIL = 'https://evil-sentinela-test.example';
const PRIORITY: Record<string, number> = { admin: 0, debug: 1, user: 2, auth: 3, payment: 4, 'password-reset': 5, upload: 6, file: 7, api: 8, webhook: 9, graphql: 10, websocket: 20, route: 30 };
const SENSITIVE_FIELD = /pass(?:word)?(?:_?hash)?|secret|token|api[_-]?key|private|ssn|cpf|credit|card|salary|dob|birth|role|is_?admin|internal|hash|salt|session/i;
export type ApiResult = { findings: Finding[]; probed: number; sensitive: SensitiveSample[]; falsePositives: number };

function jsonOf(body: string): unknown { try { return JSON.parse(body); } catch { return undefined; } }
function recordCount(j: unknown): number | null { if (Array.isArray(j)) return j.length; if (j && typeof j === 'object') for (const v of Object.values(j)) if (Array.isArray(v)) return v.length; return null; }
export async function probeApis(http: HttpEngine, origin: string, profile: Profile, endpoints: Endpoint[], maxProbe = 36): Promise<ApiResult> {
  const findings: Finding[] = []; const sens: SensitiveSample[] = []; let falsePositives = 0, probed = 0;
  const candidates = endpoints.filter(e => !e.external && !e.dynamic && !/^wss?:/i.test(e.url) && e.kind !== 'websocket' && e.kind !== 'route')
    .sort((a, b) => (PRIORITY[a.kind] ?? 15) - (PRIORITY[b.kind] ?? 15)).slice(0, maxProbe);
  for (const e of candidates) {
    if (!http.canAfford(3)) break;
    const url = e.url.replace(/%7B/gi, '{');
    const safeGet = ['GET', 'HEAD'].includes(e.method);
    // Mutating endpoints (POST/PUT/PATCH/DELETE) are never invoked: only OPTIONS is allowed to learn their methods.
    const get = safeGet ? await http.request(url, { anonymous:true, headers: { origin: EVIL, accept: 'application/json, text/html;q=0.8,*/*;q=0.5' } }) : null;
    const opt = await http.request(url, { method: 'OPTIONS', anonymous:true, headers: { origin: EVIL, 'access-control-request-method': ['GET','POST','PUT','PATCH','DELETE','HEAD'].includes(e.method)?e.method:'GET' } });
    if (!get?.ok && !opt.ok) { e.auth='error'; continue; }
    probed++; e.tested = true;
    const d = get ?? opt; const cl = classify(d, profile, new URL(url).pathname);
    e.status = d.status; e.contentType = d.contentType; e.bytes = d.receivedBytes; e.responseKind = cl.kind;
    e.methodsAllowed = (opt.headers['allow'] ?? opt.headers['access-control-allow-methods'] ?? '').split(',').map(s => s.trim().toUpperCase()).filter(Boolean);
    e.corsAllowOrigin = (get ?? opt).headers['access-control-allow-origin'] ?? opt.headers['access-control-allow-origin'] ?? null;
    e.corsAllowCredentials = (get ?? opt).headers['access-control-allow-credentials'] ?? opt.headers['access-control-allow-credentials'] ?? null;
    e.corsReflectsOrigin = e.corsAllowOrigin === EVIL;
    e.auth = cl.kind === 'unauthorized' || cl.kind === 'forbidden' || cl.kind === 'login' ? 'auth-required' : cl.kind === 'resource' && get ? 'public' : cl.kind === 'not-found' || cl.kind === 'spa-fallback' || cl.kind === 'soft-404' ? 'not-found' : cl.kind === 'error' ? 'error' : 'unknown';
    if (get && cl.kind === 'resource') {
      const j = /json/i.test(d.contentType) || /^\s*[\[{]/.test(d.body) ? jsonOf(d.body) : undefined;
      if (j !== undefined) { e.responseSchema = schemaOf(j); const n = recordCount(j); if (n !== null) e.dataHints.push(`${n} registros na primeira resposta`); }
      const samples = await detectSensitive(d.body.slice(0, 60000), url); sens.push(...samples);
      for (const k of Object.keys(e.responseSchema ?? {})) if (SENSITIVE_FIELD.test(k)) e.dataHints.push(`campo sensível: ${k}`);
      if (samples.length) e.dataHints.push(...samples.map(s => `${s.type} detectado (mascarado)`));
      e.sample = e.responseSchema; // nunca guardamos o corpo: apenas o schema e amostras mascaradas
      const nonHtml = !isHtml(d);
      const privileged = ['admin', 'user', 'payment', 'debug', 'file', 'upload'].includes(e.kind);
      const hardSecret = samples.some(s => ['JWT', 'API key', 'credencial', 'chave privada', 'token'].includes(s.type));
      const pii = samples.some(s => ['email', 'CPF', 'telefone', 'endereço', 'dados financeiros', 'dados médicos', 'dados de usuários'].includes(s.type));
      const sensitiveFields = Object.keys(e.responseSchema ?? {}).filter(k => SENSITIVE_FIELD.test(k) && !/^(?:role|session)$/i.test(k));
      const n = Array.isArray(j) ? j.length : recordCount(j) ?? 0;
      if (samples.length) http.markSensitive(url);
      const again = privileged && nonHtml && !samples.length ? await http.request(url, { anonymous:true, headers: { accept: 'application/json', 'x-sentinela-repeat': '1' }, cache: false }) : null;
      const reproduced = again ? again.status === d.status && Object.keys(schemaOf(jsonOf(again.body))).join(',')===Object.keys(e.responseSchema??{}).join(',') : undefined;
      const v = validate({
        test: `api_unauthenticated_${e.method}_${new URL(url).pathname}`, title: `API ${e.kind} acessível sem autenticação: ${e.path}`, category: 'API', severity: e.kind === 'admin' || hardSecret ? 'high' : 'medium',
        description: 'Endpoint respondeu sem sessão com indicadores de função ou dados sensíveis. Valores integralmente omitidos; o corpo não é enviado ao relatório. A política de acesso deve ser validada pelo responsável.',
        reproduction: `GET ${url} sem cookies e sem Authorization`, recommendation: 'Exija autenticação e verifique autorização por objeto no servidor; retorne apenas campos necessários.',
        url, method: 'GET', authRequired: false, impact: 'Possível acesso não autorizado a dados ou funções internas.',
        discovery: `Encontrado via ${e.source}`, testDescription: 'GET sem credenciais; comparação com baseline 404/SPA/login e repetição', baseline: { fallback_status: profile.misses[0]?.status ?? null }, variant: { status: d.status, content_type: d.contentType, bytes: d.receivedBytes }, comparison: { similaridade_fallback: cl.similarityToFallback, tipo: cl.kind },
        signals: [
          { name: 'resposta distinta de fallback/login/erro', weight: 20, observed: cl.kind === 'resource' },
          { name: 'JSON/estrutura de dados', weight: 15, observed: j !== undefined && nonHtml },
          { name: 'endpoint de função privilegiada', weight: 20, observed: privileged },
          { name: 'dados sensíveis classificados', weight: 35, observed: hardSecret || sensitiveFields.length > 0, strong:false },
          { name: 'PII em resposta pública', weight: 20, observed: pii && privileged },
          { name: 'lista com muitos registros', weight: 10, observed: n >= 25 && privileged },
          { name: 'resposta reproduzida', weight: 15, observed: reproduced === true },
        ], responseKind: cl.kind, reproduced, maxState:'LIKELY', extra: samples.length ? { privacy_proof: privacyProof(d, samples) } : {},
      });
      if (privileged && nonHtml && j !== undefined || hardSecret || pii && nonHtml) { if (v.finding.status !== 'NOT_VULNERABLE') findings.push(v.finding); if (v.falsePositive) falsePositives++; }
      if (/actuator|\/env\b|\/heapdump|phpinfo|debug|telescope|_profiler/i.test(url) && (/"propertySources"|"activeProfiles"|"status"\s*:\s*"UP"|PHP Version|Telescope|sf-toolbar/i.test(d.body))) {
        findings.push(validate({ test: `debug_endpoint_${new URL(url).pathname}`, title: `Endpoint de debug/monitoramento exposto: ${e.path}`, category: 'Debug', severity: 'high', description: 'Interface de diagnóstico retornou conteúdo característico, não uma página genérica.', reproduction: `GET ${url}`, recommendation: 'Desative ou restrinja por rede/autenticação.', url, method: 'GET', authRequired: false, discovery: `Encontrado via ${e.source}`, testDescription: 'GET + assinatura específica da tecnologia', signals: [{ name: 'assinatura específica', weight: 60, observed: true, strong: true }, { name: 'resposta distinta do fallback', weight: 30, observed: cl.kind === 'resource' }], responseKind: cl.kind, reproduced: false, maxState:'LIKELY' }).finding);
      }
    }
    if (e.corsReflectsOrigin && e.corsAllowCredentials === 'true') {
      const readable = Boolean(get && cl.kind === 'resource');
      findings.push(validate({ test: `cors_reflects_${e.method}_${new URL(url).pathname}`, title: `CORS reflete Origin arbitrária com credenciais: ${e.path}`, category: 'CORS', severity: readable && e.kind !== 'route' ? 'high' : 'medium', description: 'Origem arbitrária refletida com Allow-Credentials: true; sites de terceiros podem ler respostas autenticadas.', reproduction: `GET/OPTIONS ${url} com Origin: ${EVIL}`, recommendation: 'Use allowlist de origens e nunca combine origem dinâmica com credenciais.', url, method: e.method, discovery: `Encontrado via ${e.source}`, testDescription: 'Origin controlada inofensiva; leitura dos cabeçalhos CORS', signals: [{ name: 'origem de teste refletida', weight: 45, observed: true, strong: true }, { name: 'credenciais permitidas', weight: 45, observed: true }, { name: 'recurso real (não fallback)', weight: 10, observed: readable }], responseKind: cl.kind, reproduced: false, maxState:'LIKELY' }).finding);
    }
  }
  return { findings, probed, sensitive: sens, falsePositives };
}
