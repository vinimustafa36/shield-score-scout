import type { SensitiveSample } from './types';

export const OMITTED = '[omitido]';
const patterns: { type: string; re: RegExp }[] = [
  { type: 'email', re: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi },
  { type: 'CPF', re: /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g },
  { type: 'telefone', re: /\+55\s?\(?\d{2}\)?\s?9?\d{4}[-\s]?\d{4}/g },
  { type: 'JWT', re: /\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}\b/g },
  { type: 'API key', re: /\b(?:AKIA[A-Z0-9]{16}|sk_live_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AIza[\w-]{35})\b/g },
  { type: 'credencial', re: /\b(?:postgres|mysql|mongodb)(?:\+srv)?:\/\/[^\s:'"]+:[^\s@'"]+@[^\s/'"]+/g },
  { type: 'token', re: /(?:api[_-]?key|access[_-]?token|password|secret)\s*["']?\s*[:=]\s*["']([^"'\s]{8,})["']/gi },
  { type: 'chave privada', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|$)/g },
];
const fieldRules: { type: string; re: RegExp }[] = [
  { type: 'credencial', re: /^(?:password|passwd|senha|password_hash|db_password|database_url)$/i },
  { type: 'token', re: /^(?:(?:access|refresh|auth|session)[_-]?token|secret|client_secret|api[_-]?key|app_key|aws_secret_access_key|secret_key)$/i },
  { type: 'CPF', re: /^(?:cpf|ssn|social_security_number|tax_id)$/i },
  { type: 'email', re: /^(?:email|e_mail|email_address)$/i },
  { type: 'telefone', re: /^(?:phone|phone_number|telefone|celular|mobile_number)$/i },
  { type: 'endereço', re: /^(?:street_address|endereco|address_line1|home_address)$/i },
  { type: 'dados financeiros', re: /^(?:card_number|credit_card|iban|bank_account|salary|salario|cvv)$/i },
  { type: 'dados médicos', re: /^(?:diagnosis|diagnostico|medical_record|patient_record|patient_id|health_data)$/i },
  { type: 'dados de usuários', re: /^(?:full_name|nome_completo|first_name|last_name|date_of_birth|birth_date|dob)$/i },
];
function fieldType(key: string): string | undefined { return fieldRules.find(rule => rule.re.test(key))?.type; }
export function maskValue(_value: string, _type: string): string { return OMITTED; }

/** An ephemeral HMAC, not an unsalted hash that allows guessing CPFs/emails. The key is never returned. */
export async function fingerprint(value: string): Promise<string> {
  const key = await crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const digest = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest)).map(v => v.toString(16).padStart(2, '0')).join('');
}
export function redact(text: string): string {
  let out = text;
  for (const { re } of patterns) out = out.replace(new RegExp(re.source, re.flags), (whole: string, captured: unknown) =>
    typeof captured === 'string' ? whole.replace(captured, OMITTED) : OMITTED);
  // Also covers short secrets, numeric identifiers and values in truncated JSON/config files.
  const fields = fieldRules.map(rule => rule.re.source.replace(/^\^|\$$/g, '')).join('|');
  out = out.replace(new RegExp(`((?:${fields})["']?\\s*[:=]\\s*)(?:"(?:[^"\\\\]|\\\\.)*"|'[^']*'|[^\\s,;}&]+)`, 'gi'), `$1"${OMITTED}"`);
  out = out.replace(/([?&][^=&#\s]+=)[^&#\s]*/g, `$1${OMITTED}`);
  out = out.replace(/((?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*[":=]+\s*)[^\n]+/gi, `$1${OMITTED}`);
  // URL-encoded identifiers in paths must not bypass the string patterns.
  out = out.replace(/[^\s"'<>]*%[0-9a-f]{2}[^\s"'<>]*/gi, token => {
    try { const decoded = decodeURIComponent(token); return patterns.some(({ re }) => new RegExp(re.source, re.flags).test(decoded)) ? OMITTED : token; }
    catch { return OMITTED; }
  });
  return out;
}
export async function detectSensitive(text: string, location: string): Promise<SensitiveSample[]> {
  const values = new Map<string, { value: string; fields: Set<string> }>();
  for (const { type, re } of patterns) {
    const match = new RegExp(re.source, re.flags).exec(text);
    if (match) values.set(type, { value: match[1] ?? match[0], fields: new Set() });
  }
  // Inspect at most one record per array, bounded depth/fields; never paginate or retain records.
  const visit = (value: unknown, depth = 0): void => {
    if (!value || typeof value !== 'object' || depth > 5) return;
    if (Array.isArray(value)) { visit(value[0], depth + 1); return; }
    for (const [key, item] of Object.entries(value).slice(0, 40)) {
      const type = fieldType(key);
      if (type && item !== null && item !== '') {
        const existing = values.get(type);
        if (existing) existing.fields.add(key);
        else values.set(type, { value: JSON.stringify(item).slice(0, 256), fields: new Set([key]) });
      }
      if (!type) visit(item, depth + 1);
    }
  };
  try { visit(JSON.parse(text)); } catch { /* Pattern inspection still works on partial responses. */ }
  const out: SensitiveSample[] = [];
  for (const [type, entry] of [...values].slice(0, 5)) out.push({
    type, masked: OMITTED, location: redact(location), fingerprint: await fingerprint(entry.value), fields: [...entry.fields],
    context: `Indicador de ${type}; valor integralmente omitido. Classificação não comprova que o dado seja privado ou real.`,
  });
  return out;
}
export function sanitizeReport<T>(value: T): T {
  if (typeof value === 'string') return redact(value) as T;
  if (Array.isArray(value)) return value.map(v => sanitizeReport(v)) as T;
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => {
    const raw = /^(?:body|bodyPreview|bodyHash|hash|raw|raw_response|responseBody|stack_trace|set-cookie|cookie|authorization|x-api-key|x-auth-token)$/i.test(key);
    const schemaType = typeof item === 'string' && /^(?:string|number|boolean|object|array|null|undefined|integer|unknown)$/.test(item);
    return [redact(key), raw || (fieldType(key) && !schemaType) ? OMITTED : sanitizeReport(item)];
  })) as T;
  return value;
}
