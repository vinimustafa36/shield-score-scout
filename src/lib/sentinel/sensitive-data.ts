import type { SensitiveSample } from './types';
const patterns: {type:string;re:RegExp}[] = [
 {type:'email',re:/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi},
 {type:'CPF',re:/\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g},
 {type:'telefone',re:/\+55\s?\(?\d{2}\)?\s?9?\d{4}[-\s]?\d{4}/g},
 {type:'JWT',re:/\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}\b/g},
 {type:'API key',re:/\b(?:AKIA[A-Z0-9]{16}|sk_live_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AIza[\w-]{35})\b/g},
 {type:'credencial',re:/\b(?:postgres|mysql|mongodb)(?:\+srv)?:\/\/[^\s:'"]+:[^\s@'"]+@[^\s/'"]+/g},
 {type:'token',re:/(?:api[_-]?key|access[_-]?token|password|secret)\s*["']?\s*[:=]\s*["']([^"'\s]{8,})["']/gi},
 {type:'chave privada',re:/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|$)/g},
 {type:'dados financeiros',re:/"(?:card_number|credit_card|iban)"\s*:\s*"([^"\n]+)"/gi},
 {type:'dados médicos',re:/"(?:diagnosis|medical_record|patient_record)"\s*:\s*"([^"\n]+)"/gi},
 {type:'endereço',re:/"(?:street_address|endereco|address_line1)"\s*:\s*"([^"\n]+)"/gi},
];
export function maskValue(value:string,type:string):string {
 if(type==='email') { const [local,domain]=value.split('@'); return `${local?.slice(0,2) ?? ''}••••@${domain ?? '••••'}`; }
 if(type==='CPF') return '•••.•••.•••-'+value.slice(-2);
 return value.length>9 ? value.slice(0,3)+'••••••••'+value.slice(-3) : '••••••••';
}
export async function fingerprint(value:string):Promise<string> {
 return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value)))).map(v=>v.toString(16).padStart(2,'0')).join('');
}
export function redact(text:string):string {
 let out=text;
 for(const {type,re} of patterns) out=out.replace(new RegExp(re.source,re.flags),(whole:string,captured:unknown)=>{
 const value=typeof captured==='string'?captured:whole;
 return whole.replace(value,maskValue(value,type));
 });
 out=out.replace(/([?&](?:token|access_token|api_key|password|secret|key)=)[^&#\s]+/gi,'$1[mascarado]');
 out=out.replace(/((?:authorization|cookie|set-cookie)\s*[":=]+\s*)[^\n]+/gi,'$1[mascarado]');
 return out;
}
export async function detectSensitive(text:string,location:string):Promise<SensitiveSample[]> {
 const out:SensitiveSample[]=[];
 for(const {type,re} of patterns) {
 const m=new RegExp(re.source,re.flags).exec(text);
 if(!m) continue;
 const value=m[1] ?? m[0];
 out.push({type,masked:maskValue(value,type),location:redact(location),fingerprint:await fingerprint(value),context:`Padrão ${type}; posição ${m.index}; valor não retido.`});
 if(out.length>=5) break;
 }
 return out;
}
export function sanitizeReport<T>(value:T):T {
 if(typeof value==='string') return redact(value) as T;
 if(Array.isArray(value)) return value.map(v=>sanitizeReport(v)) as T;
 if(value && typeof value==='object') return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,/^(set-cookie|cookie|authorization|password|access_token|refresh_token|x-api-key|api-key|x-auth-token)$/i.test(k)?'[mascarado]':sanitizeReport(v)])) as T;
 return value;
}
