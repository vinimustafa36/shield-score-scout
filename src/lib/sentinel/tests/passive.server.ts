import type { Finding, Severity } from '../../scanner-types';
import type { SecurityModule, SecurityContext } from '../security-types';
import { validate, type Candidate } from '../evidence-validator.server';
import { classify, isHtml, protectedKind } from '../false-positive.server';
import { detectSensitive } from '../sensitive-data';
import { privacyProof } from '../privacy-proof';

function module(id:string, title:string, severity:Severity, run:SecurityModule['run'], meta:Partial<SecurityModule>={}):SecurityModule {
  return {id,title,severity,prerequisites:['resposta HTTP no escopo'],requestsAllowed:[],evidence:'cabeçalhos, estrutura ou assinatura específica; nenhum corpo bruto retido',validation:'baseline → evidência específica → comparação de fallback → validação',confirmation:'prova direta da configuração/exposição; nunca status 200 isolado',maxConfidence:99,skipReason:()=>null,run,...meta};
}
function finding(ctx:SecurityContext, c:Omit<Candidate,'discovery'|'testDescription'>):Finding {
  return validate({discovery:'Resposta pública no escopo autorizado',testDescription:'Inspeção passiva com validação semântica',url:ctx.origin,method:'GET',...c}).finding;
}
function observed(ctx:SecurityContext,id:string,title:string,category:string,severity:Severity,yes:boolean,description:string,recommendation:string, extra:Record<string,unknown>={}):Finding {
  return finding(ctx,{test:id,title,category,severity,description,recommendation,reproduction:`Inspecione a resposta HTTP de ${ctx.origin}`,signals:[{name:description,weight:95,observed:yes,strong:yes}],reproduced:yes,extra});
}
const headers = module('security-headers','Security headers','medium', async ctx=> {
  const h=ctx.profile.root.headers;
  const list: [string,string,boolean,Severity,string][] = [
    ['csp','Content-Security-Policy ausente',!h['content-security-policy'],'medium','Configure uma CSP adequada com nonces/hashes.'],
    ['hsts','Strict-Transport-Security ausente',new URL(ctx.origin).protocol==='https:'&&!h['strict-transport-security'],'low','Configure HSTS após validar HTTPS em todos os subdomínios.'],
    ['nosniff','X-Content-Type-Options: nosniff ausente',h['x-content-type-options']?.toLowerCase()!=='nosniff','low','Defina X-Content-Type-Options: nosniff.'],
    ['framing','Proteção contra enquadramento ausente',!h['x-frame-options']&&!/frame-ancestors/i.test(h['content-security-policy']??''),'medium','Configure frame-ancestors em CSP.'],
    ['referrer','Referrer-Policy ausente',!h['referrer-policy'],'low','Use strict-origin-when-cross-origin ou no-referrer.'],
  ];
  return {findings:list.filter(([, ,hit])=>hit).map(([id,title,yes,sev,fix])=>observed(ctx,'missing_'+id,title,'Security headers',sev,yes,'Cabeçalho de proteção ausente na resposta observada; não prova exploração.',fix))};
});
const tls=module('tls','TLS / HTTPS','medium',async ctx=>({findings:[observed(ctx,'http_transport','Alvo servido sem HTTPS','TLS','medium',new URL(ctx.profile.root.finalUrl).protocol!=='https:','URL final usa HTTP sem proteção de transporte.','Use HTTPS e redirecione HTTP para HTTPS.')].filter(f=>f.status!=='NOT_VULNERABLE'),state:'partial',reason:'HTTPS observado pelo transporte; ciphers, versões TLS e cadeia do certificado não são inspecionáveis neste motor HTTP.'}));
const cookies=module('cookies','Cookies','medium',async ctx=> {
  const out:Finding[]=[];
  for(const raw of ctx.profile.root.cookies) {
    const name=raw.split('=')[0]??'cookie'; if(!/session|auth|sid|token|jwt/i.test(name)||/csrf|xsrf/i.test(name))continue;
    const missing=['Secure','HttpOnly','SameSite'].filter(a=>!new RegExp('(?:^|;)\\s*'+a+'(?:=|;|$)','i').test(raw));
    if(missing.length)out.push(observed(ctx,'cookie_'+name,`Cookie de sessão ${name}: ${missing.join(', ')} ausente(s)`,'Cookies','medium',true,'Atributos de proteção ausentes no Set-Cookie observado.','Configure Secure, HttpOnly e SameSite nos cookies de sessão.',{cookie:name,atributos_ausentes:missing}));
  }
  return {findings:out};
},{skipReason:ctx=>ctx.profile.root.cookies.length?null:'nenhum Set-Cookie observado'});
const csrf=module('csrf','CSRF','medium',async ctx=>({findings:ctx.crawl.forms.filter(f=>f.method==='POST'&&!f.hasCsrfToken).map((f,i)=>finding(ctx,{test:'csrf_form_'+i,title:'Formulário POST sem token CSRF visível',category:'CSRF',severity:'medium',description:'Token não encontrado no HTML; proteção pode existir via SameSite, Origin ou cabeçalhos. Nenhum formulário foi submetido.',reproduction:`Inspecione o formulário de ${f.page}`,recommendation:'Valide token/Origin no servidor e configure cookies SameSite.',url:f.action,signals:[{name:'POST sem campo CSRF visível',weight:35,observed:true}],maxState:'SUSPICIOUS'})),state:'partial',reason:'Análise passiva de formulários; não verifica mudança de estado autenticada.'}),{skipReason:ctx=>ctx.crawl.forms.some(f=>f.method==='POST')?null:'nenhum formulário POST descoberto'});
const authentication=module('authentication','Authentication','info',async ctx=>({findings:ctx.endpoints.filter(e=>['login','unauthorized','forbidden','challenge'].includes(e.responseKind??'')).slice(0,12).map(e=>finding(ctx,{test:`protected_${e.method}_${e.path}`,title:`Recurso protegido: ${e.path}`,category:'Authentication',severity:'info',description:'Login, 401, 403 ou proteção de borda observados; nenhuma tentativa de bypass.',reproduction:`${e.method} ${e.url} sem credenciais`,recommendation:'Mantenha controles no servidor.',url:e.url,signals:[],protectedBy:true})),state:'partial',reason:'Fingerprints de login/401/403; contas de teste desativadas, sessão e bypass não verificados.'}));
const cors=module('cors','CORS','high',async()=>({findings:[],state:'partial',reason:'Cabeçalhos Origin/OPTIONS analisados pelo API Engine nos endpoints seguros descobertos; leitura autenticada não verificada.'}),{skipReason:ctx=>ctx.endpoints.some(e=>e.tested)?null:'nenhuma API respondeu ao teste de Origin/OPTIONS'});
const disclosure=(id:string,title:string,category:string,pattern:RegExp,severity:Severity)=>module(id,title,severity,async ctx=> {
  const findings:Finding[]=[];
  for(const d of ctx.crawl.documents) if(pattern.test(d.body)) {
    const kind=classify(d,ctx.profile,new URL(d.finalUrl).pathname).kind;
    findings.push(finding(ctx,{test:id+'_'+new URL(d.finalUrl).pathname,title:`${title}: ${new URL(d.finalUrl).pathname}`,category,severity,description:'Assinatura técnica específica encontrada. Apenas localização e fingerprint são reportados; nenhum stack trace bruto retido.',recommendation:'Desative mensagens detalhadas e depuração em produção.',reproduction:`GET ${d.finalUrl}`,url:d.finalUrl,signals:[{name:'assinatura específica de runtime',weight:90,observed:true,strong:true}],responseKind:protectedKind(kind)?kind:'resource',reproduced:false,maxState:'LIKELY',extra:{hash:d.bodyHash}}));
  }
  return {findings};
});
const errors=disclosure('error-disclosure','Detalhes internos de erro','Error disclosure',/Traceback \(most recent call last\)|Fatal error:[\s\S]{0,200} on line \d+|Stack trace:[\s\S]{0,100}#0|java\.[\w.]+Exception|Microsoft\.AspNetCore\..+Exception|SQLSTATE\[\w+\]/i,'medium');
const debug=disclosure('debug-disclosure','Debug disclosure','Debug',/phpinfo\(\)|PHP Version[\s\S]{0,600}System|Laravel Debugbar|sf-toolbar|DJANGO_SETTINGS_MODULE|"propertySources"\s*:/i,'high');
const command=disclosure('command-injection','Indicadores passivos de command injection','Command injection',/(?:sh|bash|cmd\.exe): [^\n]{1,80}(?:command not found|not recognized)|proc_open\(\)|shell_exec\(\)|subprocess\.CalledProcessError/i,'high');
const secrets=module('secret-detection','Secret detection','high',async ctx=> {
  for(const d of ctx.crawl.documents)ctx.sensitive.push(...await detectSensitive(d.body.slice(0,60000),d.finalUrl));
  const samples=[...ctx.discovery.secrets,...ctx.sensitive].filter(s=>['JWT','API key','credencial','chave privada','token'].includes(s.type));
  return {findings:samples.slice(0,12).map((s,i)=>finding(ctx,{test:'secret_'+i,title:`Possível ${s.type} em recurso público`,category:'Secret detection',severity:'high',description:'Padrão de segredo em código/resposta pública. Pode ser exemplo ou chave publicável; nunca é utilizado, autenticado ou validado contra terceiros.',reproduction:`Inspecione o padrão em ${s.location}`,recommendation:'Confirme se é um segredo real; se for, remova e rotacione.',url:s.location,signals:[{name:'padrão sintático de possível segredo',weight:55,observed:true}],maxState:'SUSPICIOUS',extra:{amostra:s}}))};
});
const privateExposure=module('private-data-exposure','Exposição de dados privados','high',async ctx=> {
  const findings:Finding[]=[];
  for(const d of ctx.crawl.documents) {
    const kind=classify(d,ctx.profile,new URL(d.finalUrl).pathname).kind;
    if(kind!=='resource')continue;
    const samples=await detectSensitive(d.body.slice(0,16384),d.finalUrl);
    if(!samples.length)continue;
    ctx.http.markSensitive(d.finalUrl);
    // The crawler uses a cookie jar. Never claim its observation was anonymous.
    const proof={...privacyProof(d,samples),authentication:'não determinada; resposta obtida durante rastreamento HTTP'};
    const stronger=samples.some(s=>!['email','telefone'].includes(s.type));
    findings.push(finding(ctx,{test:'private_data_'+new URL(d.finalUrl).pathname,title:'Indicadores de dados sensíveis em resposta acessível',category:'Privacy',severity:stronger?'high':'low',description:'Tipos de dados potencialmente sensíveis encontrados. Contatos públicos, exemplos e dados fictícios não provam acesso indevido. Todos os valores foram omitidos.',reproduction:'O responsável deve verificar a localização em ambiente próprio com dados de teste, sem divulgar valores reais.',recommendation:'Confirme a política de acesso; exija autorização no servidor e minimize os campos retornados.',url:d.finalUrl,signals:[{name:'classificação contextual de dados',weight:55,observed:true}],responseKind:kind,maxState:'SUSPICIOUS',extra:{privacy_proof:proof}}));
  }
  return {findings,state:'partial',reason:'Observação limitada de respostas descobertas; não contorna login nem acessa objetos de terceiros.'};
});
const sourceMaps=module('source-maps','Source maps','low',async ctx=>({findings:ctx.discovery.sourceMaps.map((s,i)=>finding(ctx,{test:'sourcemap_'+i,title:'Source map público com fontes de aplicação',category:'Source maps',severity:'low',description:'Mapa versão 3 válido; a exposição do mapa é confirmada, não a existência de uma vulnerabilidade no código.',reproduction:`GET ${s.url}`,recommendation:'Não publique sourcesContent em produção ou restrinja acesso.',url:s.url,signals:[{name:'mapa v3 com lista de fontes',weight:95,observed:s.sources>0,strong:s.sources>0}],reproduced:true,extra:{mapa:s}}))}),{skipReason:ctx=>ctx.discovery.sourceMaps.length?null:'nenhum source map válido acessível dentro do orçamento'});
const listing=module('directory-listing','Directory listing','medium',async ctx=>({findings:ctx.crawl.documents.filter(d=>/<title>Index of \/|Directory listing for/i.test(d.body)&&/Parent Directory|href=["'][^"']+\.[\w]+["']/i.test(d.body)).map(d=>finding(ctx,{test:'listing_'+new URL(d.finalUrl).pathname,title:'Listagem de diretório pública',category:'Directory listing',severity:'medium',description:'Título de índice e links de arquivos característicos de listagem de diretório.',reproduction:`GET ${d.finalUrl}`,recommendation:'Desative autoindex/directory browsing.',url:d.finalUrl,signals:[{name:'índice com links de arquivo',weight:95,observed:true,strong:true}],responseKind:classify(d,ctx.profile).kind,reproduced:true}))}));
const fileDefinitions: [string,string,RegExp,Severity][]=[
  ['/.env','Arquivo .env exposto',/^(?:DB_(?:HOST|PASSWORD|NAME)|APP_KEY|DATABASE_URL|AWS_SECRET_ACCESS_KEY|SECRET_KEY)\s*=/m,'high'],
  ['/.git/HEAD','Metadados Git expostos',/^ref: refs\/heads\/[\w/-]+\s*$/m,'medium'],
  ['/config.php.bak','Backup PHP exposto',/<\?php[\s\S]{0,500}(?:DB_PASSWORD|password|database)/i,'high'],
  ['/wp-config.php.bak','Backup WordPress exposto',/<\?php[\s\S]{0,800}DB_(?:NAME|PASSWORD)/i,'high'],
];
const sensitiveFiles=module('sensitive-files','Sensitive files / backups','high',async ctx=> {
  const findings:Finding[]=[];
  for(const [path,title,re,sev] of fileDefinitions) {
    if(!ctx.http.canAfford())break;
    const d=await ctx.http.request(ctx.origin+path,{anonymous:true}); if(!d.ok)continue;
    const kind=classify(d,ctx.profile,path).kind, hit=d.status===200&&re.test(d.body)&&kind==='resource';
    if(!hit)continue;
    const samples=await detectSensitive(d.body,ctx.origin+path);ctx.sensitive.push(...samples);if(samples.length)ctx.http.markSensitive(ctx.origin+path);
    findings.push(finding(ctx,{test:'file_'+path,title,category:'Sensitive files',severity:sev,description:'Arquivo público contém assinatura específica de configuração/código. Nenhum segredo é utilizado; conteúdo bruto não é armazenado.',reproduction:`GET ${ctx.origin+path}`,recommendation:'Remova artefatos de desenvolvimento e bloqueie arquivos sensíveis.',url:ctx.origin+path,signals:[{name:'assinatura inequívoca de configuração',weight:95,observed:true,strong:true}],responseKind:kind,reproduced:false,maxState:'LIKELY',extra:{amostras:samples,privacy_proof:privacyProof(d,samples)}}));
  }
  return {findings,state:'partial',reason:'Lista pequena de arquivos conhecidos; sem extração de repositório, bancos ou arquivos de credenciais do SO.'};
},{requestsAllowed:['GET']});
const backup=module('backups','Backups','high',async()=>({findings:[],state:'partial',reason:'Backups de configuração e diretórios conhecidos inspecionados em Sensitive files / WordPress; dumps e arquivos volumosos nunca são coletados.'}));
const wordpress=module('wordpress','WordPress','high',async ctx=>({findings:ctx.wpFindings,state:'partial',reason:ctx.wp?.advisoryStatus??'inventário limitado'}),{skipReason:ctx=>ctx.wp?null:'WordPress não detectado (ou engine desativado)'});
const graphql=module('graphql','GraphQL','info',async ctx=> {
  const findings:Finding[]=[];
  for(const e of ctx.endpoints.filter(e=>e.kind==='graphql'&&!e.dynamic&&!e.external).slice(0,2)) {
    if(!ctx.http.canAfford())break;
    const u=new URL(e.url);u.searchParams.set('query','query Sentinela { __typename }');
    const d=await ctx.http.request(u.toString(),{anonymous:true});if(!d.ok)continue;
    let j:unknown;try{j=JSON.parse(d.body);}catch{continue;}
    if(j&&typeof j==='object'&&'data' in j) e.dataHints.push('resposta GraphQL estrutural ao __typename (sem introspecção)');
  }
  return {findings,state:'partial',reason:'Operações e endpoints inventariados; consulta __typename via GET apenas. Introspecção completa, mutations e autorização não testadas.'};
},{requestsAllowed:['GET'],skipReason:ctx=>ctx.endpoints.some(e=>e.kind==='graphql'&&!e.external&&!e.dynamic)?null:'nenhum endpoint GraphQL concreto descoberto'});
const websockets=module('websockets','WebSockets','info',async()=>({findings:[],state:'partial',reason:'URLs WebSocket inventariadas no código; sem conexão, mensagens ou teste de autorização.'}),{skipReason:ctx=>ctx.discovery.websockets.length?null:'nenhuma referência WebSocket descoberta'});
function unavailable(id:string,title:string,reason:string,sev:Severity='high'):SecurityModule {
  return module(id,title,sev,async()=>({findings:[]}),{prerequisites:[reason],requestsAllowed:[],evidence:'nenhuma; pré-requisito ausente',validation:'não executado',confirmation:'exige validação específica futura',maxConfidence:0,skipReason:()=>reason});
}
export const passiveModules:SecurityModule[]=[headers,tls,cors,cookies,csrf,authentication,errors,debug,command,secrets,privateExposure,sourceMaps,listing,sensitiveFiles,backup,wordpress,graphql,websockets,
  unavailable('authorization','Authorization','Exige política de acesso e contas de teste explicitamente vinculadas ao alvo.'),
  unavailable('idor-bola','IDOR / BOLA','Exige dois objetos/contas de teste autorizados; não enumera IDs de terceiros.'),
  unavailable('ssrf','SSRF','Callback controlado não configurado; nenhum destino interno ou terceiro é requisitado.'),
  unavailable('upload','Upload','Requer arquivo inofensivo autorizado e limpeza; nenhum upload executado.'),
  unavailable('xxe','XXE','Sem endpoint XML e arquivo de teste autorizado; entidades externas não enviadas.'),
];
