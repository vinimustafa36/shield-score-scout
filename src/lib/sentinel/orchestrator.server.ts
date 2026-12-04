import type { Finding, HttpSnapshot, ScanReport } from '../scanner-types';
import { makeConfig, ENGINE_IDS, type EngineId, type ModuleResult, type ScanOptions, type Profile, type SensitiveSample } from './types';
import { assertPublicUrl } from './scope';
import { HttpEngine } from './http-engine.server';
import { profileSite } from './site-profiler.server';
import { extractHtml } from './html-extractor';
import { crawl, type CrawlOutput } from './crawler.server';
import { discover, mergeRefs, type Discovery } from './discovery.server';
import { detectTechnologies } from './tech-detector.server';
import { isWordPress, runWordPress, type WpOutput } from './wordpress.server';
import { probeApis } from './api-engine.server';
import { runSecurityTests } from './security-tests.server';
import { collectPoints } from './tests/util';
import { sanitizeReport, detectSensitive } from './sensitive-data';
import { classify } from './false-positive.server';
import { moduleCoverage, riskScore, countFindings, severityWeight } from './risk-engine';

function engine(id:string,state:ModuleResult['state'],reason:string,requests=0):ModuleResult {
  return {id,state,reason,requests,prerequisites:[],requestsAllowed:[],evidence:'execução da fase',validation:'contadores reais e estado de conclusão',confirmation:'sem inferir cobertura de fases não executadas',severity:'info',confidence:0};
}
function empty(target:string,started:number,error:string,budget:number):ScanReport {
  return {target,scannedAt:new Date().toISOString(),durationMs:Date.now()-started,error,baseline:null,notFoundBaseline:null,spaFallbackDetected:false,discoveredEndpoints:[],findings:[],score:0,counts:countFindings([]),technologies:[],pages:[],scripts:[],endpoints:[],secrets:[],modules:[],engines:[],coverage:{pagesCrawled:0,scriptsAnalyzed:0,endpointsFound:0,endpointsTested:0,requestsMade:0,requestBudget:budget,testsExecuted:0,testsSkipped:0,falsePositivesDiscarded:0,coverageScore:0,notes:[]},fingerprints:{notFound:null,spaFallback:false,loginFingerprint:null,edgeChallenge:null}};
}
function emptyCrawl():CrawlOutput {return {documents:[],scripts:new Map(),inlineScripts:[],references:[],related:[],duplicates:0,truncated:false,forms:[],disallowed:[],sitemapUrls:[],htmlBodies:new Map(),metaGenerators:[]};}
function emptyDiscovery():Discovery {return {endpoints:[],scripts:[],scriptBodies:new Map(),secrets:[],sourceMaps:[],graphql:[],websockets:[],manifests:[],openapi:[],clientRoutes:[],parserStats:{ast:0,regexOnly:0},chunksFound:0,chunksFetched:0,externalHosts:[]};}
export async function orchestrate(rawTarget:string,options:ScanOptions={},fetcher:typeof fetch=fetch):Promise<ScanReport> {
  const started=Date.now(),cfg=makeConfig(options),engines:ModuleResult[]=[],notes:string[]=[];let target:URL;
  try {target=assertPublicUrl(rawTarget.includes('://')?rawTarget:`https://${rawTarget}`);}catch(e){return empty(rawTarget,started,e instanceof Error?e.message:'URL inválida',cfg.requestBudget);}
  if(!cfg.engines.HttpEngine)return empty(target.origin,started,'HTTP Engine desativado; nenhuma requisição executada.',cfg.requestBudget);
  if(!cfg.engines.EvidenceValidator||!cfg.engines.FalsePositiveEngine) {
    // Disabling validation permits discovery, never unvalidated findings.
    notes.push('Validação desativada: descoberta apenas; nenhum alerta de vulnerabilidade é emitido.');
  }
  const http=new HttpEngine(cfg,fetcher,target.origin);
  const phase=async<T,>(id:EngineId,quota:number,run:()=>Promise<T>):Promise<T>=> {
    const start=http.stats.requests;
    try{const result=await http.capped(quota,run);engines.push(engine(id,'executed','fase concluída dentro dos limites configurados',http.stats.requests-start));return result;}
    catch(e){engines.push(engine(id,'error','falha isolada nesta fase',http.stats.requests-start));throw e;}
  };
  let profile:Profile;
  try {profile=cfg.engines.SiteProfiler?await phase('SiteProfiler',10,()=>profileSite(http,target.origin,target.toString())):{root:await http.request(target.toString()),misses:[],login:null,spa:false};}
  catch {return empty(target.origin,started,'Falha no perfil HTTP inicial.',cfg.requestBudget);}
  if(!profile.root.ok)return empty(target.origin,started,profile.root.networkError??'Alvo não respondeu.',cfg.requestBudget);
  const origin=new URL(profile.root.finalUrl).origin;
  let c=emptyCrawl(),d=emptyDiscovery(),wp:WpOutput|null=null;
  if(!cfg.engines.Crawler){const ex=extractHtml(profile.root.body,profile.root.finalUrl);c={...c,documents:[profile.root],scripts:new Map(ex.scripts.map(u=>[u,null])),inlineScripts:ex.inlineScripts.map((body,i)=>({url:profile.root.finalUrl+'#inline-'+i,body})),references:ex.references,forms:ex.forms,htmlBodies:new Map([[profile.root.finalUrl,profile.root.body]])};}
  try {if(cfg.engines.Crawler)c=await phase('Crawler',Math.max(8,Math.floor(cfg.requestBudget*0.23)),()=>crawl(http,origin,profile));}
  catch{notes.push('Crawler interrompido; cobertura de páginas incompleta.');}
  try {if(cfg.engines.ApiDiscovery||cfg.engines.JavaScriptAnalyzer) {
    const source=cfg.engines.JavaScriptAnalyzer?c:{...c,scripts:new Map<string,string|null>(),inlineScripts:[]};
    d=await phase(cfg.engines.ApiDiscovery?'ApiDiscovery':'JavaScriptAnalyzer',Math.max(10,Math.floor(cfg.requestBudget*0.32)),()=>discover(http,origin,profile,source));
    if(!cfg.engines.ApiDiscovery)d.endpoints=[];
    if(cfg.engines.JavaScriptAnalyzer&&cfg.engines.ApiDiscovery)engines.push(engine('JavaScriptAnalyzer','partial','AST + fallback textual; bundles e chunks limitados por tamanho, tempo e quantidade'));
  }}catch{notes.push('Discovery interrompido; inventário incompleto.');}
  const tech=cfg.engines.TechnologyDetector?detectTechnologies(profile.root,{scripts:d.scripts,code:[...c.htmlBodies.values(),...d.scriptBodies.values()],generators:c.metaGenerators,cookies:c.documents.flatMap(x=>x.cookies)}):[];
  if(cfg.engines.TechnologyDetector)engines.push(engine('TechnologyDetector','executed','assinaturas de cabeçalhos, HTML, cookies e assets'));
  if(cfg.engines.WordPressEngine&&isWordPress(tech))try {
    wp=await phase('WordPressEngine',Math.min(24,Math.floor(cfg.requestBudget*0.15)),()=>runWordPress(http,origin,profile,tech,[...c.htmlBodies.values()],d.scripts));
    if(cfg.engines.ApiDiscovery)d.endpoints=mergeRefs([...d.endpoints,...wp.references],origin);
  }catch{notes.push('Inventário WordPress incompleto.');}
  let api={findings:[] as Finding[],probed:0,sensitive:[] as SensitiveSample[],falsePositives:0};
  if(cfg.engines.ApiDiscovery)try {api=await http.capped(Math.max(6,Math.floor(cfg.requestBudget*0.14)),()=>probeApis(http,origin,profile,d.endpoints));}catch{notes.push('Inspeção de APIs interrompida.');}
  const sensitive=[...api.sensitive],privateDocuments=new Set<string>();
  for(const doc of [...c.documents,profile.root]) {const samples=await detectSensitive(doc.body.slice(0,60000),doc.finalUrl);sensitive.push(...samples);if(samples.length){http.markSensitive(doc.finalUrl);privateDocuments.add(doc.finalUrl);}}
  const ctx={http,origin,profile,config:cfg,crawl:c,discovery:d,endpoints:d.endpoints,tech,points:collectPoints({crawl:c,endpoints:d.endpoints,origin}),wp:wp?.inventory??null,wpFindings:wp?.findings??[],sensitive,callbackUrl:null};
  const valid=cfg.engines.EvidenceValidator&&cfg.engines.FalsePositiveEngine&&cfg.engines.SiteProfiler;
  const disabled=[...(options.disabledModules??[]),...(!cfg.engines.AuthEngine?['authentication']:[]),...(!cfg.engines.AuthorizationEngine?['authorization','idor-bola']:[])];
  const sec=await runSecurityTests({...ctx,config:{...cfg,engines:{...cfg.engines,SecurityTestEngine:cfg.engines.SecurityTestEngine&&valid}}},disabled);
  const findings=valid&&cfg.engines.SecurityTestEngine?[...sec.findings,...api.findings]:sec.findings.filter(f=>f.status==='NOT_TESTED');
  const unique=[...new Map(findings.map(f=>[f.test+' '+(f.url??''),f])).values()];
  unique.sort((a,b)=>['CONFIRMED','LIKELY','SUSPICIOUS'].indexOf(b.status)-['CONFIRMED','LIKELY','SUSPICIOUS'].indexOf(a.status)||severityWeight[b.severity]-severityWeight[a.severity]);
  const states=new Set(engines.map(e=>e.id));
  for(const id of ENGINE_IDS)if(!states.has(id))engines.push(engine(id,!cfg.engines[id]?'disabled':id==='BrowserAdapter'?'disabled':id==='WordPressEngine'?'skipped':id==='AuthEngine'||id==='AuthorizationEngine'?'partial':'executed',!cfg.engines[id]?'desativado nesta varredura':id==='WordPressEngine'?'WordPress não detectado':id==='AuthEngine'||id==='AuthorizationEngine'?'contas desativadas; observação pública apenas':'composição e validação da varredura'));
  for (const e of engines) if (e.id==='Crawler' && c.truncated || e.id==='ApiDiscovery' && d.endpoints.some(x=>!x.tested&&!x.external)) {e.state='partial';e.reason='limites de descoberta/análise atingidos';}
  const modules=[...sec.modules,engine('BrowserAdapter','disabled','nenhum navegador instalado ou serviço externo conectado'),engine('test-accounts','disabled','credenciais não aceitas; contas de teste desativadas')];
  const {body:_body,ok:_ok,truncated:_trunc,networkError:_err,...snapshot}=profile.root;
  const baseline:HttpSnapshot={...snapshot,htmlTitle:privateDocuments.has(profile.root.finalUrl)?'[omitido]':snapshot.htmlTitle,bodyHash:privateDocuments.has(profile.root.finalUrl)?'[omitido]':snapshot.bodyHash,bodyPreview:'[corpo não retido no relatório]',cookies:snapshot.cookies.map(cookie=>cookie.replace(/^([^=]+)=([^;]*)/,'$1=[omitido]')),technology:tech.map(t=>t.name)};
  const missing=profile.misses[0];
  notes.push('HTTP/HTML/JS estático, sem navegador, DOM interativo ou contas autenticadas.','Coverage mede módulos: completo=1, parcial=0,5, demais=0; não mede porcentagem de todo o site.','Contas, IDOR/BOLA, uploads, XXE e SSRF por callback não executados nesta fase.','Referências externas são somente inventariadas; GET de ações mutáveis é bloqueado.','CVEs WordPress usam base local limitada; versões não são prova de exploração.','Amostras de API limitadas a 16 KiB; sem paginação adicional ou extração de conjuntos de dados.');
  if(c.truncated||http.stats.budgetExhausted)notes.push('Limites de rastreamento/requisições atingidos; resultados não representam análise completa.');
  if(!d.endpoints.length)notes.push('Nenhum endpoint identificado nas fontes públicas examinadas; isso não prova ausência de APIs.');
  notes.push('Privacidade obrigatória: valores integralmente omitidos, inclusive prefixos, sufixos e domínios de emails. Identificadores de evidência são HMACs efêmeros, não hashes recuperáveis por tentativa de valores.','Indicadores de dados sensíveis não comprovam acesso indevido: contatos públicos e exemplos devem ser validados pelo responsável. Nenhum contorno de login ou enumeração de objetos privados é executado.');
  if(!cfg.engines.SiteProfiler)notes.push('SiteProfiler desativado: alertas suprimidos por falta de baseline global.');
  if(!cfg.engines.ReportEngine) notes.push('ReportEngine desativado; detalhes não emitidos.');
  const samples=[...new Map([...d.secrets,...sensitive].map(s=>[s.type+' '+s.fingerprint,s])).values()].slice(0,15);
  const result:ScanReport = sanitizeReport({target:origin,scannedAt:new Date().toISOString(),durationMs:Date.now()-started,baseline,notFoundBaseline:missing?{status:missing.status,bodyHash:missing.bodyHash,receivedBytes:missing.receivedBytes}:null,spaFallbackDetected:profile.spa,discoveredEndpoints:d.endpoints.map(e=>`${e.method} ${e.path}`),findings:unique,score:cfg.engines.RiskEngine?riskScore(unique):0,counts:countFindings(unique),technologies:tech,pages:c.documents.map(x=>({url:x.finalUrl,status:x.status,title:privateDocuments.has(x.finalUrl)?'[omitido]':x.htmlTitle,bytes:x.receivedBytes,contentType:x.contentType})),scripts:d.scripts,endpoints:d.endpoints,secrets:samples,modules,engines,wordpress:wp?.inventory??null,discovery:{sourceMaps:d.sourceMaps,manifests:d.manifests,openapi:d.openapi,clientRoutes:d.clientRoutes,graphql:d.graphql,websockets:d.websockets,externalHosts:d.externalHosts,parserStats:d.parserStats,chunksFound:d.chunksFound,chunksFetched:d.chunksFetched,deduplicated:c.duplicates},transport:http.stats,coverage:{pagesCrawled:c.documents.length,scriptsAnalyzed:d.scripts.length,endpointsFound:d.endpoints.length,endpointsTested:api.probed,requestsMade:http.stats.requests,requestBudget:cfg.requestBudget,testsExecuted:modules.filter(m=>['executed','partial'].includes(m.state)).length,testsSkipped:modules.filter(m=>!['executed','partial'].includes(m.state)).length,falsePositivesDiscarded:sec.falsePositives+api.falsePositives,coverageScore:moduleCoverage(modules),notes},fingerprints:{notFound:missing?{status:missing.status,bodyHash:missing.bodyHash,bytes:missing.receivedBytes,isHtml:/html/.test(missing.contentType)}:null,spaFallback:profile.spa,loginFingerprint:profile.login?.bodyHash??null,edgeChallenge:classify(profile.root,profile).kind==='challenge'?'desafio de borda observado':null}});

  if(!cfg.engines.ReportEngine){result.findings=[];result.endpoints=[];result.discoveredEndpoints=[];result.pages=[];result.scripts=[];result.secrets=[];result.baseline=null;delete result.discovery;delete result.wordpress;result.counts=countFindings([]);}
  return result;
}
