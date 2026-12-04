// @vitest-environment node
import { describe, it, expect } from 'vitest';
import { HttpEngine, CookieJar } from './http-engine.server';
import { makeConfig, testAccountsAvailable, type HttpDocument, type Profile, type ModuleResult } from './types';
import { assertPublicUrl, validatePublicDns } from './scope';
import { classify } from './false-positive.server';
import { validate } from './evidence-validator.server';
import { analyzeJs } from './js-analyzer.server';
import { extractHtml } from './html-extractor';
import { crawl } from './crawler.server';
import { detectSensitive, sanitizeReport } from './sensitive-data';
import { orchestrate } from './orchestrator.server';
import { moduleCoverage } from './risk-engine';
import { injectionModules } from './tests/injection.server';
import { securityModules } from './security-tests.server';
import type { SecurityContext } from './security-types';
import { groupOf } from '../finding-groups';
import { runWordPress, versionLess } from './wordpress.server';
import { buildReportTxt } from '../report-txt';

const ORIGIN='https://scanner-fixture.org';
type Call={url:string;method:string;body:string;headers:Headers};
function fake(handler:(u:URL,init:RequestInit)=>Response|Promise<Response>) {
  const calls:Call[]=[];
  const fetcher:typeof fetch=async(input,init={})=> {
    const url=typeof input==='string'?input:input instanceof URL?input.href:input.url;
    const u=new URL(url);
    if(u.hostname==='cloudflare-dns.com')return Response.json({Answer:[{type:1,data:'93.184.216.34'}]});
    calls.push({url,method:init.method??'GET',body:typeof init.body==='string'?init.body:'',headers:new Headers(init.headers)});
    return handler(u,init);
  };
  return {calls,fetcher};
}
const html=(text:string,status=200)=>new Response(text,{status,headers:{'content-type':'text/html'}});
const doc=(body:string,status=200,ct='text/html'):HttpDocument=>({requestedUrl:ORIGIN+'/',finalUrl:ORIGIN+'/',status,redirectChain:[],headers:{},contentType:ct,contentLength:null,receivedBytes:body.length,cookies:[],server:null,technology:[],bodyHash:body,bodyPreview:'',htmlTitle:body.match(/<title>(.*?)<\/title>/)?.[1]??null,isLoginPage:body.includes('type="password"'),elapsedMs:0,body,ok:true,truncated:false});
const profile=(root=doc('<html>real home original content</html>')):Profile=>({root,misses:[doc('<html><title>Not found</title>missing nonexistent resource</html>',404)],login:null,spa:false});
const config=()=>({...makeConfig(),intervalMs:0});
function site(){return fake((u,init)=> {
  if(init.method==='OPTIONS')return new Response(null,{status:204,headers:{allow:'GET, POST, OPTIONS'}});
  if(u.pathname==='/')return html('<html><title>Fixture</title><a href="/search?q=book">Search</a><a href="/about">About</a><script src="/assets/main.js"></script></html>');
  if(u.pathname==='/about')return html('<html><title>About</title>Independent biography company philosophy and legal documents.</html>');
  if(u.pathname==='/search')return html('<html><title>Search</title>Results for the current selected search term. Alphabet orchard meadow brook.</html>');
  if(u.pathname==='/assets/main.js')return new Response('fetch("/api/users"); axios.post("/api/upload", {name:"x"}); new WebSocket("wss://scanner-fixture.org/socket"); import("./lazy.js");\n//# sourceMappingURL=main.js.map',{headers:{'content-type':'application/javascript'}});
  if(u.pathname==='/assets/lazy.js')return new Response('fetch("/api/orders?id=1");',{headers:{'content-type':'application/javascript'}});
  if(u.pathname==='/assets/main.js.map')return Response.json({version:3,sources:['src/client.ts'],sourcesContent:['fetch("/api/profile");'],mappings:''});
  if(u.pathname==='/api/users')return Response.json([{id:1,email:'joana@empresa.com',cpf:'123.456.789-42',access_token:'synthetic-secret-value-for-fixture-123'}]);
  if(u.pathname==='/api/orders'||u.pathname==='/api/profile')return Response.json({id:1,status:'ok'});
  return html('<html><title>Not found</title>missing nonexistent resource</html>',404);
});}

describe('Scanner transport safety',()=>{
  it('preserves the global receiver for Worker fetch during DNS, requests and redirects',async()=>{
    const calls:string[]=[];
    const workerFetch:typeof fetch=async function(this:unknown,input,init={}) {
      if(this!==globalThis)throw new TypeError('Illegal invocation: function called with incorrect `this` reference.');
      const url=new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url);
      calls.push(url.href);
      if(url.hostname==='cloudflare-dns.com')return Response.json({Answer:[{type:1,data:'93.184.216.34'}]});
      if(url.pathname==='/start')return new Response(null,{status:302,headers:{location:'/complete'}});
      return html('completed scan transport');
    };
    const http=new HttpEngine(config(),workerFetch,ORIGIN);
    const result=await http.request(ORIGIN+'/start');
    expect(result.ok).toBe(true);
    expect(result.status).toBe(200);
    expect(result.finalUrl).toBe(ORIGIN+'/complete');
    expect(calls.filter(url=>new URL(url).hostname==='cloudflare-dns.com')).toHaveLength(2);
    expect(calls.filter(url=>new URL(url).origin===ORIGIN)).toEqual([ORIGIN+'/start',ORIGIN+'/complete']);
    expect(http.stats.retries).toBe(0);
  });
  it('rejects private/reserved URLs, credentials, non-HTTP and custom ports',()=>{
    for(const url of ['http://127.0.0.1','http://10.0.0.1','http://169.254.169.254','http://172.16.1.1','http://192.168.1.1','http://[::1]','http://localhost','http://0x7f000001','https://user:password@example.com','file:///etc/passwd','https://example.com:8080'])expect(()=>assertPublicUrl(url)).toThrow();
    expect(assertPublicUrl('https://example.com').origin).toBe('https://example.com');
  });
  it('rejects a domain resolving to a private network',async()=>{
    const dns:typeof fetch=async()=>Response.json({Answer:[{type:1,data:'10.1.2.3'}]});
    await expect(validatePublicDns('scanner-fixture.org',dns)).rejects.toThrow();
  });
  it('does not request outside the target origin family or follow an external redirect',async()=>{
    const f=fake(()=>new Response(null,{status:302,headers:{location:'https://third-party.org/collect'}}));const http=new HttpEngine(config(),f.fetcher,ORIGIN);
    expect((await http.request('https://third-party.org/api')).ok).toBe(false);
    const d=await http.request(ORIGIN+'/');expect(d.status).toBe(302);expect(f.calls.map(c=>new URL(c.url).hostname)).toEqual(['scanner-fixture.org']);
  });
  it('blocks redirects into mutating actions without following them',async()=>{
    const f=fake(()=>new Response(null,{status:302,headers:{location:'/delete'}}));const http=new HttpEngine(config(),f.fetcher,ORIGIN);
    expect((await http.request(ORIGIN+'/safe')).ok).toBe(false);expect(f.calls).toHaveLength(1);
  });
  it('blocks unsafe POST and mutating GET without sending them',async()=>{
    const f=fake(()=>Response.json({ok:true}));const http=new HttpEngine(config(),f.fetcher,ORIGIN);
    await http.request(ORIGIN+'/api',{method:'POST',body:'DROP TABLE users'});
    await http.request(ORIGIN+'/api',{method:'POST',safePost:true,body:'{"query":"mutation { deleteUser }"}'});
    await http.request(ORIGIN+'/delete');await http.request(ORIGIN+'/?action=update');
    expect(f.calls).toHaveLength(0);
  });
  it('supports only the explicitly safe GraphQL typename POST',async()=>{
    const f=fake(()=>Response.json({data:{__typename:'Query'}}));const http=new HttpEngine(config(),f.fetcher,ORIGIN);
    expect((await http.request(ORIGIN+'/graphql',{method:'POST',safePost:true,body:JSON.stringify({query:'query Sentinela { __typename }'})})).status).toBe(200);
    expect(f.calls).toHaveLength(1);
  });
  it('deduplicates requests and never exceeds a concurrent request budget',async()=>{
    const f=fake(()=>html('body'));const http=new HttpEngine({...config(),requestBudget:2},f.fetcher,ORIGIN);
    await Promise.all([http.request(ORIGIN+'/a'),http.request(ORIGIN+'/a'),http.request(ORIGIN+'/b'),http.request(ORIGIN+'/c')]);
    expect(f.calls).toHaveLength(2);expect(http.stats.deduped).toBe(1);
    await http.request(ORIGIN+'/a');expect(f.calls).toHaveLength(2);expect(http.stats.cacheHits).toBe(1);
  });
  it('isolates cookies by origin, path and expiry and omits them for anonymous probes',async()=>{
    const jar=new CookieJar();jar.update(['sid=synthetic; Path=/admin; Secure; HttpOnly'],ORIGIN+'/admin');
    expect(jar.header(ORIGIN+'/admin/a')).toBe('sid=synthetic');expect(jar.header(ORIGIN+'/administer')).toBeNull();expect(jar.header('https://other.org/admin')).toBeNull();
    jar.update(['sid=gone; Path=/admin; Max-Age=0'],ORIGIN+'/admin');expect(jar.header(ORIGIN+'/admin')).toBeNull();
    const f=fake(()=>new Response('ok',{headers:{'set-cookie':'sid=synthetic; Path=/; Secure'}}));const http=new HttpEngine(config(),f.fetcher,ORIGIN);
    await http.request(ORIGIN+'/');await http.request(ORIGIN+'/api',{anonymous:true});expect(f.calls[1]?.headers.has('cookie')).toBe(false);
  });
  it('stops further collection of a resource after sensitive data is identified',async()=>{
    const f=fake(()=>Response.json({email:'joana@empresa.com'}));const http=new HttpEngine(config(),f.fetcher,ORIGIN);
    await http.request(ORIGIN+'/api/users');http.markSensitive(ORIGIN+'/api/users');
    expect((await http.request(ORIGIN+'/api/users?page=2')).ok).toBe(false);expect(f.calls).toHaveLength(1);
  });
  it('caps data API responses at 16 KiB and cancels larger streams',async()=>{
    const f=fake(()=>Response.json({records:'x'.repeat(40000)}));const http=new HttpEngine(config(),f.fetcher,ORIGIN);const d=await http.request(ORIGIN+'/api/users');expect(d.body.length).toBeLessThanOrEqual(16384);expect(d.truncated).toBe(true);
  });
});

describe('Discovery and fingerprints',()=>{
  it('extracts form fields, methods, manifests and scripts from HTML',()=>{
    const r=extractHtml('<script src="/main.js"></script><link rel="manifest" href="/site.webmanifest"><form action="/api/upload" method="post"><input name="photo" type="file"><input name="csrf" type="hidden"></form>',ORIGIN);
    expect(r.scripts).toEqual([ORIGIN+'/main.js']);expect(r.related).toContain(ORIGIN+'/site.webmanifest');expect(r.references[0]).toMatchObject({method:'POST',kind:'upload',fields:['photo','csrf']});
  });
  it('discovers fetch, axios baseURL, XHR, dynamic parameters, WebSockets and chunks',async()=>{
    const r=await analyzeJs(ORIGIN+'/main.js','const base="/api"; const api=axios.create({baseURL:base}); api.get("/users",{params:{limit:3}}); fetch(base+"/orders/"+id,{method:"POST",headers:{"X-Test":"x"},body:JSON.stringify({amount:3})}); const xhr=new XMLHttpRequest();xhr.open("GET","/rest/items");new WebSocket("wss://scanner-fixture.org/socket");import("./lazy.js");');
    expect(r.parser).toBe('ast');expect(r.references).toEqual(expect.arrayContaining([expect.objectContaining({url:ORIGIN+'/api/users',parameters:['limit']}),expect.objectContaining({url:ORIGIN+'/api/orders/{id}',method:'POST',fields:['amount'],expectedHeaders:['X-Test'],dynamic:true}),expect.objectContaining({url:ORIGIN+'/rest/items',source:'js:xhr'})]));expect(r.chunks).toContain('./lazy.js');expect(r.websockets).toContain('wss://scanner-fixture.org/socket');
  });
  it('never invents /graphql just because an operation string exists',async()=>{
    const r=await analyzeJs(ORIGIN+'/main.js','const q=`query User { user { id name } }`;');expect(r.references.some(e=>e.url===ORIGIN+'/graphql')).toBe(false);
  });
  it('does not crawl past the configured maximum depth',async()=>{
    const f=fake(u=>u.pathname==='/robots.txt'||u.pathname==='/sitemap.xml'||u.pathname==='/.well-known/security.txt'?html('missing',404):html(`<html><title>${u.pathname}</title><a href="${u.pathname==='/a'?'/b':'/a'}">another separate page</a></html>`));
    const http=new HttpEngine({...config(),maxDepth:1},f.fetcher,ORIGIN);const root=doc('<html><title>Root</title><a href="/a">alpha independent documents</a></html>');await crawl(http,ORIGIN,profile(root));expect(f.calls.some(c=>new URL(c.url).pathname==='/b')).toBe(false);
  });
  it('distinguishes real 200, login, SPA, JSON soft-404, 401 and 403',()=>{
    const p=profile();expect(classify(doc('<html><title>Products</title>real inventory</html>'),p).kind).toBe('resource');expect(classify(doc('<input type="password">'),p).kind).toBe('login');expect(classify(doc('',401),p).kind).toBe('unauthorized');expect(classify(doc('',403),p).kind).toBe('forbidden');
    const spa=doc('<html><title>SPA</title><div id="root"></div></html>');expect(classify(spa,{root:spa,misses:[spa],login:null,spa:true}).kind).toBe('spa-fallback');
    const miss=doc('{"error":"not_found"}',200,'application/json');expect(classify(miss,{root:p.root,misses:[miss],login:null,spa:false}).kind).toBe('soft-404');
  });
});

describe('Evidence, privacy and disabled capabilities',()=>{
  const candidate={test:'example',title:'Example',category:'test',severity:'high' as const,description:'controlled evidence',reproduction:'GET',recommendation:'fix',discovery:'fixture',testDescription:'baseline and control',signals:[{name:'status changed',observed:true,weight:99}],reproduced:true};
  it('never confirms status, size or content differences without direct semantic evidence',()=>{expect(validate(candidate).finding.status).not.toBe('CONFIRMED');});
  it('requires positive reproduction for CONFIRMED even with direct evidence',()=>{expect(validate({...candidate,signals:[{name:'semantic proof',observed:true,strong:true,weight:95}],reproduced:undefined}).finding.status).toBe('LIKELY');});
  it('discards login and SPA candidates rather than confirming them',()=>{for(const responseKind of ['login','spa-fallback','soft-404','forbidden','unauthorized'] as const)expect(validate({...candidate,responseKind,signals:[{name:'proof',weight:99,observed:true,strong:true}]}).finding.status).toBe('NOT_VULNERABLE');});
  it('masks email, CPF, tokens and credentials and retains only small fingerprinted samples',async()=>{
    const raw='{"email":"joana@empresa.com","cpf":"123.456.789-42","password":"synthetic-password-9876"}';const samples=await detectSensitive(raw,ORIGIN+'/api');expect(samples).toHaveLength(3);expect(samples.find(s=>s.type==='email')?.masked).toBe('jo••••@empresa.com');expect(samples.find(s=>s.type==='CPF')?.masked).toBe('•••.•••.•••-42');expect(samples.every(s=>s.fingerprint.length===64)).toBe(true);expect(JSON.stringify(samples)).not.toContain('synthetic-password-9876');
    expect(JSON.stringify(sanitizeReport({headers:{'set-cookie':'sid=synthetic-session'},url:ORIGIN+'/?token=synthetic-access-token',raw}))).not.toContain('synthetic-access-token');
  });
  it('keeps browser and test credentials off regardless of requested flags',()=>{expect(makeConfig({engines:{BrowserAdapter:true}}).engines.BrowserAdapter).toBe(false);expect(testAccountsAvailable()).toBe(false);expect(makeConfig().enableTestAccounts).toBe(false);});
  it('marks SSRF, IDOR, upload and XXE untested and declares metadata for every module',()=>{
    for(const id of ['ssrf','idor-bola','upload','xxe'])expect(securityModules.find(m=>m.id===id)?.skipReason({} as SecurityContext)).toBeTruthy();
    expect(securityModules.every(m=>m.prerequisites.length>0&&m.evidence.length>0&&m.validation.length>0&&m.confirmation.length>0)).toBe(true);
  });
  it('counts coverage independently: full=1, partial=0.5, skipped=0',()=>{const modules=['executed','partial','skipped','disabled'].map(state=>({state} as ModuleResult));expect(moduleCoverage(modules)).toBe(38);});
  it('separates confirmed configuration weaknesses from confirmed exploitable vulnerabilities',()=>{
    const f=validate({...candidate,category:'Security headers',signals:[{name:'missing header',weight:95,observed:true,strong:true}]}).finding;
    expect(groupOf(f)).toBe('CONFIGURAÇÕES DE SEGURANÇA');
  });
  it('compares detected WordPress versions without turning correlations into exploitation proof',()=>{expect(versionLess('5.3.1','5.3.2')).toBe(true);expect(versionLess('6.4','6.4')).toBe(false);expect(versionLess('6.10','6.4')).toBe(false);});
});

describe('Safe injection controls',()=>{
  function ctx(http:HttpEngine,param='q'):SecurityContext {return {http,profile:profile(),origin:ORIGIN,config:config(),points:[{url:ORIGIN+'/search',param,value:'1',source:'fixture',kind:'query'}]} as SecurityContext;}
  it('keeps harmless HTML reflection at LIKELY without claiming browser execution',async()=>{
    const f=fake(u=>html('<html><title>Search</title>Input: '+(u.searchParams.get('q')??'')+' orchard meadow original stable content</html>'));const http=new HttpEngine(config(),f.fetcher,ORIGIN);
    const m=injectionModules.find(m=>m.id==='xss');const out=await m?.run(ctx(http));expect(out?.findings.some(f=>f.status==='LIKELY')).toBe(true);expect(out?.findings.some(f=>f.status==='CONFIRMED')).toBe(false);
    expect(f.calls.some(c=>/onerror|onload|<script|alert\(/i.test(new URL(c.url).search))).toBe(false);
  });
  it('does not confirm SQL injection from generic size/status changes',async()=>{
    const f=fake(u=>u.searchParams.get('q')?.includes("'")?html('generic failure',500):html('<html><title>Search</title>stable baseline content orchard meadow</html>'));const http=new HttpEngine(config(),f.fetcher,ORIGIN);
    const m=injectionModules.find(m=>m.id==='sqli');const out=await m?.run(ctx(http));expect(out?.findings.some(f=>f.status==='CONFIRMED')).toBe(false);
    expect(f.calls.every(c=>!/UNION|DROP|DELETE|UPDATE|SLEEP|WAITFOR|;/.test(decodeURIComponent(c.url)))).toBe(true);
  });
  it('confirms open redirect only from two controlled Location destinations and never follows them',async()=>{
    const f=fake(u=>new Response(null,{status:302,headers:{location:u.searchParams.get('next')??'/'}}));const http=new HttpEngine(config(),f.fetcher,ORIGIN);
    const m=injectionModules.find(m=>m.id==='open-redirect');const out=await m?.run(ctx(http,'next'));expect(out?.findings[0]?.status).toBe('CONFIRMED');expect(f.calls).toHaveLength(2);expect(f.calls.every(c=>new URL(c.url).origin===ORIGIN)).toBe(true);
  });
});

describe('Integrated bounded scanner',()=>{
  it('builds an endpoint inventory and sanitized TXT without collecting pages of user data',async()=>{
    const f=site();const r=await orchestrate(ORIGIN,{requestBudget:160,maxPages:6,maxScripts:5},f.fetcher);
    expect(r.error).toBeUndefined();expect(r.endpoints).toEqual(expect.arrayContaining([expect.objectContaining({url:ORIGIN+'/api/users',method:'GET',auth:'public'}),expect.objectContaining({url:ORIGIN+'/api/upload',method:'POST'})]));
    expect(r.discovery?.sourceMaps.length).toBe(1);expect(r.scripts).toContain(ORIGIN+'/assets/lazy.js');expect(r.coverage.endpointsFound).toBe(r.endpoints.length);expect(r.coverage.requestsMade).toBeLessThanOrEqual(160);
    expect(f.calls.filter(c=>new URL(c.url).pathname==='/api/users'&&c.method==='GET')).toHaveLength(1);
    const txt=buildReportTxt(r);expect(txt).not.toContain('joana@empresa.com');expect(txt).not.toContain('123.456.789-42');expect(txt).not.toContain('synthetic-secret-value-for-fixture-123');
    expect(f.calls.every(c=>['GET','HEAD','OPTIONS','POST'].includes(c.method))).toBe(true);expect(f.calls.some(c=>/DROP|DELETE|UPDATE|UNION|WAITFOR|SLEEP/i.test(c.body))).toBe(false);expect(r.modules?.find(m=>m.id==='ssrf')?.state).toBe('skipped');
  },60000);
  it('inventories WordPress REST, plugins and advisories without exploiting or invoking POST',async()=>{
    const f=fake(u=>{
      if(u.pathname==='/wp-json/')return Response.json({namespaces:['wp/v2'],routes:{'/wp/v2/users':{endpoints:[{methods:['GET'],args:{per_page:{type:'integer'}}}]}}});
      if(u.pathname==='/wp-json/wp/v2/users')return Response.json([{slug:'author',id:1}]);
      if(u.pathname==='/xmlrpc.php')return new Response('XML-RPC server accepts POST requests only',{status:405});
      return html('<html><title>Not found</title>missing nonexistent resource</html>',404);
    });
    const http=new HttpEngine(config(),f.fetcher,ORIGIN);
    const r=await runWordPress(http,ORIGIN,profile(),[{name:'WordPress',category:'cms',confidence:99,evidence:['fixture'],version:'6.2'}],['<script src="/wp-content/plugins/contact-form-7/main.js?ver=5.3.1"></script>'],[]);
    expect(r.references).toEqual(expect.arrayContaining([expect.objectContaining({url:ORIGIN+'/wp-json/wp/v2/users',method:'GET',parameters:['per_page']})]));
    expect(r.inventory.plugins).toEqual(expect.arrayContaining([expect.objectContaining({name:'contact-form-7',version:'5.3.1'})]));
    expect(r.inventory.advisories.some(a=>a.id==='CVE-2020-35489')).toBe(true);
    expect(r.findings.filter(f=>f.test.startsWith('wp_advisory')).every(f=>f.status!=='CONFIRMED')).toBe(true);
    expect(f.calls.every(c=>c.method==='GET')).toBe(true);
  });
  it('preserves discovery but suppresses findings when the validator is disabled',async()=>{
    const f=site();const r=await orchestrate(ORIGIN,{requestBudget:70,maxPages:2,maxScripts:2,engines:{EvidenceValidator:false}},f.fetcher);expect(r.endpoints.length).toBeGreaterThan(0);expect(r.findings.every(f=>f.status==='NOT_TESTED')).toBe(true);expect(r.counts.CONFIRMED).toBe(0);
  },60000);
});
