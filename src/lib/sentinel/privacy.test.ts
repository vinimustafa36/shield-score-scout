// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { detectSensitive, fingerprint, redact, sanitizeReport } from './sensitive-data';
import { HttpEngine } from './http-engine.server';
import { makeConfig } from './types';
import { orchestrate } from './orchestrator.server';
import { buildReportTxt } from '../report-txt';

const ORIGIN = 'https://privacy-fixture.org';
describe('Value-free privacy evidence', () => {
  it('omits the entire email including its domain, CPF suffix and secret prefix', async () => {
    const samples = await detectSensitive('{"email":"joana@empresa.com","cpf":"123.456.789-42","access_token":"synthetic-private-token-123"}', ORIGIN+'/api');
    expect(samples.every(sample => sample.masked === '[omitido]')).toBe(true);
    expect(samples.find(sample => sample.type === 'email')?.fields).toEqual(['email']);
    expect(samples.find(sample => sample.type === 'token')?.fields).toEqual(['access_token']);
    const encoded = JSON.stringify(samples);
    for (const fragment of ['joana', 'empresa.com', '789-42', 'synthetic-private-token']) expect(encoded).not.toContain(fragment);
  });
  it('classifies nested numeric and short sensitive fields without retaining values', async () => {
    const raw = JSON.stringify({ data: [{ cpf: 12345678942, diagnosis: 'Teste fictício', password: 'abc', full_name: 'Pessoa Fictícia', address_line1: 'Rua Sintética 123' }] });
    const samples = await detectSensitive(raw, ORIGIN+'/api');
    expect(samples.map(sample => sample.type)).toEqual(expect.arrayContaining(['CPF', 'dados médicos', 'credencial', 'dados de usuários', 'endereço']));
    for (const secret of ['12345678942', 'Teste fictício', 'abc', 'Pessoa Fictícia', 'Rua Sintética']) expect(JSON.stringify(samples)).not.toContain(secret);
  });
  it('inspects only the first record per array rather than extracting datasets', async () => {
    const samples = await detectSensitive(JSON.stringify({ records: [{ status: 'public' }, { diagnosis: 'Not sampled' }] }), ORIGIN+'/api');
    expect(samples).toEqual([]);
  });
  it('uses non-repeatable keyed fingerprints instead of recoverable unsalted hashes', async () => {
    const a = await fingerprint('12345678942'), b = await fingerprint('12345678942');
    expect(a).toMatch(/^[a-f0-9]{64}$/);
    expect(b).not.toBe(a);
    const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('12345678942')))).map(v=>v.toString(16).padStart(2,'0')).join('');
    expect(a).not.toBe(hash);
  });
  it('sanitizes numeric secrets, short credentials, raw bodies and URL query values', () => {
    const output = JSON.stringify(sanitizeReport({ password:'abc', cpf:12345678942, body:'Pessoa Fictícia', url:ORIGIN+'/?id=123&token=short', schema:{password:'string'}, snippet:'DB_PASSWORD=abc\n"full_name":"Pessoa Fictícia"' }));
    for (const secret of ['abc', '12345678942', 'Pessoa Fictícia', '=123', '=short']) expect(output).not.toContain(secret);
    expect(sanitizeReport({schema:{password:'string'}})).toEqual({schema:{password:'string'}});
    expect(sanitizeReport({bodyHash:'unsalted-content-hash',hash:'unsalted-value-hash'})).toEqual({bodyHash:'[omitido]',hash:'[omitido]'});
    expect(redact(ORIGIN+'/users/joana%40empresa.com')).not.toContain('empresa.com');
  });
  it('blocks pagination immediately after a sensitive response, before later analysis phases', async () => {
    const calls:string[]=[];
    const transport:typeof fetch = async input => {
      const u = new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url);
      if(u.hostname==='cloudflare-dns.com') return Response.json({Answer:[{type:1,data:'93.184.216.34'}]});
      calls.push(u.href); return Response.json({email:'synthetic@example.org'});
    };
    const http = new HttpEngine({...makeConfig(),intervalMs:0},transport,ORIGIN);
    expect((await http.request(ORIGIN+'/api/users')).ok).toBe(true);
    expect((await http.request(ORIGIN+'/api/users?page=2')).ok).toBe(false);
    expect(calls).toEqual([ORIGIN+'/api/users']);
  });
  it('produces value-free API evidence and TXT without claiming a confirmed privacy violation', async () => {
    const calls:{path:string;method:string}[]=[];
    const transport:typeof fetch = async (input,init={}) => {
      const u = new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url);
      if(u.hostname==='cloudflare-dns.com')return Response.json({Answer:[{type:1,data:'93.184.216.34'}]});
      calls.push({path:u.pathname,method:init.method??'GET'});
      if(init.method==='OPTIONS')return new Response(null,{status:204});
      if(u.pathname==='/')return new Response('<html><title>Privacy fixture</title><script>fetch("/api/users", {method:"GET"});</script></html>',{headers:{'content-type':'text/html'}});
      if(u.pathname==='/api/users')return Response.json([{email:'joana@empresa.com',cpf:12345678942,password:'abc'}]);
      return new Response('<html><title>Not found</title>missing nonexistent resource</html>',{status:404,headers:{'content-type':'text/html'}});
    };
    const report=await orchestrate(ORIGIN,{requestBudget:70,maxPages:2,maxScripts:2},transport);
    expect(report.error).toBeUndefined();
    const finding=report.findings.find(f=>f.url===ORIGIN+'/api/users'&&f.evidence['privacy_proof']);
    expect(finding).toBeDefined();
    expect(finding?.status).not.toBe('CONFIRMED');
    const proof=finding?.evidence['privacy_proof'] as Record<string,unknown> | undefined;
    expect(proof?.['authentication']).toBe('sem Cookie ou Authorization');
    expect(proof?.['categories']).toEqual(expect.arrayContaining(['email','CPF','credencial']));
    expect(proof?.['fields']).toEqual(expect.arrayContaining(['email','cpf','password']));
    for(const output of [JSON.stringify(report),buildReportTxt(report)])for(const secret of ['joana@empresa.com','empresa.com','12345678942','"abc"'])expect(output).not.toContain(secret);
    expect(buildReportTxt(report)).toContain('campos para verificar: email');
    expect(calls.filter(c=>c.path==='/api/users'&&c.method==='GET')).toHaveLength(1);
  },60000);
});