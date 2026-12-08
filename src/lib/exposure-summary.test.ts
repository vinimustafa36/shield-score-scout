// @vitest-environment node
import { describe, expect, it } from 'vitest';
import { summarizeExposure } from './exposure-summary';
import type { Finding, ScanReport } from './scanner-types';

function report(findings: Finding[] = []): ScanReport {
  return { target:'https://fixture.example',scannedAt:'2026-12-07T18:15:00Z',durationMs:1,baseline:null,notFoundBaseline:null,spaFallbackDetected:false,discoveredEndpoints:[],findings,score:100,
    counts:{CONFIRMED:0,LIKELY:0,SUSPICIOUS:0,PROTECTED:0,NOT_FOUND:0,NOT_VULNERABLE:0,ERROR:0,NOT_TESTED:0},technologies:[],pages:[],scripts:[],endpoints:[],secrets:[],
    coverage:{pagesCrawled:0,scriptsAnalyzed:0,endpointsFound:0,endpointsTested:0,requestsMade:0,requestBudget:20,testsExecuted:0,testsSkipped:0,falsePositivesDiscarded:0,coverageScore:0,notes:[]},
    fingerprints:{notFound:null,spaFallback:false,loginFingerprint:null,edgeChallenge:null} };
}
function finding(override: Partial<Finding> = {}): Finding {
  return {test:'privacy',title:'Dados identificados',category:'API',severity:'high',status:'LIKELY',confidence:70,description:'Requer validação',reproduction:'GET',recommendation:'Restrinja campos privados',url:'https://fixture.example/api/users',method:'GET',evidence:{privacy_proof:{categories:['email','credencial'],fields:['email','password'],location:'https://fixture.example/api/users',method:'GET',authentication:'sem Cookie ou Authorization',evidence_ids:['a'.repeat(64)],values:'synthetic-secret-never-show'}},...override};
}
describe('Owner-facing exposure projection', () => {
  it('groups personal data and credentials without projecting private values', () => {
    const items=summarizeExposure(report([finding()]));
    expect(items.map(item=>item.group)).toEqual(['users','credentials']);
    expect(items[0]?.confidence).toBe(70);
    expect(items[0]?.authentication).toBe('sem Cookie ou Authorization');
    expect(items[0]?.fields).toEqual(['email', 'password']);
    expect(JSON.stringify(items)).not.toContain('synthetic-secret-never-show');
  });
  it('does not invent exposures for empty results or rejected/protected findings', () => {
    expect(summarizeExposure(report())).toEqual([]);
    for(const status of ['NOT_VULNERABLE','PROTECTED','NOT_TESTED','ERROR'] as const) expect(summarizeExposure(report([finding({status})]))).toEqual([]);
  });
  it('deduplicates samples and findings by category and location', () => {
    const r=report([finding()]);
    r.secrets=[{type:'email',location:'https://fixture.example/api/users',masked:'private-email@example.org',context:'sensitive'}, {type:'credencial',location:'https://fixture.example/api/users',masked:'private-password',context:'sensitive'}];
    const items=summarizeExposure(r);
    expect(items).toHaveLength(2);
    expect(items.find(item=>item.group==='users')?.status).toBe('LIKELY');
    expect(JSON.stringify(items)).not.toContain('private-password');
    expect(JSON.stringify(items)).not.toContain('private-email');
  });
  it('keeps SQL and config artifacts as references rather than claiming database access', () => {
    const items=summarizeExposure(report([finding({category:'SQLi',title:'Possível SQLi',evidence:{}})]));
    expect(items).toHaveLength(1);
    expect(items[0]?.group).toBe('database');
    expect(items[0]?.kind).toBe('reference');
    expect(items[0]?.status).toBe('LIKELY');
  });
  it('external app URLs remain references with no authentication or confidence asserted', () => {
    const r=report();
    r.endpoints=[{url:'https://payments.example/api?token=private-value',path:'/api',method:'POST',source:'js:fetch',kind:'payment',parameters:['token'],fields:[],expectedHeaders:[],dynamic:false,external:true,status:0,contentType:'',bytes:0,methodsAllowed:[],auth:'unknown',corsAllowOrigin:null,corsAllowCredentials:null,corsReflectsOrigin:false,dataHints:[],tested:false}];
    const items=summarizeExposure(r);
    expect(items[0]?.kind).toBe('reference');
    expect(items[0]?.authentication).toBe('Não testada');
    expect(items[0]?.status).toBeNull();
    expect(items[0]?.confidence).toBeNull();
    expect(items[0]?.location).not.toContain('private-value');
  });
});