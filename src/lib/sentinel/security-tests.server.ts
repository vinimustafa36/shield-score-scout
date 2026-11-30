import type { Finding } from '../scanner-types';
import type { ModuleResult } from './types';
import type { SecurityContext } from './security-types';
import { notRun } from './evidence-validator.server';
import { injectionModules } from './tests/injection.server';
import { passiveModules } from './tests/passive.server';
export const securityModules=[...passiveModules,...injectionModules];
export async function runSecurityTests(ctx:SecurityContext, disabled:string[]=[]):Promise<{findings:Finding[];modules:ModuleResult[];falsePositives:number}> {
  const findings:Finding[]=[], modules:ModuleResult[]=[];let falsePositives=0;
  for(const m of securityModules) {
    const start=ctx.http.stats.requests; const active=injectionModules.includes(m);
    const blocked=disabled.includes(m.id)||!ctx.config.engines.SecurityTestEngine;
    const why=blocked?'desativado nesta varredura':m.skipReason(ctx)??(active&&!ctx.http.canAfford(m.id==='sqli'?7:3)?'orçamento ou tempo insuficiente para baseline e controle':null);
    let state:ModuleResult['state']=blocked?'disabled':'skipped', reason=why??'',confidence=0;
    if(why) findings.push(notRun(m.id,m.title,m.title,m.severity,why));
    else {
      try {
        const out=await (active?ctx.http.capped(m.id==='sqli'?9:6,()=>m.run({...ctx,points:ctx.points.slice(0,1)})):m.run(ctx));
        findings.push(...out.findings);falsePositives+=out.falsePositives??0;
        state=out.state??'executed'; reason=out.reason??'inspeção concluída no escopo observado';
        if(active){state='partial';reason='Teste HTTP limitado ao parâmetro de maior prioridade; não equivale a auditoria de todos os parâmetros.';if(ctx.http.stats.requests===start){state='skipped';reason='nenhum controle pôde ser enviado dentro do orçamento';findings.push(notRun(m.id,m.title,m.title,m.severity,reason));}}
        confidence=Math.max(0,...out.findings.map(f=>f.confidence));
      }catch {state='error';reason='falha isolada no módulo; não considerado coberto'; findings.push(notRun(m.id,m.title,m.title,m.severity,reason));}
    }
    modules.push({id:m.id,state,reason,prerequisites:m.prerequisites,requestsAllowed:m.requestsAllowed,evidence:m.evidence,validation:m.validation,confirmation:m.confirmation,severity:m.severity,confidence,requests:ctx.http.stats.requests-start});
  }
  return {findings,modules,falsePositives};
}
