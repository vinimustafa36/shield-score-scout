import type { Finding, FindingStatus, Severity } from '../scanner-types';
import type { ModuleResult } from './types';
export const severityWeight:Record<Severity,number>={critical:30,high:18,medium:9,low:4,info:0};
export function riskScore(findings:Finding[]):number {
  const grouped=new Map<string,number>();
  for(const f of findings) {
    const factor=f.status==='CONFIRMED'?1:f.status==='LIKELY'?0.5:f.status==='SUSPICIOUS'?0.15:0;
    const penalty=severityWeight[f.severity]*factor;
    // Repeated endpoint symptoms of one category cannot swamp the score.
    grouped.set(f.category,Math.max(grouped.get(f.category)??0,penalty));
  }
  return Math.max(0,Math.round(100-[...grouped.values()].reduce((a,b)=>a+b,0)));
}
export function moduleCoverage(modules:ModuleResult[]):number {
  if(!modules.length)return 0;
  return Math.round(100*modules.reduce((a,m)=>a+(m.state==='executed'?1:m.state==='partial'?0.5:0),0)/modules.length);
}
export function countFindings(findings:Finding[]):Record<FindingStatus,number> {
  const counts:Record<FindingStatus,number>={CONFIRMED:0,LIKELY:0,SUSPICIOUS:0,PROTECTED:0,NOT_FOUND:0,NOT_VULNERABLE:0,ERROR:0,NOT_TESTED:0};
  for(const f of findings)counts[f.status]++;
  return counts;
}
