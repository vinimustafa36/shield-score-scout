import { useState } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import type { ScanReport } from '@/lib/scanner-types';
import type { ModuleResult } from '@/lib/sentinel/types';

const STATE:Record<ModuleResult['state'],string>={executed:'Executado',partial:'Parcial',skipped:'Não executado',disabled:'Desativado',error:'Erro'};
export function ModuleInventory({report}:{report:ScanReport}) {
  if(!report.modules?.length)return null;
  return <section className="space-y-4 border-t pt-6">
    <h2 className="font-mono text-sm text-primary">// módulos e validação</h2>
    <div className="grid gap-x-6 md:grid-cols-2">{report.modules.map(m=><details key={m.id} className="border-b py-3">
      <summary className="cursor-pointer text-sm"><span className="font-mono break-words">{m.id}</span><span className={`ml-2 text-xs ${m.state==='executed'?'text-safe':m.state==='partial'?'text-medium':'text-muted-foreground'}`}>{STATE[m.state]}</span></summary>
      <div className="mt-3 space-y-2 text-xs text-muted-foreground"><p>{m.reason}</p><p>Requisições: {m.requests} · Confiança dos achados: {m.confidence}%</p><p>Pré-requisitos: {m.prerequisites.join('; ')||'—'}</p><p>Métodos permitidos: {m.requestsAllowed.join(', ')||'Somente análise passiva'}</p><p>Evidência: {m.evidence}</p><p>Validação: {m.validation}</p><p>Confirmação: {m.confirmation}</p></div>
    </details>)}</div>
    {!!report.engines?.length&&<details className="border-b py-3"><summary className="cursor-pointer font-mono text-sm">Engines ({report.engines.length})</summary><div className="mt-3 grid gap-2 text-xs md:grid-cols-2">{report.engines.map(e=><div key={e.id}><span className="font-mono">{e.id}</span> · {STATE[e.state]}<p className="text-muted-foreground">{e.reason}</p></div>)}</div></details>}
  </section>;
}
export function EndpointInventory({report}:{report:ScanReport}) {
  const [filter,setFilter]=useState(''),[page,setPage]=useState(0);
  const matches=report.endpoints.filter(e=>(e.path+' '+e.method+' '+e.kind+' '+e.source+' '+e.parameters.join(' ')).toLowerCase().includes(filter.toLowerCase()));
  const pages=Math.max(1,Math.ceil(matches.length/20));const current=Math.min(page,pages-1);
  return <section className="space-y-4 border-t pt-6">
    <div className="flex flex-wrap items-center justify-between gap-3"><h2 className="font-mono text-sm text-primary">// inventário de endpoints ({report.endpoints.length})</h2><input aria-label="Filtrar endpoints" value={filter} onChange={e=>{setFilter(e.target.value);setPage(0);}} placeholder="URL, método, parâmetro…" className="w-full rounded-md border bg-background px-3 py-2 text-sm sm:w-64" /></div>
    {!matches.length?<p className="text-sm text-muted-foreground">{report.endpoints.length?'Nenhuma correspondência.':'Nenhum endpoint identificado nas fontes públicas examinadas.'}</p>:<div className="divide-y">{matches.slice(current*20,current*20+20).map(e=><details key={e.method+' '+e.url} className="py-3">
      <summary className="cursor-pointer text-sm"><span className="mr-2 font-mono text-primary">{e.method}</span><span className="break-all font-mono">{e.path}</span><span className="ml-2 text-xs text-muted-foreground">{e.external?'Externo · inventário apenas':e.tested?`${e.status||'erro'} · ${e.auth}`:e.dynamic?'Dinâmico · não testado':'Não testado'}</span></summary>
      <dl className="mt-3 grid gap-2 break-words text-xs md:grid-cols-2"><div><dt className="text-muted-foreground">Arquivos / páginas de origem</dt><dd className="break-all">{e.locations?.join(" · ")||"—"}</dd></div><div><dt className="text-muted-foreground">Categoria / origem</dt><dd>{e.kind} · {e.source}</dd></div><div><dt className="text-muted-foreground">Tipo de resposta</dt><dd>{e.responseKind??'—'} · {e.contentType||'—'}</dd></div><div><dt className="text-muted-foreground">Parâmetros / campos</dt><dd>{e.parameters.join(', ')||'—'} / {e.fields.join(', ')||'—'}</dd></div><div><dt className="text-muted-foreground">Cabeçalhos esperados</dt><dd>{e.expectedHeaders.join(', ')||'—'}</dd></div><div><dt className="text-muted-foreground">Métodos anunciados</dt><dd>{e.methodsAllowed.join(', ')||'—'}</dd></div><div><dt className="text-muted-foreground">Tecnologia</dt><dd>{e.technology?.join(', ')||'—'}</dd></div></dl>
      {(e.requestSchema||e.responseSchema)&&<pre className="mt-3 overflow-auto bg-muted p-3 text-xs">{JSON.stringify({request:e.requestSchema??null,response:e.responseSchema??null},null,2)}</pre>}
      {!!e.dataHints.length&&<p className="mt-2 text-xs text-muted-foreground">{e.dataHints.join(' · ')}</p>}
    </details>)}</div>}
    {pages>1&&<div className="flex items-center justify-end gap-3"><Button variant="outline" size="icon" aria-label="Página anterior" disabled={current===0} onClick={()=>setPage(current-1)}><ChevronLeft /></Button><span className="text-xs">{current+1}/{pages}</span><Button variant="outline" size="icon" aria-label="Próxima página" disabled={current===pages-1} onClick={()=>setPage(current+1)}><ChevronRight /></Button></div>}
    {!!report.wordpress&&<details className="border-t pt-4"><summary className="cursor-pointer font-mono text-sm">WordPress · {report.wordpress.coreVersion??'versão desconhecida'}</summary><p className="mt-3 text-xs text-muted-foreground">{report.wordpress.advisoryStatus}</p><pre className="mt-3 max-h-64 overflow-auto bg-muted p-3 text-xs">{JSON.stringify({plugins:report.wordpress.plugins,themes:report.wordpress.themes,advisories:report.wordpress.advisories},null,2)}</pre></details>}
    {!!report.discovery&&<details className="border-t pt-4"><summary className="cursor-pointer font-mono text-sm">Manifests, rotas, GraphQL e WebSockets</summary><pre className="mt-3 max-h-80 overflow-auto bg-muted p-3 text-xs">{JSON.stringify(report.discovery,null,2)}</pre></details>}
  </section>;
}
