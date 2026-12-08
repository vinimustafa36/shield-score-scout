import { useState } from 'react';
import { ChevronDown, Database, KeyRound, Link2, LockKeyhole, Users } from 'lucide-react';
import { Button } from '@/components/ui/button';
import type { ScanReport } from '@/lib/scanner-types';
import { EXPOSURE_GROUPS, summarizeExposure, type ExposureGroupId, type ExposureItem } from '@/lib/exposure-summary';

const ICONS = { users: Users, credentials: KeyRound, database: Database, integrations: Link2 };
const STATUS = { CONFIRMED: 'Confirmado', LIKELY: 'Provável', SUSPICIOUS: 'Suspeito', PROTECTED: 'Protegido', NOT_FOUND: 'Não encontrado', NOT_VULNERABLE: 'Descartado', ERROR: 'Erro', NOT_TESTED: 'Não testado' };
export function ExposurePanel({ report }: { report: ScanReport }) {
  const [active, setActive] = useState<ExposureGroupId>('users');
  const items = summarizeExposure(report);
  const group = EXPOSURE_GROUPS.find(g => g.id === active) ?? EXPOSURE_GROUPS[0];
  const selected = items.filter(item => item.group === active);
  return <section aria-labelledby="exposure-title" className="space-y-5 border-y py-6">
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div><p className="mb-2 font-mono text-xs text-primary">EVIDÊNCIAS PARA O RESPONSÁVEL</p><h2 id="exposure-title" className="text-xl font-bold">Informações identificadas na análise</h2></div>
      <span className="inline-flex items-center gap-2 text-xs text-safe"><LockKeyhole className="h-4 w-4" />Campos identificados; valores privados omitidos</span>
    </div>
    <div role="group" aria-label="Categorias de informações" className="grid grid-cols-2 gap-2 lg:grid-cols-4">
      {EXPOSURE_GROUPS.map(g => { const Icon = ICONS[g.id]; const count = items.filter(item => item.group === g.id).length;
        return <Button key={g.id} variant="outline" aria-pressed={active === g.id} onClick={() => setActive(g.id)} className={`h-auto min-h-24 min-w-0 flex-col items-start gap-2 whitespace-normal p-3 text-left ${active === g.id ? 'border-primary bg-primary/10 text-primary' : 'text-muted-foreground'}`}>
          <span className="flex w-full items-center justify-between"><Icon className="h-5 w-5 shrink-0" /><span className="font-mono text-xl">{count}</span></span><span className="break-words text-xs">{g.title}</span>
        </Button>;
      })}
    </div>
    <div className="space-y-3" aria-live="polite">
      <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="font-semibold">{group.title}</h3><span className="font-mono text-xs text-muted-foreground">{selected.length} evidência(s)</span></div>
      <p className="text-xs leading-relaxed text-muted-foreground">{group.limitation}</p>
      {selected.length ? <div className="divide-y">{selected.map(item => <ExposureDetail key={item.id} item={item} />)}</div> : <p className="border-t py-5 text-sm text-muted-foreground">{group.empty}</p>}
    </div>
  </section>;
}
function ExposureDetail({ item }: { item: ExposureItem }) {
  const [open, setOpen] = useState(false);
  return <article className="py-3">
    <Button variant="ghost" aria-expanded={open} onClick={() => setOpen(value => !value)} className="h-auto w-full min-w-0 flex-wrap justify-start gap-3 whitespace-normal px-0 py-2 text-left">
      <span className="min-w-0 flex-1"><span className="block text-sm font-medium">{item.title}</span><span className="mt-1 block break-all font-mono text-xs text-muted-foreground">{item.location}</span></span>
      <span className={`text-xs ${item.kind === 'reference' ? 'text-info' : 'text-medium'}`}>{item.kind === 'reference' ? 'Referência · não é acesso' : item.status ? STATUS[item.status] : 'Indicador'}{item.confidence !== null ? ` · ${item.confidence}%` : ''}</span>
      <ChevronDown className={`h-4 w-4 shrink-0 transition-transform ${open ? 'rotate-180' : ''}`} />
    </Button>
    {open && <div className="space-y-4 border-l-2 border-primary/40 pl-4 pt-3 text-sm">
      <dl className="grid gap-4 sm:grid-cols-2">
        <Field title="Tipos identificados" value={item.categories.join(', ')} /><Field title="Valores reais" value="Não exibidos; confira somente no sistema de origem" />
        <Field title="Campos para verificar" value={item.fields.length ? item.fields.join(', ') : 'Nome do campo não identificado; revise o esquema deste endpoint'} />
        <Field title="Método observado" value={item.method} /><Field title="Condição de acesso" value={item.authentication} />
        <Field title="Confiança" value={item.confidence === null ? 'Não atribuída' : `${item.confidence}%`} />
        <Field title="Identificadores de evidência" value={item.evidenceIds.length ? item.evidenceIds.join('\n') : 'Não registrados'} />
      </dl>
      <p className="text-xs leading-relaxed text-muted-foreground">{item.validation}</p>
      <div><p className="mb-1 text-xs font-semibold text-primary">Validação e correção pelo responsável</p><p className="text-xs leading-relaxed">{item.recommendation}</p></div>
    </div>}
  </article>;
}
function Field({ title, value }: { title: string; value: string }) {
  return <div className="min-w-0"><dt className="mb-1 text-xs text-muted-foreground">{title}</dt><dd className="whitespace-pre-wrap break-all font-mono text-xs">{value}</dd></div>;
}