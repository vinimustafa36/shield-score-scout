import { createFileRoute } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { ChevronDown, Download, Radar, ShieldAlert, ShieldCheck, Loader2 } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { EndpointInventory, ModuleInventory } from "@/components/scan-inventory";
import { ExposurePanel } from '@/components/exposure-panel';
import { ENGINE_IDS, type EngineId, type ScanOptions } from "@/lib/sentinel/types";
import { scanTarget } from "@/lib/scanner.functions";
import { downloadReportTxt } from "@/lib/report-txt";
import type { Finding, FindingStatus, ScanReport, Severity } from "@/lib/scanner-types";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Sentinela — Scanner de vulnerabilidades web" },
      {
        name: "description",
        content:
          "Analise sites autorizados: arquivos expostos, cabeçalhos, CORS, cookies, painéis admin e endpoints, com evidência e confiança.",
      },
      { property: "og:title", content: "Sentinela — Scanner de vulnerabilidades web" },
      {
        property: "og:description",
        content: "Varredura de sites autorizados com evidências técnicas e valores sensíveis integralmente omitidos.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: Index,
});

const STATUS_STYLE: Record<FindingStatus, string> = {
  CONFIRMED: "bg-critical/15 text-critical border-critical/40",
  LIKELY: "bg-high/15 text-high border-high/40",
  SUSPICIOUS: "bg-medium/15 text-medium border-medium/40",
  PROTECTED: "bg-safe/10 text-safe border-safe/30",
  NOT_VULNERABLE: "bg-safe/10 text-safe border-safe/30",
  NOT_FOUND: "bg-muted text-muted-foreground border-border",
  ERROR: "bg-destructive/10 text-destructive border-destructive/30",
  NOT_TESTED: "bg-muted text-muted-foreground border-border",
};

const SEV_STYLE: Record<Severity, string> = {
  critical: "text-critical",
  high: "text-high",
  medium: "text-medium",
  low: "text-low",
  info: "text-info",
};

const LAYERS = [
  "DNS / HTTPS",
  "HTTP headers",
  "GET inicial + baseline 404",
  "Descoberta de JS e endpoints",
  "Testes de segurança",
  "Filtro de falso positivo",
];

function Index() {
  const scan = useServerFn(scanTarget);
  const [target, setTarget] = useState("");
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showSafe, setShowSafe] = useState(false);
  const [options, setOptions] = useState<ScanOptions>({});

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!target.trim()) return;
    setLoading(true);
    setError(null);
    setReport(null);
    try {
      const r = JSON.parse(await scan({ data: { target, options } })) as ScanReport;
      if (r.error) setError(r.error);
      setReport(r);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Falha na varredura");
    } finally {
      setLoading(false);
    }
  }

  const issues = report?.findings.filter((f) =>
    ["CONFIRMED", "LIKELY", "SUSPICIOUS", "ERROR"].includes(f.status),
  );
  const safe = report?.findings.filter(
    (f) => !["CONFIRMED", "LIKELY", "SUSPICIOUS", "ERROR"].includes(f.status),
  );

  return (
    <main className="mx-auto max-w-5xl px-5 py-12">
      <header className="mb-10 flex items-center gap-3">
        <Radar className="h-7 w-7 text-primary" />
        <span className="font-mono text-sm tracking-widest text-primary">SENTINELA://scanner</span>
      </header>

      <h1 className="text-4xl font-bold leading-tight md:text-6xl">
        Encontre vulnerabilidades <span className="text-primary">reais</span>,
        <br /> não falsos positivos.
      </h1>
      <p className="mt-4 max-w-2xl text-muted-foreground">
        Cada achado vem com evidência técnica, forma de reprodução e nível de confiança. Respostas
        de login e fallback de SPA são filtradas automaticamente.
      </p>

      <form onSubmit={onSubmit} className="mt-8 flex flex-col gap-3 md:flex-row">
        <div className="glow flex flex-1 items-center rounded-md bg-card px-4 font-mono">
          <span className="text-primary">$&nbsp;scan&nbsp;</span>
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="https://exemplo.com"
            className="w-full bg-transparent py-4 outline-none placeholder:text-muted-foreground"
            disabled={loading}
          />
        </div>
        <Button
          type="submit"
          disabled={loading}
          className="h-auto inline-flex items-center justify-center gap-2 rounded-md bg-primary px-8 py-4 font-mono font-semibold text-primary-foreground transition hover:opacity-90 disabled:opacity-60"
        >
          {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Radar className="h-4 w-4" />}
          {loading ? "Escaneando…" : "Escanear"}
        </Button>
      </form>
      <p className="mt-2 font-mono text-xs text-muted-foreground">
        Use apenas em sites que você tem autorização para testar.
      </p>

      <ScanSettings options={options} setOptions={setOptions} disabled={loading} />

      {loading && (
        <section className="mt-10 rounded-md border bg-card p-6 font-mono text-sm">
          <div className="relative mb-5 h-1 overflow-hidden rounded bg-muted">
            <div className="animate-scanline absolute inset-y-0 w-1/3 bg-primary" />
          </div>
          {LAYERS.map((l) => (
            <div key={l} className="text-muted-foreground">
              <span className="text-primary">▸</span> {l}
            </div>
          ))}
        </section>
      )}

      {error && (
        <div className="mt-8 rounded-md border border-destructive/40 bg-destructive/10 p-4 font-mono text-sm text-destructive">
          {error}
        </div>
      )}

      {report && !report.error && (
        <section className="mt-12 space-y-8">
          <Button
            variant="outline"
            onClick={() => downloadReportTxt(report)}
            className="inline-flex items-center gap-2 rounded-md border border-primary/50 px-5 py-3 font-mono text-sm text-primary transition hover:bg-primary/10"
          >
            <Download className="h-4 w-4" /> Baixar relatório completo (.txt)
          </Button>
          <div className="flex flex-wrap items-center gap-2 border-y py-4 text-sm text-safe">
            <ShieldCheck className="h-4 w-4 shrink-0" />
            <span>Valores sensíveis integralmente omitidos</span>
            <span className="text-xs text-muted-foreground">{report.findings.filter(f=>f.evidence['privacy_proof']).length} achado(s) com prova sem valores privados</span>
          </div>
          <ExposurePanel report={report} />
          <Surface report={report} />
          <div className="grid gap-4 md:grid-cols-4">
            <div className="rounded-md border bg-card p-5 md:col-span-1">
              <div className="font-mono text-xs text-muted-foreground">SECURITY SCORE</div>
              <div
                className={`text-5xl font-bold ${report.score >= 80 ? "text-safe" : report.score >= 50 ? "text-medium" : "text-critical"}`}
              >
                {report.engines?.some(e=>e.id==="RiskEngine"&&e.state==="disabled")?"—":report.score}
              </div>
              <div className="font-mono text-xs text-muted-foreground">
                {(report.durationMs / 1000).toFixed(1)}s
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2 rounded-md border bg-card p-5 font-mono text-xs md:col-span-3 md:grid-cols-4">
              {(Object.keys(report.counts) as FindingStatus[]).map((s) => (
                <div key={s} className={`rounded border px-2 py-2 ${STATUS_STYLE[s]}`}>
                  <div className="text-lg font-semibold">{report.counts[s]}</div>
                  {s}
                </div>
              ))}
            </div>
          </div>

          {report.baseline && (
            <div className="rounded-md border bg-card p-5 font-mono text-xs">
              <div className="mb-3 text-sm text-primary">// normalização HTTP</div>
              <div className="grid gap-x-6 gap-y-1 md:grid-cols-2">
                <Row k="final_url" v={report.baseline.finalUrl} />
                <Row k="status" v={String(report.baseline.status)} />
                <Row k="content_type" v={report.baseline.contentType} />
                <Row k="server" v={report.baseline.server ?? "—"} />
                <Row k="title" v={report.baseline.htmlTitle ?? "—"} />
                <Row k="bytes" v={String(report.baseline.receivedBytes)} />
                <Row k="hash" v={report.baseline.bodyHash} />
                <Row k="redirects" v={String(report.baseline.redirectChain.length)} />
                <Row k="technology" v={report.baseline.technology.join(", ") || "—"} />
                <Row k="spa_fallback" v={report.spaFallbackDetected ? "sim (soft-404)" : "não"} />
              </div>
            </div>
          )}

          <div>
            <h2 className="mb-3 h-auto max-w-full flex-wrap whitespace-normal justify-start items-center gap-2 text-left text-lg font-bold">
              <ShieldAlert className="h-5 w-5 text-critical" /> Achados ({issues?.length ?? 0})
            </h2>
            {issues?.length === 0 && (
              <p className="text-muted-foreground">Nenhum problema confirmado ou suspeito.</p>
            )}
            <div className="space-y-2">
              {issues?.map((f) => <FindingCard key={f.test} f={f} />)}
            </div>
          </div>

          <div>
            <Button
              variant="ghost"
              onClick={() => setShowSafe((v) => !v)}
              className="mb-3 h-auto max-w-full flex-wrap whitespace-normal justify-start items-center gap-2 text-left text-lg font-bold"
            >
              <ShieldCheck className="h-5 w-5 text-safe" /> Protegidos e testes não realizados (
              {safe?.length ?? 0})
              <ChevronDown className={`h-4 w-4 transition ${showSafe ? "rotate-180" : ""}`} />
            </Button>
            {showSafe && (
              <div className="space-y-2">{safe?.map((f) => <FindingCard key={f.test} f={f} />)}</div>
            )}
          </div>

          <EndpointInventory report={report} />
          <ModuleInventory report={report} />
        </section>
      )}
    </main>
  );
}

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="px-3 py-2">
      <div className="text-lg font-semibold">{value}</div>
      <div className="text-muted-foreground">{label}</div>
    </div>
  );
}

function Surface({ report }: { report: ScanReport }) {
  const c = report.coverage;
  if (!c) return null;
  return (
    <div className="space-y-4">
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-md border bg-card p-5">
          <div className="font-mono text-xs text-muted-foreground">COVERAGE SCORE</div>
          <div className="text-5xl font-bold text-primary">{c.coverageScore}%</div>
          <p className="mt-1 text-xs text-muted-foreground">
            Cobertura dos módulos: completo = 1, parcial = 0,5. Não representa todo o site.
          </p>
        </div>
        <div className="grid grid-cols-2 gap-2 border-y py-5 font-mono text-xs sm:grid-cols-3">
          <Stat label="páginas" value={c.pagesCrawled} />
          <Stat label="scripts" value={c.scriptsAnalyzed} />
          <Stat label="endpoints" value={c.endpointsFound} />
          <Stat label="APIs testadas" value={c.endpointsTested} />
          <Stat label="requisições" value={`${c.requestsMade}/${c.requestBudget}`} />
          <Stat label="FP descartados" value={c.falsePositivesDiscarded} />
          <Stat label="módulos executados/parciais" value={c.testsExecuted} />
          <Stat label="módulos não executados" value={c.testsSkipped} />
          <Stat label="tecnologias" value={report.technologies.length} />
        </div>
      </div>
      {report.technologies.length > 0 && (
        <div className="rounded-md border bg-card p-5">
          <h2 className="mb-3 font-mono text-sm text-primary">// tecnologias detectadas</h2>
          <div className="flex flex-wrap gap-2 font-mono text-xs">
            {report.technologies.map((t) => (
              <span key={t.name} title={t.evidence.join("\n")} className="rounded border bg-muted px-2 py-1">
                {t.name}
                {t.version ? ` ${t.version}` : ""} · {t.confidence}%
              </span>
            ))}
          </div>
        </div>
      )}
      <ul className="list-disc pl-5 text-xs text-muted-foreground">
        {c.notes.map((n) => (
          <li key={n}>{n}</li>
        ))}
      </ul>
    </div>
  );
}

function Row({ k, v }: { k: string; v: string }) {
  return (
    <div className="flex gap-2 truncate">
      <span className="text-muted-foreground">{k}:</span>
      <span className="truncate">{v}</span>
    </div>
  );
}

function FindingCard({ f }: { f: Finding }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-md border bg-card">
      <Button
        variant="ghost"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="h-auto flex w-full flex-wrap items-center gap-3 whitespace-normal p-4 text-left"
      >
        <span className={`rounded border px-2 py-0.5 font-mono text-[10px] ${STATUS_STYLE[f.status]}`}>
          {f.status}
        </span>
        <span className="min-w-32 flex-1 break-words font-medium">{f.title}</span>
        <span className={`hidden font-mono text-xs uppercase md:inline ${SEV_STYLE[f.severity]}`}>
          {f.severity}
        </span>
        <span className="font-mono text-xs text-muted-foreground">{f.confidence}%</span>
        <ChevronDown className={`h-4 w-4 transition ${open ? "rotate-180" : ""}`} />
      </Button>
      {open && (
        <div className="space-y-3 border-t p-4 text-sm">
          <p className="text-muted-foreground">{f.description}</p>
          <div className="font-mono text-xs">
            <span className="text-primary">reprodução:</span> {f.reproduction}
          </div>
          <div className="text-sm">
            <span className="font-semibold">Recomendação:</span> {f.recommendation}
          </div>
          <pre className="max-h-72 overflow-auto rounded bg-background p-3 font-mono text-xs">
            {JSON.stringify(
              { test: f.test, status: f.status, confidence: f.confidence, evidence: f.evidence },
              null,
              2,
            )}
          </pre>
        </div>
      )}
    </div>
  );
}

function ScanSettings({options,setOptions,disabled}:{options:ScanOptions;setOptions:(v:ScanOptions)=>void;disabled:boolean}) {
  const toggle=(id:EngineId,checked:boolean)=>setOptions({...options,engines:{...options.engines,[id]:checked}});
  return <details className="mt-5 border-y py-4">
    <summary className="cursor-pointer font-mono text-sm text-muted-foreground">Limites e engines</summary>
    <div className="mt-5 grid gap-x-8 gap-y-4 sm:grid-cols-2 lg:grid-cols-3">
      {ENGINE_IDS.map(id=><label key={id} className="flex min-w-0 items-center justify-between gap-3 text-xs"><span className="break-words font-mono">{id}</span><Switch aria-label={id} checked={id!=="BrowserAdapter"&&(options.engines?.[id]??true)} disabled={disabled||id==="BrowserAdapter"} onCheckedChange={v=>toggle(id,v)} /></label>)}
    </div>
    <div className="mt-5 grid grid-cols-2 gap-4 sm:grid-cols-4">
      {([['requestBudget','Requisições',160,20,220],['maxPages','Páginas',24,1,40],['maxScripts','JavaScripts',24,1,40],['maxDepth','Profundidade',4,1,6]] as const).map(([key,label,value,min,max])=><label key={key} className="text-xs text-muted-foreground">{label}<input aria-label={label} type="number" min={min} max={max} disabled={disabled} value={options[key]??value} onChange={e=>{const n=Number(e.target.value);setOptions({...options,[key]:Math.max(min,Math.min(max,Number.isFinite(n)?n:value))});}} className="mt-2 block w-full rounded-md border bg-background px-3 py-2 text-foreground" /></label>)}
    </div>
    <p className="mt-4 text-xs text-muted-foreground">Navegador e contas de teste desativados. Nenhuma senha é solicitada ou armazenada.</p>
    {(options.engines?.EvidenceValidator===false||options.engines?.FalsePositiveEngine===false||options.engines?.SiteProfiler===false)&&<p className="mt-3 text-xs text-medium">Sem baseline ou validação, apenas descoberta; alertas são suprimidos.</p>}
  </details>;
}
