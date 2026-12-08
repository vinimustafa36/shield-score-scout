import type { Endpoint, ModuleResult, WordPressInventory } from './sentinel/types';
import type { Discovery } from './sentinel/discovery.server';
import type { EngineStats } from './sentinel/http-engine.server';
export type FindingStatus =
  | "CONFIRMED"
  | "LIKELY"
  | "SUSPICIOUS"
  | "PROTECTED"
  | "NOT_FOUND"
  | "NOT_VULNERABLE"
  | "ERROR"
  | "NOT_TESTED";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Grupos do relatório (spec §25). */
export type FindingGroup =
  | "VULNERABILIDADES CONFIRMADAS"
  | "ACHADOS PROVÁVEIS"
  | "ACHADOS SUSPEITOS"
  | "CONFIGURAÇÕES DE SEGURANÇA"
  | "INFORMAÇÕES EXPOSTAS"
  | "RECURSOS PROTEGIDOS"
  | "TESTES NÃO REALIZADOS";

export type Finding = {
  test: string;
  title: string;
  category: string;
  severity: Severity;
  status: FindingStatus;
  confidence: number;
  description: string;
  reproduction: string;
  recommendation: string;
  evidence: Record<string, unknown>;
  /** Campos da spec §25 — opcionais para compatibilidade. */
  url?: string | undefined;
  method?: string | undefined;
  authRequired?: boolean | undefined;
  impact?: string | undefined;
  reference?: string | undefined;
};

export type HttpSnapshot = {
  requestedUrl: string;
  finalUrl: string;
  status: number;
  redirectChain: { status: number; location: string }[];
  headers: Record<string, string>;
  contentType: string;
  contentLength: number | null;
  receivedBytes: number;
  cookies: string[];
  server: string | null;
  technology: string[];
  bodyHash: string;
  bodyPreview: string;
  htmlTitle: string | null;
  isLoginPage: boolean;
  elapsedMs: number;
};

export type TechHit = {
  name: string;
  category: string;
  confidence: number;
  evidence: string[];
  version?: string | null;
};

export type AuthObservation = "public" | "auth-required" | "not-found" | "error" | "unknown";

export type EndpointInfo = {
  url: string;
  path: string;
  source: string;
  status: number;
  contentType: string;
  bytes: number;
  methodsAllowed: string[];
  auth: AuthObservation;
  corsAllowOrigin: string | null;
  corsAllowCredentials: string | null;
  corsReflectsOrigin: boolean;
  dataHints: string[];
  tested: boolean;
};

export type SecretHit = {
  type: string;
  masked: string;
  location: string;
  context: string;
  fields?: string[];
};

export type PageInfo = {
  url: string;
  status: number;
  title: string | null;
  bytes: number;
  contentType: string;
};

export type Coverage = {
  pagesCrawled: number;
  scriptsAnalyzed: number;
  endpointsFound: number;
  endpointsTested: number;
  requestsMade: number;
  requestBudget: number;
  testsExecuted: number;
  testsSkipped: number;
  falsePositivesDiscarded: number;
  coverageScore: number;
  notes: string[];
};

export type Fingerprints = {
  notFound: { status: number; bodyHash: string; bytes: number; isHtml: boolean } | null;
  spaFallback: boolean;
  loginFingerprint: string | null;
  edgeChallenge: string | null;
};

export type ScanReport = {
  target: string;
  scannedAt: string;
  durationMs: number;
  baseline: HttpSnapshot | null;
  notFoundBaseline: { status: number; bodyHash: string; receivedBytes: number } | null;
  spaFallbackDetected: boolean;
  discoveredEndpoints: string[];
  findings: Finding[];
  score: number;
  counts: Record<FindingStatus, number>;
  error?: string | undefined;
  /** Novos blocos da plataforma. */
  technologies: TechHit[];
  pages: PageInfo[];
  scripts: string[];
  endpoints: Endpoint[];
  secrets: SecretHit[];
  coverage: Coverage;
  fingerprints: Fingerprints;
  modules?: ModuleResult[];
  engines?: ModuleResult[];
  wordpress?: WordPressInventory | null;
  discovery?: Omit<Discovery, 'endpoints' | 'scripts' | 'scriptBodies' | 'secrets'> & { deduplicated: number };
  transport?: EngineStats;
};
