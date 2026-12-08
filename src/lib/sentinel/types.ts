import type { Finding, HttpSnapshot, EndpointInfo, TechHit } from '../scanner-types';
export type HttpMethod = 'GET' | 'HEAD' | 'OPTIONS' | 'POST';
export type HttpDocument = HttpSnapshot & { body: string; ok: boolean; truncated: boolean; networkError?: string };
export type ResponseKind = 'resource' | 'login' | 'spa-fallback' | 'soft-404' | 'not-found' | 'forbidden' | 'unauthorized' | 'error' | 'app-redirect' | 'challenge';
export type ModuleState = 'executed' | 'partial' | 'skipped' | 'disabled' | 'error';
export type ModuleResult = { id: string; state: ModuleState; reason: string; prerequisites: string[]; requestsAllowed: HttpMethod[]; evidence: string; validation: string; confirmation: string; severity: string; confidence: number; requests: number };
export type DiscoveryReference = { url: string; method: string; source: string; kind: string; parameters: string[]; fields: string[]; expectedHeaders: string[]; requestSchema?: Record<string, string>; dynamic: boolean; external: boolean; locations?: string[] };
export type Endpoint = EndpointInfo & DiscoveryReference & { responseSchema?: Record<string, string>; responseKind?: ResponseKind; sample?: unknown; technology?: string[] };
export type SensitiveSample = { type: string; masked: string; location: string; fingerprint: string; context: string; fields?: string[] };
export type ScanOptions = { engines?: Partial<Record<EngineId, boolean>>; requestBudget?: number; maxPages?: number; maxScripts?: number; maxDepth?: number; disabledModules?: string[] };
export const ENGINE_IDS = ['SiteProfiler','HttpEngine','Crawler','BrowserAdapter','JavaScriptAnalyzer','TechnologyDetector','WordPressEngine','ApiDiscovery','AuthEngine','AuthorizationEngine','SecurityTestEngine','EvidenceValidator','FalsePositiveEngine','RiskEngine','ReportEngine'] as const;
export type EngineId = typeof ENGINE_IDS[number];
export type ScanConfig = { engines: Record<EngineId, boolean>; requestBudget: number; maxPages: number; maxScripts: number; maxDepth: number; concurrency: number; timeoutMs: number; intervalMs: number; maxBodyBytes: number; maxDurationMs: number; enableTestAccounts: false };
export function makeConfig(input: ScanOptions = {}): ScanConfig {
  const engines = Object.fromEntries(ENGINE_IDS.map(id => [id, id !== 'BrowserAdapter'])) as Record<EngineId, boolean>;
  Object.assign(engines, input.engines);
  engines.BrowserAdapter = false;
  return { engines, requestBudget: Math.max(20, Math.min(input.requestBudget ?? 160, 220)), maxPages: Math.max(1, Math.min(input.maxPages ?? 24, 40)), maxScripts: Math.max(1, Math.min(input.maxScripts ?? 24, 40)), maxDepth: Math.max(1, Math.min(input.maxDepth ?? 4, 6)), concurrency: 3, timeoutMs: 6500, intervalMs: 150, maxBodyBytes: 384000, maxDurationMs: 85000, enableTestAccounts: false };
}
export type Profile = { root: HttpDocument; misses: HttpDocument[]; login: HttpDocument | null; spa: boolean };
export type CrawlResult = { documents: HttpDocument[]; scripts: Map<string,string | null>; inlineScripts: {url:string;body:string}[]; references: DiscoveryReference[]; related: HttpDocument[]; duplicates: number; truncated: boolean };
export type WordPressInventory = { coreVersion: string | null; plugins: {name:string;version:string|null}[]; themes: {name:string;version:string|null}[]; advisoryStatus: string; advisories: {id:string;url:string;component:string;status:string}[] };
export type EngineContext = { technologies: TechHit[]; findings: Finding[]; modules: ModuleResult[] };
export type TestAccountDescriptor = { id: string; targetOrigin: string; label: 'conta de teste'; encryptedCredentialRef: string; revokedAt: string | null; deletedAt: string | null };
export function testAccountsAvailable(): false { return false; }
