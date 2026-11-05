import type { Finding, Severity, TechHit } from '../scanner-types';
import type { HttpEngine } from './http-engine.server';
import type { CrawlOutput } from './crawler.server';
import type { Discovery } from './discovery.server';
import type { Endpoint, HttpMethod, Profile, ScanConfig, SensitiveSample, WordPressInventory } from './types';

export type InjectionPoint = { url: string; param: string; value: string; source: string; kind: string };
export type SecurityContext = {
  http: HttpEngine; origin: string; profile: Profile; config: ScanConfig; crawl: CrawlOutput; discovery: Discovery; endpoints: Endpoint[]; tech: TechHit[];
  points: InjectionPoint[]; wp: WordPressInventory | null; wpFindings: Finding[]; sensitive: SensitiveSample[]; callbackUrl: string | null;
};
export type ModuleOutput = { findings: Finding[]; falsePositives?: number; state?: 'executed' | 'partial' | 'skipped'; reason?: string };
export type SecurityModule = {
  id: string; title: string; prerequisites: string[]; requestsAllowed: HttpMethod[]; evidence: string; validation: string; confirmation: string; severity: Severity; maxConfidence: number;
  /** Returns a reason when the module cannot run for this target; null when it can. */
  skipReason(ctx: SecurityContext): string | null;
  run(ctx: SecurityContext): Promise<ModuleOutput>;
};
