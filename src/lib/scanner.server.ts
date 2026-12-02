import type { ScanReport } from './scanner-types';
import type { ScanOptions } from './sentinel/types';
import { orchestrate } from './sentinel/orchestrator.server';
/** Stable server boundary: only scanTarget imports and invokes this entry. */
export async function runScan(target:string,options:ScanOptions={}):Promise<ScanReport> {
  return orchestrate(target,options);
}
