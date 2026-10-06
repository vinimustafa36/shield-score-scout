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
  error?: string;
};
