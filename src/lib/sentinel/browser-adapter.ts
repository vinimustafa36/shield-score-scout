export type RenderedDocument = { url: string; html: string; requests: {url:string;method:string}[] };
/** Implementations are injected per scan, never imported by the HTTP transport. */
export interface BrowserAdapter { readonly id: string; fetchRendered(url: string, signal: AbortSignal): Promise<RenderedDocument>; dispose(): Promise<void> }
export const browserAdapter: BrowserAdapter | null = null;
