import type { Finding, TechHit } from '../scanner-types';
import type { HttpEngine } from './http-engine.server';
import type { DiscoveryReference, Profile, WordPressInventory } from './types';
import { classify, isHtml } from './false-positive.server';
import { validate } from './evidence-validator.server';
import { detectSensitive } from './sensitive-data';
import { classifyEndpoint } from './classify-endpoint';

type Advisory = { id: string; component: string; type: 'core' | 'plugin' | 'theme'; slug?: string; below: string; summary: string; url: string };
/** Pequena base local, atualizável. Não substitui NVD/WPScan; só correlaciona versão — nunca explora. */
export const ADVISORIES: Advisory[] = [
  { id: 'CVE-2022-21661', component: 'WordPress core', type: 'core', below: '5.8.3', summary: 'Injeção SQL em WP_Query (core < 5.8.3, ramos antigos têm correções próprias).', url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-21661' },
  { id: 'CVE-2023-2745', component: 'WordPress core', type: 'core', below: '6.2.1', summary: 'Path traversal via parâmetro wp_lang (core ≤ 6.2).', url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-2745' },
  { id: 'CVE-2020-35489', component: 'Contact Form 7', type: 'plugin', slug: 'contact-form-7', below: '5.3.2', summary: 'Upload de arquivo sem restrição de tipo.', url: 'https://nvd.nist.gov/vuln/detail/CVE-2020-35489' },
  { id: 'CVE-2020-25213', component: 'WP File Manager', type: 'plugin', slug: 'wp-file-manager', below: '6.9', summary: 'Execução remota de código sem autenticação.', url: 'https://nvd.nist.gov/vuln/detail/CVE-2020-25213' },
  { id: 'CVE-2020-11738', component: 'Duplicator', type: 'plugin', slug: 'duplicator', below: '1.3.28', summary: 'Download arbitrário de arquivos (path traversal).', url: 'https://nvd.nist.gov/vuln/detail/CVE-2020-11738' },
  { id: 'CVE-2023-3460', component: 'Ultimate Member', type: 'plugin', slug: 'ultimate-member', below: '2.6.7', summary: 'Escalonamento de privilégios sem autenticação.', url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-3460' },
  { id: 'CVE-2024-28000', component: 'LiteSpeed Cache', type: 'plugin', slug: 'litespeed-cache', below: '6.4', summary: 'Escalonamento de privilégios sem autenticação.', url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-28000' },
  { id: 'CVE-2018-19207', component: 'WP GDPR Compliance', type: 'plugin', slug: 'wp-gdpr-compliance', below: '1.4.3', summary: 'Escalonamento de privilégios / alteração de opções.', url: 'https://nvd.nist.gov/vuln/detail/CVE-2018-19207' },
];
export function versionLess(a: string, b: string): boolean {
  const pa = a.split('.').map(n => parseInt(n, 10) || 0), pb = b.split('.').map(n => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const x = pa[i] ?? 0, y = pb[i] ?? 0; if (x !== y) return x < y; }
  return false;
}
export function isWordPress(tech: TechHit[]) { return tech.some(t => t.name === 'WordPress' && t.confidence >= 55); }
export type WpOutput = { findings: Finding[]; inventory: WordPressInventory; references: DiscoveryReference[]; requests: number };
export async function runWordPress(http: HttpEngine, origin: string, profile: Profile, tech: TechHit[], htmlBodies: string[], scriptUrls: string[]): Promise<WpOutput> {
  const findings: Finding[] = []; const refs: DiscoveryReference[] = []; const start = http.stats.requests;
  const inv: WordPressInventory = { coreVersion: tech.find(t => t.name === 'WordPress')?.version ?? null, plugins: [], themes: [], advisoryStatus: '', advisories: [] };
  const corpus = htmlBodies.join('\n') + '\n' + scriptUrls.join('\n');
  const found = (kind: 'plugins' | 'themes') => {
    const m = new Map<string, string | null>();
    for (const x of corpus.matchAll(new RegExp(`/wp-content/${kind}/([a-z0-9_\\-]+)/[^"'\\s)]*?(?:\\?ver=([\\d.]+))?(?=["'\\s)]|$)`, 'gi'))) { if (!m.has((x[1] ?? "")) || (!m.get((x[1] ?? "")) && x[2])) m.set((x[1] ?? ""), x[2] ?? m.get((x[1] ?? "")) ?? null); }
    return m;
  };
  const plugins = found('plugins'), themes = found('themes');
  const get = (p: string, init?: Parameters<HttpEngine['request']>[1]) => http.request(origin + p, {anonymous:true,...init});
  // core version from feed/readme when not already known
  if (!inv.coreVersion && http.canAfford(4)) { const f = await get('/feed/'); inv.coreVersion = f.body.match(/<generator>https?:\/\/wordpress\.org\/\?v=([\d.]+)/)?.[1] ?? null; }
  const readme = http.canAfford(4) ? await get('/readme.html') : null;
  const rv = readme?.ok && readme.status === 200 ? /Version\s+([\d.]+)/i.exec(readme.body)?.[1] : null;
  if (rv && readme) { inv.coreVersion ||= rv; findings.push(validate({ test: 'wp_readme', title: 'WordPress readme.html exposto (revela versão)', category: 'WordPress', severity: 'low', description: 'readme.html revela a versão do core.', reproduction: `GET ${origin}/readme.html`, recommendation: 'Remova readme.html do deploy.', url: origin + '/readme.html', method: 'GET', authRequired: false, discovery: 'Teste direto de arquivo conhecido do WordPress', testDescription: 'GET + regex de versão', signals: [{ name: 'versão extraída do arquivo', weight: 90, observed: true, strong: true }], responseKind: classify(readme, profile, '/readme.html').kind, reproduced: true }).finding); }
  // REST API
  if (http.canAfford(6)) {
    const idx = await get('/wp-json/');
    const cl = classify(idx, profile, '/wp-json/'); let j: any;
    try { j = idx.status === 200 ? JSON.parse(idx.body) : undefined; } catch { j = undefined; }
    if (j?.namespaces && cl.kind === 'resource') {
      for (const [route, def] of Object.entries<any>(j.routes ?? {}).slice(0, 250)) {
        const path = route.replace(/\(\?P<(\w+)>[^)]*\)/g, '{$1}').replace(/\([^)]*\)\??/g, '{x}'); const url = `${origin}/wp-json${path}`;
        const methods = [...new Set<string>((def.endpoints ?? []).flatMap((e: any) => e.methods ?? ['GET']))];
        const args = [...new Set<string>((def.endpoints ?? []).flatMap((e: any) => Object.keys(e.args ?? {})))];
        for (const m of methods.slice(0, 4)) refs.push({ url, method: m, locations:[origin+'/wp-json/'], source: 'wordpress:rest-index', kind: classifyEndpoint(url), parameters: args, fields: [], expectedHeaders: [], dynamic: /\{/.test(path), external: false });
      }
      findings.push(validate({ test: 'wp_rest_api', title: `WordPress REST API pública (${j.namespaces.length} namespaces, ${Object.keys(j.routes ?? {}).length} rotas)`, category: 'WordPress', severity: 'info', description: 'Índice REST lista namespaces e rotas; usado para alimentar o inventário e identificar plugins.', reproduction: `GET ${origin}/wp-json/`, recommendation: 'Restrinja rotas não utilizadas; a REST pública é normal em WordPress.', url: origin + '/wp-json/', method: 'GET', authRequired: false, discovery: 'link rel=api.w.org / rota padrão', testDescription: 'GET + JSON com namespaces', signals: [{ name: 'índice REST válido', weight: 90, observed: true, strong: true }], responseKind: cl.kind, reproduced: true, extra: { namespaces: j.namespaces.slice(0, 30) } }).finding);
      for (const ns of j.namespaces as string[]) { const slug = (ns.split('/')[0] ?? ''); if (!/^(?:wp|oembed|wp-site-health|wp-block-editor|wp-abilities|)$/.test(slug) && !plugins.has(slug)) plugins.set(slug, null); }
    }
    const users = await get('/wp-json/wp/v2/users?per_page=3');
    const ucl = classify(users, profile, '/wp-json/wp/v2/users'); let uj: any; try { uj = JSON.parse(users.body); } catch { uj = undefined; }
    if ((await detectSensitive(users.body,users.finalUrl)).length) http.markSensitive(users.finalUrl);
    const ok = users.status === 200 && Array.isArray(uj) && uj.length > 0 && uj.every((u: any) => typeof u?.slug === 'string');
    findings.push(validate({ test: 'wp_users_enum', title: 'Enumeração de usuários via REST (/wp-json/wp/v2/users)', category: 'WordPress', severity: 'medium', description: 'A API REST lista identificadores de usuário (slug). Apenas contagem é registrada; nomes não são armazenados.', reproduction: `GET ${origin}/wp-json/wp/v2/users?per_page=3`, recommendation: 'Restrinja a rota a usuários autenticados.', url: origin + '/wp-json/wp/v2/users', method: 'GET', authRequired: false, impact: 'Facilita ataques direcionados de senha/engenharia social.', discovery: 'Rota padrão da REST do WordPress', testDescription: 'GET limitado a 3 itens; validação estrutural dos objetos', signals: [{ name: 'lista de objetos de usuário', weight: 70, observed: ok, strong: ok }, { name: 'resposta distinta do fallback', weight: 25, observed: ucl.kind === 'resource' }], responseKind: ucl.kind, reproduced:false, maxState:'LIKELY', protectedBy: users.status === 401 || users.status === 403, extra: { usuarios_retornados: ok ? uj.length : 0 } }).finding);
  }
  // XML-RPC (GET only: server replies 405 with a fixed banner)
  if (http.canAfford(4)) { const x = await get('/xmlrpc.php'); const cl = classify(x, profile, '/xmlrpc.php'); const sig = /XML-RPC server accepts POST requests only/i.test(x.body); findings.push(validate({ test: 'wp_xmlrpc', title: 'WordPress XML-RPC habilitado', category: 'WordPress', severity: 'info', description: 'xmlrpc.php responde com o banner do servidor XML-RPC; facilita brute force e pingback abuse.', reproduction: `GET ${origin}/xmlrpc.php`, recommendation: 'Desative XML-RPC se não for necessário.', url: origin + '/xmlrpc.php', method: 'GET', authRequired: false, discovery: 'Arquivo padrão do WordPress', testDescription: 'GET + assinatura exata do banner', signals: [{ name: 'banner XML-RPC', weight: 90, observed: sig, strong: sig }], responseKind: sig ? 'resource' : cl.kind, reproduced: sig }).finding); }
  // debug + uploads listing + install
  const files: [string, string, RegExp, 'high' | 'medium' | 'low', string][] = [
    ['/wp-content/debug.log', 'wp_debug_log', /PHP (?:Warning|Fatal error|Notice|Deprecated)|\[\d{2}-\w{3}-\d{4} \d{2}:\d{2}:\d{2} UTC\]/, 'high', 'WordPress debug.log exposto'],
    ['/wp-content/uploads/', 'wp_uploads_listing', /<title>Index of \/|Directory listing for|Parent Directory/i, 'medium', 'Listagem de /wp-content/uploads/'],
    ['/wp-admin/install.php', 'wp_install_exposed', /WordPress[\s\S]{0,400}(?:Already Installed|Information needed|Welcome)/i, 'low', 'wp-admin/install.php acessível'],
    ['/wp-config.php~', 'wp_config_backup_tilde', /DB_PASSWORD|DB_NAME/, 'high', 'Backup de wp-config.php exposto'],
    ['/wp-config.php.bak', 'wp_config_backup_bak', /DB_PASSWORD|DB_NAME/, 'high', 'Backup de wp-config.php exposto (.bak)'],
    ['/wp-content/backup-db/', 'wp_backup_dir', /<title>Index of \/|Directory listing for/i, 'high', 'Diretório de backups listável'],
  ];
  for (const [p, id, sig, sev, title] of files) {
    if (!http.canAfford(4)) break; const d = await get(p); const cl = classify(d, profile, p); const hit = d.status === 200 && sig.test(d.body) && cl.kind === 'resource';
    if ((await detectSensitive(d.body,d.finalUrl)).length) http.markSensitive(d.finalUrl);
    if (!hit && d.status !== 200) continue;
    const v = validate({ test: id, title, category: 'WordPress', severity: sev, description: 'Arquivo/diretório conhecido respondeu com assinatura de conteúdo real; conteúdo não é armazenado.', reproduction: `GET ${origin}${p}`, recommendation: 'Remova ou bloqueie o acesso público.', url: origin + p, method: 'GET', authRequired: false, discovery: 'Arquivo conhecido do WordPress', testDescription: 'GET + assinatura de conteúdo + comparação com fallback', baseline: { fallback: profile.misses[0]?.status ?? null }, variant: { status: d.status, bytes: d.receivedBytes }, signals: [{ name: 'assinatura do conteúdo', weight: 80, observed: hit, strong: hit }, { name: 'resposta distinta do fallback', weight: 15, observed: cl.kind === 'resource' }], responseKind: cl.kind, reproduced:false, maxState:'LIKELY' });
    if (v.finding.status !== 'NOT_VULNERABLE') findings.push(v.finding);
  }
  // plugin versions via readme.txt when ?ver= is absent
  const pluginList = [...plugins.entries()].slice(0, 12);
  for (const [slug, ver] of pluginList) {
    let version = ver;
    if (!version && http.canAfford(8)) { const r = await get(`/wp-content/plugins/${slug}/readme.txt`); if (r.ok && r.status === 200 && /===\s*.+\s*===/.test(r.body.slice(0, 500))) version = r.body.match(/Stable tag:\s*([\d.]+)/i)?.[1] ?? null; }
    inv.plugins.push({ name: slug, version });
  }
  for (const [slug, ver] of [...themes.entries()].slice(0, 6)) {
    let version=ver;
    if(!version&&http.canAfford(4)){const d=await get(`/wp-content/themes/${slug}/style.css`);if(d.ok&&d.status===200&&/Theme Name:/i.test(d.body))version=d.body.match(/Version:\s*([\d.]+)/i)?.[1]??null;}
    inv.themes.push({name:slug,version});
  }
  // advisory correlation (version-based, never exploited; max LIKELY)
  const matched: Advisory[] = [];
  for (const a of ADVISORIES) {
    const ver = a.type === 'core' ? inv.coreVersion : inv.plugins.find(p => p.name === a.slug)?.version ?? inv.themes.find(p => p.name === a.slug)?.version ?? null;
    if (!ver || !versionLess(ver, a.below)) continue;
    matched.push(a);
    findings.push(validate({ test: `wp_advisory_${a.id}`, title: `${a.component} ${ver} anterior a ${a.below}: ${a.id}`, category: 'WordPress', severity: 'high', description: `${a.summary} Correlação feita só por versão detectada; o scanner não explora e a versão pode ser falsificada ou ter patch retroportado.`, reproduction: `Versão detectada: ${ver}`, recommendation: `Atualize para ${a.below} ou superior e confirme no advisory.`, reference: a.url, url: origin, discovery: 'Inventário WordPress (versão do core/plugin)', testDescription: 'Comparação de versão com base local; sem exploração', signals: [{ name: 'versão detectada abaixo da corrigida', weight: 55, observed: true }, { name: 'versão obtida por mais de uma fonte', weight: 20, observed: a.type === 'core' ? Boolean(tech.find(t => t.name === 'WordPress')?.version && rv) : false }], maxState: 'LIKELY', extra: { componente: a.component, versao: ver, corrigida_em: a.below, advisory: a.id } }).finding);
  }
  inv.advisories = matched.map(a => ({ id: a.id, url: a.url, component: a.component, status: 'versão afetada (não explorado)' }));
  inv.advisoryStatus = `Base local com ${ADVISORIES.length} advisories; ${matched.length} correspondência(s). Componentes sem versão detectada não puderam ser correlacionados.`;
  void isHtml;
  return { findings, inventory: inv, references: refs, requests: http.stats.requests - start };
}
