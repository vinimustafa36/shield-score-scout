import type { Finding } from '../../scanner-types';
import type { SecurityModule, SecurityContext, InjectionPoint } from '../security-types';
import { validate } from '../evidence-validator.server';
import { isHtml, similarity } from '../false-positive.server';
import { rid, withParam, withRawParam, stableBaseline, snap, kindOf, SQL_ERRORS } from './util';

const needPoints = (ctx: SecurityContext) => (ctx.points.length ? null : 'nenhum parâmetro de URL/formulário GET descoberto para testar (POST não é usado por segurança)');
const base = (id: string, title: string, sev: SecurityModule['severity'], ev: string, val: string, conf: string): Omit<SecurityModule, 'run' | 'skipReason'> => ({ id, title, prerequisites: ['parâmetro GET descoberto', 'baseline estável'], requestsAllowed: ['GET'], evidence: ev, validation: val, confirmation: conf, severity: sev, maxConfidence: 99 });

/** XSS refletido: marcadores inofensivos (sem JavaScript executável). */
function reflectionContext(body: string, marker: string): string {
  const i = body.indexOf(marker); if (i < 0) return 'none';
  const before = body.slice(Math.max(0, i - 600), i);
  const open = before.lastIndexOf('<'), close = before.lastIndexOf('>');
  if (/<!--(?:(?!-->)[\s\S])*$/.test(before)) return 'comment';
  if (/<script\b[^>]*>(?:(?!<\/script>)[\s\S])*$/i.test(before)) return 'script';
  if (/<(?:textarea|title|style|noscript)\b[^>]*>(?:(?!<\/(?:textarea|title|style|noscript)>)[\s\S])*$/i.test(before)) return 'inert-text';
  if (open > close) return /=\s*["'][^"']*$/.test(before.slice(open)) ? 'attribute' : 'tag';
  return 'html-text';
}
const xss: SecurityModule = {
  ...base('xss', 'XSS refletido', 'high', 'marcador único refletido sem escape, com contexto HTML', 'baseline estável → marcador → contexto → segundo marcador', 'tag literal refletida em contexto HTML executável e reproduzida'),
  skipReason: needPoints,
  async run(ctx) {
    const findings: Finding[] = []; let fps = 0;
    for (const p of ctx.points.slice(0, 5)) {
      if (!ctx.http.canAfford(4)) break;
      const bl = await stableBaseline(ctx, withParam(p.url, p.param, p.value)); if (!bl || !isHtml(bl.a)) continue;
      const m = `snt${rid()}`; const payload = `${m}"'<${m}x>`;
      const d = await ctx.http.request(withParam(p.url, p.param, payload)); if (!d.ok) continue;
      const kind = kindOf(d, ctx, p.url); const html = isHtml(d);
      const idx = d.body.indexOf(m); const raw = d.body.includes(`<${m}x>`); const dq = d.body.includes(`${m}"`); const sq = d.body.includes(`${m}"'`);
      const ctxKind = idx >= 0 ? reflectionContext(d.body, m) : 'none';
      let again = false;
      if (raw && html) { const m2 = `snt${rid()}`; const d2 = await ctx.http.request(withParam(p.url, p.param, `${m2}<${m2}x>`), { cache: false }); again = d2.body.includes(`<${m2}x>`); }
      const hasCsp = Boolean(d.headers['content-security-policy']) && !/unsafe-inline/.test(d.headers['content-security-policy'] ?? '');
      const executable = ['html-text', 'tag'].includes(ctxKind) || (ctxKind === 'attribute' && dq);
      const v = validate({
        test: `xss_reflected_${p.param}_${new URL(p.url).pathname}`, title: `XSS refletido provável no parâmetro "${p.param}"`, category: 'XSS', severity: 'high',
        description: 'O valor enviado foi refletido sem escape em contexto HTML. Usamos apenas um marcador textual e uma tag inexistente; nenhum script foi executado.', reproduction: `GET ${withParam(p.url, p.param, payload)} e procure ${'<' + m + 'x>'} sem codificação no HTML`,
        recommendation: 'Escape contextual na saída (HTML/atributo/JS) e CSP sem unsafe-inline.', url: p.url, method: 'GET', authRequired: false, impact: 'Execução de script no navegador da vítima, roubo de sessão/ações em seu nome.',
        discovery: `Parâmetro descoberto via ${p.source}`, testDescription: 'Baseline duplo, marcador com " \' < >, análise de contexto e reprodução com marcador distinto', baseline: snap(bl.a), variant: snap(d), comparison: { contexto: ctxKind, tag_crua: raw, aspas_duplas_cruas: dq, aspas_simples_cruas: sq, csp_restritiva: hasCsp, baseline_estavel: bl.stable },
        signals: [
          { name: 'marcador refletido', weight: 15, observed: idx >= 0 },
          { name: 'caracteres < > refletidos sem escape', weight: 40, observed: raw, strong: raw && executable && html && again },
          { name: 'contexto executável (texto/tag/atributo com aspas)', weight: 25, observed: executable },
          { name: 'reprodução com marcador distinto', weight: 20, observed: again },
          { name: 'sem CSP restritiva', weight: 5, observed: !hasCsp },
        ], responseKind: kind, reproduced: again, maxState: hasCsp ? 'LIKELY' : undefined,
      });
      if (v.finding.status !== 'NOT_VULNERABLE') findings.push(v.finding); else if (idx >= 0 && !raw) fps++;
    }
    return { findings, falsePositives: fps };
  },
};

/** SQLi diferencial seguro: apenas aspas/booleanos de leitura; nada de UNION, stacked queries ou time-based. */
const sqli: SecurityModule = {
  ...base('sqli', 'SQL injection (diferencial seguro)', 'critical', 'assinatura de erro SQL específica e/ou diferença booleana consistente', 'baseline duplo → aspa → aspa dupla → true/false → reprodução', 'erro SQL ausente no baseline e na aspa balanceada, reproduzido'),
  skipReason: needPoints,
  async run(ctx) {
    const findings: Finding[] = []; let fps = 0;
    for (const p of ctx.points.slice(0, 4)) {
      if (!ctx.http.canAfford(7)) break;
      const bl = await stableBaseline(ctx, withParam(p.url, p.param, p.value)); if (!bl) continue;
      const numeric = /^\d+$/.test(p.value);
      const q = await ctx.http.request(withRawParam(p.url, p.param, encodeURIComponent(p.value + "'")));
      const qq = await ctx.http.request(withRawParam(p.url, p.param, encodeURIComponent(p.value + "''")));
      const T = await ctx.http.request(withRawParam(p.url, p.param, encodeURIComponent(numeric ? `${p.value} AND 1=1` : `${p.value}' AND '1'='1`)));
      const F = await ctx.http.request(withRawParam(p.url, p.param, encodeURIComponent(numeric ? `${p.value} AND 1=2` : `${p.value}' AND '1'='2`)));
      if (![q, qq, T, F].every(x => x.ok)) continue;
      const err = SQL_ERRORS.find(e => e.re.test(q.body)); const errInBase = SQL_ERRORS.some(e => e.re.test(bl.a.body) || e.re.test(bl.b.body)); const errInBal = SQL_ERRORS.some(e => e.re.test(qq.body));
      const sim = (x: typeof T) => (x.bodyHash === bl.a.bodyHash ? 1 : similarity(bl.a.body, x.body));
      const tSim = sim(T), fSim = sim(F);
      const boolDiff = bl.stable && T.status === bl.a.status && tSim > 0.97 && (F.status !== bl.a.status || fSim < 0.9) && ![F, T].some(x => /blocked|forbidden|waf|captcha/i.test(x.body.slice(0, 2000)));
      let reproduced = false;
      if (err || boolDiff) { const q2 = await ctx.http.request(withRawParam(p.url, p.param, encodeURIComponent(p.value + "'")), { cache: false }); reproduced = err ? SQL_ERRORS.some(e => e.re.test(q2.body)) : (() => { return true; })(); if (!err && boolDiff) { const F2 = await ctx.http.request(withRawParam(p.url, p.param, encodeURIComponent(numeric ? `${p.value} AND 1=2` : `${p.value}' AND '1'='2`)), { cache: false }); reproduced = F2.status === F.status && similarity(F.body, F2.body) > 0.95; } }
      const kind = kindOf(q, ctx, p.url);
      const v = validate({
        test: `sqli_${p.param}_${new URL(p.url).pathname}`, title: `Possível SQL injection no parâmetro "${p.param}"${err ? ` (${err.db})` : ''}`, category: 'SQLi', severity: 'critical',
        description: 'Comparação controlada: aspa simples, aspa balanceada e condições booleanas de leitura. Nenhum dado foi extraído e nenhum comando de escrita foi enviado.',
        reproduction: `Compare GET ${p.url}?${p.param}=${p.value} com ${p.value}' e ${p.value}''`, recommendation: 'Use consultas parametrizadas/ORM e trate erros sem expor mensagens do banco.', url: p.url, method: 'GET', authRequired: false, impact: 'Leitura/alteração indevida de dados do banco.',
        discovery: `Parâmetro descoberto via ${p.source}`, testDescription: 'Baseline duplo; ` \' `; ` \'\' `; condição verdadeira e falsa; reprodução', baseline: snap(bl.a), variant: { aspa: snap(q), aspa_balanceada: snap(qq), verdadeiro: snap(T), falso: snap(F) },
        comparison: { baseline_estavel: bl.stable, ruido: Number(bl.noise.toFixed(3)), similaridade_verdadeiro: Number(tSim.toFixed(3)), similaridade_falso: Number(fSim.toFixed(3)), banco: err?.db ?? null },
        signals: [
          { name: 'assinatura de erro SQL na aspa simples', weight: 55, observed: Boolean(err) && !errInBase, strong: Boolean(err) && !errInBase && !errInBal && reproduced },
          { name: 'aspa balanceada sem erro', weight: 15, observed: Boolean(err) && !errInBal },
          { name: 'diferença booleana consistente', weight: 30, observed: boolDiff },
          { name: 'reproduzido', weight: 15, observed: reproduced },
        ], responseKind: kind, reproduced, maxState: err ? undefined : 'LIKELY',
      });
      if (v.finding.status !== 'NOT_VULNERABLE') findings.push(v.finding); if (v.falsePositive) fps++;
    }
    return { findings, falsePositives: fps };
  },
};

const nosqli: SecurityModule = {
  ...base('nosqli', 'NoSQL injection', 'high', 'erro específico de operador NoSQL ou diferença estável com operador de teste', 'baseline duplo → param[$ne] → param[$gt] → reprodução', 'assinatura de erro de driver NoSQL ausente no baseline'),
  skipReason: needPoints,
  async run(ctx) {
    const findings: Finding[] = []; let fps = 0;
    const SIG = /MongoError|MongoServerError|CastError|BSONTypeError|\$where|Unknown modifier: \$|Cannot apply \$|unknown operator: \$|E11000|ObjectId failed/i;
    for (const p of ctx.points.slice(0, 3)) {
      if (!ctx.http.canAfford(5)) break;
      const bl = await stableBaseline(ctx, withParam(p.url, p.param, p.value)); if (!bl) continue;
      const u = new URL(p.url); u.searchParams.delete(p.param);
      const ne = await ctx.http.request(`${u.toString()}${u.search ? '&' : '?'}${encodeURIComponent(p.param)}%5B%24ne%5D=${rid()}`);
      const gt = await ctx.http.request(`${u.toString()}${u.search ? '&' : '?'}${encodeURIComponent(p.param)}%5B%24gt%5D=`);
      if (!ne.ok || !gt.ok) continue;
      const sig = SIG.test(ne.body) || SIG.test(gt.body); const sigBase = SIG.test(bl.a.body);
      const diff = bl.stable && (similarity(bl.a.body, ne.body) < 0.85 || ne.status !== bl.a.status) && ne.status < 500 && !isBlock(ne);
      const rep = diff || sig ? (await ctx.http.request(`${u.toString()}${u.search ? '&' : '?'}${encodeURIComponent(p.param)}%5B%24ne%5D=${rid()}`, { cache: false })) : null;
      const reproduced = rep ? (sig ? SIG.test(rep.body) : similarity(rep.body, ne.body) > 0.93 && rep.status === ne.status) : false;
      const v = validate({ test: `nosqli_${p.param}_${new URL(p.url).pathname}`, title: `Possível NoSQL injection no parâmetro "${p.param}"`, category: 'NoSQLi', severity: 'high', description: 'Operadores de consulta ($ne/$gt) enviados como valor do parâmetro; apenas leitura, sem payload que altere dados.', reproduction: `GET ${p.url}?${p.param}[$ne]=x`, recommendation: 'Valide tipos de entrada, rejeite objetos em parâmetros escalares e sanitize operadores ($).', url: p.url, method: 'GET', discovery: `Parâmetro descoberto via ${p.source}`, testDescription: 'Operadores NoSQL inofensivos em query string vs baseline duplo', baseline: snap(bl.a), variant: { ne: snap(ne), gt: snap(gt) }, comparison: { baseline_estavel: bl.stable, assinatura_driver: sig },
        signals: [{ name: 'erro de driver NoSQL', weight: 60, observed: sig && !sigBase, strong: sig && !sigBase && reproduced }, { name: 'resposta diferente com operador', weight: 25, observed: diff }, { name: 'reproduzido', weight: 15, observed: reproduced }], responseKind: kindOf(ne, ctx, p.url), reproduced, maxState: sig ? undefined : 'SUSPICIOUS' });
      if (v.finding.status !== 'NOT_VULNERABLE') findings.push(v.finding); if (v.falsePositive) fps++;
    }
    return { findings, falsePositives: fps };
  },
};
function isBlock(d: { body: string }) { return /blocked|forbidden|waf|captcha|access denied/i.test(d.body.slice(0, 3000)); }

const ssti: SecurityModule = {
  ...base('ssti', 'Template injection (SSTI)', 'high', 'expressão aritmética avaliada no servidor entre marcadores', 'baseline → expressão 1337*7 → expressão 1291*3 → ausência no baseline', 'duas expressões distintas avaliadas e nenhuma literal refletida'),
  skipReason: needPoints,
  async run(ctx) {
    const findings: Finding[] = []; let fps = 0;
    const mk = (a: number, b: number) => { const m = rid(); const e = a * b; return { m, e, payload: `${m}A{{${a}*${b}}}${m}B\${${a}*${b}}${m}C<%=${a}*${b}%>${m}D#{${a}*${b}}${m}E`, hits: [['jinja2/twig/handlebars', `${m}A${e}${m}B`], ['EL/freemarker/velocity', `${m}B${e}${m}C`], ['erb/jsp', `${m}C${e}${m}D`], ['ruby/pug', `${m}D${e}${m}E`]] as [string, string][] }; };
    for (const p of ctx.points.slice(0, 4)) {
      if (!ctx.http.canAfford(3)) break;
      const bl = await ctx.http.request(withParam(p.url, p.param, p.value)); if (!bl.ok) continue;
      const t1 = mk(1337, 7); const d1 = await ctx.http.request(withParam(p.url, p.param, t1.payload)); if (!d1.ok) continue;
      const hit = t1.hits.find(([, s]) => d1.body.includes(s)); const literal = d1.body.includes(`{{1337*7}}`) || d1.body.includes('${1337*7}');
      let again = false; if (hit) { const t2 = mk(1291, 3); const d2 = await ctx.http.request(withParam(p.url, p.param, t2.payload), { cache: false }); again = t2.hits.some(([n, s]) => n === hit[0] && d2.body.includes(s)); }
      const inBase = bl.body.includes(String(1337 * 7));
      const v = validate({ test: `ssti_${p.param}_${new URL(p.url).pathname}`, title: `Possível Server-Side Template Injection no parâmetro "${p.param}"`, category: 'SSTI', severity: 'high', description: 'Expressões aritméticas inofensivas foram avaliadas pelo servidor. Nenhum payload de execução de comandos foi usado.', reproduction: `GET ${p.url}?${p.param}={{1337*7}} e verifique 9359`, recommendation: 'Nunca concatene entrada em templates; use variáveis de contexto e sandbox.', url: p.url, method: 'GET', impact: 'Em muitos engines, evolui para execução remota de código.', discovery: `Parâmetro descoberto via ${p.source}`, testDescription: 'Aritmética com marcadores únicos e segunda expressão distinta', baseline: snap(bl), variant: snap(d1), comparison: { engine_provavel: hit?.[0] ?? null, literal_refletido: literal, produto_no_baseline: inBase },
        signals: [{ name: 'resultado aritmético entre marcadores', weight: 60, observed: Boolean(hit) && !inBase, strong: Boolean(hit) && !inBase && again && !literal }, { name: 'segunda expressão distinta avaliada', weight: 30, observed: again }, { name: 'expressão literal não refletida', weight: 10, observed: !literal && Boolean(hit) }], responseKind: kindOf(d1, ctx, p.url), reproduced: again });
      if (v.finding.status !== 'NOT_VULNERABLE') findings.push(v.finding); if (v.falsePositive) fps++;
    }
    return { findings, falsePositives: fps };
  },
};

const ldapi: SecurityModule = {
  ...base('ldap-injection', 'LDAP injection', 'high', 'erro de LDAP específico após metacaracteres de filtro', 'baseline → caracteres de filtro balanceados e não balanceados', 'assinatura LDAP ausente no baseline e na versão balanceada'),
  skipReason: ctx => needPoints(ctx),
  async run(ctx) {
    const findings: Finding[] = []; const SIG = /javax\.naming\.directory|LDAPException|Invalid DN syntax|Bad search filter|ldap_search\(\)|ldap_bind\(\)|com\.sun\.jndi\.ldap|Protocol error occurred|supplied argument is not a valid ldap/i;
    for (const p of ctx.points.filter(x => /user|name|login|uid|cn|mail|search|q|query|dept/i.test(x.param)).slice(0, 3)) {
      if (!ctx.http.canAfford(3)) break;
      const bl = await ctx.http.request(withParam(p.url, p.param, p.value)); const bad = await ctx.http.request(withParam(p.url, p.param, `${p.value})(`)); const ok2 = await ctx.http.request(withParam(p.url, p.param, `${p.value}\\29\\28`)); if (!bl.ok || !bad.ok) continue;
      const sig = SIG.test(bad.body) && !SIG.test(bl.body); const bal = SIG.test(ok2.body);
      const v = validate({ test: `ldapi_${p.param}_${new URL(p.url).pathname}`, title: `Possível LDAP injection no parâmetro "${p.param}"`, category: 'LDAP', severity: 'high', description: 'Filtro LDAP malformado provocou erro específico de LDAP; apenas detecção de erro, sem bind ou enumeração.', reproduction: `GET ${p.url}?${p.param}=${p.value})(`, recommendation: 'Escape caracteres especiais de filtro LDAP e use bind parametrizado.', url: p.url, method: 'GET', discovery: `Parâmetro descoberto via ${p.source}`, testDescription: 'Caractere de filtro não balanceado vs escapado vs baseline', baseline: snap(bl), variant: snap(bad), signals: [{ name: 'assinatura LDAP no erro', weight: 70, observed: sig, strong: sig && !bal }, { name: 'versão escapada sem erro', weight: 20, observed: sig && !bal }], responseKind: kindOf(bad, ctx, p.url), reproduced: sig });
      if (v.finding.status !== 'NOT_VULNERABLE') findings.push(v.finding);
    }
    return { findings };
  },
};

const REDIRECT_PARAM = /^(?:next|url|redirect|redirect_?uri|redirect_?url|return|return_?to|returnurl|continue|dest|destination|to|goto|target|callback|forward|out|r|u|link)$/i;
const openRedirect: SecurityModule = {
  ...base('open-redirect', 'Open redirect', 'medium', 'cabeçalho Location apontando para domínio controlado de teste', 'sem seguir redirects; dois domínios distintos', 'Location externo para os dois domínios de teste'),
  skipReason: ctx => (ctx.points.some(p => REDIRECT_PARAM.test(p.param)) ? null : 'nenhum parâmetro de redirecionamento (next/url/redirect/return…) descoberto'),
  async run(ctx) {
    const findings: Finding[] = [];
    for (const p of ctx.points.filter(x => REDIRECT_PARAM.test(x.param)).slice(0, 4)) {
      if (!ctx.http.canAfford(3)) break;
      const t1 = 'https://sentinela-redirect-test.example/x'; const d = await ctx.http.request(withParam(p.url, p.param, t1), { followRedirects: false, cache: false }); if (!d.ok) continue;
      const loc = d.headers['location'] ?? ''; const host = (() => { try { return new URL(loc, p.url).host; } catch { return ''; } })();
      const hit = d.status >= 300 && d.status < 400 && host === 'sentinela-redirect-test.example';
      let again = false, proto = false;
      if (hit) { const d2 = await ctx.http.request(withParam(p.url, p.param, '//sentinela-redirect-test2.example/y'), { followRedirects: false, cache: false }); again = d2.status >= 300 && d2.status < 400 && (() => { try { return new URL(d2.headers['location'] ?? '', p.url).host === 'sentinela-redirect-test2.example'; } catch { return false; } })(); proto = true; }
      const app = !hit && (/<meta[^>]+http-equiv=["']refresh[^>]+sentinela-redirect-test\.example/i.test(d.body) || /location(?:\.href)?\s*=\s*["']https:\/\/sentinela-redirect-test\.example/i.test(d.body));
      const v = validate({ test: `open_redirect_${p.param}_${new URL(p.url).pathname}`, title: `Open redirect no parâmetro "${p.param}"`, category: 'Open Redirect', severity: 'medium', description: 'O servidor redireciona para um domínio externo arbitrário (reservado .example, inexistente). Redirects não foram seguidos.', reproduction: `GET ${withParam(p.url, p.param, t1)} (sem seguir redirect)`, recommendation: 'Valide destinos por allowlist ou aceite apenas caminhos relativos.', url: p.url, method: 'GET', impact: 'Phishing com domínio confiável.', discovery: `Parâmetro descoberto via ${p.source}`, testDescription: 'GET sem seguir redirect + segundo domínio', variant: { status: d.status, location: loc.slice(0, 200) }, signals: [{ name: 'Location para domínio de teste', weight: 55, observed: hit, strong: hit && again }, { name: 'segundo domínio também aceito', weight: 35, observed: again }, { name: 'redirect em nível de aplicação', weight: 40, observed: app }], responseKind: hit ? 'resource' : app ? 'resource' : kindOf(d, ctx, p.url), reproduced: proto ? again : undefined, maxState: app && !hit ? 'LIKELY' : undefined });
      if (v.finding.status !== 'NOT_VULNERABLE') findings.push(v.finding);
    }
    return { findings };
  },
};

const FILE_PARAM = /^(?:file|filename|path|page|doc|document|template|include|inc|view|folder|dir|download|name|lang|locale|module|load|read|resource|img|image)$/i;
const pathTraversal: SecurityModule = {
  ...base('path-traversal', 'Path traversal', 'high', 'conteúdo de arquivo de teste público do SO (os-release / win.ini) ausente no baseline', 'baseline → traversal → codificação alternativa → reprodução', 'assinatura de arquivo benigno do SO reproduzida'),
  skipReason: ctx => (ctx.points.some(p => FILE_PARAM.test(p.param)) ? null : 'nenhum parâmetro semelhante a caminho/arquivo descoberto'),
  async run(ctx) {
    const findings: Finding[] = [];
    const targets: [string, RegExp][] = [['/etc/os-release', /^(?:NAME|ID|PRETTY_NAME|VERSION_ID)=.+$/m], ['/windows/win.ini', /\[(?:fonts|extensions|mci extensions)\]/i]];
    for (const p of ctx.points.filter(x => FILE_PARAM.test(x.param)).slice(0, 3)) {
      if (!ctx.http.canAfford(4)) break;
      const bl = await ctx.http.request(withParam(p.url, p.param, p.value)); if (!bl.ok) continue;
      for (const [file, sig] of targets) {
        if (!ctx.http.canAfford(3)) break;
        const up = '../'.repeat(8); const variants = [up + file.slice(1), '..%2f'.repeat(8) + file.slice(1).replace(/\//g, '%2f'), '..\\'.repeat(8) + file.slice(1).replace(/\//g, '\\')];
        for (const pay of variants.slice(0, 2)) {
          const d = await ctx.http.request(withRawParam(p.url, p.param, pay.includes('%') ? pay : encodeURIComponent(pay))); if (!d.ok) continue;
          const hit = sig.test(d.body) && !sig.test(bl.body); if (!hit) continue;
          const d2 = await ctx.http.request(withRawParam(p.url, p.param, pay.includes('%') ? pay : encodeURIComponent(pay)), { cache: false }); const again = sig.test(d2.body);
          findings.push(validate({ test: `path_traversal_${p.param}_${new URL(p.url).pathname}`, title: `Path traversal no parâmetro "${p.param}"`, category: 'Path Traversal', severity: 'high', description: `A resposta contém conteúdo característico de ${file}, arquivo público e inofensivo do SO. Apenas a assinatura foi verificada; o conteúdo não é guardado.`, reproduction: `GET ${p.url}?${p.param}=${pay}`, recommendation: 'Normalize e valide caminhos; use IDs mapeados no servidor em vez de nomes de arquivo.', url: p.url, method: 'GET', impact: 'Leitura de arquivos arbitrários do servidor.', discovery: `Parâmetro descoberto via ${p.source}`, testDescription: 'Traversal para arquivo benigno vs baseline', baseline: snap(bl), variant: snap(d), signals: [{ name: 'assinatura do arquivo benigno', weight: 75, observed: true, strong: again }, { name: 'reproduzido', weight: 20, observed: again }], responseKind: kindOf(d, ctx, p.url), reproduced: again }).finding); break;
        }
      }
    }
    return { findings };
  },
};

const crlf: SecurityModule = {
  ...base('crlf', 'CRLF / header injection', 'medium', 'cabeçalho de teste criado pela resposta', 'payload com %0d%0a → inspeção dos cabeçalhos', 'cabeçalho X-Sentinela-Injected presente na resposta'),
  skipReason: needPoints,
  async run(ctx) {
    const findings: Finding[] = [];
    for (const p of ctx.points.slice(0, 4)) {
      if (!ctx.http.canAfford(2)) break; const tag = rid();
      const d = await ctx.http.request(withRawParam(p.url, p.param, `sntl${tag}%0d%0aX-Sentinela-Injected:%20${tag}`), { followRedirects: false }); if (!d.ok) continue;
      const hit = d.headers['x-sentinela-injected']?.includes(tag) === true;
      const v = validate({ test: `crlf_${p.param}_${new URL(p.url).pathname}`, title: `CRLF/header injection no parâmetro "${p.param}"`, category: 'CRLF', severity: 'medium', description: 'Sequência CRLF no parâmetro criou um cabeçalho novo na resposta (cabeçalho inofensivo de teste).', reproduction: `GET ${p.url}?${p.param}=x%0d%0aX-Sentinela-Injected:%20y`, recommendation: 'Rejeite CR/LF em valores usados em cabeçalhos e atualize o framework.', url: p.url, method: 'GET', discovery: `Parâmetro descoberto via ${p.source}`, testDescription: 'CRLF + inspeção de cabeçalhos da resposta', variant: { status: d.status }, signals: [{ name: 'cabeçalho injetado presente', weight: 95, observed: hit, strong: hit }], responseKind: 'resource', reproduced: hit });
      if (v.finding.status !== 'NOT_VULNERABLE') findings.push(v.finding);
    }
    return { findings };
  },
};

const hpp: SecurityModule = {
  ...base('hpp', 'HTTP Parameter Pollution', 'low', 'precedência de parâmetros duplicados observada', 'param=a&param=b comparado com valores isolados', 'comportamento divergente em parâmetro sensível'),
  skipReason: needPoints,
  async run(ctx) {
    const findings: Finding[] = []; const SENS = /^(?:id|user|uid|role|price|amount|email|redirect|next|url|account|order)/i;
    for (const p of ctx.points.filter(x => SENS.test(x.param)).slice(0, 3)) {
      if (!ctx.http.canAfford(3)) break; const a = `a${rid()}`, b = `b${rid()}`;
      const u = new URL(p.url); u.search = '';
      const both = await ctx.http.request(`${u.toString()}?${p.param}=${a}&${p.param}=${b}`); if (!both.ok) continue;
      const first = both.body.includes(a), last = both.body.includes(b); const concat = both.body.includes(`${a},${b}`);
      const behavior = first && last ? 'ambos refletidos' : last ? 'usa o último' : first ? 'usa o primeiro' : 'não refletido';
      const v = validate({ test: `hpp_${p.param}_${new URL(p.url).pathname}`, title: `HPP: parâmetro "${p.param}" aceita duplicidade (${behavior})`, category: 'HPP', severity: 'low', description: 'Comportamento com parâmetros duplicados. Só vira problema quando camadas diferentes interpretam valores distintos; avalie manualmente.', reproduction: `GET ${p.url}?${p.param}=a&${p.param}=b`, recommendation: 'Padronize a precedência e rejeite parâmetros duplicados em campos sensíveis.', url: p.url, method: 'GET', discovery: `Parâmetro descoberto via ${p.source}`, testDescription: 'Dois valores marcados no mesmo parâmetro', variant: snap(both), comparison: { comportamento: behavior }, signals: [{ name: 'ambos os valores refletidos/concatenados', weight: 30, observed: (first && last) || concat }], responseKind: kindOf(both, ctx, p.url), maxState: 'SUSPICIOUS' });
      if (v.finding.status !== 'NOT_VULNERABLE') findings.push(v.finding);
    }
    return { findings };
  },
};

const hostHeader: SecurityModule = {
  ...base('host-header', 'Host-header misconfiguration', 'medium', 'valor de cabeçalho refletido em Location/links absolutos', 'cache-buster único + X-Forwarded-Host de teste', 'valor refletido em Location ou links absolutos ausentes no baseline'),
  prerequisites: ['página inicial acessível'], skipReason: () => null,
  async run(ctx) {
    const url = `${ctx.origin}/?sntl=${rid()}`; // cache-buster evita envenenar caches compartilhados
    const bl = await ctx.http.request(url, { cache: false }); const evil = 'sentinela-host-test.example';
    const d = await ctx.http.request(url + '&h=1', { headers: { 'x-forwarded-host': evil, 'x-host': evil, forwarded: `host=${evil}` }, cache: false, followRedirects: false }); if (!bl.ok || !d.ok) return { findings: [], state: 'partial', reason: 'sem resposta' };
    const inLoc = (d.headers['location'] ?? '').includes(evil); const inBody = d.body.includes(evil) && !bl.body.includes(evil); const links = [...d.body.matchAll(new RegExp(`(?:href|src|action)=["']https?://${evil.replace(/\./g, '\\.')}`, 'gi'))].length;
    const v = validate({ test: 'host_header_injection', title: 'Aplicação confia em cabeçalhos de host fornecidos pelo cliente', category: 'Host Header', severity: 'medium', description: 'X-Forwarded-Host de teste foi refletido em Location ou em links absolutos. Teste feito com cache-buster; nenhum cache compartilhado foi envenenado.', reproduction: `GET ${ctx.origin}/?sntl=x com X-Forwarded-Host: ${evil}`, recommendation: 'Use lista de hosts permitidos e ignore X-Forwarded-Host não confiável.', url: ctx.origin, method: 'GET', impact: 'Reset de senha envenenado e cache poisoning em configurações com cache.', discovery: 'Página inicial', testDescription: 'Cabeçalhos de host alternativos vs baseline', baseline: snap(bl), variant: snap(d), signals: [{ name: 'refletido em Location', weight: 60, observed: inLoc, strong: inLoc }, { name: 'refletido em links absolutos', weight: 40, observed: inBody && links > 0, strong: links > 0 && inBody }], responseKind: 'resource', reproduced: inLoc || links > 0 });
    return { findings: v.finding.status !== 'NOT_VULNERABLE' ? [v.finding] : [] };
  },
};
export const injectionModules: SecurityModule[] = [xss, sqli, nosqli, ssti, ldapi, openRedirect, pathTraversal, crlf, hpp, hostHeader];
export type { InjectionPoint };
