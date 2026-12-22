'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  validateTargetUrl, isPrivateIp, analyzeHtml, scoreFindings, buildPrompt,
} = require('../lib/audit');

test('aceita dominio simples e adiciona https', () => {
  assert.equal(validateTargetUrl('exemplo.com.br').toString(), 'https://exemplo.com.br/');
  assert.equal(validateTargetUrl('http://exemplo.com/página').protocol, 'http:');
});

test('bloqueia esquemas perigosos e credenciais na URL', () => {
  assert.throws(() => validateTargetUrl('file:///etc/passwd'));
  assert.throws(() => validateTargetUrl('ftp://exemplo.com'));
  assert.throws(() => validateTargetUrl('https://usuário:senha@exemplo.com'));
  assert.throws(() => validateTargetUrl('gopher://exemplo.com'));
});

test('bloqueia rede local, privada e portas não padrão (SSRF)', () => {
  for (const url of [
    'http://localhost', 'http://127.0.0.1', 'http://10.0.0.5',
    'http://192.168.1.1', 'http://172.16.0.9', 'http://169.254.169.254',
    'http://[::1]', 'http://servidor.local', 'http://intranet',
    'https://exemplo.com:8443', 'http://exemplo.com:8080',
  ]) {
    assert.throws(() => validateTargetUrl(url), undefined, url);
  }
});

test('isPrivateIp cobre faixas IPv4 e IPv6', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.31.255.1', '192.168.0.1',
    '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1',
    '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', 'lixo']) {
    assert.equal(isPrivateIp(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '2606:4700:4700::1111']) {
    assert.equal(isPrivateIp(ip), false, ip);
  }
});

test('analyzeHtml extrai título, metas e problemas', () => {
  const info = analyzeHtml(`<!DOCTYPE html><html lang="pt-BR"><head>
    <title>Loja Exemplo em Aracaju</title>
    <meta name="description" content="Descrição da loja">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta property="og:image" content="https://exemplo.com/og.png">
    <link rel="canonical" href="https://exemplo.com/">
    <link rel="icon" href="/favicon.ico">
    </head><body><h1>Loja</h1>
    <img src="http://exemplo.com/foto.jpg">
    <img src="/ok.jpg" alt="Produto">
    </body></html>`);
  assert.equal(info.title, 'Loja Exemplo em Aracaju');
  assert.equal(info.metas.description, 'Descrição da loja');
  assert.equal(info.lang, 'pt-BR');
  assert.equal(info.h1Count, 1);
  assert.equal(info.imageCount, 2);
  assert.equal(info.imagesWithoutAlt, 1);
  assert.equal(info.insecureResources.length, 1);
  assert.equal(info.doctype, true);
});

test('scoreFindings pondera categorias e ignora não verificados', () => {
  const findings = [
    { category: 'security', status: 'pass' },
    { category: 'security', status: 'fail' },
    { category: 'security', status: 'unknown' },
    { category: 'seo', status: 'pass' },
    { category: 'practices', status: 'warn' },
  ];
  const scores = scoreFindings(findings);
  assert.equal(scores.security, 50);
  assert.equal(scores.seo, 100);
  assert.equal(scores.practices, 50);
  assert.equal(scores.overall, 66);
});

test('buildPrompt lista problemas por gravidade', () => {
  const prompt = buildPrompt({
    finalUrl: 'https://exemplo.com/',
    checkedAt: '2026-12-12T00:00:00.000Z',
    scores: { overall: 40 },
    findings: [
      { category: 'seo', status: 'warn', severity: 'baixa', title: 'Favicon', detail: 'Ausente', fix: 'Adicionar' },
      { category: 'security', status: 'fail', severity: 'critica', title: 'Arquivo .env exposto', detail: 'Publico', fix: 'Remover' },
      { category: 'security', status: 'pass', severity: 'alta', title: 'HTTPS', detail: 'Ok', fix: '-' },
    ],
  });
  assert.ok(prompt.indexOf('.env') < prompt.indexOf('Favicon'));
  assert.ok(!prompt.includes('HTTPS'));
});

const { headerFindings, seoFindings, practiceFindings } = require('../lib/audit');

test('site bem configurado aprova nos cabecalhos de seguranca', () => {
  const headers = {
    'strict-transport-security': 'max-age=63072000; includeSubDomains',
    'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    'set-cookie': ['sessao=abc; Secure; HttpOnly; SameSite=Lax'],
  };
  const findings = headerFindings(headers, new URL('https://exemplo.com/'), null);
  assert.ok(findings.every((f) => f.status === 'pass'), JSON.stringify(findings));
});

test('site sem protecoes gera falhas e atencoes', () => {
  const findings = headerFindings(
    { server: 'Apache/2.4.41', 'set-cookie': ['sessao=abc'] },
    new URL('https://exemplo.com/'), null);
  const byId = Object.fromEntries(findings.map((f) => [f.id, f.status]));
  assert.equal(byId.hsts, 'fail');
  assert.equal(byId.csp, 'fail');
  assert.equal(byId.frame, 'warn');
  assert.equal(byId.disclosure, 'warn');
  assert.equal(byId.cookies, 'warn');
});

test('SEO e boas praticas com pagina completa', () => {
  const html = analyzeHtml(`<!DOCTYPE html><html lang="pt-BR"><head>
    <meta charset="utf-8"><title>Barbearia Exemplo em Aracaju SE</title>
    <meta name="description" content="Barbearia em Aracaju com agendamento online, cortes modernos e atendimento de segunda a sabado. Reserve seu horario pelo site.">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta property="og:title" content="Barbearia Exemplo">
    <meta property="og:description" content="Agende seu corte">
    <meta property="og:image" content="https://exemplo.com/og.png">
    <link rel="canonical" href="https://exemplo.com/">
    <link rel="icon" href="/favicon.ico"></head>
    <body><h1>Barbearia Exemplo</h1><img src="/a.jpg" alt="Corte"></body></html>`);
  const seo = seoFindings(html, new URL('https://exemplo.com/'),
    { status: 200, text: 'User-agent: *\nAllow: /\nSitemap: https://exemplo.com/sitemap.xml' },
    { status: 200, text: '<urlset></urlset>' });
  assert.ok(seo.every((f) => f.status === 'pass'), JSON.stringify(seo));
  const practices = practiceFindings(
    { status: 200, ttfbMs: 320, headers: { 'content-encoding': 'br', 'cache-control': 'public, max-age=3600', 'content-type': 'text/html; charset=utf-8' } },
    html);
  assert.ok(practices.every((f) => f.status === 'pass'), JSON.stringify(practices));
});

test('nota inconclusiva quando quase nada foi medido (bloqueio 429)', () => {
  const findings = [
    { category: 'security', status: 'pass' },
    { category: 'security', status: 'pass' },
    { category: 'security', status: 'unknown' },
    { category: 'security', status: 'unknown' },
    { category: 'seo', status: 'unknown' },
    { category: 'practices', status: 'unknown' },
  ];
  assert.equal(scoreFindings(findings).overall, null);
});

const { rootDomain, classifyBlacklist, compromiseFinding } = require('../lib/audit');

test('rootDomain entende subdominio e sufixo composto', () => {
  assert.equal(rootDomain('concursos.estrategia.com'), 'estrategia.com');
  assert.equal(rootDomain('loja.exemplo.com.br'), 'exemplo.com.br');
  assert.equal(rootDomain('devferaboy.vercel.app'), 'vercel.app');
  assert.equal(rootDomain('exemplo.com'), 'exemplo.com');
});

test('classifyBlacklist interpreta respostas DNSBL', () => {
  assert.equal(classifyBlacklist([]), 'not-listed');
  assert.equal(classifyBlacklist(['127.0.1.2']), 'listed');
  assert.equal(classifyBlacklist(['127.255.255.254']), 'unknown');
});

test('sinais de invasao: pagina limpa aprova, suspeita alerta', () => {
  const clean = analyzeHtml('<html><head><title>Loja</title></head><body><h1>Loja</h1></body></html>');
  assert.equal(compromiseFinding(clean, new URL('https://exemplo.com/')).status, 'pass');
  const dirty = analyzeHtml(`<html><head><title>Loja</title>
    <meta http-equiv="refresh" content="0; url=https://site-estranho.example/"></head>
    <body><iframe src="https://x.example" style="display:none"></iframe>
    <script>eval(atob("aGVsbG8="))</script></body></html>`);
  const finding = compromiseFinding(dirty, new URL('https://exemplo.com/'));
  assert.equal(finding.status, 'warn');
  assert.match(finding.detail, /iframe/);
});

test('iframe oculto do Google Tag Manager nao vira alerta', () => {
  const info = analyzeHtml(`<html><head><title>Loja</title></head><body>
    <noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-X"
      height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript>
    <h1>Loja</h1></body></html>`);
  assert.equal(info.hiddenIframes, 0);
});

const fs = require('node:fs');
const reports = require('../lib/reports');

test('relatorios salvam na pasta do projeto e podem ser lidos/apagados', () => {
  const fake = {
    ok: true, locale: 'en', inputUrl: 'https://exemplo.com/',
    finalUrl: 'https://exemplo.com/', checkedAt: new Date().toISOString(),
    scores: { security: 80, seo: 70, practices: 90, overall: 79 },
    counts: { pass: 1, warn: 0, fail: 0, unknown: 0, total: 1 },
    findings: [{ id: 'https', category: 'security', title: 'HTTPS active', status: 'pass',
      severity: 'critica', detail: 'Encrypted.', impact: 'x', fix: 'y' }],
    promptMarkdown: '# Fix prompt',
  };
  const saved = reports.saveReport(fake);
  assert.match(saved.mdFile, /^.*exemplo\.com.*\.md$/);
  const listed = reports.listReports().find((item) => item.id === saved.id);
  assert.equal(listed.score, 79);
  assert.equal(reports.getReport(saved.id).locale, 'en');
  const md = fs.readFileSync(`${reports.REPORTS_DIR}/${saved.mdFile}`, 'utf8');
  assert.match(md, /Audit report/);
  assert.equal(reports.deleteReport(saved.id), true);
  assert.equal(reports.getReport(saved.id), null);
  assert.equal(reports.getReport('../../etc/passwd'), null);
});

test('monitoramento salva na pasta do projeto', () => {
  const before = reports.loadWatchlist();
  const saved = reports.saveWatchlist([{ host: 'exemplo.com', url: 'https://exemplo.com',
    score: 79, lastAt: 'x', nextAt: 'y' }]);
  assert.equal(saved.length, 1);
  assert.equal(reports.loadWatchlist()[0].host, 'exemplo.com');
  reports.saveWatchlist(before);
});

test('isLocalRequest reconhece apenas localhost', () => {
  assert.equal(reports.isLocalRequest({ headers: { host: 'localhost:3000' } }), true);
  assert.equal(reports.isLocalRequest({ headers: { host: '127.0.0.1:3000' } }), true);
  assert.equal(reports.isLocalRequest({ headers: { host: 'devguard.vercel.app' } }), false);
});

test('SSRF: IPv6 mapeado em hexadecimal, 6to4, Teredo e compativel bloqueados', () => {
  const { isPrivateIp } = require('../lib/audit');
  for (const ip of ['::ffff:7f00:1', '::ffff:a9fe:a9fe', '::ffff:127.0.0.1',
    '2002:7f00:1::', '2001:0::1', '::127.0.0.1', '64:ff9b::a9fe:a9fe',
    'fe80::1', 'fd00::1', 'fec0::1']) {
    assert.equal(isPrivateIp(ip), true, ip);
  }
  for (const ip of ['::ffff:808:808', '2002:808:808::', '2606:4700:4700::1111', '2800::1']) {
    assert.equal(isPrivateIp(ip), false, ip);
  }
});

function mockRes() {
  return {
    statusCode: null, headers: {}, body: '',
    setHeader(name, value) { this.headers[name] = value; },
    end(chunk) { this.body = chunk || ''; },
  };
}

test('endpoint de relatorios exige origem propria e JSON', async () => {
  const handler = require('../handlers/reports');
  const evil = mockRes();
  await handler({ method: 'POST', url: '/api/reports?watch=1',
    headers: { host: 'localhost:3000', origin: 'https://site-malicioso.example',
      'content-type': 'text/plain' } }, evil);
  assert.equal(evil.statusCode, 403);

  const wrongType = mockRes();
  await handler({ method: 'POST', url: '/api/reports?watch=1',
    headers: { host: 'localhost:3000', origin: 'http://localhost:3000',
      'content-type': 'text/plain' } }, wrongType);
  assert.equal(wrongType.statusCode, 415);

  const remote = mockRes();
  await handler({ method: 'GET', url: '/api/reports',
    headers: { host: 'devguard.vercel.app' } }, remote);
  assert.equal(remote.statusCode, 403);
});

test('endpoint de auditoria exige consentimento e origem propria', async () => {
  const handler = require('../handlers/audit');
  const noConsent = mockRes();
  await handler({ method: 'POST', url: '/api/audit',
    headers: { host: 'localhost:3000' }, body: { url: 'exemplo.com' },
    socket: { remoteAddress: '127.0.0.1' } }, noConsent);
  assert.equal(noConsent.statusCode, 400);

  const evil = mockRes();
  await handler({ method: 'POST', url: '/api/audit',
    headers: { host: 'localhost:3000', origin: 'https://site-malicioso.example' },
    body: { url: 'exemplo.com', authorized: true },
    socket: { remoteAddress: '127.0.0.1' } }, evil);
  assert.equal(evil.statusCode, 403);
});

test('servidor local escuta somente em 127.0.0.1 por padrão', async () => {
  const { server, HOST } = require('../server');
  assert.equal(HOST, process.env.HOST || '127.0.0.1');
  await new Promise((resolve) => server.listen(0, HOST, resolve));
  const { address } = server.address();
  await new Promise((resolve) => server.close(resolve));
  assert.equal(address, '127.0.0.1');
});

/* ------------------------------------------------------------------ */
/* Nota com teto por gravidade                                         */
/* ------------------------------------------------------------------ */

test('nota: falha crítica limita a 49 e falha alta limita a 74', () => {
  const { scoreFindings } = require('../lib/audit');
  const make = (id, status, severity, category) => ({ id, category, status, severity });
  const good = [
    ...Array.from({ length: 9 }, (_, i) => make(`s${i}`, 'pass', 'media', 'security')),
    ...Array.from({ length: 8 }, (_, i) => make(`o${i}`, 'pass', 'baixa', 'seo')),
    ...Array.from({ length: 4 }, (_, i) => make(`p${i}`, 'pass', 'baixa', 'practices')),
  ];
  assert.equal(scoreFindings(good).overall, 100);
  assert.equal(scoreFindings(good).capped, null);

  const critical = scoreFindings([...good, make('exposed', 'fail', 'critica', 'security')]);
  assert.ok(critical.overall <= 49, `crítica deveria limitar a 49, veio ${critical.overall}`);
  assert.ok(critical.security <= 49);
  assert.equal(critical.capped.limit, 49);

  const high = scoreFindings([...good, make('redirect', 'fail', 'alta', 'security')]);
  assert.ok(high.overall <= 74, `alta deveria limitar a 74, veio ${high.overall}`);
  assert.equal(high.capped.limit, 74);

  const mild = scoreFindings([...good, make('x', 'fail', 'media', 'seo')]);
  assert.equal(mild.capped, null);
});

/* ------------------------------------------------------------------ */
/* Auditoria completa contra um site falso local (modo de teste)       */
/* ------------------------------------------------------------------ */

const http = require('node:http');
const { auditSite, relocalize, __test } = require('../lib/audit');

const CLEAN_HTML = '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">' +
  '<title>Loja Exemplo — roupas e acessórios</title>' +
  '<meta name="description" content="Loja de roupas e acessórios com entrega para todo o Brasil e troca facilitada.">' +
  '<meta name="viewport" content="width=device-width, initial-scale=1"></head>' +
  '<body><h1>Loja Exemplo</h1><p>Bem-vindo.</p></body></html>';

function startSite(handlers) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const path = req.url.split('?')[0];
      const handler = handlers[path] || handlers['*'];
      if (handler) return handler(req, res);
      res.statusCode = 404;
      res.end('not found');
    });
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, url: `http://127.0.0.1:${server.address().port}/` });
    });
  });
}

const page = (html, status = 200) => (req, res) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(html);
};

async function withSite(handlers, fn) {
  __test.setLocalMode(true);
  const site = await startSite(handlers);
  try {
    return await fn(site);
  } finally {
    __test.setLocalMode(false);
    __test.setOptionalBudget(20000);
    site.server.closeAllConnections();
    await new Promise((resolve) => site.server.close(resolve));
  }
}

test('auditoria completa: .env exposto vira falha crítica, limita a nota e não vaza o conteúdo', async () => {
  await withSite({
    '/': page(CLEAN_HTML),
    '/.env': (req, res) => { res.setHeader('Content-Type', 'text/plain'); res.end('APP_KEY=segredo-super-secreto\nDB_PASS=1234'); },
  }, async (site) => {
    const result = await auditSite(site.url, 'pt');
    const exposed = result.findings.find((f) => f.id === 'exposed');
    assert.equal(exposed.status, 'fail');
    assert.equal(exposed.severity, 'critica');
    assert.ok(result.scores.overall <= 49);
    assert.equal(result.scores.capped.severity, 'critica');
    assert.ok(!JSON.stringify(result).includes('segredo-super-secreto'));
    assert.ok(!result.promptMarkdown.includes('segredo-super-secreto'));
  });
});

test('auditoria completa: site sem arquivos sensíveis passa na verificação de .env', async () => {
  await withSite({ '/': page(CLEAN_HTML) }, async (site) => {
    const result = await auditSite(site.url, 'pt');
    assert.equal(result.findings.find((f) => f.id === 'exposed').status, 'pass');
    assert.equal(result.findings.find((f) => f.id === 'compromise').status, 'pass');
    assert.equal(result.counts.total, result.findings.length);
  });
});

test('auditoria completa: resposta 429 não vira nota nem acusação', async () => {
  await withSite({ '/': page('Too many requests', 429) }, async (site) => {
    const result = await auditSite(site.url, 'pt');
    assert.equal(result.scores.overall, null);
    assert.equal(result.findings.find((f) => f.id === 'blocked').status, 'unknown');
    assert.equal(result.findings.find((f) => f.id === 'exposed').status, 'unknown');
  });
});

test('auditoria completa: meta refresh para outro domínio gera alerta (indicador, não prova)', async () => {
  const html = CLEAN_HTML.replace('<head>', '<head><meta http-equiv="refresh" content="0; url=https://outro-dominio.example/">');
  await withSite({ '/': page(html) }, async (site) => {
    const result = await auditSite(site.url, 'pt');
    const compromise = result.findings.find((f) => f.id === 'compromise');
    assert.equal(compromise.status, 'warn');
    assert.match(compromise.detail, /outro-dominio\.example/);
  });
});

test('auditoria completa: verificação lenta estoura o prazo e vira "não verificado" sem travar', async () => {
  await withSite({
    '/': page(CLEAN_HTML),
    '/robots.txt': () => { /* nunca responde */ },
    '/sitemap.xml': () => { /* nunca responde */ },
  }, async (site) => {
    __test.setOptionalBudget(700);
    const started = Date.now();
    const result = await auditSite(site.url, 'pt');
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 4000, `auditoria demorou ${elapsed} ms`);
    assert.ok(result.findings.length > 5);
    assert.ok(result.findings.some((f) => /robots|sitemap/i.test(f.id) && f.status === 'unknown'),
      'robots/sitemap deveriam ficar não verificados');
  });
});

test('resultado pode ser traduzido de novo sem nova leitura do site', async () => {
  await withSite({ '/': page(CLEAN_HTML) }, async (site) => {
    const pt = await auditSite(site.url, 'pt');
    assert.ok(pt.__raw);
    assert.ok(!JSON.stringify(pt).includes('__raw'));
    const en = relocalize(pt.__raw, 'en');
    assert.equal(en.locale, 'en');
    assert.deepEqual(en.scores, pt.scores);
    assert.equal(en.findings.length, pt.findings.length);
    assert.notDeepEqual(en.findings.map((f) => f.title), pt.findings.map((f) => f.title));
  });
});

test('endpoint: trocar idioma usa o resultado em memória e não gasta o limite', async () => {
  const handler = require('../handlers/audit');
  await withSite({ '/': page(CLEAN_HTML) }, async (site) => {
    const call = async (body, ip = '10.9.9.9') => {
      const res = mockRes();
      await handler({ method: 'POST', url: '/api/audit', headers: { host: 'devguard.example' },
        body, socket: { remoteAddress: ip } }, res);
      return { res, data: JSON.parse(res.body) };
    };

    const first = await call({ url: site.url, authorized: true, locale: 'pt' });
    assert.equal(first.res.statusCode, 200);
    assert.ok(first.data.auditId);
    assert.equal(first.data.savedReport, null);

    // Bem mais de 12 trocas de idioma: nenhuma pode ser barrada pelo limite por hora.
    for (let i = 0; i < 15; i += 1) {
      const again = await call({ authorized: true, auditId: first.data.auditId, locale: i % 2 ? 'es' : 'en' });
      assert.equal(again.res.statusCode, 200, `troca ${i}`);
      assert.equal(again.data.auditId, first.data.auditId);
    }

    // Outro IP não pode ler o resultado de alguém.
    const stranger = await call({ authorized: true, auditId: first.data.auditId, locale: 'en' }, '10.1.1.1');
    assert.equal(stranger.res.statusCode, 410);
  });
});

test('auditoria completa: paginas internas, performance e acessibilidade', async () => {
  const home = CLEAN_HTML.replace('</body>',
    '<a href="/sobre">Sobre</a><a href="/quebrada">Quebrada</a>' +
    '<button></button><input type="text"></body>');
  await withSite({
    '/': page(home),
    '/sobre': page(CLEAN_HTML),
  }, async (site) => {
    const result = await auditSite(site.url, 'pt');
    const internal = result.findings.find((f) => f.id === 'internal-pages');
    assert.equal(internal.status, 'fail');
    assert.match(internal.detail, /\/quebrada/);
    assert.equal(result.findings.find((f) => f.id === 'performance').status, 'pass');
    const a11y = result.findings.find((f) => f.id === 'accessibility');
    assert.equal(a11y.status, 'warn');
    assert.match(a11y.detail, /botão/);
    const en = relocalize(result.__raw, 'en');
    assert.match(en.findings.find((f) => f.id === 'internal-pages').detail, /404/);
    assert.match(en.findings.find((f) => f.id === 'accessibility').detail, /button/);
  });
});

/* ------------------------------------------------------------------ */
/* Confiança: Confiança e reputacao                                         */
/* ------------------------------------------------------------------ */

const trust = require('../lib/trust');

test('confiança: marca fora do domínio oficial vira problema', () => {
  const fake = trust.urlSignalsFinding(
    new URL('https://nubank-seguranca.exemplo.com/login'),
    new URL('https://nubank-seguranca.exemplo.com/login'),
    [{ url: 'https://nubank-seguranca.exemplo.com/login', status: 200 }],
    rootDomain);
  assert.equal(fake.status, 'fail');
  assert.match(fake.detail, /nubank/);
  const official = trust.urlSignalsFinding(
    new URL('https://www.nubank.com.br/'), new URL('https://www.nubank.com.br/'),
    [{ url: 'https://www.nubank.com.br/', status: 200 }], rootDomain);
  assert.equal(official.status, 'pass');
  const short = trust.urlSignalsFinding(
    new URL('https://bit.ly/abc'), new URL('https://loja.exemplo.com/'),
    [{ url: 'https://bit.ly/abc', status: 301 }, { url: 'https://loja.exemplo.com/', status: 200 }],
    rootDomain);
  assert.equal(short.status, 'warn');
});

test('confiança: terceiros, formulário sensível e loja', () => {
  const info = analyzeHtml(
    '<!doctype html><html lang="pt-BR"><head><title>Loja</title></head><body>' +
    '<h1>Loja</h1><p>Produto por R$ 99,90. Comprar agora.</p>' +
    '<script src="https://cdn.exemplo.net/app.js"></script>' +
    '<img src="https://images.exemplo.org/foto.png" alt="foto">' +
    '<form action="https://pagamento.exemplo.net/checkout" method="post">' +
    '<input type="password" name="senha"></form></body></html>');
  const third = trust.thirdPartyFinding(info, new URL('https://loja.exemplo.com/'), rootDomain);
  assert.equal(third.status, 'pass');
  assert.match(third.detail, /2 domínio/);
  const forms = trust.sensitiveFormsFinding(info, new URL('https://loja.exemplo.com/'), rootDomain);
  assert.equal(forms.status, 'warn');
  assert.match(forms.detail, /outro domínio/);
  const store = trust.storeTrustFinding(info);
  assert.equal(store.status, 'fail');
  assert.match(store.detail, /CNPJ/);
  assert.equal(trust.validCnpj('11.222.333/0001-81'), true);
  assert.equal(trust.validCnpj('11.222.333/0001-00'), false);
});

test('confiança: idade do domínio via RDAP simulado', async () => {
  const recent = new Date(Date.now() - 5 * 86400000).toISOString();
  const fetcher = async () => ({
    ok: true,
    text: async () => JSON.stringify({
      events: [
        { eventAction: 'registration', eventDate: recent },
        { eventAction: 'expiration', eventDate: new Date(Date.now() + 360 * 86400000).toISOString() },
      ],
    }),
  });
  const item = await trust.domainAgeFinding('loja-nova.com.br', rootDomain, undefined, fetcher);
  assert.equal(item.status, 'warn');
  assert.equal(item.severity, 'alta');
  assert.match(item.detail, /apenas 5 dia/);
  const shared = await trust.domainAgeFinding('meusite.vercel.app', rootDomain, undefined, fetcher);
  assert.equal(shared.status, 'unknown');
});

test('confiança: urlscan só com chave e só histórico', async () => {
  const noKey = await trust.urlscanFinding('exemplo.com', rootDomain, '', undefined, async () => {
    throw new Error('nao deveria chamar');
  });
  assert.equal(noKey.status, 'unknown');
  let seenUrl = '';
  let seenKey = '';
  const fetcher = async (url, opts) => {
    seenUrl = String(url);
    seenKey = opts.headers['API-Key'];
    return {
      ok: true,
      json: async () => ({
        total: 3,
        results: [{ verdicts: { overall: { malicious: true, score: 100 } } }],
      }),
    };
  };
  const item = await trust.urlscanFinding('exemplo.com', rootDomain, 'chave-do-usuario', undefined, fetcher);
  assert.equal(item.status, 'fail');
  assert.match(seenUrl, /urlscan\.io\/api\/v1\/search/);
  assert.equal(seenKey, 'chave-do-usuario');
  assert.ok(!JSON.stringify(item).includes('chave-do-usuario'));
});

test('auditoria completa: categoria confiança entra na nota e traduz', async () => {
  __test.setTrustFetchers({
    rdap: async () => ({
      ok: true,
      text: async () => JSON.stringify({
        events: [{ eventAction: 'registration', eventDate: '2020-01-01T00:00:00Z' }],
      }),
    }),
    urlscan: async () => ({ ok: true, json: async () => ({ total: 0, results: [] }) }),
  });
  try {
    await withSite({ '/': page(CLEAN_HTML) }, async (site) => {
      const result = await auditSite(site.url, 'pt', { urlscanApiKey: 'segredo-teste' });
      const ids = result.findings.filter((f) => f.category === 'trust').map((f) => f.id);
      assert.deepEqual(ids.sort(), [
        'domain-age', 'sensitive-forms', 'store-trust',
        'third-party', 'url-signals', 'urlscan-history',
      ]);
      assert.equal(typeof result.scores.trust, 'number');
      assert.ok(!JSON.stringify(result).includes('segredo-teste'));
      const en = relocalize(result.__raw, 'en');
      assert.equal(en.findings.find((f) => f.id === 'url-signals').title, 'Scam signs in the address');
      assert.match(en.findings.find((f) => f.id === 'domain-age').detail, /IP|registration/i);
      const es = relocalize(result.__raw, 'es');
      assert.equal(es.findings.find((f) => f.id === 'store-trust').title, 'Datos de confianza de la tienda');
    });
  } finally {
    __test.setTrustFetchers({});
  }
});
