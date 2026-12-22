'use strict';

/**
 * DevGuard Auditoria - modulo Confiança e reputacao.
 *
 * Sinais passivos inspirados em verificadores de link, sem selo garantido:
 * idade do dominio (RDAP publico), sinais de golpe no endereco, dominios
 * de terceiros carregados, formularios sensiveis, dados de loja e consulta
 * OPCIONAL ao historico do urlscan.io com a chave do proprio usuario.
 * Nada e enviado para scan publico; a URL auditada nunca e submetida.
 */

const net = require('node:net');

function finding(id, status, severity, detail, impact, fix) {
  return { id, category: 'trust', title: TITLES[id] || id, status, severity, detail, impact, fix };
}

const TITLES = {
  'domain-age': 'Idade e registro do domínio',
  'url-signals': 'Sinais de golpe no endereço',
  'third-party': 'Domínios de terceiros carregados',
  'sensitive-forms': 'Formulários de senha e pagamento',
  'store-trust': 'Dados de confiança da loja',
  'urlscan-history': 'Histórico público no urlscan.io',
};

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'rebrand.ly', 'cutt.ly', 'shorturl.at', 'encurtador.dev', 'abre.ai',
]);

// Marca -> dominios oficiais conhecidos. Token da marca fora do dominio
// oficial e sinal classico de phishing (ex.: nubank-seguranca.exemplo.com).
const BRANDS = [
  ['nubank', ['nubank.com.br', 'nu.com.br']],
  ['itau', ['itau.com.br']],
  ['bradesco', ['bradesco.com.br']],
  ['santander', ['santander.com.br']],
  ['caixa', ['caixa.gov.br']],
  ['bancodobrasil', ['bb.com.br']],
  ['paypal', ['paypal.com', 'paypal.com.br']],
  ['mercadolivre', ['mercadolivre.com.br']],
  ['mercadopago', ['mercadopago.com.br']],
  ['amazon', ['amazon.com', 'amazon.com.br']],
  ['correios', ['correios.com.br']],
  ['govbr', ['gov.br']],
  ['receitafederal', ['gov.br']],
  ['netflix', ['netflix.com']],
  ['instagram', ['instagram.com']],
  ['facebook', ['facebook.com']],
  ['whatsapp', ['whatsapp.com']],
  ['microsoft', ['microsoft.com']],
  ['google', ['google.com', 'google.com.br']],
  ['apple', ['apple.com']],
  ['shopee', ['shopee.com.br']],
  ['magazineluiza', ['magazineluiza.com.br']],
  ['americanas', ['americanas.com.br']],
  ['casasbahia', ['casasbahia.com.br']],
];

const SHARED_SUFFIXES = [
  'vercel.app', 'netlify.app', 'github.io', 'gitlab.io', 'pages.dev',
  'web.app', 'firebaseapp.com', 'herokuapp.com', 'onrender.com',
  'railway.app', 'surge.sh', 'workers.dev', 'blogspot.com', 'wordpress.com',
];

function isSharedHost(hostname) {
  return SHARED_SUFFIXES.some((s) => hostname === s || hostname.endsWith(`.${s}`));
}

function normalizeToken(text) {
  return String(text || '')
    .normalize('NFD').replace(/[̀-ͯ]/g, '')
    .toLowerCase().replace(/[^a-z0-9]/g, '');
}

/** Sinais de golpe no endereco (inicial e final) e na cadeia de redirects. */
function urlSignalsFinding(initialUrl, finalUrl, chain, rootDomain) {
  const signals = [];
  let impersonation = false;
  const hosts = [...new Set([initialUrl.hostname, finalUrl.hostname])];

  for (const host of hosts) {
    if (net.isIP(host)) signals.push(`endereço usa IP em vez de nome (${host})`);
    if (SHORTENERS.has(host)) signals.push(`link encurtado (${host}) esconde o destino real`);
    if (host.split('.').some((label) => label.startsWith('xn--'))) {
      signals.push(`domínio internacionalizado/punycode (${host}) pode imitar letras de outra marca`);
    }
    const labels = host.split('.');
    if (labels.length >= 5) signals.push(`muitos subdomínios (${host})`);
    const root = rootDomain(host);
    const rootLabel = normalizeToken(root.split('.')[0]);
    const subLabels = labels.slice(0, labels.length - root.split('.').length)
      .map(normalizeToken).join('');
    const hyphens = (host.match(/-/g) || []).length;
    if (hyphens >= 3) signals.push(`muitos hífens no domínio (${host})`);
    for (const [brand, officials] of BRANDS) {
      const official = officials.some((o) => host === o || host.endsWith(`.${o}`));
      if (official) continue;
      if (subLabels.includes(brand) || (rootLabel.includes(brand) && rootLabel !== brand)) {
        signals.push(`nome de marca conhecida fora do domínio oficial (${brand} em ${host})`);
        impersonation = true;
      }
    }
  }

  const redirects = Math.max(0, (chain ? chain.length : 1) - 1);
  if (redirects >= 3) signals.push(`cadeia longa de redirecionamentos (${redirects})`);
  if (initialUrl.hostname !== finalUrl.hostname && !isSharedHost(initialUrl.hostname)) {
    signals.push(`endereço inicial leva para outro domínio (${initialUrl.hostname} → ${finalUrl.hostname})`);
  }

  const impact = 'Golpes costumam imitar marcas e esconder o destino real do link.';
  if (!signals.length) {
    return finding('url-signals', 'pass', 'alta',
      'Nenhum sinal comum de golpe no endereço: sem encurtador, sem IP, sem marca imitada e sem cadeia longa de redirecionamentos.',
      impact, 'Nenhuma ação necessária. Continue conferindo o endereço antes de digitar senha ou pagar.');
  }
  return finding('url-signals', impersonation ? 'fail' : 'warn', 'alta',
    `Sinais encontrados: ${[...new Set(signals)].join('; ')}. Isso é indicador, não prova de golpe.`,
    impact,
    'Confira se o endereço é exatamente o oficial da empresa, digitando você mesmo no navegador. Se o site é seu, evite encurtadores e domínios que imitam marcas.');
}

/** Dominios externos que a pagina carrega (scripts, imagens, iframes...). */
function thirdPartyFinding(htmlInfo, finalUrl, rootDomain) {
  if (!htmlInfo) return null;
  const own = rootDomain(finalUrl.hostname);
  const counts = new Map();
  for (const raw of htmlInfo.resourceUrls || []) {
    let url;
    try { url = new URL(raw, finalUrl); } catch { continue; }
    if (!/^https?:$/.test(url.protocol)) continue;
    const root = rootDomain(url.hostname);
    if (root === own) continue;
    counts.set(root, (counts.get(root) || 0) + 1);
  }
  const domains = [...counts.entries()].sort((a, b) => b[1] - a[1]);
  const impact = 'Cada domínio de terceiro pode rastrear o visitante e, se for invadido, afetar sua página.';
  if (!domains.length) {
    return finding('third-party', 'pass', 'media',
      'A página não carrega recursos de outros domínios.',
      impact, 'Nenhuma ação necessária.');
  }
  const list = domains.slice(0, 8).map(([d, n]) => `${d} (${n})`).join(', ');
  const many = domains.length > 10;
  return finding('third-party', many ? 'warn' : 'pass', 'media',
    `${domains.length} domínio(s) de terceiros carregado(s): ${list}${domains.length > 8 ? '…' : ''}.`,
    impact,
    many
      ? 'Revise se todos esses serviços são necessários e remova os que não forem.'
      : 'Nenhuma ação necessária. Continue monitorando.');
}

/** Formularios com senha/cartao: para onde enviam? */
function sensitiveFormsFinding(htmlInfo, finalUrl, rootDomain) {
  if (!htmlInfo) return null;
  const sensitive = (htmlInfo.forms || []).filter((f) => f.hasPassword || f.hasPaymentField);
  const impact = 'Senha e cartão devem ir só para o domínio esperado, sempre por HTTPS.';
  if (!sensitive.length) {
    return finding('sensitive-forms', 'pass', 'alta',
      'Nenhum formulário de senha ou pagamento encontrado na página inicial.',
      impact, 'Nenhuma ação necessária.');
  }
  const problems = [];
  let insecure = false;
  for (const form of sensitive) {
    let action;
    try { action = new URL(form.action || finalUrl.toString(), finalUrl); } catch { continue; }
    if (action.protocol !== 'https:') {
      insecure = true;
      problems.push(`formulário sensível envia sem HTTPS (${action.hostname})`);
    } else if (rootDomain(action.hostname) !== rootDomain(finalUrl.hostname)) {
      problems.push(`formulário sensível envia para outro domínio (${action.hostname})`);
    }
  }
  if (!problems.length) {
    return finding('sensitive-forms', 'pass', 'alta',
      `${sensitive.length} formulário(s) sensível(is) enviando para o próprio domínio por HTTPS.`,
      impact, 'Nenhuma ação necessária.');
  }
  return finding('sensitive-forms', insecure ? 'fail' : 'warn', 'alta',
    `Pontos encontrados: ${[...new Set(problems)].join('; ')}.`,
    impact,
    'Confirme se o destino é o gateway de pagamento ou login oficial esperado. Se não reconhecer, não digite senha nem cartão e investigue.');
}

function validCnpj(digits) {
  const d = String(digits || '').replace(/\D/g, '');
  if (d.length !== 14 || /^(\d)\1+$/.test(d)) return false;
  const calc = (len) => {
    let sum = 0;
    let weight = len - 7;
    for (let i = 0; i < len; i += 1) {
      sum += Number(d[i]) * weight;
      weight = weight === 2 ? 9 : weight - 1;
    }
    const rest = sum % 11;
    return rest < 2 ? 0 : 11 - rest;
  };
  return calc(12) === Number(d[12]) && calc(13) === Number(d[13]);
}

/** Loja: CNPJ, contato e troca/devolucao visiveis na pagina. */
function storeTrustFinding(htmlInfo) {
  if (!htmlInfo) return null;
  const impact = 'Loja sem CNPJ, contato e política de troca visíveis passa menos confiança e pode descumprir o Código de Defesa do Consumidor.';
  if (!htmlInfo.commerceSignals) {
    return finding('store-trust', 'unknown', 'baixa',
      'A página inicial não parece uma loja (sem preço, comprar ou carrinho visível), então esta verificação não se aplica.',
      impact, 'Se o site vende, deixe CNPJ, contato e política de troca visíveis na página inicial ou no rodapé.');
  }
  const missing = [];
  if (!htmlInfo.cnpj) missing.push('CNPJ não encontrado na página');
  else if (!validCnpj(htmlInfo.cnpj)) missing.push('CNPJ exibido não passa na conferência dos dígitos');
  if (!htmlInfo.hasContact) missing.push('contato (e-mail, telefone ou WhatsApp) não encontrado');
  if (!htmlInfo.hasReturnPolicy) missing.push('política de troca/devolução não encontrada');
  if (!missing.length) {
    return finding('store-trust', 'pass', 'media',
      'Loja com CNPJ válido nos dígitos, contato e política de troca/devolução visíveis na página.',
      impact, 'Nenhuma ação necessária. Isso não comprova que a empresa é idônea; continue monitorando.');
  }
  return finding('store-trust', missing.length >= 2 ? 'fail' : 'warn', 'media',
    `Pontos encontrados: ${missing.join('; ')}.`,
    impact,
    'Mostre CNPJ, contato real e política de troca/devolução no rodapé e nas páginas da loja.');
}

/* ------------------------------------------------------------------ */
/* Idade do dominio via RDAP publico                                   */
/* ------------------------------------------------------------------ */

function parseRdap(data) {
  if (!data || typeof data !== 'object') return null;
  const events = Array.isArray(data.events) ? data.events : [];
  const find = (action) => {
    const ev = events.find((e) => e && e.eventAction === action && e.eventDate);
    return ev ? ev.eventDate : null;
  };
  const registeredAt = find('registration');
  const expiresAt = find('expiration');
  if (!registeredAt) return null;
  return { registeredAt, expiresAt, status: Array.isArray(data.status) ? data.status : [] };
}

async function fetchRdap(domain, signal, fetcher) {
  const doFetch = fetcher || globalThis.fetch;
  const url = `https://rdap.org/domain/${encodeURIComponent(domain)}`;
  const timeout = AbortSignal.timeout(8000);
  const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
  const res = await doFetch(url, {
    signal: combined,
    headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': 'DevGuard-Auditoria/1.0.0' },
    redirect: 'follow',
  });
  if (!res.ok) return null;
  const text = await res.text();
  if (text.length > 512 * 1024) return null;
  return parseRdap(JSON.parse(text));
}

async function domainAgeFinding(hostname, rootDomain, signal, fetcher) {
  const impact = 'Domínio criado há poucos dias é sinal comum de golpe; domínio antigo não garante honestidade, mas pesa a favor.';
  if (net.isIP(hostname)) {
    return finding('domain-age', 'unknown', 'media',
      'O endereço usa IP, então não há domínio para consultar o registro.',
      impact, 'Use um domínio próprio com HTTPS para passar confiança.');
  }
  if (isSharedHost(hostname)) {
    return finding('domain-age', 'unknown', 'media',
      `O site usa domínio compartilhado (${hostname}); a idade medida seria da plataforma, não do seu site.`,
      impact, 'Com domínio próprio, dá para acompanhar idade e reputação do seu negócio.');
  }
  const domain = rootDomain(hostname);
  let info = null;
  try { info = await fetchRdap(domain, signal, fetcher); } catch { info = null; }
  if (!info) {
    return finding('domain-age', 'unknown', 'media',
      `Não foi possível consultar o registro público (RDAP) de ${domain} agora.`,
      impact, 'Reanalise mais tarde para confirmar a idade do domínio.');
  }
  const registered = new Date(info.registeredAt);
  const ageDays = Math.floor((Date.now() - registered.getTime()) / 86400000);
  const dateText = registered.toISOString().slice(0, 10);
  let expiresNote = '';
  let expiringSoon = false;
  if (info.expiresAt) {
    const daysLeft = Math.floor((new Date(info.expiresAt).getTime() - Date.now()) / 86400000);
    if (daysLeft >= 0) {
      expiresNote = ` Registro válido por mais ${daysLeft} dia(s).`;
      expiringSoon = daysLeft <= 30;
    }
  }
  if (ageDays < 30) {
    return finding('domain-age', 'warn', 'alta',
      `Domínio ${domain} registrado em ${dateText}, há apenas ${ageDays} dia(s).${expiresNote}`,
      impact,
      'Se o site é seu, construa reputação com o tempo e mostre CNPJ/contato. Se é de outra empresa, redobre o cuidado antes de pagar.');
  }
  if (ageDays < 180 || expiringSoon) {
    return finding('domain-age', 'warn', 'media',
      `Domínio ${domain} registrado em ${dateText}, há ${ageDays} dia(s).${expiresNote}`,
      impact,
      expiringSoon
        ? 'Renove o registro do domínio antes do vencimento para o site não sair do ar.'
        : 'Nenhuma ação urgente. Continue monitorando.');
  }
  return finding('domain-age', 'pass', 'media',
    `Domínio ${domain} registrado em ${dateText}, há ${ageDays} dia(s).${expiresNote}`,
    impact, 'Nenhuma ação necessária. Continue monitorando.');
}

/* ------------------------------------------------------------------ */
/* urlscan.io: somente historico, somente com a chave do usuario       */
/* ------------------------------------------------------------------ */

function parseUrlscan(data) {
  if (!data || typeof data !== 'object') return null;
  const results = Array.isArray(data.results) ? data.results : [];
  const total = typeof data.total === 'number' ? data.total : results.length;
  let malicious = 0;
  for (const item of results) {
    const verdict = item && item.verdicts && item.verdicts.overall;
    if (verdict && (verdict.malicious === true || (typeof verdict.score === 'number' && verdict.score >= 50))) {
      malicious += 1;
    }
  }
  return { total, malicious, shown: results.length };
}

async function urlscanFinding(hostname, rootDomain, apiKey, signal, fetcher) {
  const impact = 'Histórico público pode mostrar se o domínio já apareceu em análises de phishing ou golpe.';
  if (!apiKey) {
    return finding('urlscan-history', 'unknown', 'baixa',
      'Consulta opcional não configurada: informe sua chave de API do urlscan.io para ver o histórico público do domínio. Nada é enviado para scan público.',
      impact, 'Crie uma conta gratuita no urlscan.io e cole sua chave no campo opcional antes de analisar.');
  }
  const domain = rootDomain(hostname);
  const doFetch = fetcher || globalThis.fetch;
  let parsed = null;
  try {
    const timeout = AbortSignal.timeout(8000);
    const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
    const res = await doFetch(
      `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(`domain:${domain}`)}&size=10`,
      {
        signal: combined,
        headers: { 'API-Key': apiKey, Accept: 'application/json', 'User-Agent': 'DevGuard-Auditoria/1.0.0' },
      });
    if (!res.ok) throw new Error(`urlscan ${res.status}`);
    parsed = parseUrlscan(await res.json());
  } catch {
    parsed = null;
  }
  if (!parsed) {
    return finding('urlscan-history', 'unknown', 'baixa',
      'Não foi possível consultar o histórico do urlscan.io agora (chave inválida, limite ou rede).',
      impact, 'Confira sua chave de API e reanalise mais tarde.');
  }
  if (parsed.malicious > 0) {
    return finding('urlscan-history', 'fail', 'alta',
      `O histórico público do urlscan.io tem ${parsed.total} análise(s) de ${domain}, com ${parsed.malicious} veredito(s) malicioso(s) entre as recentes.`,
      impact,
      'Trate o domínio como suspeito: não digite senha nem pague até confirmar com a empresa por um canal oficial.');
  }
  if (parsed.total === 0) {
    return finding('urlscan-history', 'unknown', 'baixa',
      `Nenhuma análise pública de ${domain} foi encontrada no urlscan.io. Ausência de histórico não prova que o site é seguro.`,
      impact, 'Use os outros sinais desta auditoria para decidir.');
  }
  return finding('urlscan-history', 'pass', 'media',
    `O histórico público do urlscan.io tem ${parsed.total} análise(s) de ${domain}, sem veredito malicioso entre as recentes.`,
    impact, 'Nenhuma ação necessária. Continue monitorando.');
}

module.exports = {
  urlSignalsFinding,
  thirdPartyFinding,
  sensitiveFormsFinding,
  storeTrustFinding,
  domainAgeFinding,
  urlscanFinding,
  parseRdap,
  parseUrlscan,
  validCnpj,
  isSharedHost,
};
