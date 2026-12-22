'use strict';

/**
 * DevGuard Auditoria - motor de auditoria passiva.
 * Zero dependências. Somente requisições GET comuns, sem executar
 * JavaScript do site analisado e sem tentar explorar falhas.
 */

const dns = require('node:dns').promises;
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const zlib = require('node:zlib');
const { normalizeLocale, translateFinding, CATEGORY_LABELS, SEVERITY_LABELS, PROMPT_STRINGS } = require('./locales');
const trust = require('./trust');

const USER_AGENT = 'DevGuard-Auditoria/1.0.0 (+https://devferaboy.vercel.app)';
const MAX_REDIRECTS = 5;
// Prazos: a página principal tem até 25 s; as verificações extras rodam em
// paralelo e dividem mais 20 s. O que não terminar vira "não verificado".
const MAIN_FETCH_BUDGET_MS = 25000;
let optionalBudgetMs = 20000;
// Somente os testes automatizados ligam este modo (por __test). Ele nunca é
// acessível por requisição: libera 127.0.0.1 para auditar um servidor falso.
let LOCAL_TEST_MODE = false;
let trustFetchers = {};
const IS_TEST_RUN = process.env.NODE_ENV === 'test' ||
  Boolean(process.env.NODE_TEST_CONTEXT) ||
  process.execArgv.some((arg) => arg === '--test' || arg.startsWith('--test='));
const isTestHost = (host) => LOCAL_TEST_MODE && (host === '127.0.0.1' || host === 'localhost');
const REQUEST_TIMEOUT_MS = 8000;
const CERT_ERRORS = new Set([
  'CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'ERR_TLS_CERT_ALTNAME_INVALID', 'CERT_UNTRUSTED',
]);

class AuditError extends Error {
  constructor(message, status = 400, code = 'AUDIT_ERROR') {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/* ------------------------------------------------------------------ */
/* Validacao de URL e proteção contra SSRF                             */
/* ------------------------------------------------------------------ */

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, part) => ((acc << 8) + Number(part)) >>> 0, 0);
}

function ipv4In(ip, base, prefix) {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}

const PRIVATE_IPV4 = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
  ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

function ipv6ToBytes(ip) {
  let text = ip;
  // IPv4 embutido no fim (::ffff:127.0.0.1) vira dois grupos hexadecimais.
  const embedded = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (embedded) {
    const parts = embedded[1].split('.').map(Number);
    const hi = ((parts[0] << 8) | parts[1]).toString(16);
    const lo = ((parts[2] << 8) | parts[3]).toString(16);
    text = `${text.slice(0, embedded.index)}${hi}:${lo}`;
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 && left.length !== 8) return null;
  if (left.length + right.length > 8) return null;
  const groups = halves.length === 2
    ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right]
    : left;
  const bytes = [];
  for (const group of groups) {
    const value = parseInt(group || '0', 16);
    if (Number.isNaN(value) || value > 0xffff) return null;
    bytes.push(value >> 8, value & 0xff);
  }
  return bytes.length === 16 ? bytes : null;
}

function isPrivateIp(ip) {
  if (!ip || typeof ip !== 'string') return true;
  const clean = ip.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];

  if (net.isIPv4(clean)) {
    return PRIVATE_IPV4.some(([base, prefix]) => ipv4In(clean, base, prefix));
  }
  if (!net.isIPv6(clean)) return true; // formato desconhecido: bloqueia

  // Comparacao por bytes: pega IPv4 mapeado em qualquer escrita
  // (::ffff:127.0.0.1 e ::ffff:7f00:1 sao o mesmo endereco).
  const b = ipv6ToBytes(clean);
  if (!b) return true;
  const embeddedV4 = (offset) => b.slice(offset, offset + 4).join('.');
  const firstWord = (b[0] << 8) | b[1];

  if (b.every((byte) => byte === 0)) return true; // :: nao especificado
  if (b.slice(0, 15).every((byte) => byte === 0) && b[15] === 1) return true; // ::1
  // IPv4 mapeado ::ffff:0:0/96 e compativel ::/96: vale o IPv4 embutido.
  if (b.slice(0, 10).every((byte) => byte === 0) && b[10] === 0xff && b[11] === 0xff) {
    return isPrivateIp(embeddedV4(12));
  }
  if (b.slice(0, 12).every((byte) => byte === 0)) return true; // ::/96 compativel
  if (firstWord === 0x2002) return isPrivateIp(embeddedV4(2)); // 6to4 embute IPv4
  if (firstWord === 0x2001 && b[2] === 0 && b[3] === 0) return true; // Teredo
  if (firstWord === 0x0064 && b[2] === 0xff && b[3] === 0x9b) return true; // NAT64
  if ((b[0] & 0xfe) === 0xfc) return true; // unique-local fc00::/7
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return true; // link-local fe80::/10
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0xc0) return true; // site-local fec0::/10
  if (b[0] === 0xff) return true; // multicast ff00::/8
  if (firstWord === 0x2001 && b[2] === 0x0d && b[3] === 0xb8) return true; // documentacao
  if (firstWord === 0x2001 && b[2] === 0x00 && b[3] === 0x02) return true; // benchmarking
  if (firstWord === 0x0100 && b[2] === 0 && b[3] === 0) return true; // discard 100::/64
  return false;
}

function validateTargetUrl(input) {
  if (typeof input !== 'string') {
    throw new AuditError('Informe o endereço do site para analisar.');
  }
  let raw = input.trim();
  if (!raw || raw.length > 2048) {
    throw new AuditError('Informe um endereço de site válido.');
  }
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = `https://${raw}`;

  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new AuditError('Esse endereço não parece válido. Confira e tente de novo.');
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new AuditError('Só é possível analisar sites http ou https.');
  }
  if (url.username || url.password) {
    throw new AuditError('Remova usuário e senha do endereço antes de analisar.');
  }
  if (isTestHost(url.hostname.toLowerCase())) { url.hash = ''; return url; }
  const defaultPort = url.protocol === 'https:' ? '443' : '80';
  if (url.port && url.port !== defaultPort) {
    throw new AuditError('Por segurança, a auditoria aceita apenas as portas padrão 80 e 443.');
  }

  const host = url.hostname.toLowerCase();
  if (
    !host || host === 'localhost' || host.endsWith('.localhost') ||
    host.endsWith('.local') || host.endsWith('.internal') ||
    host.endsWith('.home') || host.endsWith('.lan') || !host.includes('.') && !net.isIP(host)
  ) {
    throw new AuditError('Esse endereço aponta para uma rede local e não pode ser analisado.');
  }
  if (net.isIP(host) && isPrivateIp(host)) {
    throw new AuditError('Esse endereço aponta para uma rede privada e não pode ser analisado.');
  }

  url.hash = '';
  return url;
}

async function resolvePublicAddresses(hostname) {
  if (isTestHost(hostname)) return [{ address: '127.0.0.1', family: 4 }];
  if (net.isIP(hostname)) {
    if (isPrivateIp(hostname)) {
      throw new AuditError('Esse endereço aponta para uma rede privada e não pode ser analisado.');
    }
    return [{ address: hostname, family: net.isIPv6(hostname) ? 6 : 4 }];
  }

  let records;
  try {
    records = await Promise.race([
      dns.lookup(hostname, { all: true, verbatim: true }),
      new Promise((_, reject) => setTimeout(
        () => reject(new Error('dns-timeout')), 5000)),
    ]);
  } catch {
    throw new AuditError('Não foi possível encontrar esse site. Confira o endereço.', 422, 'DNS_FAILED');
  }
  if (!records.length || records.some((record) => isPrivateIp(record.address))) {
    throw new AuditError('Esse endereço resolve para uma rede privada e não pode ser analisado.');
  }
  // O IP validado e "fixado" na conexão (lookup customizado), o que
  // impede troca de DNS entre a validação e a requisição (rebinding).
  // IPv4 primeiro: alguns ambientes nao tem saida IPv6 funcional.
  return records.slice().sort((a, b) => a.family - b.family);
}

/* ------------------------------------------------------------------ */
/* Requisicao segura: IP fixado, timeout, limite de tamanho            */
/* ------------------------------------------------------------------ */

function decompress(buffer, encoding, maxBytes) {
  return new Promise((resolve) => {
    const enc = String(encoding || '').toLowerCase();
    let stream = null;
    if (enc.includes('br')) stream = zlib.createBrotliDecompress();
    else if (enc.includes('gzip')) stream = zlib.createGunzip();
    else if (enc.includes('deflate')) stream = zlib.createInflate();
    if (!stream) return resolve(buffer.subarray(0, maxBytes));

    const chunks = [];
    let total = 0;
    let done = false;
    const timer = setTimeout(() => {
      if (!done) { done = true; resolve(buffer.subarray(0, maxBytes)); }
    }, 3000);
    const finish = () => {
      if (!done) { done = true; clearTimeout(timer); resolve(Buffer.concat(chunks).subarray(0, maxBytes)); }
    };
    stream.on('data', (chunk) => {
      total += chunk.length;
      if (total <= maxBytes) chunks.push(chunk);
      else { chunks.push(chunk.subarray(0, Math.max(0, maxBytes - (total - chunk.length)))); stream.destroy(); finish(); }
    });
    stream.on('end', finish);
    stream.on('error', () => { if (!done) { done = true; clearTimeout(timer); resolve(chunks.length ? Buffer.concat(chunks).subarray(0, maxBytes) : buffer.subarray(0, maxBytes)); } });
    stream.end(buffer);
  });
}

async function safeRequestOnce(url, pinned, { maxBytes = 512 * 1024, readBody = true, signal } = {}) {
  const target = validateTargetUrl(url.toString());
  const transport = target.protocol === 'https:' ? https : http;
  const started = Date.now();

  return new Promise((resolve, reject) => {
    let settled = false;
    let deadline = null;
    const onAbort = () => {
      const error = new AuditError('O site demorou demais para responder.', 504, 'TIMEOUT');
      req.destroy(error);
      fail(error);
    };
    const cleanup = () => {
      clearTimeout(deadline);
      if (signal) signal.removeEventListener('abort', onAbort);
    };
    const fail = (error) => {
      if (!settled) { settled = true; cleanup(); reject(error); }
    };
    const succeed = (value) => {
      if (!settled) { settled = true; cleanup(); resolve(value); }
    };
    if (signal) {
      if (signal.aborted) {
        return fail(new AuditError('O site demorou demais para responder.', 504, 'TIMEOUT'));
      }
      signal.addEventListener('abort', onAbort, { once: true });
    }

    const req = transport.request({
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port || (target.protocol === 'https:' ? 443 : 80),
      path: `${target.pathname}${target.search}`,
      method: 'GET',
      servername: net.isIP(target.hostname) ? undefined : target.hostname,
      rejectUnauthorized: true,
      lookup: (hostname, options, callback) => {
        if (options && options.all) callback(null, [{ address: pinned.address, family: pinned.family }]);
        else callback(null, pinned.address, pinned.family);
      },
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'text/html,application/xhtml+xml,text/plain,application/xml;q=0.8,*/*;q=0.5',
        'Accept-Encoding': 'gzip, deflate, br',
        'Accept-Language': 'pt-BR,pt;q=0.9,en;q=0.5',
        Connection: 'close',
      },
    }, (res) => {
      const ttfbMs = Date.now() - started;
      const socket = res.socket;
      let tls = null;
      if (target.protocol === 'https:' && socket && typeof socket.getPeerCertificate === 'function') {
        try {
          const cert = socket.getPeerCertificate();
          tls = {
            protocol: typeof socket.getProtocol === 'function' ? socket.getProtocol() : null,
            validTo: cert && cert.valid_to ? cert.valid_to : null,
            issuer: cert && cert.issuer ? (cert.issuer.O || cert.issuer.CN || null) : null,
          };
        } catch { tls = null; }
      }

      if (!readBody) {
        res.destroy();
        succeed({
          status: res.statusCode, headers: res.headers, body: Buffer.alloc(0),
          text: '', truncated: false, ttfbMs, totalMs: Date.now() - started, tls,
        });
        return;
      }

      const chunks = [];
      let total = 0;
      let truncated = false;
      const rawCap = Math.max(maxBytes * 2, 64 * 1024);
      res.on('data', (chunk) => {
        total += chunk.length;
        if (total <= rawCap) chunks.push(chunk);
        else if (!truncated) { truncated = true; res.destroy(); }
      });
      let bodyFinished = false;
      const finishBody = async () => {
        if (bodyFinished) return;
        bodyFinished = true;
        const raw = Buffer.concat(chunks);
        const body = await decompress(raw, res.headers['content-encoding'], maxBytes);
        succeed({
          status: res.statusCode, headers: res.headers, body,
          text: body.toString('utf8'), truncated: truncated || body.length >= maxBytes,
          ttfbMs, totalMs: Date.now() - started, tls,
        });
      };
      res.on('end', finishBody);
      res.on('close', () => { if (truncated) finishBody(); });
      res.on('error', (error) => {
        // Alguns sites/proxies derrubam a conexão no meio de páginas grandes.
        // Com pelo menos 1 KB lido, o relatório usa a parte recebida
        // (cabeçalhos + início do HTML) em vez de falhar por completo.
        if (total >= 1024) {
          truncated = true;
          finishBody();
          return;
        }
        const wrapped = new AuditError('A conexão com o site foi interrompida durante a leitura.', 502, error.code || 'FETCH_FAILED');
        wrapped.causeCode = error.code || null;
        fail(wrapped);
      });
    });

    req.setTimeout(REQUEST_TIMEOUT_MS, () => {
      req.destroy(new AuditError('O site demorou demais para responder.', 504, 'TIMEOUT'));
    });
    // Prazo absoluto: vale mesmo se a conexão travar antes do socket abrir.
    deadline = setTimeout(() => {
      const error = new AuditError('O site demorou demais para responder.', 504, 'TIMEOUT');
      req.destroy(error);
      fail(error);
    }, REQUEST_TIMEOUT_MS + 2000);
    req.on('error', (error) => {
      if (error instanceof AuditError) return fail(error);
      const wrapped = new AuditError('Não foi possível acessar esse site agora.', 502, error.code || 'FETCH_FAILED');
      wrapped.causeCode = error.code || null;
      fail(wrapped);
    });
    req.end();
  });
}

async function safeRequest(url, options = {}) {
  const target = validateTargetUrl(url.toString());
  const addresses = await resolvePublicAddresses(target.hostname);
  let lastError = null;
  for (const pinned of addresses.slice(0, 3)) {
    try {
      return await safeRequestOnce(target, pinned, options);
    } catch (error) {
      lastError = error;
      // Prazo estourado, certificado ou validacao: trocar o IP nao melhora.
      if (options.signal && options.signal.aborted) throw error;
      if (error && (CERT_ERRORS.has(error.causeCode) || error.status === 400)) throw error;
    }
  }
  throw lastError;
}

async function safeFetch(url, { maxBytes, maxRedirects = MAX_REDIRECTS, signal } = {}) {
  let current = validateTargetUrl(url.toString());
  const chain = [];
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const response = await safeRequest(current, { maxBytes, signal });
    chain.push({ url: current.toString(), status: response.status });
    const location = response.headers.location;
    if ([301, 302, 303, 307, 308].includes(response.status) && location) {
      if (hop === maxRedirects) {
        throw new AuditError('O site redireciona vezes demais.', 422, 'TOO_MANY_REDIRECTS');
      }
      current = validateTargetUrl(new URL(location, current).toString());
      continue;
    }
    return { ...response, finalUrl: current, chain };
  }
  throw new AuditError('O site redireciona vezes demais.', 422, 'TOO_MANY_REDIRECTS');
}

/* ------------------------------------------------------------------ */
/* Leitura simples do HTML (sem executar nada)                         */
/* ------------------------------------------------------------------ */

function decodeEntities(text) {
  return String(text || '')
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#39;|&após;/g, "'")
    .replace(/&nbsp;/g, ' ').replace(/\s+/g, ' ').trim();
}

function parseAttrs(tag) {
  const attrs = {};
  const regex = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`=<>]+))/g;
  let match;
  while ((match = regex.exec(tag)) !== null) {
    attrs[match[1].toLowerCase()] = decodeEntities(match[2] ?? match[3] ?? match[4] ?? '');
  }
  return attrs;
}

function analyzeHtml(html) {
  const source = String(html || '');
  const head = (source.match(/<head[\s\S]*?<\/head>/i) || [source.slice(0, 120000)])[0];

  const titleMatch = head.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const metas = {};
  for (const tag of head.match(/<meta\b[^>]*>/gi) || []) {
    const attrs = parseAttrs(tag);
    const key = (attrs.name || attrs.property || attrs['http-equiv'] || '').toLowerCase();
    if (key && attrs.content !== undefined) metas[key] = attrs.content;
    if (attrs.charset) metas.charset = attrs.charset;
  }

  let canonical = null;
  let favicon = false;
  for (const tag of head.match(/<link\b[^>]*>/gi) || []) {
    const attrs = parseAttrs(tag);
    const rel = (attrs.rel || '').toLowerCase();
    if (rel.includes('canonical')) canonical = attrs.href || null;
    if (rel.includes('icon')) favicon = true;
  }

  const htmlTag = (source.match(/<html\b[^>]*>/i) || [''])[0];
  const lang = parseAttrs(htmlTag).lang || null;
  const h1Count = (source.match(/<h1\b/gi) || []).length;

  const images = source.match(/<img\b[^>]*>/gi) || [];
  const imagesWithoutAlt = images.filter((tag) => {
    const attrs = parseAttrs(tag);
    return attrs.alt === undefined || attrs.alt === '';
  }).length;

  const insecureResources = [];
  for (const tag of source.match(/<(?:img|script|link|iframe|source|video|audio)\b[^>]*>/gi) || []) {
    const attrs = parseAttrs(tag);
    const value = attrs.src || attrs.href || '';
    if (/^http:\/\//i.test(value)) insecureResources.push(value.slice(0, 120));
  }

  // Sinais passivos de possivel invasao (indicadores, nao prova).
  // Iframes dentro de <noscript> (ex.: Google Tag Manager) sao legitimos.
  const withoutNoscript = source.replace(/<noscript[\s\S]*?<\/noscript>/gi, '');
  const hiddenIframes = (withoutNoscript.match(/<iframe\b[^>]*>/gi) || []).filter((tag) => {
    const attrs = parseAttrs(tag);
    if (/googletagmanager\.com/i.test(attrs.src || '')) return false;
    const style = (attrs.style || '').toLowerCase();
    return /display\s*:\s*none|visibility\s*:\s*hidden/.test(style) ||
      attrs.width === '0' || attrs.height === '0';
  }).length;
  const minerHosts = ['coinhive', 'coinimp', 'cryptoloot', 'minero.cc', 'webminepool', 'jsecoin'];
  const minerScripts = minerHosts.filter((host) => source.toLowerCase().includes(host));
  const obfuscation = [];
  if (/eval\s*\(\s*atob\s*\(/i.test(source)) obfuscation.push('eval(atob(...))');
  if (/document\.write\s*\(\s*unescape\s*\(/i.test(source)) obfuscation.push('document.write(unescape(...))');
  if (/String\.fromCharCode\s*\((\s*\d+\s*,){20,}/i.test(source)) obfuscation.push('String.fromCharCode longo');
  const metaRefresh = metas.refresh || null;

  const links = [];
  for (const tag of source.match(/<a\b[^>]*>/gi) || []) {
    const href = parseAttrs(tag).href;
    if (href) links.push(href);
  }
  const scriptTags = source.match(/<script\b[^>]*>/gi) || [];
  const styleTags = head.match(/<link\b[^>]*>/gi) || [];
  const renderBlocking = scriptTags.filter((tag) => {
    const attrs = parseAttrs(tag);
    return attrs.src && attrs.defer === undefined && attrs.async === undefined;
  }).length + styleTags.filter((tag) => (parseAttrs(tag).rel || '').toLowerCase().includes('stylesheet')).length;
  const resourceCount = (source.match(/<(?:img|script|link|iframe|source|video|audio)\b/gi) || []).length;
  const imagesWithoutDimensions = images.filter((tag) => {
    const attrs = parseAttrs(tag);
    return !attrs.width || !attrs.height;
  }).length;
  const buttons = [...source.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/gi)];
  const buttonsWithoutLabel = buttons.filter((m) => {
    const attrs = parseAttrs(`<button${m[1]}>`);
    const text = decodeEntities(m[2].replace(/<[^>]+>/g, ''));
    return !text && !attrs['aria-label'] && !attrs.title;
  }).length;
  const linkTags = [...source.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)];
  const linksWithoutText = linkTags.filter((m) => {
    const attrs = parseAttrs(`<a${m[1]}>`);
    const text = decodeEntities(m[2].replace(/<[^>]+>/g, ''));
    return !text && !attrs['aria-label'] && !attrs.title && !/<img\b[^>]*alt\s*=\s*["'][^"']+/i.test(m[2]);
  }).length;
  const labelFors = new Set([...source.matchAll(/<label\b[^>]*for\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]));
  const inputs = (source.match(/<input\b[^>]*>/gi) || []).filter((tag) => {
    const type = (parseAttrs(tag).type || 'text').toLowerCase();
    return !['hidden', 'submit', 'button', 'reset', 'image'].includes(type);
  });
  const inputsWithoutLabel = inputs.filter((tag) => {
    const attrs = parseAttrs(tag);
    return !attrs['aria-label'] && !attrs['aria-labelledby'] && !(attrs.id && labelFors.has(attrs.id));
  }).length;

  /* Confiança: dados para o modulo Confiança e reputacao */
  const resourceUrls = [];
  for (const tag of source.match(/<(?:img|script|link|iframe|source|video|audio)\b[^>]*>/gi) || []) {
    const attrs = parseAttrs(tag);
    const value = attrs.src || attrs.href;
    if (value) resourceUrls.push(value);
  }
  const forms = [];
  for (const match of source.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = parseAttrs(`<form${match[1]}>`);
    const inner = match[2];
    forms.push({
      action: attrs.action || '',
      method: (attrs.method || 'get').toLowerCase(),
      hasPassword: /<input\b[^>]*type\s*=\s*["']?password/i.test(inner),
      hasPaymentField: /(card|cartao|cartão|cc-|cvv|cvc|validade.*cart)/i.test(inner),
    });
  }
  const visibleText = decodeEntities(
    source.replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<[^>]+>/g, ' '));
  const cnpjMatch = visibleText.match(/\b\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}\b/);
  const commerceSignals = /R\$\s*\d|comprar agora|adicionar ao carrinho|carrinho de compras|finalizar compra|checkout/i
    .test(visibleText);
  const hasContact = /mailto:|tel:|wa\.me\/|api\.whatsapp\.com|whatsapp/i.test(source) ||
    /[\w.+-]+@[\w-]+\.[\w.-]+/.test(visibleText);
  const hasReturnPolicy = /troca|devolu|reembolso|arrependimento/i.test(visibleText);

  return {
    hiddenIframes,
    minerScripts,
    obfuscation,
    metaRefresh,
    doctype: /^\s*<!doctype html/i.test(source),
    title: titleMatch ? decodeEntities(titleMatch[1]) : '',
    metas,
    canonical,
    favicon,
    lang,
    h1Count,
    imageCount: images.length,
    imagesWithoutAlt,
    insecureResources,
    links,
    resourceCount,
    renderBlocking,
    imagesWithoutDimensions,
    buttonsWithoutLabel,
    linksWithoutText,
    inputsWithoutLabel,
    resourceUrls,
    forms,
    cnpj: cnpjMatch ? cnpjMatch[0] : null,
    commerceSignals,
    hasContact,
    hasReturnPolicy,
    htmlBytes: Buffer.byteLength(source, 'utf8'),
  };
}

/* ------------------------------------------------------------------ */
/* Verificacoes                                                        */
/* ------------------------------------------------------------------ */

function finding(id, category, title, status, severity, detail, impact, fix) {
  return { id, category, title, status, severity, detail, impact, fix };
}

const CATEGORIES = { security: 'Segurança', trust: 'Confiança', seo: 'SEO', practices: 'Boas práticas' };

function headerFindings(headers, finalUrl, htmlInfo) {
  const list = [];
  const get = (name) => headers[name] || '';
  const isHttps = finalUrl.protocol === 'https:';

  const hsts = get('strict-transport-security');
  const maxAge = Number((hsts.match(/max-age\s*=\s*(\d+)/i) || [])[1] || 0);
  if (!isHttps) {
    list.push(finding('hsts', 'security', 'HSTS (HTTPS forçado)', 'unknown', 'media',
      'Não se aplica enquanto o site não usa HTTPS.',
      'Sem HTTPS, dados podem ser interceptados no caminho.',
      'Ative HTTPS e depois o cabeçalho Strict-Transport-Security.'));
  } else if (hsts && maxAge >= 15552000) {
    list.push(finding('hsts', 'security', 'HSTS (HTTPS forçado)', 'pass', 'media',
      `Ativo com max-age de ${maxAge} segundos.`,
      'O navegador é obrigado a usar a conexão segura.',
      'Nenhuma ação necessária.'));
  } else if (hsts) {
    list.push(finding('hsts', 'security', 'HSTS (HTTPS forçado)', 'warn', 'media',
      `Ativo, mas com max-age curto (${maxAge} segundos).`,
      'A proteção expira rápido e o navegador pode voltar ao HTTP.',
      'Use max-age de pelo menos 15552000 (180 dias), idealmente 63072000.'));
  } else {
    list.push(finding('hsts', 'security', 'HSTS (HTTPS forçado)', 'fail', 'media',
      'Cabeçalho Strict-Transport-Security ausente.',
      'Um visitante pode ser redirecionado para a versão insegura do site.',
      'Adicione: Strict-Transport-Security: max-age=63072000; includeSubDomains'));
  }

  const csp = get('content-security-policy') || (htmlInfo && htmlInfo.metas['content-security-policy']) || '';
  if (csp && /unsafe-inline|unsafe-eval/i.test(csp)) {
    list.push(finding('csp', 'security', 'Content Security Policy (CSP)', 'warn', 'media',
      'CSP presente, mas libera unsafe-inline ou unsafe-eval.',
      'Isso enfraquece a proteção contra scripts maliciosos injetados.',
      'Remova unsafe-inline/unsafe-eval aos poucos, testando cada página.'));
  } else if (csp) {
    list.push(finding('csp', 'security', 'Content Security Policy (CSP)', 'pass', 'media',
      'CSP presente no cabeçalho ou na página.',
      'Ajuda a bloquear scripts e conteúdos não autorizados.',
      'Nenhuma ação necessária.'));
  } else {
    list.push(finding('csp', 'security', 'Content Security Policy (CSP)', 'fail', 'media',
      'Nenhuma CSP encontrada.',
      'Se algum script malicioso entrar na página, nada limita o estrago.',
      "Comece com uma CSP compativel com seu site, ex.: default-src 'self'; frame-ancestors 'none'; base-uri 'self' - e teste tudo antes de publicar."));
  }

  const frame = get('x-frame-options');
  if (/deny|sameorigin/i.test(frame) || /frame-ancestors/i.test(csp)) {
    list.push(finding('frame', 'security', 'Proteção contra incorporação (clickjacking)', 'pass', 'media',
      'O site não pode ser embutido em páginas de terceiros.',
      'Evita golpes que colocam seu site dentro de uma página falsa.',
      'Nenhuma ação necessária.'));
  } else {
    list.push(finding('frame', 'security', 'Proteção contra incorporação (clickjacking)', 'warn', 'media',
      'Sem X-Frame-Options nem frame-ancestors na CSP.',
      'Outra página pode embutir seu site e enganar visitantes.',
      "Adicione X-Frame-Options: SAMEORIGIN ou frame-ancestors 'self' na CSP."));
  }

  if (/nosniff/i.test(get('x-content-type-options'))) {
    list.push(finding('nosniff', 'security', 'X-Content-Type-Options', 'pass', 'baixa',
      'Cabeçalho nosniff presente.',
      'O navegador respeita o tipo real dos arquivos.',
      'Nenhuma ação necessária.'));
  } else {
    list.push(finding('nosniff', 'security', 'X-Content-Type-Options', 'warn', 'baixa',
      'Cabeçalho X-Content-Type-Options ausente.',
      'O navegador pode interpretar arquivos de forma errada e perigosa.',
      'Adicione: X-Content-Type-Options: nosniff'));
  }

  const referrer = get('referrer-policy');
  if (referrer && !/unsafe-url/i.test(referrer)) {
    list.push(finding('referrer', 'security', 'Referrer-Policy', 'pass', 'baixa',
      `Política definida: ${referrer}.`,
      'Controla quanta informação da página vaza para outros sites.',
      'Nenhuma ação necessária.'));
  } else {
    list.push(finding('referrer', 'security', 'Referrer-Policy', 'warn', 'baixa',
      referrer ? 'Politica unsafe-url expoe o endereço completo.' : 'Cabeçalho Referrer-Policy ausente.',
      'Enderecos de páginas internas podem vazar para sites externos.',
      'Adicione: Referrer-Policy: strict-origin-when-cross-origin'));
  }

  if (get('permissions-policy')) {
    list.push(finding('permissions', 'security', 'Permissions-Policy', 'pass', 'baixa',
      'Permissões do navegador controladas por cabeçalho.',
      'Camera, microfone e localização ficam bloqueados por padrão.',
      'Nenhuma ação necessária.'));
  } else {
    list.push(finding('permissions', 'security', 'Permissions-Policy', 'warn', 'baixa',
      'Cabeçalho Permissions-Policy ausente.',
      'Recursos sensíveis do navegador não estão bloqueados por padrão.',
      'Adicione: Permissions-Policy: camera=(), microphone=(), geolocation=()'));
  }

  const disclosure = [get('server'), get('x-powered-by')].filter(Boolean).join(' / ');
  if (/\d+\.\d+/.test(disclosure)) {
    list.push(finding('disclosure', 'security', 'Versão do servidor exposta', 'warn', 'baixa',
      `O servidor anuncia: ${disclosure.slice(0, 80)}.`,
      'Facilita a vida de quem procura falhas conhecidas dessa versão.',
      'Remova ou oculte os cabeçalhos Server e X-Powered-By com versão.'));
  } else {
    list.push(finding('disclosure', 'security', 'Versão do servidor exposta', 'pass', 'baixa',
      'Nenhuma versão de servidor ou tecnologia anunciada.',
      'Menos informação gratuita para atacantes.',
      'Nenhuma ação necessária.'));
  }

  const cookies = headers['set-cookie'] || [];
  if (!cookies.length) {
    list.push(finding('cookies', 'security', 'Cookies seguros', 'pass', 'media',
      'A página não definiu cookies nesta resposta.',
      'Sem cookies, sem risco de sessao roubada por essa via.',
      'Nenhuma ação necessária.'));
  } else {
    const problems = [];
    for (const cookie of cookies) {
      const name = cookie.split('=')[0].trim();
      if (isHttps && !/;\s*secure/i.test(cookie)) problems.push(`${name} sem Secure`);
      if (!/;\s*samesite/i.test(cookie)) problems.push(`${name} sem SameSite`);
    }
    if (problems.length) {
      list.push(finding('cookies', 'security', 'Cookies seguros', 'warn', 'media',
        `Problemas encontrados: ${problems.slice(0, 5).join('; ')}.`,
        'Cookies mal configurados podem ser enviados em conexão insegura ou em pedidos falsos.',
        'Defina Secure, HttpOnly (quando o JavaScript não precisa ler) e SameSite=Lax ou Strict.'));
    } else {
      list.push(finding('cookies', 'security', 'Cookies seguros', 'pass', 'media',
        `${cookies.length} cookie(s) com protecoes básicas.`,
        'Sessoes e preferencias ficam mais protegidas.',
        'Nenhuma ação necessária.'));
    }
  }

  return list;
}

function seoFindings(htmlInfo, finalUrl, robots, sitemap) {
  const list = [];
  if (!htmlInfo) {
    list.push(finding('seo-html', 'seo', 'Conteúdo da página', 'unknown', 'media',
      'A resposta não era uma página HTML legível.',
      'Não foi possível avaliar título, descrição e estrutura.',
      'Confira se o endereço aponta para a página principal do site.'));
    return list;
  }

  const { title, metas } = htmlInfo;
  if (!title) {
    list.push(finding('title', 'seo', 'Título da página', 'fail', 'alta',
      'A página não tem <title>.',
      'É o texto principal que aparece no Google e na aba do navegador.',
      'Adicione um título claro com o serviço e a cidade, entre 30 e 60 caracteres.'));
  } else if (title.length < 15 || title.length > 65) {
    list.push(finding('title', 'seo', 'Título da página', 'warn', 'media',
      `Título com ${title.length} caracteres: "${title.slice(0, 80)}".`,
      'Titulos muito curtos ou longos perdem força no Google.',
      'Ajuste para algo entre 30 e 60 caracteres, com a palavra principal no começo.'));
  } else {
    list.push(finding('title', 'seo', 'Título da página', 'pass', 'media',
      `"${title.slice(0, 80)}" (${title.length} caracteres).`,
      'Bom tamanho para aparecer inteiro nos resultados.',
      'Nenhuma ação necessária.'));
  }

  const description = metas.description || '';
  if (!description) {
    list.push(finding('description', 'seo', 'Meta description', 'fail', 'alta',
      'A página não tem meta description.',
      'É o resumo que convence a pessoa a clicar no seu site no Google.',
      'Escreva um resumo de 120 a 160 caracteres com serviço, cidade e chamada para contato.'));
  } else if (description.length < 70 || description.length > 170) {
    list.push(finding('description', 'seo', 'Meta description', 'warn', 'media',
      `Descrição com ${description.length} caracteres.`,
      'Fora da faixa ideal, o Google corta ou reescreve o resumo.',
      'Ajuste para 120 a 160 caracteres.'));
  } else {
    list.push(finding('description', 'seo', 'Meta description', 'pass', 'media',
      `Descrição presente com ${description.length} caracteres.`,
      'Resumo pronto para convencer no resultado de busca.',
      'Nenhuma ação necessária.'));
  }

  if (htmlInfo.canonical) {
    let mismatch = false;
    try { mismatch = new URL(htmlInfo.canonical, finalUrl).hostname !== finalUrl.hostname; } catch { mismatch = true; }
    list.push(finding('canonical', 'seo', 'Link canônico', mismatch ? 'warn' : 'pass', 'baixa',
      mismatch ? `Canônico aponta para outro endereço: ${htmlInfo.canonical.slice(0, 100)}` : 'Canônico presente e coerente.',
      'Evita que o Google confunda páginas duplicadas.',
      mismatch ? 'Confira se o canônico aponta para o endereço oficial da página.' : 'Nenhuma ação necessária.'));
  } else {
    list.push(finding('canonical', 'seo', 'Link canônico', 'warn', 'baixa',
      'Nenhum link canônico encontrado.',
      'O Google pode indexar versoes duplicadas da mesma página.',
      'Adicione <link rel="canonical" href="endereço-oficial-da-página">.'));
  }

  const viewport = metas.viewport || '';
  list.push(finding('viewport', 'seo', 'Adaptação para celular (viewport)',
    /width\s*=\s*device-width/i.test(viewport) ? 'pass' : 'fail', 'alta',
    viewport ? `Viewport: ${viewport.slice(0, 80)}` : 'Meta viewport ausente.',
    'Sem isso, o site abre minusculo no celular, onde está a maioria dos clientes.',
    /width\s*=\s*device-width/i.test(viewport) ? 'Nenhuma ação necessária.'
      : 'Adicione <meta name="viewport" content="width=device-width, initial-scale=1">.'));

  list.push(finding('lang', 'seo', 'Idioma da página (lang)',
    htmlInfo.lang ? 'pass' : 'warn', 'baixa',
    htmlInfo.lang ? `Idioma declarado: ${htmlInfo.lang}.` : 'Atributo lang ausente na tag <html>.',
    'Ajuda Google e leitores de tela a entender o idioma.',
    htmlInfo.lang ? 'Nenhuma ação necessária.' : 'Use <html lang="pt-BR">.'));

  if (htmlInfo.h1Count === 1) {
    list.push(finding('h1', 'seo', 'Título principal (H1)', 'pass', 'media',
      'Exatamente um H1 na página.',
      'Estrutura clara para o Google entender o tema principal.',
      'Nenhuma ação necessária.'));
  } else {
    list.push(finding('h1', 'seo', 'Título principal (H1)', 'warn', 'media',
      htmlInfo.h1Count === 0 ? 'Nenhum H1 encontrado.' : `${htmlInfo.h1Count} H1 encontrados.`,
      'O ideal é um único H1 dizendo o que a página oferece.',
      'Deixe um H1 principal e use H2/H3 para as seções.'));
  }

  const og = ['og:title', 'og:description', 'og:image'].filter((key) => metas[key]);
  list.push(finding('og', 'seo', 'Prévia ao compartilhar (Open Graph)',
    og.length === 3 ? 'pass' : 'warn', 'media',
    og.length === 3 ? 'og:title, og:description e og:image presentes.'
      : `Faltando: ${['og:title', 'og:description', 'og:image'].filter((k) => !metas[k]).join(', ')}.`,
    'É isso que monta o cartão bonito quando o link e enviado no WhatsApp.',
    og.length === 3 ? 'Nenhuma ação necessária.'
      : 'Adicione og:title, og:description e uma og:image de 1200x630.'));

  if (robots && robots.status === 200) {
    const blocksAll = /user-agent:\s*\*[\s\S]*?disallow:\s*\/\s*($|\n)/i.test(robots.text);
    list.push(finding('robots', 'seo', 'Arquivo robots.txt', blocksAll ? 'fail' : 'pass', 'media',
      blocksAll ? 'O robots.txt bloqueia o site inteiro para os buscadores.' : 'robots.txt encontrado e sem bloqueio total.',
      'Ele orienta o Google sobre o que pode ser indexado.',
      blocksAll ? 'Remova o bloqueio total se o site deve aparecer no Google.' : 'Nenhuma ação necessária.'));
  } else {
    list.push(finding('robots', 'seo', 'Arquivo robots.txt', 'warn', 'baixa',
      'robots.txt não encontrado.',
      'Sem ele, o Google trabalha sem orientacao e pode indexar o que não deve.',
      'Crie um robots.txt simples apontando para o sitemap.'));
  }

  const sitemapOk = (sitemap && sitemap.status === 200 && /<urlset|<sitemapindex/i.test(sitemap.text)) ||
    (robots && /sitemap:/i.test(robots.text));
  if (sitemapOk) {
    list.push(finding('sitemap', 'seo', 'Mapa do site (sitemap.xml)', 'pass', 'baixa',
      'Sitemap encontrado.',
      'Ajuda o Google a descobrir todas as páginas mais rápido.',
      'Nenhuma ação necessária.'));
  } else if (!sitemap) {
    list.push(finding('sitemap', 'seo', 'Mapa do site (sitemap.xml)', 'unknown', 'baixa',
      'Não foi possível confirmar o sitemap agora.',
      'Ele ajuda o Google a descobrir todas as páginas mais rápido.',
      'Confira manualmente se existe um sitemap.xml e cadastre no Google Search Console.'));
  } else {
    list.push(finding('sitemap', 'seo', 'Mapa do site (sitemap.xml)', 'warn', 'baixa',
      'Nenhum sitemap encontrado.',
      'Ajuda o Google a descobrir todas as páginas mais rápido.',
      'Gere um sitemap.xml e cadastre no Google Search Console.'));
  }

  return list;
}

function performanceFinding(htmlInfo) {
  if (!htmlInfo) return null;
  const kb = Math.round(htmlInfo.htmlBytes / 1024);
  const heavy = kb > 250 || htmlInfo.resourceCount > 60 || htmlInfo.renderBlocking > 8;
  return finding('performance', 'practices', 'Peso e recursos da página', heavy ? 'warn' : 'pass', 'media',
    `HTML com cerca de ${kb} KB, ${htmlInfo.resourceCount} recurso(s) e ${htmlInfo.renderBlocking} item(ns) que podem travar a primeira pintura.`,
    'Página pesada demora no celular e perde cliente antes de abrir.',
    heavy
      ? 'Reduza imagens e scripts, adie o que não é essencial com defer e carregue só o necessário na primeira tela.'
      : 'Nenhuma ação necessária. Continue monitorando.');
}

function accessibilityFinding(htmlInfo) {
  if (!htmlInfo) return null;
  const issues = [];
  if (htmlInfo.buttonsWithoutLabel) issues.push(`${htmlInfo.buttonsWithoutLabel} botão(ões) sem nome acessível`);
  if (htmlInfo.linksWithoutText) issues.push(`${htmlInfo.linksWithoutText} link(s) sem texto`);
  if (htmlInfo.inputsWithoutLabel) issues.push(`${htmlInfo.inputsWithoutLabel} campo(s) sem rótulo`);
  if (htmlInfo.imagesWithoutDimensions) issues.push(`${htmlInfo.imagesWithoutDimensions} imagem(ns) sem largura/altura`);
  if (!issues.length) {
    return finding('accessibility', 'practices', 'Acessibilidade básica', 'pass', 'media',
      'Botões, links, campos e imagens com o básico de acessibilidade.',
      'Mais gente consegue usar o site, inclusive com leitor de tela.',
      'Nenhuma ação necessária. Continue monitorando.');
  }
  return finding('accessibility', 'practices', 'Acessibilidade básica', 'warn', 'media',
    `Pontos encontrados: ${issues.join('; ')}.`,
    'Sem nome acessível, quem usa leitor de tela não sabe o que o botão ou campo faz.',
    'Dê texto ou aria-label aos botões e links, rótulo aos campos e largura/altura às imagens.');
}

async function internalPagesFinding(htmlInfo, finalUrl, signal) {
  const title = 'Páginas internas';
  if (!htmlInfo) return null;
  const seen = new Set([finalUrl.pathname]);
  const candidates = [];
  for (const href of htmlInfo.links) {
    let url;
    try { url = new URL(href, finalUrl); } catch { continue; }
    if (url.origin !== finalUrl.origin) continue;
    if (!/^https?:$/.test(url.protocol)) continue;
    if (/\.(?:png|jpe?g|gif|svg|webp|ico|css|js|pdf|zip|mp4|mp3|woff2?)$/i.test(url.pathname)) continue;
    if (seen.has(url.pathname)) continue;
    seen.add(url.pathname);
    candidates.push(url);
    if (candidates.length >= 3) break;
  }
  if (!candidates.length) {
    return finding('internal-pages', 'seo', title, 'unknown', 'baixa',
      'Nenhuma página interna foi encontrada nos links da página inicial.',
      'Páginas internas ajudam o Google e o visitante a navegar.',
      'Confira se o menu liga para as páginas principais do site.');
  }
  const results = await Promise.all(candidates.map(async (url) => {
    try {
      const res = await safeFetch(url, { maxBytes: 256 * 1024, maxRedirects: 3, signal });
      const info = analyzeHtml(res.text);
      const missing = [];
      if (!info.title) missing.push('sem título');
      if (!info.metas.description) missing.push('sem descrição');
      if (info.h1Count !== 1) missing.push('H1 irregular');
      return { path: url.pathname, status: res.status, missing };
    } catch {
      return { path: url.pathname, status: 0, missing: ['não respondeu'] };
    }
  }));
  // Falha de rede nao acusa o site: so erro HTTP confirmado vira problema.
  const broken = results.filter((r) => r.status >= 400);
  const unreachable = results.filter((r) => r.status === 0);
  const weak = results.filter((r) => r.status > 0 && r.status < 400 && r.missing.length);
  const summary = results.map((r) =>
    `${r.path} (${r.status || 'erro'}${r.missing.length ? `, ${r.missing.join(', ')}` : ''})`).join('; ');
  if (broken.length) {
    return finding('internal-pages', 'seo', title, 'fail', 'alta',
      `Páginas internas verificadas: ${summary}.`,
      'Link quebrado afasta cliente e derruba o site no Google.',
      'Corrija ou remova os links que não respondem e confira título, descrição e H1 das páginas.');
  }
  if (!broken.length && unreachable.length) {
    return finding('internal-pages', 'seo', title, 'unknown', 'media',
      `Páginas internas verificadas: ${summary}.`,
      'Páginas internas ajudam o Google e o visitante a navegar.',
      'Reanalise mais tarde para confirmar as páginas que não responderam.');
  }
  if (weak.length) {
    return finding('internal-pages', 'seo', title, 'warn', 'media',
      `Páginas internas verificadas: ${summary}.`,
      'Página interna sem título ou descrição perde força no Google.',
      'Complete título, descrição e um H1 em cada página principal.');
  }
  return finding('internal-pages', 'seo', title, 'pass', 'media',
    `Páginas internas verificadas e saudáveis: ${summary}.`,
    'Navegação interna saudável ajuda cliente e Google.',
    'Nenhuma ação necessária. Continue monitorando.');
}

function practiceFindings(response, htmlInfo) {
  const list = [];

  if (response.status === 429) {
    list.push(finding('status', 'practices', 'Página responde normalmente', 'unknown', 'alta',
      'O servidor respondeu 429 (limite de pedidos ou proteção anti-robô) para a auditoria.',
      'Isso não significa que o site esteja fora do ar para visitantes.',
      'Reanalise mais tarde ou de outra rede; se visitantes também virem erro, revise a proteção do servidor.'));
  } else if (response.status >= 200 && response.status < 300) {
    list.push(finding('status', 'practices', 'Página responde normalmente', 'pass', 'alta',
      `O servidor respondeu com código ${response.status}.`,
      'Visitantes e o Google conseguem abrir a página.',
      'Nenhuma ação necessária.'));
  } else {
    list.push(finding('status', 'practices', 'Página responde normalmente', 'fail', 'alta',
      `O servidor respondeu com código ${response.status}.`,
      'Codigos de erro afastam clientes e derrubam o site no Google.',
      'Corrija o erro do servidor ou o endereço da página.'));
  }

  const ttfb = response.ttfbMs;
  list.push(finding('speed', 'practices', 'Tempo de resposta do servidor',
    ttfb <= 800 ? 'pass' : ttfb <= 2000 ? 'warn' : 'fail', 'media',
    `Primeira resposta em ${ttfb} ms (medição única, pode variar).`,
    'Site lento perde cliente antes mesmo de abrir.',
    ttfb <= 800 ? 'Nenhuma ação necessária.'
      : 'Ative cache/CDN, otimize imagens e revise a hospedagem.'));

  const encoding = response.headers['content-encoding'] || '';
  list.push(finding('compression', 'practices', 'Compressão (gzip/brotli)',
    /gzip|br|deflate/i.test(encoding) ? 'pass' : 'warn', 'baixa',
    encoding ? `Compressão ativa: ${encoding}.` : 'Nenhuma compressão detectada nesta resposta.',
    'Paginas comprimidas carregam bem mais rápido no celular.',
    /gzip|br|deflate/i.test(encoding) ? 'Nenhuma ação necessária.'
      : 'Ative gzip ou brotli no servidor/CDN.'));

  const cache = response.headers['cache-control'] || '';
  list.push(finding('cache', 'practices', 'Cabeçalho de cache',
    cache ? 'pass' : 'warn', 'baixa',
    cache ? `Cache-Control: ${cache.slice(0, 80)}` : 'Sem Cache-Control na resposta.',
    'Cache bem configurado deixa visitas seguintes muito mais rapidas.',
    cache ? 'Nenhuma ação necessária.'
      : 'Defina Cache-Control para páginas e arquivos estáticos.'));

  if (htmlInfo) {
    const charset = htmlInfo.metas.charset ||
      ((response.headers['content-type'] || '').match(/charset=([\w-]+)/i) || [])[1];
    list.push(finding('charset', 'practices', 'Codificação de caracteres',
      charset ? 'pass' : 'warn', 'baixa',
      charset ? `Charset declarado: ${charset}.` : 'Charset não declarado.',
      'Sem isso, acentos podem aparecer quebrados.',
      charset ? 'Nenhuma ação necessária.' : 'Adicione <meta charset="utf-8"> no começo do <head>.'));

    list.push(finding('doctype', 'practices', 'HTML moderno (doctype)',
      htmlInfo.doctype ? 'pass' : 'warn', 'baixa',
      htmlInfo.doctype ? '<!DOCTYPE html> presente.' : 'Doctype ausente ou antigo.',
      'Garante que o navegador renderize no modo moderno.',
      htmlInfo.doctype ? 'Nenhuma ação necessária.' : 'Comece o arquivo com <!DOCTYPE html>.'));

    list.push(finding('favicon', 'practices', 'Ícone do site (favicon)',
      htmlInfo.favicon ? 'pass' : 'warn', 'baixa',
      htmlInfo.favicon ? 'Favicon declarado.' : 'Nenhum favicon declarado.',
      'É o iconezinho da aba e dos favoritos: passa profissionalismo.',
      htmlInfo.favicon ? 'Nenhuma ação necessária.' : 'Adicione um favicon com a logo do negócio.'));

    if (htmlInfo.imageCount > 0) {
      const ratio = htmlInfo.imagesWithoutAlt / htmlInfo.imageCount;
      list.push(finding('alt', 'practices', 'Texto alternativo nas imagens',
        ratio === 0 ? 'pass' : ratio <= 0.34 ? 'warn' : 'fail', 'baixa',
        `${htmlInfo.imagesWithoutAlt} de ${htmlInfo.imageCount} imagens sem texto alternativo.`,
        'Ajuda acessibilidade e o Google Imagens a entender suas fotos.',
        ratio === 0 ? 'Nenhuma ação necessária.'
          : 'Descreva cada imagem importante no atributo alt.'));
    }
  }

  return list;
}

/* ------------------------------------------------------------------ */
/* Arquivos sensíveis expostos (somente existência + assinatura)       */
/* ------------------------------------------------------------------ */

const EXPOSED_PROBES = [
  { path: '/.env', label: 'Arquivo .env', signature: /(^|\n)\s*[A-Z][A-Z0-9_]{2,}\s*=/ },
  { path: '/.git/config', label: 'Repositório .git', signature: /\[core\]/ },
  { path: '/.DS_Store', label: 'Arquivo .DS_Store', signature: /Bud1/ },
  { path: '/backup.sql', label: 'Backup de banco (backup.sql)', signature: /CREATE TABLE|INSERT INTO/i },
];

function exposedUnknownFinding() {
  return finding('exposed', 'security', 'Arquivos sensíveis expostos', 'unknown', 'critica',
    'Não foi possível confirmar esta verificação agora.',
    'Arquivos como .env e .git nunca devem ficar publicos.',
    'Confira manualmente se .env, .git e backups estão fora da pasta pública.');
}

async function exposedFilesFinding(origin, blocked = false, signal) {
  if (blocked) {
    return finding('exposed', 'security', 'Arquivos sensíveis expostos', 'unknown', 'critica',
      'A proteção do site bloqueou a auditoria, então esta verificação não foi concluída.',
      'Arquivos como .env e .git nunca devem ficar públicos.',
      'Reanalise mais tarde ou de outra rede para confirmar.');
  }
  const outcomes = await Promise.all(EXPOSED_PROBES.map(async (probe) => {
    try {
      const res = await safeRequest(new URL(probe.path, origin), { maxBytes: 4096, signal });
      if (res.status === 200 && probe.signature.test(res.text)) return { label: probe.label, kind: 'exposed' };
      if (res.status === 200) return { label: probe.label, kind: 'inconclusive' };
      // 401/403/404/410 e redirecionamentos: tratado como protegido.
      return { label: probe.label, kind: 'ok' };
    } catch {
      // Falha de rede numa sonda não vira acusacao: fica não verificado.
      return { label: probe.label, kind: 'inconclusive' };
    }
  }));
  const exposed = outcomes.filter((o) => o.kind === 'exposed').map((o) => o.label);
  const inconclusive = outcomes.filter((o) => o.kind === 'inconclusive').map((o) => o.label);

  if (exposed.length) {
    return finding('exposed', 'security', 'Arquivos sensíveis expostos', 'fail', 'critica',
      `Acessivel publicamente: ${exposed.join(', ')}. (O conteúdo não foi baixado nem exibido.)`,
      'Esses arquivos podem conter senhas, chaves e dados do negócio.',
      'Remova o arquivo da pasta pública, bloqueie o acesso no servidor e troque qualquer senha ou chave que estava nele.');
  }
  if (inconclusive.length === EXPOSED_PROBES.length) {
    return finding('exposed', 'security', 'Arquivos sensíveis expostos', 'unknown', 'critica',
      'Não foi possível confirmar esta verificação agora.',
      'Arquivos como .env e .git nunca devem ficar publicos.',
      'Confira manualmente se .env, .git e backups estão fora da pasta pública.');
  }
  return finding('exposed', 'security', 'Arquivos sensíveis expostos', 'pass', 'critica',
    'Nenhum arquivo sensível conhecido acessível (.env, .git, .DS_Store, backup.sql).',
    'Senhas e chaves não estão expostas por esses caminhos comuns.',
    'Nenhuma ação necessária.');
}

/* ------------------------------------------------------------------ */
/* Pontuacao e prompt de correção                                      */
/* ------------------------------------------------------------------ */

// Gravidade pesa: uma falha crítica (ex.: .env exposto) não pode ficar
// escondida atrás de várias aprovações. Teto: crítica = 49, alta = 74.
const SEVERITY_CAPS = { critica: 49, alta: 74 };

function severityCap(items) {
  let cap = null;
  for (const item of items) {
    if (item.status !== 'fail') continue;
    const limit = SEVERITY_CAPS[item.severity];
    if (limit !== undefined && (cap === null || limit < cap.limit)) {
      cap = { limit, severity: item.severity };
    }
  }
  return cap;
}

function scoreFindings(findings) {
  const weights = { security: 0.4, trust: 0.2, seo: 0.25, practices: 0.15 };
  const scores = {};
  let weighted = 0;
  let weightTotal = 0;
  for (const category of Object.keys(weights)) {
    const items = findings.filter((f) => f.category === category && f.status !== 'unknown');
    if (!items.length) { scores[category] = null; continue; }
    const points = items.reduce((sum, f) => sum + (f.status === 'pass' ? 1 : f.status === 'warn' ? 0.5 : 0), 0);
    let value = Math.round((points / items.length) * 100);
    const catCap = severityCap(items);
    if (catCap && value > catCap.limit) value = catCap.limit;
    scores[category] = value;
    weighted += value * weights[category];
    weightTotal += weights[category];
  }
  const evaluated = findings.filter((f) => f.status !== 'unknown').length;
  const unknown = findings.length - evaluated;
  // Nota inconclusiva quando quase nada pôde ser medido (ex.: bloqueio 429).
  let overall = weightTotal && evaluated >= 4 && unknown <= evaluated
    ? Math.round(weighted / weightTotal) : null;
  scores.capped = null;
  if (overall !== null) {
    const cap = severityCap(findings.filter((f) => f.status !== 'unknown'));
    if (cap && overall > cap.limit) {
      scores.capped = { limit: cap.limit, severity: cap.severity, original: overall };
      overall = cap.limit;
    }
  }
  scores.overall = overall;
  return scores;
}

const SEVERITY_ORDER = { critica: 0, alta: 1, media: 2, baixa: 3 };

function buildPrompt(result) {
  const locale = normalizeLocale(result.locale);
  const strings = PROMPT_STRINGS[locale];
  const problems = result.findings
    .filter((f) => f.status === 'fail' || f.status === 'warn')
    .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  const score = result.scores.overall === null
    ? strings.inconclusiveScore : `${result.scores.overall}/100`;
  const lines = [
    strings.title,
    '',
    strings.intro
      .replace('{url}', result.finalUrl)
      .replace('{date}', result.checkedAt.slice(0, 10))
      .replace('{score}', score),
    '',
    strings.rulesLabel,
    ...strings.rules,
    '',
  ];
  if (!problems.length) {
    lines.push(strings.noProblems);
  } else {
    lines.push(strings.problemsTitle, '');
    problems.forEach((item, index) => {
      lines.push(`${index + 1}. [${CATEGORY_LABELS[locale][item.category]} | ${SEVERITY_LABELS[locale][item.severity]}] ${item.title}`);
      lines.push(`   - ${strings.situationLabel}: ${item.detail}`);
      lines.push(`   - ${strings.fixLabel}: ${item.fix}`);
    });
  }
  return lines.join('\n');
}

/* ------------------------------------------------------------------ */
/* Reputacao do dominio (blacklists publicas) e sinais de invasao      */
/* ------------------------------------------------------------------ */

const SECOND_LEVEL_SUFFIXES = new Set([
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'art.br', 'blog.br',
  'co.uk', 'org.uk', 'com.au', 'net.au', 'com.mx', 'com.ar', 'com.co',
  'co.jp', 'com.cn', 'com.tw', 'co.in', 'com.sg', 'com.hk',
]);

function rootDomain(hostname) {
  const parts = String(hostname || '').toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const lastTwo = parts.slice(-2).join('.');
  return SECOND_LEVEL_SUFFIXES.has(lastTwo) ? parts.slice(-3).join('.') : lastTwo;
}

function classifyBlacklist(addresses) {
  if (!addresses || !addresses.length) return 'not-listed';
  // Respostas 127.0.1.x = listado; 127.255.255.x = consulta recusada/limitada.
  if (addresses.some((ip) => ip.startsWith('127.255.255.'))) return 'unknown';
  if (addresses.some((ip) => ip.startsWith('127.0.1.'))) return 'listed';
  return 'unknown';
}

async function queryBlacklist(name) {
  try {
    const addresses = await Promise.race([
      dns.resolve4(name),
      new Promise((_, reject) => setTimeout(() => reject(new Error('dns-timeout')), 4000)),
    ]);
    return classifyBlacklist(addresses);
  } catch (error) {
    // NXDOMAIN/ENOTFOUND = nao listado. Qualquer outro erro = nao verificado.
    if (error && (error.code === 'ENOTFOUND' || error.code === 'ENODATA')) return 'not-listed';
    return 'unknown';
  }
}

const SHARED_HOSTING_SUFFIXES = [
  'vercel.app', 'netlify.app', 'github.io', 'gitlab.io', 'blogspot.com',
  'wordpress.com', 'wixsite.com', 'web.app', 'firebaseapp.com', 'pages.dev',
  'workers.dev', 'onrender.com', 'railway.app', 'herokuapp.com', 'surge.sh',
];

function blacklistUnknownFinding() {
  return finding('blacklist', 'security', 'Reputação do domínio (blacklists)', 'unknown', 'alta',
    'Não foi possível consultar as listas públicas de bloqueio agora.',
    'Domínio em blacklist perde visitas e e-mails caem em spam.',
    'Reanalise mais tarde para confirmar a reputação do domínio.');
}

async function blacklistFinding(hostname) {
  if (LOCAL_TEST_MODE) return blacklistUnknownFinding();
  const shared = SHARED_HOSTING_SUFFIXES.find(
    (suffix) => hostname === suffix || hostname.endsWith(`.${suffix}`));
  if (shared) {
    return finding('blacklist', 'security', 'Reputação do domínio (blacklists)', 'unknown', 'alta',
      `O site usa domínio compartilhado (${shared}); a reputação medida seria da plataforma, não do seu site.`,
      'Com domínio próprio, dá para monitorar a reputação do seu negócio.',
      'Ao registrar um domínio próprio, reanalise para ativar esta verificação.');
  }
  const domain = rootDomain(hostname);
  const lists = [
    { name: 'Spamhaus DBL', query: `${domain}.dbl.spamhaus.org` },
    { name: 'SURBL', query: `${domain}.multi.surbl.org` },
  ];
  const results = [];
  for (const list of lists) {
    results.push({ name: list.name, status: await queryBlacklist(list.query) });
  }
  const listed = results.filter((r) => r.status === 'listed');
  const unknown = results.filter((r) => r.status === 'unknown');
  if (listed.length) {
    return finding('blacklist', 'security', 'Reputação do domínio (blacklists)', 'fail', 'critica',
      `O domínio ${domain} aparece em lista de bloqueio: ${listed.map((r) => r.name).join(', ')}.`,
      'Navegadores, e-mails e o Google podem alertar ou esconder seu site.',
      'Investigue invasão ou spam, limpe o site e peça a remoção na lista indicada.');
  }
  if (unknown.length === lists.length) {
    return finding('blacklist', 'security', 'Reputação do domínio (blacklists)', 'unknown', 'alta',
      'Não foi possível consultar as listas públicas de bloqueio agora.',
      'Domínio em blacklist perde visitas e e-mails caem em spam.',
      'Reanalise mais tarde para confirmar a reputação do domínio.');
  }
  return finding('blacklist', 'security', 'Reputação do domínio (blacklists)', 'pass', 'alta',
    `O domínio ${domain} não aparece nas listas públicas consultadas (Spamhaus DBL e SURBL).`,
    'Boa reputação ajuda no Google, no e-mail e na confiança do visitante.',
    'Nenhuma ação necessária. Continue monitorando.');
}

function compromiseFinding(htmlInfo, finalUrl) {
  if (!htmlInfo) return null;
  const signs = [];
  if (htmlInfo.hiddenIframes > 0) signs.push(`${htmlInfo.hiddenIframes} iframe(s) oculto(s)`);
  if (htmlInfo.minerScripts.length) signs.push(`script de mineração conhecido (${htmlInfo.minerScripts.join(', ')})`);
  if (htmlInfo.obfuscation.length) signs.push(`código ofuscado suspeito (${htmlInfo.obfuscation.join(', ')})`);
  if (htmlInfo.metaRefresh) {
    const target = (htmlInfo.metaRefresh.match(/url\s*=\s*(.+)$/i) || [])[1];
    if (target) {
      try {
        const refreshUrl = new URL(target.trim().replace(/^['"]|['"]$/g, ''), finalUrl);
        if (refreshUrl.hostname !== finalUrl.hostname) {
          signs.push(`redirecionamento automático para outro domínio (${refreshUrl.hostname})`);
        }
      } catch { /* meta refresh ilegivel nao vira acusacao */ }
    }
  }
  if (!signs.length) {
    return finding('compromise', 'security', 'Sinais de invasão na página', 'pass', 'critica',
      'Nenhum sinal comum de invasão detectado na página inicial.',
      'Iframes ocultos e scripts de mineração são sinais típicos de site invadido.',
      'Nenhuma ação necessária. Continue monitorando.');
  }
  return finding('compromise', 'security', 'Sinais de invasão na página', 'warn', 'alta',
    `Sinais encontrados: ${signs.join('; ')}. Isso é indicador, não prova de invasão.`,
    'Sites invadidos podem roubar dados de visitantes e cair no Google.',
    'Confira se você reconhece esses itens; se não reconhecer, troque senhas, atualize tudo e peça uma limpeza profissional.');
}

/* ------------------------------------------------------------------ */
/* Auditoria completa                                                  */
/* ------------------------------------------------------------------ */

function withDeadline(start, ms, fallback) {
  const controller = new AbortController();
  let timer;
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => { controller.abort(); resolve(fallback); }, Math.max(ms, 0));
  });
  return Promise.race([
    Promise.resolve().then(() => start(controller.signal)).catch(() => fallback),
    timeout,
  ]).finally(() => clearTimeout(timer));
}

function httpProbeUnknownFinding() {
  return finding('http-redirect', 'security', 'HTTP redireciona para HTTPS', 'unknown', 'alta',
    'Não foi possível confirmar o comportamento do HTTP.',
    'O ideal e todo acesso cair na versão segura.',
    'Confira manualmente se http:// redireciona para https://.');
}

async function probeHttpRedirect(hostname, signal) {
  const title = 'HTTP redireciona para HTTPS';
  try {
    const probe = await safeRequest(new URL(`http://${hostname}/`), { readBody: false, signal });
    const location = probe.headers.location || '';
    if ([301, 302, 303, 307, 308].includes(probe.status) && /^https:/i.test(location)) {
      return finding('http-redirect', 'security', title, 'pass', 'alta',
        'O endereço HTTP redireciona para HTTPS.',
        'Ninguem fica na versão sem criptografia.',
        'Nenhuma ação necessária.');
    }
    if (probe.status >= 200 && probe.status < 300) {
      return finding('http-redirect', 'security', title, 'fail', 'alta',
        'O site também abre em HTTP, sem redirecionar.',
        'Visitantes podem usar a versão insegura sem perceber.',
        'Force o redirecionamento permanente (301) de HTTP para HTTPS.');
    }
    return finding('http-redirect', 'security', title, 'unknown', 'alta',
      `Resposta inesperada no HTTP (código ${probe.status}).`,
      'O ideal e todo acesso cair na versão segura.',
      'Confira manualmente se http:// redireciona para https://.');
  } catch {
    return httpProbeUnknownFinding();
  }
}

/** Monta o resultado final (traduzido) a partir dos itens originais em português. */
function assembleResult(base, rawFindings, locale, blocked) {
  const result = { ...base, locale, findings: rawFindings.map((item) => translateFinding(item, locale)) };
  result.scores = blocked
    ? { security: null, trust: null, seo: null, practices: null, capped: null, overall: null }
    : scoreFindings(rawFindings);
  result.counts = countFindings(rawFindings);
  result.promptMarkdown = buildPrompt(result);
  // Guardado fora do JSON (não enumerável): permite trocar de idioma sem refazer a auditoria.
  Object.defineProperty(result, '__raw', { value: { base, rawFindings, blocked }, enumerable: false });
  return result;
}

function relocalize(raw, localeInput) {
  return assembleResult(raw.base, raw.rawFindings, normalizeLocale(localeInput), raw.blocked);
}

async function auditSite(input, localeInput, options = {}) {
  const locale = normalizeLocale(localeInput);
  const startedAt = Date.now();
  const initialUrl = validateTargetUrl(input);
  const findings = [];

  let main;
  try {
    const mainController = new AbortController();
    const mainTimer = setTimeout(() => mainController.abort(), MAIN_FETCH_BUDGET_MS);
    try {
      main = await safeFetch(initialUrl, { maxBytes: 512 * 1024, signal: mainController.signal });
    } finally {
      clearTimeout(mainTimer);
    }
  } catch (error) {
    if (error && CERT_ERRORS.has(error.causeCode)) {
      findings.push(finding('https', 'security', 'HTTPS e certificado SSL', 'fail', 'critica',
        'O certificado SSL está inválido, expirado ou não confiável.',
        'O navegador mostra um aviso assustador e o cliente vai embora.',
        'Renove ou corrija o certificado SSL (Let\u2019s Encrypt é gratuito) e force HTTPS.'));
      return assembleResult({
        ok: true, inputUrl: initialUrl.toString(), finalUrl: initialUrl.toString(),
        checkedAt: new Date().toISOString(), durationMs: Date.now() - startedAt,
        statusCode: null, redirects: [], meta: { title: '', description: '' }, tls: null,
      }, findings, locale, false);
    }
    throw error;
  }

  const finalUrl = main.finalUrl;
  const isHttps = finalUrl.protocol === 'https:';
  const contentType = main.headers['content-type'] || '';
  const looksHtml = /text\/html|application\/xhtml/i.test(contentType) || /<html[\s>]/i.test(main.text.slice(0, 4000));
  // 429 = limite de pedidos / checkpoint anti-robô: a página recebida é a
  // tela de bloqueio, não o site. Cabeçalhos valem; SEO fica não verificado.
  const blocked = main.status === 429;
  const htmlInfo = looksHtml && !blocked ? analyzeHtml(main.text) : null;

  /* Verificações independentes rodam em paralelo, cada uma com prazo próprio. */
  const optional = (start, fallback) => withDeadline(start, optionalBudgetMs, fallback);
  const fetchOptional = async (path, maxBytes, signal) => {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (signal && signal.aborted) return null;
      try {
        return await safeFetch(new URL(path, finalUrl.origin), { maxBytes, maxRedirects: 3, signal });
      } catch { /* tenta mais uma vez antes de marcar nao verificado */ }
    }
    return null;
  };
  const exposedP = optional((signal) => exposedFilesFinding(finalUrl.origin, blocked, signal), exposedUnknownFinding());
  const blacklistP = blocked ? null : optional(() => blacklistFinding(finalUrl.hostname), blacklistUnknownFinding());
  const robotsP = blocked ? Promise.resolve(null) : optional((signal) => fetchOptional('/robots.txt', 128 * 1024, signal), null);
  const sitemapP = blocked ? Promise.resolve(null) : optional((signal) => fetchOptional('/sitemap.xml', 256 * 1024, signal), null);
  const internalP = blocked || !htmlInfo ? null
    : optional((signal) => internalPagesFinding(htmlInfo, finalUrl, signal),
      finding('internal-pages', 'seo', 'Páginas internas', 'unknown', 'baixa',
        'Não foi possível verificar as páginas internas agora.',
        'Páginas internas ajudam o Google e o visitante a navegar.',
        'Reanalise mais tarde para confirmar.'));
  const domainAgeP = blocked ? null
    : optional((signal) => trust.domainAgeFinding(finalUrl.hostname, rootDomain, signal, trustFetchers.rdap),
      trust.domainAgeFinding(finalUrl.hostname, rootDomain, AbortSignal.abort(), async () => { throw new Error('prazo'); }));
  const urlscanP = blocked ? null
    : optional((signal) => trust.urlscanFinding(finalUrl.hostname, rootDomain,
        typeof options.urlscanApiKey === 'string' ? options.urlscanApiKey.trim() : '', signal, trustFetchers.urlscan),
      trust.urlscanFinding(finalUrl.hostname, rootDomain, 'prazo', AbortSignal.abort(), async () => { throw new Error('prazo'); }));
  const httpProbeP = isHttps && initialUrl.protocol !== 'http:'
    ? optional((signal) => probeHttpRedirect(finalUrl.hostname, signal), httpProbeUnknownFinding()) : null;
  if (blocked) {
    findings.push(finding('blocked', 'security', 'Acesso da auditoria', 'unknown', 'media',
      'O site respondeu 429 para a auditoria (proteção anti-robô ou limite de pedidos).',
      'A nota usa só os cabeçalhos de segurança; o conteúdo da página não foi avaliado.',
      'Reanalise mais tarde ou de outra rede. Visitantes comuns podem estar acessando normalmente.'));
  }

  /* HTTPS + certificado */
  if (isHttps) {
    findings.push(finding('https', 'security', 'HTTPS ativo', 'pass', 'critica',
      'O endereço final usa HTTPS.',
      'A conexão entre visitante e site é criptografada.',
      'Nenhuma ação necessária.'));
  } else {
    findings.push(finding('https', 'security', 'HTTPS ativo', 'fail', 'critica',
      'O site abre sem HTTPS (conexão insegura).',
      'Dados de formulários podem ser interceptados e o Google rebaixa o site.',
      'Ative um certificado SSL (Let\u2019s Encrypt é gratuito) e redirecione tudo para HTTPS.'));
  }

  let tlsInfo = null;
  if (isHttps && main.tls) {
    const validTo = main.tls.validTo ? new Date(main.tls.validTo) : null;
    const days = validTo ? Math.floor((validTo - Date.now()) / 86400000) : null;
    tlsInfo = { protocol: main.tls.protocol, validTo: main.tls.validTo, daysRemaining: days, issuer: main.tls.issuer };
    if (days !== null && days < 0) {
      findings.push(finding('ssl', 'security', 'Certificado SSL', 'fail', 'critica',
        'O certificado está vencido.',
        'Visitantes veem aviso de site não seguro.',
        'Renove o certificado imediatamente e ative a renovacao automática.'));
    } else if (days !== null && days <= 30) {
      findings.push(finding('ssl', 'security', 'Certificado SSL', 'warn', 'alta',
        `Certificado válido, mas vence em ${days} dia(s).`,
        'Se vencer, o site passa a mostrar aviso de perigo.',
        'Renove agora e ative a renovacao automática.'));
    } else {
      findings.push(finding('ssl', 'security', 'Certificado SSL', 'pass', 'alta',
        days !== null && days <= 825 ? `Válido por mais ${days} dias${main.tls.issuer ? ` (emissor: ${main.tls.issuer})` : ''}.` : 'Certificado aceito pelo navegador.',
        'Sem avisos de segurança para o visitante.',
        'Nenhuma ação necessária.'));
    }
    if (main.tls.protocol && !/TLSv1\.[23]/.test(main.tls.protocol)) {
      findings.push(finding('tls', 'security', 'Versão do TLS', 'warn', 'media',
        `Conexao negociada em ${main.tls.protocol}.`,
        'Versoes antigas do TLS tem falhas conhecidas.',
        'Configure o servidor para aceitar apenas TLS 1.2 e 1.3.'));
    }
  }

  /* HTTP redireciona para HTTPS? */
  const startedHttp = initialUrl.protocol === 'http:';
  if (startedHttp && isHttps) {
    findings.push(finding('http-redirect', 'security', 'HTTP redireciona para HTTPS', 'pass', 'alta',
      'Quem entra pelo endereço inseguro é levado ao seguro.',
      'Ninguem fica na versão sem criptografia.',
      'Nenhuma ação necessária.'));
  } else if (isHttps) {
    findings.push(await httpProbeP);
  }

  if (blocked) {
    // Os cabeçalhos recebidos são da tela de bloqueio, não do site.
    findings.push(finding('headers', 'security', 'Cabeçalhos de segurança', 'unknown', 'media',
      'Não avaliados: a resposta veio da proteção anti-robô, não do site.',
      'HSTS, CSP e demais cabeçalhos precisam de uma resposta normal para serem medidos.',
      'Reanalise mais tarde ou de outra rede.'));
  } else {
    findings.push(...headerFindings(main.headers, finalUrl, htmlInfo));
  }

  if (htmlInfo && isHttps) {
    if (htmlInfo.insecureResources.length) {
      findings.push(finding('mixed', 'security', 'Conteúdo misto (HTTP dentro do HTTPS)', 'warn', 'media',
        `${htmlInfo.insecureResources.length} recurso(s) carregado(s) via HTTP: ${htmlInfo.insecureResources[0]}`,
        'O navegador pode bloquear esses itens e quebrar a página.',
        'Troque todos os endereços de imagens, scripts e estilos para HTTPS.'));
    } else {
      findings.push(finding('mixed', 'security', 'Conteúdo misto (HTTP dentro do HTTPS)', 'pass', 'media',
        'Nenhum recurso inseguro detectado na página.',
        'Tudo carrega pela conexão criptografada.',
        'Nenhuma ação necessária.'));
    }
  }

  findings.push(await exposedP);
  if (!blocked) {
    findings.push(await blacklistP);
    const compromise = compromiseFinding(htmlInfo, finalUrl);
    if (compromise) findings.push(compromise);
  } else {
    findings.push(finding('blacklist', 'security', 'Reputação do domínio (blacklists)', 'unknown', 'alta',
      'Não consultada porque a proteção do site bloqueou a auditoria.',
      'Domínio em blacklist perde visitas e e-mails caem em spam.',
      'Reanalise mais tarde ou de outra rede.'));
  }

  /* Confiança: Confiança e reputacao (sinais, sem selo garantido) */
  findings.push(trust.urlSignalsFinding(initialUrl, finalUrl, main.chain, rootDomain));
  if (!blocked) {
    findings.push(await domainAgeP);
    const thirdParty = trust.thirdPartyFinding(htmlInfo, finalUrl, rootDomain);
    if (thirdParty) findings.push(thirdParty);
    const sensitiveForms = trust.sensitiveFormsFinding(htmlInfo, finalUrl, rootDomain);
    if (sensitiveForms) findings.push(sensitiveForms);
    const storeTrust = trust.storeTrustFinding(htmlInfo);
    if (storeTrust) findings.push(storeTrust);
    findings.push(await urlscanP);
  }

  /* robots.txt e sitemap.xml (já iniciados acima, em paralelo) */
  const [robots, sitemap] = await Promise.all([robotsP, sitemapP]);

  findings.push(...seoFindings(htmlInfo, finalUrl, blocked ? null : robots, blocked ? null : sitemap));
  if (internalP) findings.push(await internalP);
  const perf = performanceFinding(blocked ? null : htmlInfo);
  if (perf) findings.push(perf);
  const a11y = accessibilityFinding(blocked ? null : htmlInfo);
  if (a11y) findings.push(a11y);
  if (blocked) {
    findings.push(finding('status', 'practices', 'Página responde normalmente', 'unknown', 'alta',
      'O servidor respondeu 429 (limite de pedidos ou proteção anti-robô) para a auditoria.',
      'Isso não significa que o site esteja fora do ar para visitantes.',
      'Reanalise mais tarde ou de outra rede; se visitantes também virem erro, revise a proteção do servidor.'));
  } else {
    findings.push(...practiceFindings(main, htmlInfo));
  }
  if (main.truncated) {
    findings.push(finding('partial', 'practices', 'Leitura completa da página', 'unknown', 'baixa',
      'A página é grande ou a conexão foi interrompida; a análise usou a parte inicial recebida.',
      'Itens no fim da página podem não ter sido avaliados.',
      'Reanalise para confirmar; se persistir, revise o tamanho da página inicial.'));
  }

  return assembleResult({
    ok: true,
    inputUrl: initialUrl.toString(),
    finalUrl: finalUrl.toString(),
    checkedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    statusCode: main.status,
    redirects: main.chain,
    meta: {
      title: htmlInfo ? htmlInfo.title : '',
      description: htmlInfo ? (htmlInfo.metas.description || '') : '',
    },
    tls: tlsInfo,
  }, findings, locale, blocked);
}

function countFindings(findings) {
  return {
    pass: findings.filter((f) => f.status === 'pass').length,
    warn: findings.filter((f) => f.status === 'warn').length,
    fail: findings.filter((f) => f.status === 'fail').length,
    unknown: findings.filter((f) => f.status === 'unknown').length,
    total: findings.length,
  };
}

module.exports = {
  auditSite,
  relocalize,
  __test: {
    // Trava dupla: fora de uma execucao de testes, isto nao liga nada.
    setLocalMode(on) { if (IS_TEST_RUN) LOCAL_TEST_MODE = Boolean(on); },
    setOptionalBudget(ms) { if (IS_TEST_RUN) optionalBudgetMs = ms; },
    setTrustFetchers(fetchers) { if (IS_TEST_RUN) trustFetchers = fetchers || {}; },
  },
  validateTargetUrl,
  isPrivateIp,
  analyzeHtml,
  headerFindings,
  rootDomain,
  classifyBlacklist,
  compromiseFinding,
  seoFindings,
  practiceFindings,
  scoreFindings,
  buildPrompt,
  AuditError,
};
