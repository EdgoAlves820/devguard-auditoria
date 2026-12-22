'use strict';

const crypto = require('node:crypto');
const { auditSite, relocalize, AuditError } = require('../lib/audit');
const { isLocalRequest, saveReport } = require('../lib/reports');
const { translateError } = require('../lib/locales');

/**
 * Endpoint da auditoria.
 * - Somente POST com JSON pequeno e consentimento explícito.
 * - Limite de uso por IP (memória do processo; em escala, combine com
 *   um limitador externo se for exposto publicamente).
 * - Relatorio gravado apenas no modo local, na pasta relatorios/.
 * - Trocar o idioma de um resultado recente não refaz a auditoria nem gasta
 *   o limite: o resultado fica 15 min em memória e é só traduzido de novo.
 * - No máximo 3 auditorias simultâneas por IP.
 */

const WINDOW_MS = 60 * 60 * 1000;
const MAX_PER_WINDOW = 12;
const hits = new Map();
const MAX_ACTIVE_PER_IP = 3;
const active = new Map();
const CACHE_TTL_MS = 15 * 60 * 1000;
const CACHE_MAX = 50;
const resultCache = new Map();

function cachePut(raw, savedReport, ip) {
  const now = Date.now();
  for (const [key, entry] of resultCache) {
    if (entry.expires <= now) resultCache.delete(key);
  }
  while (resultCache.size >= CACHE_MAX) resultCache.delete(resultCache.keys().next().value);
  const id = crypto.randomBytes(12).toString('hex');
  resultCache.set(id, { raw, savedReport, ip, expires: now + CACHE_TTL_MS });
  return id;
}

function cacheGet(id, ip) {
  const entry = resultCache.get(id);
  if (!entry) return null;
  if (entry.expires <= Date.now()) { resultCache.delete(id); return null; }
  return entry.ip === ip ? entry : null;
}

function clientIp(req) {
  // Nao confia em x-forwarded-for: sem um proxy conhecido na frente,
  // qualquer cliente pode falsificar o cabecalho e fugir do limite.
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

function rateLimited(ip) {
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((time) => now - time < WINDOW_MS);
  if (recent.length >= MAX_PER_WINDOW) {
    hits.set(ip, recent);
    return true;
  }
  recent.push(now);
  hits.set(ip, recent);
  if (hits.size > 5000) {
    for (const [key, times] of hits) {
      if (!times.some((time) => now - time < WINDOW_MS)) hits.delete(key);
    }
  }
  return false;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    if (req.body && typeof req.body === 'object') return resolve(req.body);
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > 4096) {
        reject(new AuditError('Pedido grande demais.', 413));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch { reject(new AuditError('Pedido inválido.', 400)); }
    });
    req.on('error', () => reject(new AuditError('Pedido inválido.', 400)));
  });
}

function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.end(JSON.stringify(payload));
}

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return sendJson(res, 405, { ok: false, error: 'Método não permitido.' });
  }

  const origin = req.headers.origin;
  const host = req.headers.host;
  if (origin && host) {
    try {
      if (new URL(origin).host !== host) {
        return sendJson(res, 403, { ok: false, error: 'Origem não permitida.' });
      }
    } catch {
      return sendJson(res, 403, { ok: false, error: 'Origem não permitida.' });
    }
  }

  const ip = clientIp(req);
  let body = null;
  try {
    body = await readJsonBody(req);
    if (body.authorized !== true) {
      return sendJson(res, 400, {
        ok: false,
        error: translateError('Confirme que o site é seu ou que você tem autorização para auditar.', body.locale),
      });
    }

    // Troca de idioma de uma auditoria recente: sem nova leitura do site e sem gastar o limite.
    if (typeof body.auditId === 'string' && body.auditId) {
      const hit = cacheGet(body.auditId, ip);
      if (hit) {
        const again = relocalize(hit.raw, body.locale);
        again.auditId = body.auditId;
        again.savedReport = hit.savedReport;
        // O arquivo salvo acompanha o idioma escolhido, sem duplicar relatorio.
        if (isLocalRequest(req) && hit.savedReport) {
          try {
            again.savedReport = saveReport(again, hit.savedReport.id);
            hit.savedReport = again.savedReport;
          } catch { /* mantem o arquivo anterior */ }
        }
        return sendJson(res, 200, again);
      }
      if (typeof body.url !== 'string' || !body.url) {
        return sendJson(res, 410, {
          ok: false,
          error: translateError('A auditoria expirou. Analise o site de novo para mudar o idioma do relatório.', body.locale),
        });
      }
    }

    if (rateLimited(ip)) {
      return sendJson(res, 429, {
        ok: false,
        error: translateError('Limite de auditorias atingido por agora. Tente de novo mais tarde.', body.locale),
      });
    }
    if ((active.get(ip) || 0) >= MAX_ACTIVE_PER_IP) {
      return sendJson(res, 429, {
        ok: false,
        error: translateError('Há auditorias demais em andamento. Aguarde uma terminar e tente de novo.', body.locale),
      });
    }

    active.set(ip, (active.get(ip) || 0) + 1);
    let result;
    try {
      const urlscanApiKey = typeof body.urlscanApiKey === 'string'
        ? body.urlscanApiKey.slice(0, 200) : '';
      result = await auditSite(body.url, body.locale, { urlscanApiKey });
    } finally {
      const left = (active.get(ip) || 1) - 1;
      if (left <= 0) active.delete(ip); else active.set(ip, left);
    }
    result.savedReport = null;
    if (isLocalRequest(req)) {
      try { result.savedReport = saveReport(result); } catch { result.savedReport = null; }
    }
    result.auditId = cachePut(result.__raw, result.savedReport, ip);
    return sendJson(res, 200, result);
  } catch (error) {
    if (error instanceof AuditError) {
      return sendJson(res, error.status || 400, { ok: false, error: translateError(error.message, body && body.locale) });
    }
    return sendJson(res, 500, { ok: false, error: translateError('Algo deu errado na auditoria. Tente de novo.', body && body.locale) });
  }
};
