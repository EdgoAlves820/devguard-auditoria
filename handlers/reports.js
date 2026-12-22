'use strict';

/**
 * Relatórios e monitoramento salvos na pasta relatorios/ do projeto.
 * Somente no modo local (localhost): expor relatórios de visitantes
 * publicamente seria um problema de privacidade.
 */

const {
  isLocalRequest, listReports, getReport, deleteReport,
  loadWatchlist, saveWatchlist,
} = require('../lib/reports');

function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    if (req.body && typeof req.body === 'object') return resolve(req.body);
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > 16384) { reject(new Error('too-large')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch { reject(new Error('bad-json')); }
    });
    req.on('error', () => reject(new Error('bad-json')));
  });
}

module.exports = async function handler(req, res) {
  if (!isLocalRequest(req)) {
    return sendJson(res, 403, {
      ok: false, localOnly: true,
      error: 'Relatórios salvos funcionam no modo local (iniciar.bat).',
    });
  }

  // Mesma checagem de origem da auditoria: pagina de outro site aberta
  // enquanto o iniciar.bat roda nao pode mexer nos relatorios/monitoramento.
  const origin = req.headers.origin;
  if (origin) {
    try {
      if (new URL(origin).host !== req.headers.host) {
        return sendJson(res, 403, { ok: false, error: 'Origem não permitida.' });
      }
    } catch {
      return sendJson(res, 403, { ok: false, error: 'Origem não permitida.' });
    }
  }
  if (req.method === 'POST' &&
      !String(req.headers['content-type'] || '').includes('application/json')) {
    return sendJson(res, 415, { ok: false, error: 'Content-Type deve ser application/json.' });
  }

  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const id = url.searchParams.get('id');

  try {
    if (req.method === 'GET' && url.searchParams.get('watch')) {
      return sendJson(res, 200, { ok: true, watchlist: loadWatchlist() });
    }
    if (req.method === 'POST' && url.searchParams.get('watch')) {
      const body = await readJsonBody(req);
      return sendJson(res, 200, { ok: true, watchlist: saveWatchlist(body.watchlist) });
    }
    if (req.method === 'GET' && id) {
      const report = getReport(id);
      if (!report) return sendJson(res, 404, { ok: false, error: 'Relatório não encontrado.' });
      return sendJson(res, 200, { ok: true, report });
    }
    if (req.method === 'DELETE' && id) {
      return sendJson(res, 200, { ok: true, removed: deleteReport(id) });
    }
    if (req.method === 'GET') {
      return sendJson(res, 200, { ok: true, reports: listReports() });
    }
    res.setHeader('Allow', 'GET, POST, DELETE');
    return sendJson(res, 405, { ok: false, error: 'Método não permitido.' });
  } catch {
    return sendJson(res, 500, { ok: false, error: 'Algo deu errado com os relatórios salvos.' });
  }
};
