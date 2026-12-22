'use strict';

/**
 * Relatórios salvos em pasta dentro do próprio projeto: relatorios/
 * Funciona no modo local (iniciar.bat / npm start). Fora dele, nada
 * é gravado e a interface avisa para baixar o relatório.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { CATEGORY_LABELS } = require('./locales');

const REPORTS_DIR = path.join(__dirname, '..', 'relatorios');
const WATCH_FILE = path.join(REPORTS_DIR, 'monitoramento.json');

const REPORT_HEADINGS = {
  pt: {
    title: 'Relatório de auditoria', site: 'Site', date: 'Data', score: 'Nota geral',
    inconclusive: 'inconclusiva', categories: 'Notas por categoria',
    findings: 'Itens verificados', situation: 'Situação', impact: 'Por que importa',
    fix: 'Como corrigir', prompt: 'Prompt de correção',
  },
  en: {
    title: 'Audit report', site: 'Website', date: 'Date', score: 'Overall score',
    inconclusive: 'inconclusive', categories: 'Scores by category',
    findings: 'Checked items', situation: 'Situation', impact: 'Why it matters',
    fix: 'How to fix', prompt: 'Fix prompt',
  },
  es: {
    title: 'Informe de auditoría', site: 'Sitio', date: 'Fecha', score: 'Nota general',
    inconclusive: 'no concluyente', categories: 'Notas por categoría',
    findings: 'Elementos verificados', situation: 'Situación', impact: 'Por qué importa',
    fix: 'Cómo corregirlo', prompt: 'Prompt de corrección',
  },
};

function isLocalRequest(req) {
  const host = String((req && req.headers && req.headers.host) || '').toLowerCase();
  const hostname = host.replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
}

function safeHost(url) {
  try {
    return new URL(url).hostname.replace(/[^a-z0-9.-]/gi, '-').slice(0, 80) || 'site';
  } catch {
    return 'site';
  }
}

function reportMarkdown(result) {
  const locale = REPORT_HEADINGS[result.locale] ? result.locale : 'pt';
  const h = REPORT_HEADINGS[locale];
  const score = result.scores && result.scores.overall !== null
    ? `${result.scores.overall}/100` : h.inconclusive;
  const lines = [
    `# ${h.title} — DevGuard Auditoria`,
    '',
    `- **${h.site}:** ${result.finalUrl}`,
    `- **${h.date}:** ${result.checkedAt}`,
    `- **${h.score}:** ${score}`,
    '',
    `## ${h.categories}`,
    '',
  ];
  for (const key of ['security', 'trust', 'seo', 'practices']) {
    const value = result.scores ? result.scores[key] : null;
    if (value !== undefined) {
      lines.push(`- ${CATEGORY_LABELS[locale][key] || key}: ${value === null ? '—' : `${value}/100`}`);
    }
  }
  lines.push('', `## ${h.findings}`, '');
  for (const item of result.findings || []) {
    lines.push(`### [${item.status}] ${item.title}`);
    lines.push(`- **${h.situation}:** ${item.detail}`);
    if (item.status !== 'pass') {
      lines.push(`- **${h.impact}:** ${item.impact}`);
      lines.push(`- **${h.fix}:** ${item.fix}`);
    }
    lines.push('');
  }
  lines.push(`## ${h.prompt}`, '', result.promptMarkdown || '');
  return lines.join('\n');
}

function saveReport(result, existingId) {
  fs.mkdirSync(REPORTS_DIR, { recursive: true });
  const stamp = result.checkedAt.replace(/[:.]/g, '-').slice(0, 19);
  const cleanExisting = String(existingId || '').replace(/[^a-zA-Z0-9._-]/g, '');
  const id = cleanExisting && !cleanExisting.includes('..')
    ? cleanExisting
    : `${stamp}-${safeHost(result.finalUrl)}-${crypto.randomBytes(3).toString('hex')}`;
  const jsonFile = `${id}.json`;
  const mdFile = `${id}.md`;
  fs.writeFileSync(path.join(REPORTS_DIR, jsonFile), JSON.stringify(result, null, 2));
  fs.writeFileSync(path.join(REPORTS_DIR, mdFile), reportMarkdown(result));
  return { id, jsonFile, mdFile, folder: 'relatorios' };
}

function listReports(limit = 50) {
  let files;
  try {
    files = fs.readdirSync(REPORTS_DIR).filter((name) => name.endsWith('.json') && name !== 'monitoramento.json');
  } catch {
    return [];
  }
  const reports = [];
  for (const file of files.sort().reverse().slice(0, limit)) {
    try {
      const data = JSON.parse(fs.readFileSync(path.join(REPORTS_DIR, file), 'utf8'));
      reports.push({
        id: file.replace(/\.json$/, ''),
        host: safeHost(data.finalUrl),
        url: data.inputUrl || data.finalUrl,
        finalUrl: data.finalUrl,
        score: data.scores ? data.scores.overall : null,
        checkedAt: data.checkedAt,
        locale: data.locale || 'pt',
      });
    } catch { /* arquivo ilegivel nao quebra a lista */ }
  }
  return reports;
}

function reportPath(id, extension) {
  const clean = String(id || '').replace(/[^a-zA-Z0-9._-]/g, '');
  if (!clean || clean.includes('..')) return null;
  return path.join(REPORTS_DIR, `${clean}.${extension}`);
}

function getReport(id) {
  const file = reportPath(id, 'json');
  if (!file) return null;
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function deleteReport(id) {
  let removed = false;
  for (const extension of ['json', 'md']) {
    const file = reportPath(id, extension);
    if (file && fs.existsSync(file)) { fs.unlinkSync(file); removed = true; }
  }
  return removed;
}

function loadWatchlist() {
  try {
    const data = JSON.parse(fs.readFileSync(WATCH_FILE, 'utf8'));
    return Array.isArray(data) ? data : [];
  } catch {
    return [];
  }
}

function saveWatchlist(list) {
  fs.mkdirSync(REPORTS_DIR, { recursive: true });
  const clean = (Array.isArray(list) ? list : []).slice(0, 12).map((item) => ({
    host: String(item.host || '').slice(0, 120),
    url: String(item.url || '').slice(0, 2048),
    score: typeof item.score === 'number' ? item.score : null,
    lastAt: String(item.lastAt || ''),
    nextAt: String(item.nextAt || ''),
  })).filter((item) => item.host && item.url);
  fs.writeFileSync(WATCH_FILE, JSON.stringify(clean, null, 2));
  return clean;
}

module.exports = {
  REPORTS_DIR,
  isLocalRequest,
  saveReport,
  listReports,
  getReport,
  deleteReport,
  loadWatchlist,
  saveWatchlist,
  reportMarkdown,
};
