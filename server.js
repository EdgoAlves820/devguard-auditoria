'use strict';

/** Servidor local: arquivos estáticos (public/) + endpoints /api/audit e /api/reports. */

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const auditHandler = require('./handlers/audit');
const reportsHandler = require('./handlers/reports');

const ROOT = path.join(__dirname, 'public'); // so o front e publico
const PORT = Number(process.env.PORT || 3000);
// Por padrão só aceita conexões do próprio computador (127.0.0.1).
// Mudar HOST expõe a ferramenta para a rede: faça isso só se souber o que está fazendo.
const HOST = process.env.HOST || '127.0.0.1';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'X-Frame-Options': 'DENY',
};

const server = http.createServer(async (req, res) => {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);

  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  if (url.pathname === '/api/audit') return auditHandler(req, res);
  if (url.pathname === '/api/reports') return reportsHandler(req, res);

  const relative = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
  const filePath = path.normalize(path.join(ROOT, relative));
  const allowed = filePath.startsWith(ROOT + path.sep) || filePath === path.join(ROOT, 'index.html');

  if (!allowed || req.method !== 'GET') {
    res.statusCode = 404;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    return res.end('Não encontrado.');
  }

  fs.readFile(filePath, (error, data) => {
    if (error) {
      res.statusCode = 404;
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      return res.end('Não encontrado.');
    }
    res.statusCode = 200;
    res.setHeader('Content-Type', MIME[path.extname(filePath)] || 'application/octet-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.end(data);
  });
});

server.on('error', (error) => {
  if (error.code === 'EADDRINUSE') {
    console.error(`A porta ${PORT} já está em uso. Feche o outro programa ou defina outra porta com a variável PORT.`);
  } else {
    console.error('Não foi possível iniciar o servidor:', error.message);
  }
  process.exit(1);
});

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log(`DevGuard Auditoria em http://${HOST === '127.0.0.1' ? 'localhost' : HOST}:${PORT}`);
    if (!['127.0.0.1', '::1', 'localhost'].includes(HOST)) {
      console.warn('ATENÇÃO: o servidor está acessível pela rede. Qualquer pessoa com acesso pode rodar auditorias a partir desta máquina.');
    }
  });
}

module.exports = { server, HOST };
