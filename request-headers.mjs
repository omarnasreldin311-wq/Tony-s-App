import { readFileSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';

const { TLS_KEY, TLS_CERT, PORT = '3000', HOST = '127.0.0.1' } = process.env;
if (Boolean(TLS_KEY) !== Boolean(TLS_CERT)) {
  throw new Error('Set both TLS_KEY and TLS_CERT to enable HTTPS.');
}

const htmlEntities = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const escapeHtml = value => String(value).replace(/[&<>"']/g, char => htmlEntities[char]);

function inspectRequest(request, response) {
  const rows = [];
  const headers = request.rawHeaders;
  for (let index = 0; index < headers.length; index += 2) {
    rows.push(`<tr><th scope="row">${escapeHtml(headers[index])}</th><td>${escapeHtml(headers[index + 1])}</td></tr>`);
  }

  response.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
  });
  response.end(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Request headers</title>
  <style>
    :root { color-scheme: light dark; font-family: system-ui, sans-serif; background: light-dark(#f4f5fa, #10121a); color: light-dark(#202338, #e7e9f6); }
    body { margin: 0; }
    main { max-width: 980px; margin: auto; padding: clamp(1rem, 5vw, 4rem); }
    h1 { margin: 0; font-size: clamp(2rem, 5vw, 3.5rem); letter-spacing: -.06em; }
    p { color: light-dark(#515873, #b6bcd3); }
    dl { display: flex; flex-wrap: wrap; gap: .75rem 2rem; margin: 1.5rem 0; }
    dt { font-size: .8rem; font-weight: 600; }
    dd { margin: .3rem 0 0; font-family: ui-monospace, monospace; }
    section { border: 1px solid light-dark(#d7daea, #373c52); border-radius: 14px; overflow: hidden; }
    table { width: 100%; table-layout: fixed; border-collapse: collapse; background: light-dark(white, #191d2b); }
    th, td { text-align: left; padding: .75rem clamp(.5rem, 2vw, 1.2rem); vertical-align: top; overflow-wrap: anywhere; white-space: pre-wrap; }
    thead { background: light-dark(#e9e7f8, #282344); }
    thead th:first-child { width: 32%; }
    tbody th, td { font: .86rem/1.5 ui-monospace, monospace; border-top: 1px solid light-dark(#e5e7f0, #303549); }
    tbody th { color: light-dark(#44339c, #c8b9ff); }
  </style>
</head>
<body>
  <main>
    <h1>Request headers</h1>
    <p>Headers received by this server for the current request.</p>
    <dl>
      <div><dt>Method</dt><dd>${escapeHtml(request.method)}</dd></div>
      <div><dt>Protocol</dt><dd>HTTP/${escapeHtml(request.httpVersion)}</dd></div>
      <div><dt>Server connection</dt><dd>${request.socket.encrypted ? 'TLS' : 'Plain HTTP'}</dd></div>
      <div><dt>Peer IP</dt><dd>${escapeHtml(request.socket.remoteAddress ?? 'Unavailable')}</dd></div>
      <div><dt>Header count</dt><dd>${rows.length}</dd></div>
    </dl>
    <section aria-label="Received headers">
      <table>
        <thead><tr><th scope="col">Header</th><th scope="col">Value</th></tr></thead>
        <tbody>${rows.join('\n') || '<tr><td colspan="2">No headers received.</td></tr>'}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`);
}

const server = TLS_KEY
  ? createHttpsServer({ key: readFileSync(TLS_KEY), cert: readFileSync(TLS_CERT) }, inspectRequest)
  : createHttpServer(inspectRequest);

server.maxHeadersCount = 0;
server.listen(Number(PORT), HOST, () => {
  const address = server.address();
  const host = address.family === 'IPv6' ? `[${address.address}]` : address.address;
  console.log(`Request header inspector listening at ${TLS_KEY ? 'https' : 'http'}://${host}:${address.port}`);
});
