'use strict';
// Tiny stand-in for the Gemini REST API, used to test the real client code path offline.
const http = require('http');
const mock = require('../src/mock');
let n = 0;
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => (body += d));
  req.on('end', () => {
    const send = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
    if (req.method === 'GET' && req.url.startsWith('/v1beta/models')) return send(200, { models: [
      { name: 'models/gemini-2.5-flash', supportedGenerationMethods: ['generateContent'] },
      { name: 'models/gemini-2.5-flash-lite', supportedGenerationMethods: ['generateContent'] },
      { name: 'models/gemini-embedding-001', supportedGenerationMethods: ['embedContent'] } ] });
    if (req.headers['x-goog-api-key'] !== 'TESTKEY') return send(400, { error: { message: 'API key not valid. Please pass a valid API key.' } });
    n++;
    if (n === 2) return send(429, { error: { code: 429, message: 'quota', details: [{ retryDelay: '1s' }] } });
    const j = JSON.parse(body);
    const sys = j.systemInstruction.parts[0].text, user = j.contents[0].parts[0].text;
    const lines = (user.split(/\n\n.*?:\n/).pop() || '').split('\n').filter((l) => l.startsWith('{'));
    let out;
    if (sys.includes('taint-specification inference')) {
      const cwes = [...user.matchAll(/CWE-\d+/g)].map((m) => m[0]);
      out = lines.map((l) => JSON.parse(l)).map((c) => ({ id: c.id, roles: mock.mockApi({ id: c.id }, cwes) })).filter((r) => r.roles.length);
    } else if (sys.includes('which parameters receive')) {
      out = lines.map((l) => JSON.parse(l)).map((f) => {
        const lang = f.lang;
        const tp = lang === 'java' ? f.params.filter((p) => /HttpServletRequest/.test(p)).map((p) => p.split(' ').pop()) : (f.annotations.length ? f.params.map((p) => p.split(' ').pop()) : []);
        return tp.length ? { id: f.id, tainted_params: lang === 'javascript' ? tp.slice(0, 1) : tp, reason: 'entry point' } : null;
      }).filter(Boolean);
    } else {
      const items = JSON.parse(user.slice(user.indexOf('[')));
      out = items.map((it) => ({ id: it.id, ...mock.mockTriage(it) }));
    }
    const text = '```json\n' + JSON.stringify(out) + '\n```';
    send(200, { candidates: [{ content: { parts: [{ text }] }, finishReason: 'STOP' }], usageMetadata: { promptTokenCount: 100, candidatesTokenCount: 50 } });
  });
});
server.listen(Number(process.env.FAKE_PORT || 4010), () => console.log('fake gemini on', server.address().port));
