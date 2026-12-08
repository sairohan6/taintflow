'use strict';
const fs = require('fs');
const path = require('path');
const express = require('express');
try { // tiny .env loader (no extra dependency)
  for (const line of fs.readFileSync(path.join(__dirname, '.env'), 'utf8').split('\n')) {
    const m = line.match(/^\s*([A-Z_]+)\s*=\s*(.*)\s*$/);
    if (m && !process.env[m[1]] && m[2]) process.env[m[1]] = m[2];
  }
} catch { /* no .env */ }

const { runScan } = require('./src/pipeline');
const { listModels } = require('./src/llm');
const { CWE } = require('./src/cwe');
const cache = require('./src/cache');

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/config', (_req, res) => res.json({
  hasServerKey: !!process.env.GEMINI_API_KEY,
  defaultModel: process.env.GEMINI_MODEL || 'gemini-2.5-flash',
  cwes: Object.entries(CWE).map(([id, v]) => ({ id, ...v })),
  cache: cache.stats(),
}));

app.get('/api/samples', (_req, res) => {
  const dir = path.join(__dirname, 'samples');
  const meta = JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8'));
  res.json(meta.map((m) => ({
    ...m,
    files: fs.readdirSync(path.join(dir, m.id)).sort().map((n) => ({ name: n, content: fs.readFileSync(path.join(dir, m.id, n), 'utf8') })),
  })));
});

app.post('/api/models', async (req, res) => {
  const key = req.body.apiKey || process.env.GEMINI_API_KEY;
  if (!key) return res.status(400).json({ error: 'Paste a Gemini API key first.' });
  try { res.json({ models: await listModels(key) }); } catch (e) { res.status(400).json({ error: e.message }); }
});

app.delete('/api/cache', (_req, res) => { cache.clear(); res.json(cache.stats()); });

app.post('/api/scan', async (req, res) => {
  const b = req.body || {};
  res.writeHead(200, { 'Content-Type': 'application/x-ndjson', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no' });
  const emit = (ev) => res.write(JSON.stringify(ev) + '\n');
  try {
    const files = (b.files || []).slice(0, 60).filter((f) => f && f.name && typeof f.content === 'string');
    const total = files.reduce((n, f) => n + f.content.length, 0);
    if (!files.length) throw new Error('Add at least one source file.');
    if (total > 600000) throw new Error('Project is larger than 600 KB. Trim it for this prototype.');
    const cwes = (b.cwes || []).filter((c) => CWE[c]);
    if (!cwes.length) throw new Error('Pick at least one vulnerability class.');
    const mode = b.mode === 'demo' ? 'demo' : 'gemini';
    const apiKey = b.apiKey || process.env.GEMINI_API_KEY;
    if (mode === 'gemini' && !apiKey) throw new Error('Paste a Gemini API key, or switch to Demo mode.');
    const model = b.model || process.env.GEMINI_MODEL || 'gemini-2.5-flash';
    const result = await runScan({ files, cwes, mode, apiKey, model, triage: b.triage !== false, maxTriage: Math.min(Number(b.maxTriage) || 20, 40) }, emit);
    emit({ type: 'result', result, cache: cache.stats() });
  } catch (e) {
    emit({ type: 'error', message: e.message });
  }
  res.end();
});

const PORT = Number(process.env.PORT || 3000);
app.listen(PORT, () => console.log(`TaintLens running at http://localhost:${PORT}`));
