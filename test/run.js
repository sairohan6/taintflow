'use strict';
// Runs the whole pipeline on each sample in demo mode (no API key) and prints results.
const fs = require('fs');
const path = require('path');
const { runScan } = require('../src/pipeline');
const cache = require('../src/cache');

const SAMPLES = path.join(__dirname, '..', 'samples');
const ALL = ['CWE-22', 'CWE-78', 'CWE-79', 'CWE-89', 'CWE-94'];
(async () => {
  cache.clear();
  let failed = 0;
  const expect = { 'java-shop': { confirmed: 11, filtered: 1 }, 'flask-app': {}, 'express-app': {} };
  for (const id of fs.readdirSync(SAMPLES).filter((d) => fs.statSync(path.join(SAMPLES, d)).isDirectory())) {
    const files = fs.readdirSync(path.join(SAMPLES, id)).map((n) => ({ name: n, content: fs.readFileSync(path.join(SAMPLES, id, n), 'utf8') }));
    const r = await runScan({ files, cwes: ALL, mode: 'demo', triage: true }, () => {});
    console.log(`\n== ${id}: raw=${r.summary.raw} confirmed=${r.summary.confirmed} filtered=${r.summary.filtered} neutralized=${r.summary.neutralized} baseline=${r.summary.baseline}`);
    for (const a of r.alerts) console.log(`  [${a.status.padEnd(9)}] ${a.cwe} ${a.source.file}:${a.source.line} -> ${a.sink.file}:${a.sink.line} ${a.sink.key}`);
    for (const n of r.neutralized) console.log(`  (neutral) ${n.cwe} ${n.file}:${n.line} via ${n.sanitizer}`);
    if (process.argv.includes('--v')) console.log(JSON.stringify(r.specs, null, 1).slice(0, 3000));
  }
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
