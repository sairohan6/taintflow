'use strict';
const { buildProject, extractCandidates, sha } = require('./project');
const { runTaint, emptySpecs } = require('./engine');
const { baseline } = require('./baseline');
const { Llm } = require('./llm');
const { CWE } = require('./cwe');
const cache = require('./cache');
const { lineOf } = require('./scan');

const chunk = (a, n) => { const o = []; for (let i = 0; i < a.length; i += n) o.push(a.slice(i, i + n)); return o; };
const SEV = { critical: 0, high: 1, medium: 2, low: 3 };

function normArgs(a) {
  if (!Array.isArray(a)) return [];
  return a.map((x) => (x === 'this' ? 'this' : /^\d+$/.test(String(x)) ? Number(x) : null)).filter((x) => x !== null);
}

function ctxLines(project, file, line, mark, r = 6) {
  const f = project.fileByName.get(file);
  if (!f) return '';
  const a = Math.max(0, line - 1 - r), b = Math.min(f.lines.length, line + r);
  return f.lines.slice(a, b).map((t, i) => `${a + i + 1}: ${t}${a + i + 1 === line ? `   // <-- ${mark}` : ''}`).join('\n');
}

function fnContext(project, alert) {
  const fn = project.functions.find((x) => x.file === alert.sink.file && x.name === alert.sink.fn);
  const f = project.fileByName.get(alert.sink.file);
  if (!fn || !f) return ctxLines(project, alert.sink.file, alert.sink.line, 'SINK', 10);
  const end = Math.min(lineOf(f.starts, fn.bodyEnd), alert.sink.line + 3);
  const start = Math.max(fn.headerLine, end - 50);
  return f.lines.slice(start - 1, end).map((t, i) => `${start + i}: ${t}`).join('\n');
}

async function runScan(opts, emit) {
  const t0 = Date.now();
  const { files, cwes, mode, apiKey, model, triage = true, maxTriage = 20 } = opts;
  const log = (msg) => emit({ type: 'log', msg });
  const ns = mode === 'demo' ? 'demo:' : 'llm:';
  const db = cache.load();
  const counters = { hits: 0, misses: 0, saved: 0 };

  // ---- Stage 1: candidate extraction ----
  emit({ type: 'stage', stage: 'extract', status: 'running' });
  const project = buildProject(files);
  if (!project.files.length) throw new Error('No supported files. Add .java, .py or .js files.');
  const cands = extractCandidates(project);
  const loc = project.files.reduce((n, f) => n + f.lines.length, 0);
  emit({ type: 'stage', stage: 'extract', status: 'done', data: { files: project.files.length, loc, functions: project.functions.length, apis: cands.apis.length, fns: cands.fns.length, langs: project.langs } });

  const llm = new Llm({ mode, apiKey, model, fallbackModels: ['gemini-2.5-flash', 'gemini-2.5-flash-lite', 'gemini-2.0-flash'], log });

  // ---- Stage 2: specification inference (LLM) with incremental cache ----
  emit({ type: 'stage', stage: 'specs', status: 'running' });
  const needApi = cands.apis.filter((c) => {
    const e = db.apis[ns + c.id];
    const hit = e && cwes.every((w) => e.cwes.includes(w));
    hit ? counters.hits++ : counters.misses++;
    return !hit;
  });
  log(`${cands.apis.length - needApi.length} API labels reused from cache, ${needApi.length} to infer`);
  for (const [bi, batch] of chunk(needApi, 30).entries()) {
    log(`Asking ${llm.stats.model} to label ${batch.length} APIs (batch ${bi + 1})`);
    const res = await llm.labelApis(batch, cwes);
    const byId = new Map(res.map((r) => [r.id, r.roles]));
    for (const c of batch) {
      const old = db.apis[ns + c.id];
      const keep = old ? old.roles.filter((r) => r.cwe !== 'ANY' && !cwes.includes(r.cwe)) : [];
      const fresh = (byId.get(c.id) || []).filter((r) => ['source', 'sink', 'sanitizer'].includes(r.role) && (r.cwe === 'ANY' || cwes.includes(r.cwe)));
      db.apis[ns + c.id] = { cwes: [...new Set([...(old?.cwes || []), ...cwes])], roles: [...keep, ...fresh] };
    }
  }
  const needFn = cands.fns.filter((c) => { const hit = db.fns[ns + c.hash]; hit ? counters.hits++ : counters.misses++; return !hit; });
  for (const [bi, batch] of chunk(needFn, 20).entries()) {
    log(`Asking ${llm.stats.model} which function parameters are tainted (batch ${bi + 1})`);
    const res = await llm.labelFns(batch);
    const byId = new Map(res.map((r) => [r.id, r]));
    for (const c of batch) {
      const r = byId.get(c.id);
      db.fns[ns + c.hash] = r ? { params: r.tainted_params, reason: r.reason || '' } : { params: [], reason: '' };
    }
  }
  cache.save();

  const specs = emptySpecs();
  const view = { sources: [], sinks: [], sanitizers: [], paramSources: [] };
  for (const c of cands.apis) {
    const e = db.apis[ns + c.id];
    if (!e) continue;
    for (const r of e.roles) {
      if (r.cwe !== 'ANY' && !cwes.includes(r.cwe)) continue;
      const targets = r.cwe === 'ANY' ? cwes : [r.cwe];
      if (r.role === 'source') { specs.sources[c.id] = { reason: r.reason }; view.sources.push({ id: c.id, reason: r.reason || '' }); }
      else if (r.role === 'sink') {
        for (const w of targets) {
          (specs.sinks[w] ||= {})[c.id] = { args: normArgs(r.sink_args), reason: r.reason };
          view.sinks.push({ cwe: w, id: c.id, args: normArgs(r.sink_args), reason: r.reason || '' });
        }
      } else if (r.role === 'sanitizer') {
        for (const w of (r.cwe === 'ANY' ? ['ANY'] : targets)) { (specs.sanitizers[w] ||= {})[c.id] = { reason: r.reason }; view.sanitizers.push({ cwe: w, id: c.id, reason: r.reason || '' }); }
      }
    }
  }
  for (const c of cands.fns) {
    const e = db.fns[ns + c.hash];
    if (e && e.params.length) {
      specs.paramSources[c.fnId] = { params: e.params, reason: e.reason };
      view.paramSources.push({ id: c.fnId, name: c.name, file: c.file, params: e.params, reason: e.reason || '' });
    }
  }
  emit({ type: 'stage', stage: 'specs', status: 'done', data: { sources: view.sources.length + view.paramSources.length, sinks: view.sinks.length, sanitizers: view.sanitizers.length, cacheHits: counters.hits, cacheMisses: counters.misses, llmCalls: llm.stats.calls }, specs: view });

  // ---- Stage 3: taint analysis ----
  emit({ type: 'stage', stage: 'taint', status: 'running' });
  let alerts = [], neutralized = [], baseCount = 0;
  const baseAlerts = [];
  for (const w of cwes) {
    const r = runTaint(project, specs, w);
    alerts.push(...r.alerts); neutralized.push(...r.neutralized);
    const b = runTaint(project, baseline, w);
    baseCount += b.alerts.length; baseAlerts.push(...b.alerts.map((a) => ({ cwe: a.cwe, sinkLine: a.sink.line, file: a.sink.file })));
  }
  alerts.forEach((a, i) => { a.id = `${a.cwe}#${i + 1}`; a.title = CWE[a.cwe].title; a.severity = CWE[a.cwe].severity; a.status = 'unreviewed'; a.verdict = null; a.foundByBaseline = baseAlerts.some((b) => b.cwe === a.cwe && b.file === a.sink.file && b.sinkLine === a.sink.line); });
  alerts.sort((a, b) => SEV[a.severity] - SEV[b.severity] || a.sink.file.localeCompare(b.sink.file) || a.sink.line - b.sink.line);
  emit({ type: 'stage', stage: 'taint', status: 'done', data: { raw: alerts.length, baseline: baseCount, neutralized: neutralized.length } });

  // ---- Stage 4: contextual triage (LLM) ----
  emit({ type: 'stage', stage: 'triage', status: triage && alerts.length ? 'running' : 'skipped' });
  if (triage && alerts.length) {
    const target = alerts.slice(0, maxTriage);
    const items = target.map((a) => {
      const steps = a.path.length > 12 ? a.path.filter((_, i) => i === 0 || i === a.path.length - 1 || i % Math.ceil(a.path.length / 10) === 0) : a.path;
      return {
        id: a.id, cwe: a.cwe, cwe_title: CWE[a.cwe].title, cwe_description: CWE[a.cwe].desc,
        source: { kind: a.source.note, file: a.source.file, line: a.source.line, context: ctxLines(project, a.source.file, a.source.line, 'SOURCE') },
        steps: steps.slice(1, -1).map((s) => `${s.file}:${s.line}  ${s.code}`),
        sink: { api: a.sink.key, file: a.sink.file, line: a.sink.line, context: ctxLines(project, a.sink.file, a.sink.line, 'SINK') },
        function_context: fnContext(project, a),
      };
    });
    const todo = [];
    items.forEach((it, i) => {
      const key = ns + sha(JSON.stringify({ ...it, id: 0 }));
      const hit = db.verdicts[key];
      if (hit) { target[i].verdict = hit; target[i].cached = true; counters.saved++; } else todo.push({ it, a: target[i], key });
    });
    log(`${items.length - todo.length} verdicts reused from cache, ${todo.length} to review`);
    for (const [bi, batch] of chunk(todo, 5).entries()) {
      log(`Asking ${llm.stats.model} to review ${batch.length} paths (batch ${bi + 1})`);
      const res = await llm.triage(batch.map((x) => x.it));
      const byId = new Map(res.map((r) => [r.id, r]));
      for (const { a, key } of batch) {
        const r = byId.get(a.id);
        if (!r) continue;
        a.verdict = { is_vulnerable: !!r.is_vulnerable, confidence: Number(r.confidence) || 0, explanation: r.explanation || '', sanitizer_present: !!r.sanitizer_present, fix: r.fix || null };
        db.verdicts[key] = a.verdict;
      }
    }
    cache.save();
    for (const a of target) if (a.verdict) a.status = a.verdict.is_vulnerable ? 'confirmed' : 'filtered';
  }
  emit({ type: 'stage', stage: 'triage', status: triage && alerts.length ? 'done' : 'skipped', data: { confirmed: alerts.filter((a) => a.status === 'confirmed').length, filtered: alerts.filter((a) => a.status === 'filtered').length, unreviewed: alerts.filter((a) => a.status === 'unreviewed').length, llmCalls: llm.stats.calls } });

  const count = (s) => alerts.filter((a) => a.status === s).length;
  return {
    summary: {
      files: project.files.length, loc, functions: project.functions.length, apiCandidates: cands.apis.length, fnCandidates: cands.fns.length,
      llmCalls: llm.stats.calls, retries: llm.stats.retries, tokensIn: llm.stats.tokensIn, tokensOut: llm.stats.tokensOut, model: llm.stats.model, mode,
      cacheHits: counters.hits, cacheMisses: counters.misses, verdictsReused: counters.saved,
      raw: alerts.length, confirmed: count('confirmed'), filtered: count('filtered'), unreviewed: count('unreviewed'),
      neutralized: neutralized.length, baseline: baseCount, seconds: Math.round((Date.now() - t0) / 100) / 10, cwes,
    },
    specs: view, alerts, neutralized,
    files: project.files.map((f) => ({ name: f.name, lang: f.lang, text: f.text })),
  };
}

module.exports = { runScan };
