'use strict';
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const st = { files: [], active: 0, samples: [], cwes: [], result: null, marks: {}, viewing: false, running: false };
const LS = window.localStorage;

// ---------- init ----------
(async function init() {
  const [cfg, samples] = await Promise.all([fetch('/api/config').then((r) => r.json()), fetch('/api/samples').then((r) => r.json())]);
  st.samples = samples; st.cfg = cfg;
  $('#sampleSel').innerHTML = samples.map((s, i) => `<option value="${i}">${esc(s.name)} (${esc(s.lang)})</option>`).join('');
  $('#sampleSel').onchange = showBlurb; showBlurb();
  $('#cweChips').innerHTML = cfg.cwes.map((c) => `<label class="chip" title="${esc(c.desc)}"><input type="checkbox" value="${c.id}" checked><span>${c.id} ${esc(c.title)}</span></label>`).join('');
  $('#apiKey').value = LS.getItem('tl_key') || '';
  const saved = LS.getItem('tl_model') || cfg.defaultModel;
  $('#modelSel').innerHTML = `<option>${esc(saved)}</option>`;
  if (cfg.hasServerKey) $('#modelMsg').textContent = 'A key is set on the server (.env). You can leave the key field empty.';
  if (!cfg.hasServerKey && !$('#apiKey').value) document.querySelector('input[name=mode][value=demo]').checked = true;
  syncMode(); cacheInfo(cfg.cache);
  loadSample(0);
})();

function showBlurb() { const s = st.samples[$('#sampleSel').value]; $('#sampleBlurb').textContent = s ? s.blurb : ''; }
function cacheInfo(c) { if (c) $('#cacheInfo').textContent = `Cache: ${c.apis} API labels, ${c.verdicts} verdicts.`; }
function syncMode() {
  const demo = document.querySelector('input[name=mode]:checked').value === 'demo';
  $('#geminiBox').hidden = demo; $('#demoBox').hidden = !demo;
}
$$('input[name=mode]').forEach((r) => (r.onchange = syncMode));
$('#apiKey').onchange = () => LS.setItem('tl_key', $('#apiKey').value.trim());
$('#modelSel').onchange = () => LS.setItem('tl_model', $('#modelSel').value);

$('#refreshModels').onclick = async () => {
  const msg = $('#modelMsg'); msg.textContent = 'Asking Google which models this key can use…';
  const r = await fetch('/api/models', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ apiKey: $('#apiKey').value.trim() }) });
  const d = await r.json();
  if (!r.ok) { msg.textContent = d.error; return; }
  const cur = LS.getItem('tl_model') || st.cfg.defaultModel;
  $('#modelSel').innerHTML = d.models.map((m) => `<option ${m === cur ? 'selected' : ''}>${esc(m)}</option>`).join('');
  LS.setItem('tl_model', $('#modelSel').value);
  msg.textContent = `${d.models.length} models available. Flash and flash-lite models fit the free tier best.`;
};
$('#clearCache').onclick = async () => { cacheInfo(await fetch('/api/cache', { method: 'DELETE' }).then((r) => r.json())); };

// ---------- files ----------
function loadSample(i) {
  const s = st.samples[i]; if (!s) return;
  st.files = s.files.map((f) => ({ ...f })); st.active = 0; st.result = null; st.marks = {}; setView(false);
  $('#results').hidden = true; resetPipe(); renderFiles();
}
$('#loadSample').onclick = () => loadSample($('#sampleSel').value);
$('#uploadBtn').onclick = () => $('#uploadInput').click();
$('#uploadInput').onchange = async (e) => {
  for (const f of e.target.files) st.files.push({ name: f.webkitRelativePath || f.name, content: await f.text() });
  e.target.value = ''; st.active = st.files.length - 1; renderFiles();
};
$('#newBtn').onclick = () => {
  const n = prompt('File name (use .java, .py or .js)', 'Handler.java'); if (!n) return;
  st.files.push({ name: n, content: '' }); st.active = st.files.length - 1; setView(false); renderFiles();
};

function renderFiles() {
  $('#fileList').innerHTML = st.files.map((f, i) => `<li data-i="${i}" class="${i === st.active ? 'on' : ''}"><span>${esc(f.name)}</span><button data-del="${i}" title="Remove file" aria-label="Remove ${esc(f.name)}">×</button></li>`).join('');
  $('#fileTabs').innerHTML = st.files.map((f, i) => `<button role="tab" class="${i === st.active ? 'on' : ''}" data-i="${i}">${esc(f.name)}</button>`).join('');
  $$('#fileList li, #fileTabs button').forEach((el) => (el.onclick = (e) => { if (e.target.dataset.del) return; st.active = +el.dataset.i; renderFiles(); }));
  $$('#fileList [data-del]').forEach((b) => (b.onclick = (e) => { e.stopPropagation(); st.files.splice(+b.dataset.del, 1); st.active = Math.max(0, Math.min(st.active, st.files.length - 1)); renderFiles(); }));
  showFile();
}
function showFile() {
  const f = st.files[st.active];
  const hasMarks = f && st.marks[f.name] && Object.keys(st.marks[f.name]).length;
  $('#toggleView').hidden = !hasMarks;
  if (!f) { $('#editor').value = ''; return; }
  if (hasMarks && st.viewing) {
    $('#editor').hidden = true; $('#viewer').hidden = false;
    const m = st.marks[f.name];
    $('#viewer').innerHTML = f.content.split('\n').map((t, i) => `<div class="cl ${m[i + 1] ? 'r-' + m[i + 1] : ''}" id="L${i + 1}"><span class="no">${i + 1}</span><span>${esc(t) || ' '}</span></div>`).join('');
    $('#toggleView').textContent = 'Edit source';
    $('#srcHint').textContent = 'Marked lines: red = untrusted source, pink = tainted flow, dark = sink, green = sanitized.';
  } else {
    $('#editor').hidden = false; $('#viewer').hidden = true; $('#editor').value = f.content;
    $('#toggleView').textContent = 'Show findings on code';
    $('#srcHint').textContent = `${f.content.split('\n').length} lines · edit freely, then run again`;
  }
}
$('#editor').oninput = () => { const f = st.files[st.active]; if (f) { f.content = $('#editor').value; $('#srcHint').textContent = `${f.content.split('\n').length} lines · edit freely, then run again`; } };
$('#toggleView').onclick = () => { setView(!st.viewing); showFile(); };
function setView(v) { st.viewing = v; }

// ---------- run ----------
const STAGES = ['extract', 'specs', 'taint', 'triage'];
function resetPipe() {
  $$('.stage').forEach((s) => { s.className = 'stage'; $('.state', s).textContent = 'waiting'; $('small', s).textContent = ''; });
  $('#log').hidden = true; $('#log').textContent = ''; $('#error').hidden = true;
}
function stageUI(ev) {
  const el = $(`.stage[data-stage=${ev.stage}]`); if (!el) return;
  el.className = `stage ${ev.status}`;
  $('.state', el).textContent = { running: 'working…', done: 'done', skipped: 'skipped' }[ev.status];
  const d = ev.data; if (!d) return;
  const t = {
    extract: `${d.files} files · ${d.loc} lines · ${d.apis} APIs, ${d.fns} functions to classify`,
    specs: `${d.sources} sources · ${d.sinks} sinks · ${d.sanitizers} sanitizers · ${d.cacheHits} reused from cache`,
    taint: `${d.raw} candidate paths · ${d.neutralized} neutralized by sanitizers`,
    triage: `${d.confirmed} confirmed · ${d.filtered} dismissed${d.unreviewed ? ' · ' + d.unreviewed + ' not reviewed' : ''}`,
  }[ev.stage];
  $('small', el).textContent = t;
}

$('#run').onclick = async () => {
  if (st.running) return;
  const cwes = $$('#cweChips input:checked').map((i) => i.value);
  const mode = document.querySelector('input[name=mode]:checked').value;
  resetPipe(); $('#results').hidden = true;
  if (!st.files.length) return showError('Add a source file first.');
  if (!cwes.length) return showError('Pick at least one vulnerability class.');
  st.running = true; $('#run').disabled = true; $('#run').textContent = 'Analyzing…';
  const log = $('#log'); log.hidden = false;
  try {
    const res = await fetch('/api/scan', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ files: st.files, cwes, mode, apiKey: $('#apiKey').value.trim(), model: $('#modelSel').value, triage: $('#triage').checked }),
    });
    const reader = res.body.getReader(); const dec = new TextDecoder(); let buf = '';
    for (;;) {
      const { value, done } = await reader.read(); if (done) break;
      buf += dec.decode(value, { stream: true });
      let nl; while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl); buf = buf.slice(nl + 1); if (!line.trim()) continue;
        const ev = JSON.parse(line);
        if (ev.type === 'stage') stageUI(ev);
        else if (ev.type === 'log') { log.textContent += ev.msg + '\n'; log.scrollTop = log.scrollHeight; }
        else if (ev.type === 'error') throw new Error(ev.message);
        else if (ev.type === 'result') { st.result = ev.result; cacheInfo(ev.cache); renderResult(); }
      }
    }
  } catch (e) { showError(e.message); $$('.stage.running').forEach((s) => { s.className = 'stage'; $('.state', s).textContent = 'stopped'; }); }
  st.running = false; $('#run').disabled = false; $('#run').textContent = 'Run analysis';
};
function showError(m) { const e = $('#error'); e.hidden = false; e.textContent = m; }

// ---------- results ----------
$$('.results-tabs .tab').forEach((t) => (t.onclick = () => {
  $$('.results-tabs .tab').forEach((x) => x.classList.toggle('on', x === t));
  $$('.tabpane').forEach((p) => (p.hidden = p.id !== `tab-${t.dataset.tab}`));
}));

function renderResult() {
  const r = st.result, s = r.summary;
  $('#results').hidden = false;
  const max = Math.max(s.raw, s.confirmed, s.baseline, 1);
  const w = (n) => Math.max(2, Math.round((n / max) * 100));
  $('#ledger').innerHTML = `
    <div><div class="n">${s.raw}</div><div class="l">paths found by data-flow tracing</div></div>
    <div><div class="n bad">${s.confirmed}</div><div class="l">confirmed vulnerable</div></div>
    <div><div class="n ok">${s.filtered}</div><div class="l">dismissed as false alarms</div></div>
    <div><div class="n ok">${s.neutralized}</div><div class="l">flows neutralized by sanitizers</div></div>
    <div><div class="n">${s.llmCalls}</div><div class="l">model calls (${s.cacheHits} rules reused${s.verdictsReused ? ', ' + s.verdictsReused + ' verdicts reused' : ''})</div></div>
    <div class="cmp">
      <span>Fixed hand-written rules</span><div class="bar-row"><div class="bar" style="width:${w(s.baseline)}%"></div>${s.baseline} paths</div>
      <span>With model-inferred rules</span><div class="bar-row"><div class="bar t" style="width:${w(s.raw)}%"></div>${s.raw} paths → <b>${s.confirmed} confirmed</b></div>
    </div>`;
  renderFindings(); renderNeutral(); renderSpecs(); buildMarks(); st.viewing = true; showFile();
  $('#results').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function statusPill(a) { return `<span class="pill ${a.status}">${{ confirmed: 'Vulnerable', filtered: 'Dismissed', unreviewed: 'Not reviewed' }[a.status]}</span>`; }

function renderFindings() {
  const r = st.result;
  if (!r.alerts.length) { $('#tab-findings').innerHTML = '<div class="empty">No unsanitized path from a source to a sink was found for the selected classes.</div>'; return; }
  const sim = r.summary.mode === 'demo' ? '<span class="tag">simulated model</span>' : '';
  $('#tab-findings').innerHTML = `
    <div class="filters">
      <label><input type="checkbox" data-f="confirmed" checked> Vulnerable</label>
      <label><input type="checkbox" data-f="filtered" checked> Dismissed</label>
      <label><input type="checkbox" data-f="unreviewed" checked> Not reviewed</label>
    </div>` + r.alerts.map((a, i) => {
    const v = a.verdict;
    return `<article class="alert ${a.status}" data-status="${a.status}">
      <header>${statusPill(a)}<h3>${esc(a.title)} <span class="loc">${esc(a.cwe)}</span></h3><span class="sev">${esc(a.severity)}</span>${sim}
        <span class="loc">${esc(a.source.file)}:${a.source.line} → ${esc(a.sink.file)}:${a.sink.line}</span></header>
      ${v ? `<p class="expl">${esc(v.explanation)}${v.confidence ? ` <span class="muted small">(confidence ${Math.round(v.confidence * 100)}%)</span>` : ''}</p>` : '<p class="expl muted">Model review was off or skipped for this path.</p>'}
      <div class="tags"><span class="tag">sink: ${esc(a.sink.key)}</span>${a.foundByBaseline ? '' : '<span class="tag new">missed by fixed rules</span>'}${a.cached ? '<span class="tag">verdict from cache</span>' : ''}</div>
      <ol class="flow">${a.path.map((p) => `<li class="${p.role}"><code>${esc(p.code)}</code><div class="meta"><b>${esc(p.file)}:${p.line}</b> ${esc(p.note)}</div></li>`).join('')}</ol>
      ${v && v.fix && a.status === 'confirmed' ? `<details><summary>Suggested fix</summary><p class="small">${esc(v.fix.summary)}</p>${v.fix.patch ? `<pre class="patch">${esc(v.fix.patch)}</pre>` : ''}</details>` : ''}
      <div class="actions"><button class="btn ghost small" data-show="${i}">Show on code</button></div>
    </article>`;
  }).join('');
  $$('#tab-findings .filters input').forEach((c) => (c.onchange = () => $$('#tab-findings .alert').forEach((el) => (el.hidden = !$(`.filters input[data-f=${el.dataset.status}]`).checked))));
  $$('#tab-findings [data-show]').forEach((b) => (b.onclick = () => focusAlert(r.alerts[+b.dataset.show])));
}

function renderNeutral() {
  const n = st.result.neutralized;
  $('#tab-neutral').innerHTML = n.length ? `<p class="muted small">These flows start at an untrusted source but pass through a sanitizer the model recognized, so no alert was raised. A fixed rule list would either report them as false alarms or miss the sanitizer entirely.</p>
    <table class="t"><tr><th>Class</th><th>Where</th><th>Sanitizer</th><th>Why it is safe</th></tr>${n.map((x) => `<tr><td>${esc(x.cwe)}</td><td class="m">${esc(x.file)}:${x.line}<br>${esc(x.code)}</td><td class="m">${esc(x.sanitizer)}</td><td>${esc(x.reason)}</td></tr>`).join('')}</table>` : '<div class="empty">No sanitized flows were seen.</div>';
}

function renderSpecs() {
  const sp = st.result.specs;
  const tbl = (head, rows) => rows.length ? `<table class="t"><tr>${head.map((h) => `<th>${h}</th>`).join('')}</tr>${rows.join('')}</table>` : '<div class="empty">None inferred.</div>';
  $('#tab-specs').innerHTML = `
    <p class="muted small">Everything below was decided by the model from API names, signatures and usage, not from a hand-written rule list.</p>
    <div class="h3">Sources: where untrusted data enters</div>
    ${tbl(['API or parameter', 'Why'], [...sp.sources.map((x) => `<tr><td class="m">${esc(x.id.replace(/^\w+:/, ''))}</td><td>${esc(x.reason)}</td></tr>`), ...sp.paramSources.map((x) => `<tr><td class="m">${esc(x.file)} · ${esc(x.name)}(${esc(x.params.join(', '))})</td><td>${esc(x.reason)}</td></tr>`)])}
    <div class="h3">Sinks: where tainted data does damage</div>
    ${tbl(['Class', 'API', 'Dangerous argument', 'Why'], sp.sinks.map((x) => `<tr><td>${esc(x.cwe)}</td><td class="m">${esc(x.id.replace(/^\w+:/, ''))}</td><td class="m">${x.args.length ? x.args.join(', ') : 'any'}</td><td>${esc(x.reason)}</td></tr>`))}
    <div class="h3">Sanitizers: what makes data safe</div>
    ${tbl(['Class', 'API', 'Why'], sp.sanitizers.map((x) => `<tr><td>${esc(x.cwe)}</td><td class="m">${esc(x.id.replace(/^\w+:/, ''))}</td><td>${esc(x.reason)}</td></tr>`))}`;
}

function buildMarks() {
  const m = {}; const set = (f, l, role) => { (m[f] ||= {})[l] = m[f][l] === 'source' || m[f][l] === 'sink' ? m[f][l] : role; };
  for (const a of st.result.alerts) {
    if (a.status === 'filtered') continue;
    for (const p of a.path) set(p.file, p.line, p.role === 'propagate' || p.role === 'call' || p.role === 'return' ? 'propagate' : p.role);
  }
  for (const n of st.result.neutralized) set(n.file, n.line, 'safe');
  st.marks = m;
}
function focusAlert(a) {
  setView(true); buildMarks();
  const mm = {}; for (const p of a.path) (mm[p.file] ||= {})[p.line] = p.role === 'source' || p.role === 'sink' ? p.role : 'propagate';
  st.marks = mm;
  const idx = st.files.findIndex((f) => f.name === a.source.file); if (idx >= 0) st.active = idx;
  renderFiles();
  const el = document.getElementById(`L${a.source.line}`); if (el) { $('.panel.source').scrollIntoView({ behavior: 'smooth', block: 'start' }); el.scrollIntoView({ block: 'center' }); }
}

// ---------- export ----------
function download(name, text, type) { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click(); URL.revokeObjectURL(a.href); }
$('#dlJson').onclick = () => st.result && download('taintlens-report.json', JSON.stringify({ summary: st.result.summary, alerts: st.result.alerts, neutralized: st.result.neutralized, specs: st.result.specs }, null, 2), 'application/json');
$('#dlMd').onclick = () => {
  if (!st.result) return; const r = st.result, s = r.summary;
  let md = `# TaintLens report\n\nModel: ${s.model}${s.mode === 'demo' ? ' (simulated)' : ''} · ${s.files} files, ${s.loc} lines · classes: ${s.cwes.join(', ')}\n\n- Paths found: ${s.raw}\n- Confirmed vulnerable: ${s.confirmed}\n- Dismissed as false alarms: ${s.filtered}\n- Flows neutralized by sanitizers: ${s.neutralized}\n- Fixed-rule baseline found: ${s.baseline}\n\n`;
  for (const a of r.alerts.filter((x) => x.status !== 'filtered')) {
    md += `## ${a.title} (${a.cwe}) — ${a.severity}\n\n\`${a.source.file}:${a.source.line}\` → \`${a.sink.file}:${a.sink.line}\` (${a.sink.key})\n\n${a.verdict ? a.verdict.explanation + '\n\n' : ''}`;
    md += a.path.map((p) => `1. \`${p.file}:${p.line}\` ${p.code.replace(/`/g, "'")}  \n   _${p.note}_`).join('\n') + '\n\n';
    if (a.verdict && a.verdict.fix) md += `**Fix:** ${a.verdict.fix.summary}\n\n${a.verdict.fix.patch ? '```\n' + a.verdict.fix.patch + '\n```\n\n' : ''}`;
  }
  download('taintlens-report.md', md, 'text/markdown');
};
