'use strict';
// Lightweight inter-procedural taint engine. It plays the role CodeQL plays in IRIS:
// it consumes source/sink/sanitizer specs (inferred by the LLM) and reports unsanitized paths.
const { resolveInternal, callsOf, BUILTIN_SANITIZERS } = require('./project');

const MAX_DEPTH = 5;
// calls whose result is a number/boolean: they cut taint but are not worth reporting as sanitizers
const PRIM = new Set(['length', 'size', 'isEmpty', 'indexOf', 'equals', 'equalsIgnoreCase', 'startsWith', 'endsWith', 'contains', 'matches', 'hashCode', 'compareTo', 'len', 'isalnum', 'isdigit', 'isalpha', 'count']);
// sink calls whose result still carries the tainted value (constructors / path factories)
const PROPAGATES = new Set(['new', 'get', 'of', 'resolve', 'join', 'concat']);
const clip = (s, n = 200) => s.trim().replace(/\s+/g, ' ').slice(0, n);

function emptySpecs() { return { sources: {}, sinks: {}, sanitizers: {}, paramSources: {} }; }

function parseAssign(st, lang) {
  const m = st.masked;
  let r;
  if ((r = m.match(/^\s*return\b([\s\S]*)$/))) return { kind: 'return', span: { s: m.length - r[1].length, e: m.length } };
  if (lang === 'java' && (r = m.match(/^\s*for\s*\(\s*(?:final\s+)?(?:[\w.<>\[\],?]+\s+)?(\w+)\s*:\s*([\s\S]+)\)\s*$/)))
    return { kind: 'assign', vars: [r[1]], op: '=', span: { s: m.indexOf(r[2], m.indexOf(':')), e: m.lastIndexOf(')') } };
  if (lang === 'python' && (r = m.match(/^\s*for\s+(\w+)\s+in\s+([\s\S]+?):?\s*$/)))
    return { kind: 'assign', vars: [r[1]], op: '=', span: { s: m.indexOf(r[2], m.indexOf(' in ')), e: m.length } };
  if (lang === 'javascript' && (r = m.match(/^\s*(?:(?:const|let|var)\s+)?\{([^}]*)\}\s*=\s*([\s\S]+)$/)))
    return { kind: 'assign', vars: r[1].split(',').map((x) => x.split(':').pop().split('=')[0].trim()).filter(Boolean), op: '=', span: { s: m.length - r[2].length, e: m.length } };
  r = m.match(/^\s*(?:(?:final|const|let|var|static)\s+)*(?:[\w.]+(?:<[^=()]*?>)?(?:\[\])*\s+)?([A-Za-z_$][\w$]*)\s*(\+=|=)(?!=)\s*([\s\S]+)$/);
  if (r && !['return', 'else', 'throw', 'yield', 'await'].includes(r[1])) return { kind: 'assign', vars: [r[1]], op: r[2], span: { s: m.length - r[3].length, e: m.length } };
  return { kind: 'expr' };
}

function runTaint(project, specs, cwe) {
  const sinks = specs.sinks[cwe] || {};
  const sanitizers = { ...(specs.sanitizers.ANY || {}), ...(specs.sanitizers[cwe] || {}) };
  const isSanL = (lang, k) => !!sanitizers[`${lang}:${k}`] || BUILTIN_SANITIZERS.has(k) || PRIM.has(k.split('.').pop());
  const anySink = (k) => Object.values(specs.sinks).some((m) => m[k]);
  const alerts = new Map();
  const neutral = new Map();

  function analyze(fn, tparams, depth, stack) {
    const taint = new Map(tparams);
    let ret = null;
    const allCalls = callsOf(fn, project);
    const lang = fn.lang;
    const isSan = (k) => isSanL(lang, k);
    const L = (k) => `${lang}:${k}`;

    fn.stmts.forEach((st, si) => {
      const calls = allCalls[si];
      const retMap = new Map();
      const step = (role, note) => ({ file: fn.file, line: st.line, code: clip(st.code), role, note, fn: fn.name });

      // raw taint of a span (no sanitizer handling)
      const raw = (arr, span, skip) => {
        for (const c of calls) {
          if (c.idx < span.s || c.end > span.e || skip(c)) continue;
          if (specs.sources[L(c.key)]) return [step('source', `${c.key}() returns untrusted input`)];
        }
        for (const [idx, p] of retMap) if (idx >= span.s && idx < span.e && !skip({ idx, end: idx })) return p;
        const text = arr.slice(span.s, span.e).join('');
        const re = /[A-Za-z_$][\w$]*/g; let m;
        while ((m = re.exec(text))) {
          if (m.index > 0 && text[m.index - 1] === '.') continue;
          if (taint.has(m[0])) return taint.get(m[0]);
        }
        return null;
      };

      // taint of a span with sanitizer calls removed; also reports sanitizers that neutralized taint
      const info = (span, forValue = false) => {
        const arr = st.masked.split('');
        const blanked = [];
        if (forValue) {
          // the value produced by a sink call (query result, process handle, file content) is not the tainted input
          for (const c of calls) {
            if (c.idx >= span.s && c.end <= span.e && anySink(L(c.key)) && !PROPAGATES.has(c.method)) {
              for (let i = c.idx; i < c.end; i++) arr[i] = ' ';
              blanked.push({ s: c.idx, e: c.end });
            }
          }
        }
        // arguments of project-defined callees are summarised by the callee analysis (retMap), not guessed
        for (const c of calls) {
          if (c.idx >= span.s && c.end <= span.e && resolveInternal(c, project, fn.file)) for (let i = c.idx; i < c.end; i++) arr[i] = ' ';
        }
        const sans = calls.filter((c) => c.idx >= span.s && c.end <= span.e && isSan(c.key)).sort((a, b) => a.idx - b.idx || b.end - a.end);
        const sanitized = [];
        for (const c of sans) {
          if (blanked.some((b) => c.idx >= b.s && c.end <= b.e)) continue;
          const p = raw(arr, { s: c.idx, e: c.end }, (x) => x === c);
          if (p && !PRIM.has(c.method)) sanitized.push({ key: c.key, path: p, line: st.line, code: clip(st.code), fn: fn.name, file: fn.file });
          for (let i = c.idx; i < c.end; i++) arr[i] = ' ';
          blanked.push({ s: c.idx, e: c.end });
        }
        const skip = (c) => blanked.some((b) => c.idx >= b.s && c.end <= b.e);
        return { path: raw(arr, span, skip), sanitized };
      };

      // 1) inter-procedural: propagate taint into project-defined callees
      if (depth < MAX_DEPTH) {
        for (const c of [...calls].sort((a, b) => b.idx - a.idx)) {
          const callee = resolveInternal(c, project, fn.file);
          if (!callee) continue;
          const params = new Map();
          c.args.forEach((a, i) => {
            const p = callee.params[i];
            if (!p) return;
            const inf = info({ s: a.s, e: a.e }, true);
            if (inf.path) params.set(p.name, [...inf.path, step('call', `passed to ${callee.name}(${p.name})`)]);
          });
          if (!params.size) continue;
          const k = `${callee.id}|${[...params.keys()].sort().join(',')}`;
          if (stack.has(k)) continue;
          stack.add(k);
          const r = analyze(callee, params, depth + 1, stack);
          stack.delete(k);
          if (r.ret) retMap.set(c.idx, [...r.ret, step('return', `value returned from ${callee.name}()`)]);
        }
      }

      // 2) sinks
      for (const c of calls) {
        const spec = sinks[L(c.key)];
        if (!spec) continue;
        const spans = [];
        const want = Array.isArray(spec.args) && spec.args.length ? spec.args : null;
        if (!want) c.args.forEach((a) => spans.push({ s: a.s, e: a.e, idx: c.args.indexOf(a) }));
        else for (const w of want) {
          if (w === 'this' && c.recvSpan) spans.push({ s: c.recvSpan.s, e: c.recvSpan.e, idx: 'this' });
          else if (Number.isInteger(+w) && c.args[+w]) spans.push({ s: c.args[+w].s, e: c.args[+w].e, idx: +w });
        }
        for (const sp of spans) {
          const inf = info(sp);
          if (inf.path) {
            const sinkStep = step('sink', `${c.key}() receives tainted ${sp.idx === 'this' ? 'receiver' : 'argument ' + sp.idx}`);
            const src = inf.path[0];
            const k = `${cwe}|${src.file}:${src.line}|${fn.file}:${st.line}`;
            if (!alerts.has(k)) {
              const pathSteps = [...inf.path, sinkStep].filter((s, i, a) => i === 0 || !(a[i - 1].line === s.line && a[i - 1].file === s.file && a[i - 1].role === s.role));
              alerts.set(k, { id: `${cwe}-${alerts.size + 1}`, cwe, source: src, sink: { file: fn.file, line: st.line, code: clip(st.code), key: c.key, fn: fn.name, reason: spec.reason || '' }, path: pathSteps });
            }
          } else for (const s of inf.sanitized) {
            const k = `${cwe}|${s.file}:${s.line}|${s.key}`;
            if (!neutral.has(k)) neutral.set(k, { cwe, sanitizer: s.key, reason: sanitizers[L(s.key)]?.reason || 'built-in type coercion', source: s.path[0], line: s.line, file: s.file, code: s.code, sinkKey: c.key });
          }
        }
      }

      // 3) assignments / returns
      const a = parseAssign(st, lang);
      if (a.kind === 'assign') {
        const inf = info(a.span, true);
        for (const v of a.vars) {
          if (inf.path) {
            const last = inf.path[inf.path.length - 1];
            const p = last.line === st.line && last.file === fn.file ? inf.path : [...inf.path, step('propagate', `${v} now carries tainted data`)];
            taint.set(v, p);
          } else {
            if (a.op === '=') taint.delete(v);
            for (const s of inf.sanitized) {
              const k = `${cwe}|${s.file}:${s.line}|${s.key}`;
              if (!neutral.has(k)) neutral.set(k, { cwe, sanitizer: s.key, reason: sanitizers[L(s.key)]?.reason || 'built-in type coercion', source: s.path[0], line: s.line, file: s.file, code: s.code, sinkKey: null });
            }
          }
        }
      } else if (a.kind === 'return') {
        const inf = info(a.span, true);
        if (inf.path) ret = inf.path;
      }
    });
    return { ret };
  }

  for (const fn of project.functions) {
    const ps = specs.paramSources[fn.id];
    const init = new Map();
    if (ps) for (const name of ps.params) {
      if (fn.params.some((p) => p.name === name))
        init.set(name, [{ file: fn.file, line: fn.headerLine, code: clip(fn.header), role: 'source', note: `parameter "${name}" of ${fn.name}() is attacker-controlled${ps.reason ? ' — ' + ps.reason : ''}`, fn: fn.name }]);
    }
    analyze(fn, init, 0, new Set());
  }
  return { alerts: [...alerts.values()], neutralized: [...neutral.values()] };
}

module.exports = { runTaint, emptySpecs };
