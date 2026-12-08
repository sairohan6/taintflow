'use strict';
const path = require('path');
const crypto = require('crypto');
const { scan, matchClose, splitTop, findCalls, lineStarts, lineOf } = require('./scan');

const EXT = { '.java': 'java', '.py': 'python', '.js': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.ts': 'javascript' };
const detectLang = (name) => EXT[path.extname(name).toLowerCase()] || null;
const sha = (s) => crypto.createHash('sha1').update(s).digest('hex').slice(0, 16);

const BUILTIN_SANITIZERS = new Set(['Integer.parseInt', 'Integer.valueOf', 'Long.parseLong', 'Long.valueOf', 'Double.parseDouble', 'Boolean.parseBoolean', 'UUID.fromString', 'int', 'float', 'bool', 'parseInt', 'parseFloat', 'Number', 'Boolean']);
const NOISE_METHODS = new Set(['println_', 'toString', 'equals', 'equalsIgnoreCase', 'hashCode', 'length', 'size', 'isEmpty', 'add', 'put', 'append', 'contains', 'startsWith', 'endsWith', 'trim', 'strip', 'toLowerCase', 'toUpperCase', 'lower', 'upper', 'substring', 'split', 'join', 'replace', 'format', 'keys', 'values', 'items', 'stringify', 'push', 'map', 'filter', 'forEach', 'info', 'debug', 'warn', 'error', 'log', 'isNotBlank', 'isBlank', 'getLogger', 'listen', 'status', 'json']);
const NOISE_CLS = new Set(['System.out', 'System.err', 'console', 'Math', 'Objects', 'Arrays', 'Collections', 'List', 'Map', 'Set', 'Optional', 'Logger', 'LoggerFactory', 'logger', 'log', 'logging', 'JSON', 'app', 'router', 'Router', 'express', 'Object', 'Array', 'String', 'self', 'this', 'Flask', 'Pattern', 'Instant', 'LocalDate']);
const NOISE_BARE = new Set(['require', 'len', 'str', 'range', 'print', 'isinstance', 'list', 'dict', 'set', 'tuple', 'enumerate', 'zip', 'sorted', 'min', 'max', 'abs', 'sum', 'type', 'super', 'Error', 'Exception', 'setTimeout', 'jsonify', 'Flask', 'Router', 'express', 'getattr']);

function parseParams(str, lang) {
  return splitTop(str).map((p) => {
    let t = p.text.trim();
    if (!t) return null;
    if (lang === 'java') {
      const annot = t.match(/@\w+/g) || [];
      t = t.replace(/@\w+(\([^)]*\))?\s*/g, '').replace(/\bfinal\s+/g, '');
      const mm = t.match(/^(.+?)\s+(\w+)$/);
      return mm ? { name: mm[2], type: mm[1].replace(/<.*>/, '').trim(), annot } : { name: t, type: '', annot };
    }
    if (lang === 'python') {
      t = t.replace(/^\*+/, '').split('=')[0].trim();
      const [nm, ty] = t.split(':').map((s) => s.trim());
      return { name: nm, type: ty || '', annot: [] };
    }
    t = t.replace(/^\.\.\./, '').split('=')[0].trim();
    return /^[\w$]+$/.test(t) ? { name: t, type: '', annot: [] } : null;
  }).filter((p) => p && p.name && !['self', 'cls'].includes(p.name));
}

function extractFunctions(f) {
  const { masked, code, lang, starts } = f;
  const fns = [];
  const seen = new Set();
  const add = (o) => {
    if (seen.has(o.bodyOpen ?? o.bodyStart)) return;
    seen.add(o.bodyOpen ?? o.bodyStart);
    o.file = f.name; o.lang = lang;
    o.id = `${f.name}#${o.name}@${o.headerLine}`;
    fns.push(o);
  };

  if (lang === 'java') {
    const re = /(^|\n)([ \t]*)((?:@\w+(?:\([^)]*\))?\s+)*)((?:(?:public|private|protected|static|final|abstract|synchronized|native|default)\s+)*)(?:<[^>]+>\s+)?([\w.<>\[\],?]+(?:\s*<[^>]*>)?(?:\[\])*)\s+(\w+)\s*\(/g;
    let m;
    while ((m = re.exec(masked))) {
      const [, , ind, annots, , rtype, name] = m;
      if (['if', 'for', 'while', 'switch', 'catch', 'synchronized', 'return', 'new', 'else', 'try', 'do'].includes(name) || ['return', 'new', 'else', 'throw'].includes(rtype)) continue;
      const open = m.index + m[0].length - 1;
      const close = matchClose(masked, open);
      if (close < 0) continue;
      const tail = masked.slice(close + 1).match(/^\s*(?:throws\s+[\w.,\s]+)?\{/);
      if (!tail) continue;
      const bodyOpen = close + tail[0].length;
      const bodyClose = matchClose(masked, bodyOpen);
      if (bodyClose < 0) continue;
      const aStart = m.index + m[1].length + ind.length;
      const nameLine = lineOf(starts, m.index + m[0].lastIndexOf(name));
      add({
        name, params: parseParams(code.slice(open + 1, close), 'java'),
        annotations: (code.slice(aStart, aStart + annots.length).match(/@\w+(\([^)]*\))?/g) || []),
        headerLine: nameLine, bodyOpen, bodyStart: bodyOpen + 1, bodyEnd: bodyClose,
        entry: /^(do(Get|Post|Put|Delete)|service)$/.test(name) || /Mapping/.test(annots),
      });
    }
  } else if (lang === 'python') {
    const re = /^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(/gm;
    let m;
    const lines = masked.split('\n');
    const clines = code.split('\n');
    while ((m = re.exec(masked))) {
      const open = m.index + m[0].length - 1;
      const close = matchClose(masked, open);
      if (close < 0) continue;
      const colon = masked.indexOf(':', close);
      if (colon < 0) continue;
      const hdrLine = lineOf(starts, colon), indent = m[1].length;
      let endLine = hdrLine;
      for (let ln = hdrLine + 1; ln <= lines.length; ln++) {
        const L = lines[ln - 1];
        if (!L.trim()) continue;
        if (L.match(/^[ \t]*/)[0].length <= indent) break;
        endLine = ln;
      }
      const decorators = [];
      for (let ln = lineOf(starts, m.index) - 1; ln >= 1 && /^\s*@/.test(clines[ln - 1]); ln--) decorators.unshift(clines[ln - 1].trim());
      add({
        name: m[2], params: parseParams(code.slice(open + 1, close), 'python'), annotations: decorators,
        headerLine: lineOf(starts, m.index), bodyStart: colon + 1, bodyEnd: endLine < lines.length ? starts[endLine] : masked.length,
        entry: decorators.some((d) => /@\w+(\.\w+)*\.(route|get|post|put|delete|patch)\(/.test(d)),
      });
    }
  } else {
    const patterns = [
      /function\s*\*?\s*([\w$]*)\s*\(/g,
      /(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s*)?\(/g,
      /(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s*)?([\w$]+)\s*=>\s*\{/g,
      /([\w$]+)\.(get|post|put|delete|patch|all|use)\s*\(\s*(['"`])([^'"`\n]*)\3\s*,\s*(?:[\w$.]+\s*,\s*)*(?:async\s*)?(?:function\s*[\w$]*\s*\(|\()/g,
      /([\w$]+)\.(get|post|put|delete|patch|all|use)\s*\(\s*(['"`])([^'"`\n]*)\3\s*,\s*(?:[\w$.]+\s*,\s*)*(?:async\s*)?([\w$]+)\s*=>\s*\{/g,
    ];
    patterns.forEach((re, pi) => {
      let m;
      while ((m = re.exec(masked))) {
        let params, name, route = null, bodyOpen;
        if (pi === 2 || pi === 4) {
          params = [{ name: m[pi === 2 ? 2 : 5], type: '', annot: [] }];
          bodyOpen = m.index + m[0].length - 1;
          name = pi === 2 ? m[1] : null;
        } else {
          const open = m.index + m[0].length - 1;
          const close = matchClose(masked, open);
          if (close < 0) continue;
          const tail = masked.slice(close + 1).match(/^\s*(?:=>)?\s*\{/);
          if (!tail) continue;
          bodyOpen = close + tail[0].length;
          params = parseParams(code.slice(open + 1, close), 'javascript');
          name = (pi === 0 || pi === 1) ? m[1] : null;
        }
        if (pi >= 3) {
          const qpos = m.index + m[0].indexOf(m[3]) + 1;
          route = `${m[2].toUpperCase()} ${code.slice(qpos, qpos + m[4].length)}`;
          name = route;
        }
        if (!name) name = `anonymous_${lineOf(starts, m.index)}`;
        const bodyClose = matchClose(masked, bodyOpen);
        if (bodyClose < 0) return;
        add({ name, params, annotations: route ? [route] : [], headerLine: lineOf(starts, m.index), bodyOpen, bodyStart: bodyOpen + 1, bodyEnd: bodyClose, entry: !!route, route });
      }
    });
  }
  return fns;
}

function splitStatements(f, start, end) {
  const { masked, code, starts, lang } = f;
  const stmts = [];
  let st = start, depth = 0;
  const flush = (e) => {
    const mt = masked.slice(st, e);
    if (!mt.trim()) return;
    const lead = mt.length - mt.trimStart().length;
    stmts.push({ masked: mt, code: code.slice(st, e), s: st, line: lineOf(starts, st + lead), endLine: lineOf(starts, Math.max(st, e - 1)) });
  };
  for (let i = start; i < end; i++) {
    const ch = masked[i];
    if (ch === '(' || ch === '[') depth++;
    else if (ch === ')' || ch === ']') depth--;
    else if (lang === 'python' && ch === '{') depth++;
    else if (lang === 'python' && ch === '}') depth--;
    else if (depth <= 0) {
      if (lang !== 'python' && ch === ';') { flush(i); st = i + 1; depth = 0; }
      else if (lang !== 'python' && (ch === '{' || ch === '}')) { flush(i); st = i + 1; depth = 0; }
      else if (ch === '\n' && lang !== 'java') {
        const prev = masked.slice(st, i).trimEnd();
        if (!prev) continue;
        if (lang === 'python') { if (prev.endsWith('\\')) continue; }
        else {
          if (/[+\-*/=,.(?:&|<>!%^]$/.test(prev)) continue;
          const nxt = (masked.slice(i + 1).match(/^\s*(\S)/) || [])[1];
          if (nxt && /[.+?:&|*,)]/.test(nxt)) continue;
        }
        flush(i); st = i + 1; depth = 0;
      }
    }
  }
  flush(end);
  return stmts;
}

function buildTypes(fn, f) {
  const types = new Map(f.fileTypes);
  for (const p of fn.params) if (p.type) types.set(p.name, p.type);
  const body = f.masked.slice(fn.bodyStart, fn.bodyEnd);
  scanTypes(body, f.lang, types);
  return types;
}
function scanTypes(text, lang, types) {
  let m;
  if (lang === 'java') {
    const re = /\b([A-Z][\w.]*)(?:<[^;=(){}]*?>)?(?:\[\])*\s+([a-z_]\w*)\s*(?==|;|:|,|\))/g;
    while ((m = re.exec(text))) types.set(m[2], m[1]);
  } else {
    const re = /\b([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+)?([A-Z]\w*)\s*\(/g;
    while ((m = re.exec(text))) types.set(m[1], m[2]);
  }
}

function buildProject(inputFiles) {
  const files = [];
  for (const inp of inputFiles) {
    const lang = detectLang(inp.name);
    if (!lang) continue;
    const text = String(inp.content).replace(/\r\n/g, '\n');
    const { code, masked } = scan(text, lang);
    const f = { name: inp.name, lang, text, code, masked, starts: lineStarts(text), lines: text.split('\n') };
    f.fileTypes = new Map();
    scanTypes(masked, lang, f.fileTypes);
    files.push(f);
  }
  const project = { files, functions: [], fnByName: new Map(), classNames: new Set(), langs: [...new Set(files.map((f) => f.lang))] };
  for (const f of files) {
    project.classNames.add(path.basename(f.name, path.extname(f.name)));
    let m; const cre = /\b(?:class|interface|enum)\s+(\w+)/g;
    while ((m = cre.exec(f.masked))) project.classNames.add(m[1]);
    f.functions = extractFunctions(f);
    for (const fn of f.functions) {
      fn.stmts = splitStatements(f, fn.bodyStart, fn.bodyEnd);
      fn.types = buildTypes(fn, f);
      fn.header = f.lines[fn.headerLine - 1].trim();
      project.functions.push(fn);
      if (!project.fnByName.has(fn.name)) project.fnByName.set(fn.name, []);
      project.fnByName.get(fn.name).push(fn);
    }
  }
  project.fileByName = new Map(files.map((f) => [f.name, f]));
  return project;
}

function resolveInternal(call, project, fileName) {
  if (call.method === 'new') return null;
  const c = project.fnByName.get(call.method);
  if (!c) return null;
  if (!call.recv || ['this', 'self', 'super'].includes(call.recv) || project.classNames.has(call.cls)) return c.find((x) => x.file === fileName) || c[0];
  return null;
}

function callsOf(fn, project) {
  if (fn._calls) return fn._calls;
  const f = project.fileByName.get(fn.file);
  fn._calls = fn.stmts.map((st) => findCalls(st.masked, st.code, fn.types, f.lang));
  return fn._calls;
}

// Candidate extraction (stage 1 of the pipeline)
function extractCandidates(project, limit = 140) {
  const apis = new Map();
  for (const fn of project.functions) {
    const allCalls = callsOf(fn, project);
    fn.stmts.forEach((st, si) => {
      for (const c of allCalls[si]) {
        if (resolveInternal(c, project, fn.file)) continue;
        if (BUILTIN_SANITIZERS.has(c.key)) continue;
        if (NOISE_METHODS.has(c.method) && c.method !== 'new') continue;
        if (NOISE_CLS.has(c.cls)) continue;
        if (!c.cls && NOISE_BARE.has(c.method)) continue;
        const lang = project.fileByName.get(fn.file).lang;
        const id = `${lang}:${c.key}`;
        let e = apis.get(id);
        if (!e) { e = { id, kind: 'api', lang, key: c.key, cls: c.cls, method: c.method, argc: c.argc, count: 0, examples: [] }; apis.set(id, e); }
        e.count++;
        if (e.examples.length < 2) e.examples.push(st.code.trim().replace(/\s+/g, ' ').slice(0, 170));
      }
    });
  }
  const fnCands = [];
  for (const fn of project.functions) {
    if (!fn.params.length) continue;
    const lang = fn.lang;
    fnCands.push({
      id: `fn:${fn.id}`, kind: 'function', lang, fnId: fn.id, name: fn.name, file: fn.file, params: fn.params.map((p) => ({ name: p.name, type: p.type, annot: p.annot })),
      annotations: fn.annotations, header: fn.header.slice(0, 200), entryHint: fn.entry,
      hash: sha(`${lang}|${fn.name}|${fn.header}|${fn.annotations.join(',')}`),
    });
  }
  const apiList = [...apis.values()].sort((a, b) => b.count - a.count).slice(0, limit);
  return { apis: apiList, fns: fnCands.slice(0, 60) };
}

module.exports = { buildProject, extractCandidates, resolveInternal, callsOf, detectLang, sha, BUILTIN_SANITIZERS };
