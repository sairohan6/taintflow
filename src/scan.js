'use strict';
// Lexical helpers: comment/string masking, balanced scans, call extraction.

function scan(text, lang) {
  const n = text.length;
  let code = '', masked = '', i = 0;
  const push = (c, m) => { code += c; masked += m; };
  const blank = (c) => (c === '\n' ? '\n' : ' ');
  while (i < n) {
    const c = text[i], d = text[i + 1];
    if (lang !== 'python' && c === '/' && d === '/') { while (i < n && text[i] !== '\n') { push(' ', ' '); i++; } continue; }
    if (lang !== 'python' && c === '/' && d === '*') {
      push(' ', ' '); push(' ', ' '); i += 2;
      while (i < n && !(text[i] === '*' && text[i + 1] === '/')) { const b = blank(text[i]); push(b, b); i++; }
      if (i < n) { push(' ', ' '); push(' ', ' '); i += 2; }
      continue;
    }
    if (lang === 'python' && c === '#') { while (i < n && text[i] !== '\n') { push(' ', ' '); i++; } continue; }
    if (c === '"' || c === "'" || (c === '`' && lang === 'javascript')) {
      const triple = lang !== 'javascript' && text.startsWith(c.repeat(3), i);
      const open = triple ? c.repeat(3) : c;
      const isF = lang === 'python' && /(?:^|[^\w])([fF][rR]?|[rR][fF])$/.test(text.slice(Math.max(0, i - 3), i));
      const interp = isF || (lang === 'javascript' && c === '`');
      push(open, open); i += open.length;
      while (i < n) {
        if (text[i] === '\\') { push(text[i], ' '); const e = text[i + 1]; if (e !== undefined) push(e, blank(e)); i += 2; continue; }
        if (text.startsWith(open, i)) { push(open, open); i += open.length; break; }
        if (!triple && c !== '`' && text[i] === '\n') break;
        if (interp && ((lang === 'javascript' && text[i] === '$' && text[i + 1] === '{') || (lang === 'python' && text[i] === '{' && text[i + 1] !== '{'))) {
          let j = lang === 'javascript' ? i + 1 : i, depth = 0;
          if (lang === 'javascript') push('$', ' ');
          while (j < n) {
            const ch = text[j];
            if (ch === '{') { depth++; push(ch, depth === 1 ? ' ' : ch); }
            else if (ch === '}') { push(ch, depth === 1 ? ' ' : ch); depth--; }
            else push(ch, ch);
            j++;
            if (depth === 0) break;
          }
          i = j; continue;
        }
        push(text[i], blank(text[i])); i++;
      }
      continue;
    }
    push(c, c); i++;
  }
  return { code, masked };
}

function matchClose(s, openIdx) {
  const o = s[openIdx], c = o === '(' ? ')' : o === '{' ? '}' : ']';
  let d = 0;
  for (let i = openIdx; i < s.length; i++) {
    if (s[i] === o) d++;
    else if (s[i] === c) { d--; if (d === 0) return i; }
  }
  return -1;
}

function splitTop(s, base = 0) {
  const out = []; let d = 0, st = 0;
  for (let i = 0; i <= s.length; i++) {
    const ch = s[i];
    if (i === s.length || (ch === ',' && d === 0)) { out.push({ s: base + st, e: base + i, text: s.slice(st, i) }); st = i + 1; }
    else if (ch === '(' || ch === '[' || ch === '{') d++;
    else if (ch === ')' || ch === ']' || ch === '}') d--;
  }
  return out.filter((a) => a.text.trim().length);
}

const KEYWORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'return', 'function', 'synchronized', 'def', 'class', 'elif', 'with', 'else', 'try', 'typeof', 'await', 'async', 'lambda', 'super', 'assert', 'throw', 'in', 'not', 'and', 'or', 'except', 'print']);

// receiver expression that precedes a '.' at dotIdx
function receiverBefore(s, dotIdx) {
  let i = dotIdx - 1;
  while (i >= 0 && /\s/.test(s[i])) i--;
  const end = i + 1;
  while (i >= 0) {
    const ch = s[i];
    if (/[\w$.]/.test(ch)) { i--; continue; }
    if (ch === ')' || ch === ']') {
      const open = ch === ')' ? '(' : '[';
      let d = 0;
      for (; i >= 0; i--) { if (s[i] === ch) d++; else if (s[i] === open) { d--; if (d === 0) break; } }
      i--; continue;
    }
    break;
  }
  return { start: i + 1, text: s.slice(i + 1, end) };
}

// Find call expressions in masked text. types: Map var -> declared type.
function findCalls(masked, code, types, lang) {
  const calls = [];
  const re = /(\bnew\s+)?([A-Za-z_$][\w$]*)\s*\(/g;
  let m;
  while ((m = re.exec(masked))) {
    const name = m[2];
    if (KEYWORDS.has(name) && !m[1]) continue;
    const before = masked.slice(Math.max(0, m.index - 12), m.index);
    if (/(\bdef|\bfunction|\bclass)\s+$/.test(before)) continue;
    const open = m.index + m[0].length - 1;
    const close = matchClose(masked, open);
    if (close < 0) continue;
    const args = splitTop(masked.slice(open + 1, close), open + 1);
    let recv = null, recvSpan = null, cls = '', method = name, start = m.index;
    if (m[1]) { cls = name; method = 'new'; }
    else {
      let k = m.index - 1; while (k >= 0 && /\s/.test(masked[k])) k--;
      if (masked[k] === '.') {
        const r = receiverBefore(masked, k);
        recv = r.text; recvSpan = { s: r.start, e: k }; start = r.start;
        const root = (recv.match(/^[A-Za-z_$][\w$]*/) || [''])[0];
        if (recv.includes('(')) cls = types.get(root) || root;
        else if (!recv.includes('.')) cls = types.get(root) || root;
        else cls = (lang === 'java' && types.get(root)) ? types.get(root) : recv.replace(/\s+/g, '');
      }
    }
    calls.push({
      name, cls, method, recv, recvSpan, idx: start, nameIdx: m.index, end: close + 1,
      key: cls ? `${cls}.${method}` : method, argc: args.length,
      args: args.map((a) => ({ s: a.s, e: a.e, masked: a.text, code: code.slice(a.s, a.e).trim() })),
    });
  }
  return calls;
}

function lineStarts(text) { const a = [0]; for (let i = 0; i < text.length; i++) if (text[i] === '\n') a.push(i + 1); return a; }
function lineOf(starts, off) { let lo = 0, hi = starts.length - 1; while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= off) lo = mid; else hi = mid - 1; } return lo + 1; }

module.exports = { scan, matchClose, splitTop, findCalls, lineStarts, lineOf, KEYWORDS };
