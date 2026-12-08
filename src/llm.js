'use strict';
const { CWE } = require('./cwe');
const mock = require('./mock');

const BASE = () => process.env.GEMINI_BASE_URL || 'https://generativelanguage.googleapis.com/v1beta';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const SYS_LABEL = `You are a security expert doing taint-specification inference for static analysis.
Assume arguments passed to any function may be attacker-controlled. Classify each API as:
- "source": returns/provides data an outside attacker can control (HTTP parameters, headers, bodies, console/CLI input). Use cwe "ANY".
- "sink": dangerous when an argument is attacker-controlled, for the given CWE. "sink_args" lists ONLY the dangerous positions (0-based indices, or "this" for the receiver). Example: for cursor.execute(sql, params) only index 0 is a sink; bound params are safe.
- "sanitizer": its return value is safe for the given CWE (escape, encode, basename, quote, safe parse). Numeric type conversion is already built in.
Do NOT label plain propagators (string concatenation, path joins, trim, format).
Examples:
{"id":"java:Runtime.exec","roles":[{"cwe":"CWE-78","role":"sink","sink_args":[0],"reason":"runs an OS command"}]}
{"id":"java:HttpServletRequest.getParameter","roles":[{"cwe":"ANY","role":"source","reason":"HTTP parameter"}]}
{"id":"java:StringEscapeUtils.escapeHtml4","roles":[{"cwe":"CWE-79","role":"sanitizer","reason":"HTML-encodes"}]}
Return ONLY a JSON array. Include only APIs with at least one role. Echo "id" exactly as given.`;

const SYS_FN = `You are a security expert. For each function decide which parameters receive attacker-controlled data when the function is invoked by a web framework, router, or external callers (HTTP handlers, route variables, request objects, public library entry points that parse user input).
Ignore internal helpers whose arguments come from other project code, and utility functions unrelated to input handling.
Return ONLY a JSON array of {"id": <echo id>, "tainted_params": [<param names>], "reason": "<=12 words"}. Omit functions with no tainted params.`;

const SYS_TRIAGE = `You are a senior application-security reviewer triaging static-analysis taint findings.
For each finding you receive CWE info, the source, intermediate steps, the sink, and the enclosing function code.
Decide whether the path is a real, exploitable vulnerability. Look hard for sanitizers or validation guards (allow-list checks, regex matches, canonical-path prefix checks, early returns/aborts, bound parameters) that the analyzer may have missed, and for sources/sinks that are not actually attacker-reachable.
Write the explanation BEFORE the verdict. Keep explanation under 60 words. If vulnerable, give a minimal fix with a short code patch.
Return ONLY a JSON array of {"id","explanation","sanitizer_present":bool,"is_vulnerable":bool,"confidence":0..1,"fix":{"summary":"...","patch":"..."} or null}.`;

function parseJson(text) {
  let t = (text || '').trim().replace(/^```(?:json)?\s*/i, '').replace(/```$/i, '').trim();
  try { return JSON.parse(t); } catch { /* fall through */ }
  const a = t.indexOf('['), b = t.lastIndexOf(']');
  if (a >= 0 && b > a) { try { return JSON.parse(t.slice(a, b + 1)); } catch { /* ignore */ } }
  const c = t.indexOf('{'), d = t.lastIndexOf('}');
  if (c >= 0 && d > c) { try { return JSON.parse(t.slice(c, d + 1)); } catch { /* ignore */ } }
  throw new Error('Model did not return valid JSON');
}

class Llm {
  constructor({ mode, apiKey, model, fallbackModels = [], log = () => {} }) {
    this.mode = mode; this.apiKey = apiKey; this.model = model; this.fallbackModels = fallbackModels; this.log = log;
    this.stats = { calls: 0, retries: 0, tokensIn: 0, tokensOut: 0, model: mode === 'demo' ? 'simulated (local rules)' : model };
    this.last = 0;
    this.minInterval = mode === 'demo' ? 0 : Number(process.env.MIN_INTERVAL_MS || 4500);
  }

  async gate() {
    const wait = this.last + this.minInterval - Date.now();
    if (wait > 0) await sleep(wait);
    this.last = Date.now();
  }

  async generate(system, user) {
    const models = [this.model, ...this.fallbackModels.filter((m) => m !== this.model)];
    let lastErr;
    for (const model of models) {
      for (let attempt = 0; attempt < 4; attempt++) {
        await this.gate();
        this.stats.calls++;
        let res, data;
        try {
          res = await fetch(`${BASE()}/models/${model}:generateContent`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', 'x-goog-api-key': this.apiKey },
            body: JSON.stringify({
              systemInstruction: { parts: [{ text: system }] },
              contents: [{ role: 'user', parts: [{ text: user }] }],
              generationConfig: { temperature: 0, responseMimeType: 'application/json', maxOutputTokens: 8192 },
            }),
          });
          data = await res.json().catch(() => ({}));
        } catch (e) { lastErr = new Error(`Network error calling Gemini: ${e.message}`); await sleep(1500); continue; }

        if (res.ok) {
          const u = data.usageMetadata || {};
          this.stats.tokensIn += u.promptTokenCount || 0; this.stats.tokensOut += (u.candidatesTokenCount || 0) + (u.thoughtsTokenCount || 0);
          const text = (data.candidates?.[0]?.content?.parts || []).map((p) => p.text || '').join('');
          if (!text) { lastErr = new Error(`Empty response (finishReason: ${data.candidates?.[0]?.finishReason || data.promptFeedback?.blockReason || 'unknown'})`); break; }
          return text;
        }
        const msg = data.error?.message || res.statusText;
        lastErr = new Error(`Gemini ${res.status}: ${msg}`);
        if (res.status === 400 && /API key/i.test(msg)) throw new Error('Gemini rejected the API key. Create one at aistudio.google.com/apikey and paste it again.');
        if (res.status === 401 || res.status === 403) throw new Error(`Gemini refused access (${res.status}): ${msg}`);
        if (res.status === 404) { this.log(`Model ${model} not available for this key — trying next`); break; }
        if (res.status === 429 || res.status >= 500) {
          const m = JSON.stringify(data).match(/"retryDelay":\s*"(\d+(?:\.\d+)?)s"/);
          const wait = Math.min(((m ? Number(m[1]) : 8 * (attempt + 1)) + 1) * 1000, 65000);
          if (/PerDay|per day/i.test(JSON.stringify(data))) { this.log(`Daily quota exhausted on ${model}`); break; }
          this.stats.retries++;
          this.log(`Rate limited on ${model} — waiting ${Math.round(wait / 1000)}s then retrying`);
          await sleep(wait); continue;
        }
        break;
      }
    }
    throw lastErr || new Error('Gemini call failed');
  }

  async json(system, user) {
    const text = await this.generate(system, user);
    try { return parseJson(text); } catch {
      this.log('Malformed JSON from model — asking once more');
      return parseJson(await this.generate(system, user + '\n\nReturn strictly valid JSON only, no commentary.'));
    }
  }

  // ---- task-level API used by the pipeline ----
  async labelApis(cands, cwes) {
    if (this.mode === 'demo') return cands.map((c) => ({ id: c.id, roles: mock.mockApi(c, cwes) })).filter((r) => r.roles.length);
    const cweLine = cwes.map((c) => `${c} (${CWE[c].title})`).join(', ');
    const lines = cands.map((c) => JSON.stringify({ id: c.id, class: c.cls || undefined, method: c.method, args: c.argc, example: c.examples[0] })).join('\n');
    const out = await this.json(SYS_LABEL, `Vulnerability classes in scope: ${cweLine}\nOnly emit roles for these CWEs (sources use "ANY").\n\nAPIs (one JSON per line):\n${lines}`);
    return (Array.isArray(out) ? out : out.results || []).filter((r) => r && r.id && Array.isArray(r.roles));
  }

  async labelFns(fns) {
    if (this.mode === 'demo') return fns.map((f) => ({ id: f.id, m: mock.mockFn(f) })).filter((r) => r.m).map((r) => ({ id: r.id, ...r.m }));
    const lines = fns.map((f) => JSON.stringify({ id: f.id, lang: f.lang, file: f.file, name: f.name, params: f.params.map((p) => (p.type ? `${p.type} ${p.name}` : p.name)), annotations: f.annotations, header: f.header })).join('\n');
    const out = await this.json(SYS_FN, `Functions (one JSON per line):\n${lines}`);
    return (Array.isArray(out) ? out : out.results || []).filter((r) => r && r.id && Array.isArray(r.tainted_params));
  }

  async triage(items) {
    if (this.mode === 'demo') return items.map((it) => ({ id: it.id, ...mock.mockTriage(it) }));
    const out = await this.json(SYS_TRIAGE, `Findings:\n${JSON.stringify(items, null, 1)}`);
    return (Array.isArray(out) ? out : out.results || []).filter((r) => r && r.id);
  }
}

async function listModels(apiKey) {
  const res = await fetch(`${BASE()}/models?pageSize=200`, { headers: { 'x-goog-api-key': apiKey } });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error?.message || `HTTP ${res.status}`);
  const names = (data.models || [])
    .filter((m) => (m.supportedGenerationMethods || []).includes('generateContent'))
    .map((m) => m.name.replace(/^models\//, ''))
    .filter((n) => /^gemini/.test(n) && !/embedding|tts|image|live|robotics|audio|vision|computer-use|thinking-exp|learnlm/.test(n));
  const rank = (n) => (/flash-lite/.test(n) ? 1 : /flash/.test(n) ? 0 : 2) + (/preview|exp/.test(n) ? 0.5 : 0);
  return names.sort((a, b) => rank(a) - rank(b) || b.localeCompare(a));
}

module.exports = { Llm, listModels, parseJson };
