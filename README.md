# TaintLens

Working prototype of the Team 10 project: **LLM-driven taint analysis** (IRIS-style, ICLR 2025 base paper).
A language model writes the taint rules; a data-flow engine traces untrusted input to dangerous calls; the model then reviews every path to drop false alarms.

## Run
```
npm install
npm start          # http://localhost:3000
```
1. Get a free key at https://aistudio.google.com/apikey
2. Paste it in the UI (or put `GEMINI_API_KEY=...` in `.env`), press **Refresh** to list the models your key can use, pick a flash model.
3. Load a sample (Java / Flask / Express), press **Run analysis**.

No key? Choose **Demo, no key**. A local rule table imitates the model so everything runs offline (results are marked simulated).

## Pipeline (maps to the paper)
| Stage | What happens | File |
|---|---|---|
| 1 Extract | Parses Java/Python/JS, finds external API calls and function parameters | `src/project.js`, `src/scan.js` |
| 2 Infer rules | Gemini labels APIs as source / sink (with dangerous arg index) / sanitizer, and which params are tainted | `src/llm.js`, `src/pipeline.js` |
| 3 Trace data flow | Inter-procedural, cross-file taint propagation using those rules (stand-in for CodeQL) | `src/engine.js` |
| 4 Review paths | Gemini gets source/sink/function context, returns verdict, explanation, fix | `src/llm.js` |

## Covers the four gaps in the abstract
- **False alarms**: stage 4 review (batched, cached).
- **Sanitizer reasoning**: model labels sanitizers; flows they cut show under *Neutralized flows*.
- **Cross-language**: Java, Python, JavaScript in one engine.
- **Incremental analysis**: API labels and path verdicts are cached in `data/cache.json`; a re-scan only sends unseen APIs/paths to the model.

## Free-tier notes
Calls are spaced (`MIN_INTERVAL_MS`, default 4.5 s) and 429s are retried with the server's delay. A scan uses about 3-6 requests; a repeat scan uses 0. If a model returns 404 the client falls back to other flash models.

## Honest limits
The engine is regex/lexical, not CodeQL: no real type resolution, no alias analysis, no reflection. Use it on small projects (<600 KB). To plug in CodeQL, replace `runTaint()` with a call that writes the inferred specs as CodeQL predicates (paper Listings 4-5) and parses SARIF.
Free-tier Gemini content may be used by Google to improve products: do not scan private code.

`npm test` runs the pipeline on all samples in demo mode.
# taintflow
