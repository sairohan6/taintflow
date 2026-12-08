'use strict';
// Demo-mode "LLM". A local rule table that imitates what an LLM answers for common APIs.
// It exists so the app runs without an API key (and for tests). It is NOT the real approach;
// the UI labels every result produced here as "simulated".

const S = (re, reason) => ({ re, role: 'source', reason });
const K = (cwe, re, args, reason) => ({ re, role: 'sink', cwe, args, reason });
const Z = (cwe, re, reason) => ({ re, role: 'sanitizer', cwe, reason });

const RULES = [
  S(/^(?:java:)?(HttpServletRequest|ServletRequest|HttpServletRequestWrapper)\.(getParameter|getParameterValues|getParameterMap|getHeader|getQueryString|getPathInfo|getRequestURI|getCookies|getInputStream|getReader)$/, 'HTTP request data is attacker-controlled'),
  S(/^python:request\.(args|form|values|cookies|headers|files)\.(get|getlist)$|^python:request\.(get_json|get_data)$/, 'Flask request data is attacker-controlled'),
  S(/^javascript:(req|request)\.(get|header)$/, 'Request header read'),
  S(/^(java:)?(Scanner\.(nextLine|next)|BufferedReader\.readLine|Console\.readLine)$/, 'Reads external input'),
  S(/^python:input$/, 'Reads console input'),
  S(/^javascript:(readline|rl)\.question$/, 'Reads console input'),

  K('CWE-78', /^java:(Runtime\.exec|ProcessBuilder\.new|ProcessBuilder\.command)$/, [0], 'Runs an OS command'),
  K('CWE-78', /^python:(os\.(system|popen|execl|execv|spawnl)|subprocess\.(call|run|Popen|check_output|check_call|getoutput)|commands\.getoutput)$/, [0], 'Spawns a process'),
  K('CWE-78', /^javascript:(exec|execSync|child_process\.(exec|execSync|spawn|spawnSync)|cp\.(exec|execSync))$/, [0], 'Executes a shell command'),

  K('CWE-22', /^java:(File\.new|FileInputStream\.new|FileOutputStream\.new|FileReader\.new|FileWriter\.new|Files\.(readAllBytes|readString|readAllLines|newInputStream|newOutputStream|write|delete|copy|move|lines)|Paths\.get|Path\.of|RandomAccessFile\.new|ZipFile\.new)$/, [], 'Opens/creates a file system path'),
  K('CWE-22', /^python:(open|send_file|send_from_directory|shutil\.(copy|move|rmtree)|os\.(remove|unlink|rename|listdir|makedirs))$/, [0], 'File system access by path'),
  K('CWE-22', /^javascript:(fs\.(readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|readdir|readdirSync|createWriteStream)|(res|response)\.(sendFile|download))$/, [0], 'File system access by path'),

  K('CWE-89', /^java:(Statement\.(executeQuery|executeUpdate|execute|addBatch)|Connection\.(prepareStatement|prepareCall)|JdbcTemplate\.(query|update|queryForObject|execute)|EntityManager\.createNativeQuery)$/, [0], 'Executes SQL text'),
  K('CWE-89', /^python:(cursor|cur|c|conn|connection|db|session)\.(execute|executemany|executescript)$/, [0], 'Executes SQL text; bound params in arg 1 are safe'),
  K('CWE-89', /^javascript:(db|connection|conn|pool|client|sequelize|knex)\.(query|execute|raw|all|get|run)$/, [0], 'Executes SQL text'),

  K('CWE-79', /^java:(HttpServletResponse|PrintWriter|ServletOutputStream|JspWriter)\.(println|print|write|printf|append)$/, [0], 'Writes into the HTML response'),
  K('CWE-79', /^python:(render_template_string|make_response|Markup|HTMLResponse)$/, [0], 'Builds HTML from a string'),
  K('CWE-79', /^javascript:(res|response)\.(send|write|end)$/, [0], 'Writes into the HTML response'),

  K('CWE-94', /^java:(ScriptEngine\.eval|SpelExpressionParser\.parseExpression|ExpressionParser\.parseExpression|Ognl\.getValue|ConstraintValidatorContext\.buildConstraintViolationWithTemplate|GroovyShell\.evaluate|Class\.forName)$/, [0], 'Evaluates an expression or loads a class by name'),
  K('CWE-94', /^python:(eval|exec|compile|render_template_string|__import__)$/, [0], 'Evaluates code'),
  K('CWE-94', /^javascript:(eval|Function\.new|vm\.(runInNewContext|runInThisContext|runInContext)|setTimeout_)$/, [0], 'Evaluates code'),

  Z('CWE-79', /^java:(StringEscapeUtils\.(escapeHtml4|escapeHtml|escapeXml11|escapeXml)|HtmlUtils\.htmlEscape|Encode\.forHtml\w*|ESAPI\.encoder)$/, 'HTML-encodes output'),
  Z('CWE-79', /^python:(html\.escape|escape|markupsafe\.escape|bleach\.clean|cgi\.escape)$/, 'HTML-escapes output'),
  Z('CWE-79', /^javascript:(escapeHtml|escape|DOMPurify\.sanitize|he\.encode|validator\.escape|_\.escape|xss)$/, 'HTML-escapes output'),
  Z('CWE-22', /^java:(FilenameUtils\.getName|FilenameUtils\.normalize|Path\.getFileName)$/, 'Strips directory components'),
  Z('CWE-22', /^python:(secure_filename|os\.path\.basename|werkzeug\.utils\.secure_filename|pathlib\.PurePath\.name)$/, 'Strips directory components'),
  Z('CWE-22', /^javascript:(path\.basename|sanitize-filename|sanitizeFilename)$/, 'Strips directory components'),
  Z('CWE-78', /^python:(shlex\.quote|pipes\.quote)$/, 'Shell-quotes argument'),
  Z('CWE-78', /^javascript:(shellEscape|shell-escape|shellescape)$/, 'Shell-quotes argument'),
  Z('CWE-89', /^java:(StringEscapeUtils\.escapeSql|ESAPI\.encoder)$/, 'Escapes SQL literal'),
  Z('CWE-94', /^python:ast\.literal_eval$/, 'Parses literals only, never code'),
];

function mockApi(c, cwes) {
  const roles = [];
  for (const r of RULES) {
    if (!r.re.test(c.id)) continue;
    if (r.role === 'source') roles.push({ cwe: 'ANY', role: 'source', reason: r.reason });
    else if (cwes.includes(r.cwe)) roles.push({ cwe: r.cwe, role: r.role, sink_args: r.args, reason: r.reason });
  }
  return roles;
}

function mockFn(f) {
  const out = [];
  const lang = f.lang;
  if (lang === 'java') {
    for (const p of f.params) {
      if (/^(HttpServletRequest|ServletRequest)$/.test(p.type) || p.annot.some((a) => /RequestParam|PathVariable|RequestBody|RequestHeader/.test(a))) out.push(p.name);
    }
  } else if (lang === 'python') {
    if (f.entryHint) out.push(...f.params.map((p) => p.name));
  } else if (f.entryHint) {
    const p = f.params[0]; if (p) out.push(p.name);
  }
  return out.length ? { tainted_params: out, reason: 'framework entry point receives untrusted input' } : null;
}

const GUARD = /(\.matches\(|isalnum\(|isalpha\(|isdigit\(|re\.(match|fullmatch)\(|\.test\(|ALLOWED|WHITELIST|allowlist|whitelist|getCanonicalPath\(\)\.startsWith|\.startsWith\(\s*(BASE|ROOT|base|root|UPLOAD)|sendError\(\s*40|abort\(\s*40|\.includes\(\s*['"]\.\.|`\.\.`)/;

function mockTriage(item) {
  const ctx = item.function_context || '';
  const g = ctx.match(GUARD);
  if (g) return { explanation: `A validation guard (${g[1].trim()}) in the enclosing function constrains the value before it reaches the sink, so the reported path is not exploitable as written.`, sanitizer_present: true, is_vulnerable: false, confidence: 0.78, fix: null };
  return {
    explanation: `The ${item.source.kind} is attacker-controlled and flows to ${item.sink.api} with no sanitizer or validation on the path, which matches ${item.cwe} (${item.cwe_title}).`,
    sanitizer_present: false, is_vulnerable: true, confidence: 0.86,
    fix: { summary: FIX[item.cwe]?.[0] || 'Validate or encode the value before use.', patch: FIX[item.cwe]?.[1] || '' },
  };
}
const FIX = {
  'CWE-22': ['Reduce the input to a base name and confirm the resolved path stays inside the allowed directory.', '// Java\nFile f = new File(BASE_DIR, FilenameUtils.getName(name));\nif (!f.getCanonicalPath().startsWith(new File(BASE_DIR).getCanonicalPath())) throw new SecurityException();\n# Python\nsafe = os.path.join(BASE, secure_filename(name))'],
  'CWE-78': ['Avoid the shell: pass arguments as a list and validate against an allow-list.', '# Python\nsubprocess.run(["ping", "-c", "1", host], check=True)\n// Node\nexecFile("ping", ["-c", "1", host], cb)'],
  'CWE-79': ['Encode output for the HTML context (or use a templating engine with auto-escaping).', '// Java\nout.println(StringEscapeUtils.escapeHtml4(name));\n// Node\nres.send(escapeHtml(name))'],
  'CWE-89': ['Use bound parameters instead of string building.', '# Python\ncursor.execute("SELECT * FROM users WHERE name = ?", (name,))\n// Java\nPreparedStatement ps = conn.prepareStatement("... WHERE name = ?"); ps.setString(1, name);'],
  'CWE-94': ['Never evaluate input. Parse it as data (literal/JSON) or map it to an allow-list of operations.', '# Python\nvalue = ast.literal_eval(expr)'],
};

module.exports = { mockApi, mockFn, mockTriage };
