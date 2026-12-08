'use strict';
const CWE = {
  'CWE-22': { title: 'Path Traversal', severity: 'high', desc: 'Improper limitation of a pathname to a restricted directory: external input is used to build a file path without confining it.' },
  'CWE-78': { title: 'OS Command Injection', severity: 'critical', desc: 'Untrusted input reaches a shell or process-execution API and can alter the command that runs.' },
  'CWE-79': { title: 'Cross-Site Scripting', severity: 'high', desc: 'Untrusted input is written into an HTML response without output encoding.' },
  'CWE-89': { title: 'SQL Injection', severity: 'critical', desc: 'Untrusted input is concatenated into an SQL statement instead of being bound as a parameter.' },
  'CWE-94': { title: 'Code Injection', severity: 'critical', desc: 'Untrusted input is evaluated as code or as an expression language (eval, script engines, template/SpEL/OGNL).' },
};
module.exports = { CWE };
