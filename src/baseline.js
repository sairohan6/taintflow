'use strict';
// Deliberately small, hand-written spec set. Stands in for "manual specifications"
// (the existing-system column of the review PPT) so the UI can show what LLM-inferred specs add.
const baseline = {
  sources: {
    'java:HttpServletRequest.getParameter': { reason: 'manual spec' },
    'python:request.args.get': { reason: 'manual spec' },
    'python:request.form.get': { reason: 'manual spec' },
  },
  sinks: {
    'CWE-78': { 'java:Runtime.exec': { args: [0] }, 'python:os.system': { args: [0] } },
    'CWE-89': { 'java:Statement.executeQuery': { args: [0] }, 'java:Statement.executeUpdate': { args: [0] } },
    'CWE-22': { 'java:File.new': { args: [] } },
    'CWE-94': { 'python:eval': { args: [0] } },
    'CWE-79': {},
  },
  sanitizers: { ANY: {} },
  paramSources: {},
};
module.exports = { baseline };
