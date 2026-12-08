'use strict';
const fs = require('fs');
const path = require('path');
const FILE = path.join(__dirname, '..', 'data', 'cache.json');
let db = null;

function load() {
  if (db) return db;
  try { db = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch { db = {}; }
  db.apis = db.apis || {}; db.fns = db.fns || {}; db.verdicts = db.verdicts || {};
  return db;
}
function save() { fs.mkdirSync(path.dirname(FILE), { recursive: true }); fs.writeFileSync(FILE, JSON.stringify(db)); }
function stats() { const d = load(); return { apis: Object.keys(d.apis).length, fns: Object.keys(d.fns).length, verdicts: Object.keys(d.verdicts).length }; }
function clear() { db = { apis: {}, fns: {}, verdicts: {} }; save(); }
module.exports = { load, save, stats, clear };
