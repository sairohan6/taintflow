const express = require('express');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');
const escapeHtml = require('escape-html');
const mysql = require('mysql2');

const app = express();
const db = mysql.createConnection({ host: 'localhost', user: 'shop', database: 'shop' });
const ROOT = path.join(__dirname, 'public');

app.get('/ls', (req, res) => {
  const dir = req.query.dir;
  exec('ls -la ' + dir, (err, stdout) => {
    res.type('text').end(stdout);
  });
});

app.get('/file', (req, res) => {
  const name = req.query.name;
  fs.readFile(path.join(ROOT, name), 'utf8', (err, data) => {
    res.send(data);
  });
});

app.get('/file-safe', (req, res) => {
  const name = path.basename(req.query.name);
  res.sendFile(path.join(ROOT, name));
});

app.get('/hello', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>');
});

app.get('/hello-safe', (req, res) => {
  res.send('<h1>Hello ' + escapeHtml(req.query.name) + '</h1>');
});

app.get('/user/:id', (req, res) => {
  db.query('SELECT * FROM users WHERE id = ' + req.params.id, (err, rows) => res.json(rows));
});

app.get('/user-safe/:id', (req, res) => {
  db.query('SELECT * FROM users WHERE id = ?', [req.params.id], (err, rows) => res.json(rows));
});

app.post('/run', (req, res) => {
  const result = eval(req.body.code);
  res.send(String(result));
});

app.listen(3001);
