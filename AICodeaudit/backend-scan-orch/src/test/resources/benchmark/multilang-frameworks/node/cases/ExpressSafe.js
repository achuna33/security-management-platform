const express = require('express');
const { exec } = require('child_process');
const mysql = require('mysql');
const app = express();

const connection = mysql.createConnection({ host: 'db', user: 'app' });

app.get('/tools/ping', (req, res) => {
  exec('ping -c 1 127.0.0.1', (err, out) => res.send(out));
});

app.get('/users', (req, res) => {
  const name = req.query.name;
  connection.query('select * from users where name = ?', [name], (err, rows) => {
    res.json(rows);
  });
});

app.listen(3000);
