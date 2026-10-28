const express = require('express');
const mysql = require('mysql');
const app = express();

const connection = mysql.createConnection({ host: 'db', user: 'app' });

app.get('/users', (req, res) => {
  const name = req.query.name;
  connection.query("select * from users where name = '" + name + "'", (err, rows) => {
    res.json(rows);
  });
});

app.listen(3000);
