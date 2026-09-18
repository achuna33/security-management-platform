const { exec } = require('child_process');
const express = require('express');
const app = express();
function run(q) {
  exec(q);
}
app.get('/run', (req, res) => {
  run(req.query.q);
});
module.exports = app;
