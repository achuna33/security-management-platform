const express = require('express');
const app = express();
const { attachCmd } = require('./middleware/attach');
const { useCmd } = require('./routes/use');

app.use(attachCmd);
app.get('/use', useCmd);
module.exports = app;
