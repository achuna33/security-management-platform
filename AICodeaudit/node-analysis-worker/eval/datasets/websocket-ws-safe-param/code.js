// 生成样本 node-generate-datasets@v1|websocket/ws-safe-param|safe
const WebSocket = require('ws');
const sqlDb = require('mysql2');
const wss = new WebSocket.Server({ port: 8081 });

wss.on('connection', (ws) => {
  ws.on('message', (data) => {
    sqlDb.query('SELECT * FROM users WHERE name=?', [data.toString()]);
    ws.send('ok');
  });
});
