// 生成样本 node-generate-datasets@v1|websocket/socketio-safe-param|safe
const io = require('socket.io')(3000);
const sqlDb = require('mysql2');

io.on('connection', (socket) => {
  socket.on('chat', (msg) => {
    sqlDb.query('SELECT * FROM messages WHERE name=?', [msg]);
    socket.emit('done', 'ok');
  });
});
