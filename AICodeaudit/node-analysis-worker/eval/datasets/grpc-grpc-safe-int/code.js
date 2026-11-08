// 生成样本 node-generate-datasets@v1|grpc/grpc-safe-int|safe
const grpc = require('@grpc/grpcjs');
const sqlDb = require('mysql2');

function getItem(call, callback) {
  sqlDb.query('SELECT * FROM items WHERE id=' + parseInt(call.request.itemId, 10));
  callback(null, { name: 'ok' });
}

const server = new grpc.Server();
server.addService(itemProto.ItemService.service, { getItem });
