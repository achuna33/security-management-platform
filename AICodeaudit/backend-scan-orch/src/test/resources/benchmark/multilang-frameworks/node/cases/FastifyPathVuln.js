const fastify = require('fastify')();
const fs = require('fs');

fastify.get('/files', async (request, reply) => {
  const path = request.query.path;
  return new Promise((resolve) => {
    fs.readFile('/data/share/' + path, (err, data) => resolve(data));
  });
});

fastify.listen({ port: 3000 });
