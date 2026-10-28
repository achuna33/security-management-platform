const fastify = require('fastify')();
const { exec } = require('child_process');

fastify.get('/tools/ping', async (request, reply) => {
  const host = request.query.host;
  return new Promise((resolve) => {
    exec('ping -c 1 ' + host, (err, out) => resolve(out));
  });
});

fastify.listen({ port: 3000 });
