const fastify = require('fastify')();
const { exec } = require('child_process');

fastify.get('/tools/ping', async (request, reply) => {
  return new Promise((resolve) => {
    exec('ping -c 1 127.0.0.1', (err, out) => resolve(out));
  });
});

fastify.listen({ port: 3000 });
