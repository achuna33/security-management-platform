const fastify = require('fastify')();

fastify.get('/calc', async (request, reply) => {
  const expr = request.query.expr;
  return String(eval(expr));
});

fastify.listen({ port: 3000 });
