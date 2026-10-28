const fastify = require('fastify')();
const mysql = require('mysql');
const connection = mysql.createConnection({ host: 'db', user: 'app' });

fastify.get('/users', async (request, reply) => {
  const name = request.query.name;
  return new Promise((resolve) => {
    connection.query("select * from users where name = '" + name + "'", (err, rows) => {
      resolve(rows);
    });
  });
});

fastify.listen({ port: 3000 });
