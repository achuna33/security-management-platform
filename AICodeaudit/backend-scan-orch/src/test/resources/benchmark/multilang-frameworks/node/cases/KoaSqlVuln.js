const Koa = require('koa');
const Router = require('koa-router');
const mysql = require('mysql');
const app = new Koa();
const router = new Router();
const connection = mysql.createConnection({ host: 'db', user: 'app' });

router.get('/users', (ctx) => {
  const name = ctx.query.name;
  connection.query("select * from users where name = '" + name + "'", (err, rows) => {
    ctx.body = rows;
  });
});

app.use(router.routes());
app.listen(3000);
