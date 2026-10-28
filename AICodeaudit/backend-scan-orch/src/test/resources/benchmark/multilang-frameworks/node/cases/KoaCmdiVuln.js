const Koa = require('koa');
const Router = require('koa-router');
const { exec } = require('child_process');
const app = new Koa();
const router = new Router();

router.get('/tools/ping', (ctx) => {
  const host = ctx.query.host;
  exec('ping -c 1 ' + host, (err, out) => { ctx.body = out; });
});

app.use(router.routes());
app.listen(3000);
