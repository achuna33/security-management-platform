const Koa = require('koa');
const Router = require('koa-router');
const fs = require('fs');
const app = new Koa();
const router = new Router();

router.get('/files', (ctx) => {
  const path = ctx.query.path;
  fs.readFile('/data/share/' + path, (err, data) => {
    ctx.body = data;
  });
});

app.use(router.routes());
app.listen(3000);
