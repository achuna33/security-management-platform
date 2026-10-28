const Koa = require('koa');
const Router = require('koa-router');
const app = new Koa();
const router = new Router();

router.get('/calc', (ctx) => {
  const expr = ctx.query.expr;
  ctx.body = String(eval(expr));
});

app.use(router.routes());
app.listen(3000);
