// 漏洞：下单金额取自客户端（规则外 business-logic）
async function createOrder(req, res, db) {
  const { sku, amount } = req.body; // 缺陷：amount 应服务端按 SKU 定价
  await db.orders.insert({ sku, amount, userId: req.user.id });
  res.status(201).end();
}
