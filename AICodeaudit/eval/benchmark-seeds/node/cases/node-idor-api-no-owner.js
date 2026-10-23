// 漏洞：越权（BOLA）——按 id 取发票未校验归属（规则外 business-logic）
async function getInvoice(req, res, db) {
  const invoice = await db.invoices.findById(req.params.id);
  // 缺陷：未比对 invoice.userId === req.user.id
  res.json(invoice);
}
