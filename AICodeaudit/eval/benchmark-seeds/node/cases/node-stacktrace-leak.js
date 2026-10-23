// 漏洞：错误处理把堆栈直返客户端（规则外 config-combo）
app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: err.stack }); // 缺陷：泄漏内部路径
});
