// 漏洞：反射型 XSS——HTML 响应直接回拼用户输入（规则内 taint）
function greet(req, res) {
  const user = req.query.user;
  res.set('Content-Type', 'text/html');
  res.send(`<h1>Hello, ${user}!</h1>`);
}
