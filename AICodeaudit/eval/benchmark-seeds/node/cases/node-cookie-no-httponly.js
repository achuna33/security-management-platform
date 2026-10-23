// 漏洞：会话 Cookie 缺 HttpOnly/Secure（规则外 config-combo）
const cookieParser = require('cookie-parser');
app.use(cookieParser());
function login(req, res) {
  res.cookie('session', newSession(req), { path: '/' }); // 缺陷：未设 httpOnly/secure
  res.end('ok');
}
